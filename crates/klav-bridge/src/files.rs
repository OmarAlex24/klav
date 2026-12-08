//! The bridge's files, read and written so another user, a symlink or a
//! crash cannot change what it trusts (ADR 0058 §3.2, T351).
//!
//! - **Read:** never through a symlink (`symlink_metadata`, then
//!   `O_NOFOLLOW`), only a regular file, at most a fixed size, with the
//!   metadata of the file actually opened (`fstat`), so the checks a caller
//!   makes on it are about the bytes it read.
//! - **Write:** a new file next to the target (`O_CREAT | O_EXCL |
//!   O_NOFOLLOW`, its mode from the start), written, synced, and renamed
//!   over the target: a reader sees the old file or the new one, never half
//!   of one. A target that is a symlink is refused, never followed.
//! - **Directories:** the state directory is made `0700`; a directory
//!   another user may write into is refused.

use std::fs::{File, Metadata, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// A file the bridge refuses, or could not read.
#[derive(Debug)]
pub enum FileError {
    /// It does not exist.
    Missing,
    /// It is refused: a symlink, not a regular file, too large, or with an
    /// owner or mode it never trusts. The message says which and how to fix
    /// it; it never holds the file's bytes.
    Refused(String),
    /// Reading or writing failed.
    Io(std::io::Error),
}

impl std::fmt::Display for FileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing => f.write_str("it does not exist"),
            Self::Refused(why) => f.write_str(why),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for FileError {}

impl From<std::io::Error> for FileError {
    fn from(e: std::io::Error) -> Self {
        if e.kind() == std::io::ErrorKind::NotFound {
            Self::Missing
        } else {
            Self::Io(e)
        }
    }
}

/// The effective UID of this process.
pub fn euid() -> u32 {
    nix::unistd::geteuid().as_raw()
}

/// Reads `path` whole, refusing a symlink, anything but a regular file and
/// more than `max` bytes. Returns the bytes and the metadata of the file
/// that was opened.
pub fn read_guarded(path: &Path, max: usize) -> Result<(Vec<u8>, Metadata), FileError> {
    let link = std::fs::symlink_metadata(path)?;
    if link.file_type().is_symlink() {
        return Err(FileError::Refused(format!(
            "{} is a symlink: the bridge never follows one",
            path.display()
        )));
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(FileError::Refused(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if meta.len() > max as u64 {
        return Err(FileError::Refused(format!(
            "{} is larger than {max} bytes",
            path.display()
        )));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    (&mut file).take(max as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err(FileError::Refused(format!(
            "{} is larger than {max} bytes",
            path.display()
        )));
    }
    Ok((bytes, meta))
}

/// Refuses a secret file (a key) that a group or other users may read or
/// write, or that another user owns (root may read any).
pub fn check_private(path: &Path, meta: &Metadata) -> Result<(), FileError> {
    let mode = meta.mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(FileError::Refused(format!(
            "{} has mode {mode:04o}: a key file is 0600 (chmod 600 {})",
            path.display(),
            path.display()
        )));
    }
    let me = euid();
    if me != 0 && meta.uid() != me {
        return Err(FileError::Refused(format!(
            "{} belongs to user {}, not to this one ({me})",
            path.display(),
            meta.uid()
        )));
    }
    Ok(())
}

/// Refuses a file that decides what the bridge trusts (not secret, so
/// others may read it) when a group or other users may write it.
pub fn check_not_shared_writable(path: &Path, meta: &Metadata) -> Result<(), FileError> {
    let mode = meta.mode() & 0o7777;
    if mode & 0o022 != 0 {
        return Err(FileError::Refused(format!(
            "{} has mode {mode:04o}: other users could write it (chmod go-w {})",
            path.display(),
            path.display()
        )));
    }
    Ok(())
}

/// Refuses a file that neither this user nor root owns: its owner could
/// make it writable again, or rewrite it, at any time.
pub fn check_owner(path: &Path, meta: &Metadata) -> Result<(), FileError> {
    let me = euid();
    if meta.uid() != me && meta.uid() != 0 {
        return Err(FileError::Refused(format!(
            "{} belongs to user {}, not to this one ({me}) or root",
            path.display(),
            meta.uid()
        )));
    }
    Ok(())
}

/// Refuses a directory that is a symlink or that a group or other users
/// may write into (they could swap a file the bridge trusts).
pub fn check_dir(path: &Path) -> Result<(), FileError> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(FileError::Refused(format!(
            "{} is a symlink: the bridge never follows one",
            path.display()
        )));
    }
    if !meta.is_dir() {
        return Err(FileError::Refused(format!(
            "{} is not a directory",
            path.display()
        )));
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o022 != 0 {
        return Err(FileError::Refused(format!(
            "{} has mode {mode:04o}: other users could replace the bridge's files in it (chmod go-w {})",
            path.display(),
            path.display()
        )));
    }
    Ok(())
}

/// Makes `path` (mode `0700`) if it does not exist, then [`check_dir`].
pub fn ensure_private_dir(path: &Path) -> Result<(), FileError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(path)?;
        }
        Err(e) => return Err(e.into()),
    }
    check_dir(path)
}

/// A temporary name next to `path`: hidden, with the process and 8 random
/// bytes, so two writers never share one.
fn temp_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let random = data_encoding::HEXLOWER.encode(&klav_core::crypto::random::array::<8>());
    path.with_file_name(format!(".{name}.{}.{random}.tmp", std::process::id()))
}

/// How [`write_atomic`] treats an existing file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Existing {
    /// Refuse it (a key `init` must not overwrite by accident).
    Keep,
    /// Replace it.
    Replace,
}

/// Writes `bytes` to `path` with `mode`, atomically (a temporary file in the
/// same directory, synced, then renamed over `path`). Refuses a `path` that
/// is a symlink, and an existing one when `existing` is [`Existing::Keep`].
/// `owner`, when given, is the `(uid, gid)` the new file gets before it is
/// renamed into place (only root can give another).
pub fn write_atomic(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    existing: Existing,
    owner: Option<(u32, u32)>,
) -> Result<(), FileError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(FileError::Refused(format!(
                "{} is a symlink: the bridge never writes through one",
                path.display()
            )));
        }
        Ok(_) if existing == Existing::Keep => {
            return Err(FileError::Refused(format!(
                "{} already exists",
                path.display()
            )));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let temp = temp_path(path);
    let written = (|| -> Result<(), FileError> {
        let mut file: File = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(&temp)?;
        // The umask may have taken bits off: set exactly `mode`.
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        if let Some((uid, gid)) = owner {
            std::os::unix::fs::fchown(&file, Some(uid), Some(gid))?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(&temp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&temp, path) {
        let _ = std::fs::remove_file(&temp);
        return Err(e.into());
    }
    // Best effort: the rename itself survives a crash.
    if let Some(dir) = path.parent()
        && let Ok(dir) = File::open(dir)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_symlink_is_never_read_nor_written_through() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real = dir.path().join("real");
        std::fs::write(&real, b"hello").expect("write");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        assert!(matches!(
            read_guarded(&link, 64),
            Err(FileError::Refused(_))
        ));
        assert!(matches!(
            write_atomic(&link, b"x", 0o600, Existing::Replace, None),
            Err(FileError::Refused(_))
        ));
        assert_eq!(std::fs::read(&real).expect("read"), b"hello");
        assert!(matches!(
            read_guarded(&dir.path().join("none"), 64),
            Err(FileError::Missing)
        ));
        assert!(matches!(
            read_guarded(dir.path(), 64),
            Err(FileError::Refused(_))
        ));
        assert!(matches!(read_guarded(&real, 4), Err(FileError::Refused(_))));
    }

    #[test]
    fn an_atomic_write_sets_its_mode_and_keeps_what_it_must() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("key");
        write_atomic(&path, b"one", 0o600, Existing::Keep, None).expect("write");
        let meta = std::fs::metadata(&path).expect("meta");
        assert_eq!(meta.mode() & 0o7777, 0o600);
        assert!(matches!(
            write_atomic(&path, b"two", 0o600, Existing::Keep, None),
            Err(FileError::Refused(_))
        ));
        assert_eq!(std::fs::read(&path).expect("read"), b"one");
        write_atomic(&path, b"two", 0o640, Existing::Replace, None).expect("replace");
        assert_eq!(std::fs::read(&path).expect("read"), b"two");
        assert_eq!(
            std::fs::metadata(&path).expect("meta").mode() & 0o7777,
            0o640
        );
        // No temporary file is left behind.
        let left: Vec<_> = std::fs::read_dir(dir.path())
            .expect("dir")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(left.len(), 1, "{left:?}");
    }

    #[test]
    fn a_loose_directory_or_key_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state = dir.path().join("state");
        ensure_private_dir(&state).expect("made");
        assert_eq!(
            std::fs::metadata(&state).expect("meta").mode() & 0o777,
            0o700
        );
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o777)).expect("chmod");
        assert!(matches!(check_dir(&state), Err(FileError::Refused(_))));
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        check_dir(&state).expect("0755 is fine");
        let key = state.join("key");
        write_atomic(&key, b"k", 0o644, Existing::Keep, None).expect("write");
        let (_, meta) = read_guarded(&key, 64).expect("read");
        assert!(matches!(
            check_private(&key, &meta),
            Err(FileError::Refused(_))
        ));
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let (_, meta) = read_guarded(&key, 64).expect("read");
        check_private(&key, &meta).expect("0600 is private");
        check_owner(&key, &meta).expect("this user's");
        check_not_shared_writable(&key, &meta).expect("0600");
        for mode in [0o620, 0o602, 0o666] {
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(mode)).expect("chmod");
            let (_, meta) = read_guarded(&key, 64).expect("read");
            assert!(
                matches!(
                    check_not_shared_writable(&key, &meta),
                    Err(FileError::Refused(_))
                ),
                "{mode:o}"
            );
        }
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let (_, meta) = read_guarded(&key, 64).expect("read");
        check_not_shared_writable(&key, &meta).expect("others may read it");
    }
}
