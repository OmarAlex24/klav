//! The local target allowlist, `targets.json` (ADR 0058 §3.2, audit A5 and
//! A17, T344, T351).
//!
//! ```json
//! {
//!   "v": 1,
//!   "targets": [
//!     { "name": "cliproxy", "kind": "http", "addr": "192.168.1.248:8317", "enabled": true, "max_streams": 32, "require_tls": false }
//!   ]
//! }
//! ```
//!
//! The only place a target's address lives: the grant, the proxy and Klav's
//! server know only its logical name. The format and its rules are
//! `klav_core::bridge::targets` (`TargetsFile::check`), shared with the
//! Mac's `klavd`; this module reads, guards and writes the file. `serve`
//! needs at least one enabled target.
//!
//! **Read-only to the bridge.** `serve` refuses a file that is a symlink,
//! that other users may read or write, or that its group may write; on a
//! Linux service it must also not be the bridge user's own (`root:
//! klav-bridge`, `0640`: `sudo klav-bridge expose …` edits it), unless
//! `--allow-user-config` (local development) or a valid
//! `targets.json.mac` under `--targets-mac-key` (the Mac, whose
//! LaunchAgent runs as the person) vouches for its exact bytes. The MAC is
//! checked with `klav-core` before a byte is parsed.

use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

use klav_core::crypto::bridge::{
    MAX_TARGETS_FILE, TARGETS_MAC_KEY_LEN, TARGETS_MAC_LEN, sign_targets_mac, verify_targets_mac,
};
use zeroize::Zeroizing;

use crate::files::{self, Existing, FileError};

pub use klav_core::bridge::targets::{
    DEFAULT_MAX_STREAMS, Kind, MAX_STREAMS, TARGETS_VERSION, Target, TargetsFile, mac_path,
};

/// The group that may read `targets.json` on a Linux service.
pub const SERVICE_GROUP: &str = "klav-bridge";

/// Reads a targets MAC key file: 64 hex digits (32 bytes), in a private
/// file (`0600`, this user's, never a symlink).
pub fn read_mac_key(path: &Path) -> Result<Zeroizing<[u8; TARGETS_MAC_KEY_LEN]>, String> {
    let (bytes, meta) =
        files::read_guarded(path, 256).map_err(|e| format!("{}: {e}", path.display()))?;
    let bytes = Zeroizing::new(bytes);
    files::check_private(path, &meta).map_err(|e| format!("{}: {e}", path.display()))?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| format!("{}: not 64 hex digits", path.display()))?
        .trim();
    let decoded = Zeroizing::new(
        data_encoding::HEXLOWER_PERMISSIVE
            .decode(text.as_bytes())
            .map_err(|_| format!("{}: not 64 hex digits", path.display()))?,
    );
    let mut key = Zeroizing::new([0u8; TARGETS_MAC_KEY_LEN]);
    if decoded.len() != TARGETS_MAC_KEY_LEN {
        return Err(format!("{}: not 64 hex digits", path.display()));
    }
    key.copy_from_slice(&decoded);
    Ok(key)
}

/// How `serve` trusts the file.
#[derive(Default)]
pub struct Trust {
    /// Local development: the file may be the running user's own.
    pub allow_user_config: bool,
    /// Its `targets.json.mac` must verify under this key.
    pub mac_key: Option<Zeroizing<[u8; TARGETS_MAC_KEY_LEN]>>,
}

/// Why the file is refused.
#[derive(Debug)]
pub enum TargetsError {
    /// There is none.
    Missing(PathBuf),
    /// It, or its MAC, is refused (the message says why and how to fix it).
    Refused(String),
}

impl std::fmt::Display for TargetsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing(path) => write!(
                f,
                "{} does not exist: add a target with `sudo klav-bridge expose <name> <http|pg>://<ip:port>`",
                path.display()
            ),
            Self::Refused(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for TargetsError {}

fn refused(path: &Path, e: FileError) -> TargetsError {
    match e {
        FileError::Missing => TargetsError::Missing(path.to_owned()),
        e => TargetsError::Refused(format!("{}: {e}", path.display())),
    }
}

/// Reads the MAC next to `path`: a missing one means the file is not
/// authenticated (never adopted silently).
fn read_mac(path: &Path) -> Result<(Vec<u8>, std::fs::Metadata), TargetsError> {
    let mac_file = mac_path(path);
    files::read_guarded(&mac_file, TARGETS_MAC_LEN).map_err(|e| match e {
        FileError::Missing => TargetsError::Refused(format!(
            "{} has no {}: it is not authenticated by the targets MAC key",
            path.display(),
            mac_file.display()
        )),
        e => refused(&mac_file, e),
    })
}

/// The checks of the file's metadata every reader makes: no world access
/// and no group write.
fn check_mode(path: &Path, meta: &std::fs::Metadata) -> Result<(), TargetsError> {
    let mode = meta.mode() & 0o7777;
    if mode & 0o007 != 0 {
        return Err(TargetsError::Refused(format!(
            "{} has mode {mode:04o}: other users may read or write it (chmod 640 {})",
            path.display(),
            path.display()
        )));
    }
    if mode & 0o020 != 0 {
        return Err(TargetsError::Refused(format!(
            "{} has mode {mode:04o}: its group may write it (chmod 640 {})",
            path.display(),
            path.display()
        )));
    }
    Ok(())
}

/// The bridge's own user must not be able to change the file it trusts
/// (T351): a non-root `serve` refuses a file it owns, unless the person
/// allowed it or a MAC vouches for it.
fn check_owner(path: &Path, meta: &std::fs::Metadata, trust: &Trust) -> Result<(), TargetsError> {
    let me = files::euid();
    if trust.allow_user_config || trust.mac_key.is_some() || me == 0 || meta.uid() != me {
        return Ok(());
    }
    Err(TargetsError::Refused(format!(
        "{} belongs to this bridge's own user ({me}), which could change what it serves: make it root:{SERVICE_GROUP} 0640 (sudo chown root:{SERVICE_GROUP} {} && sudo chmod 640 {}), authenticate it with --targets-mac-key, or pass --allow-user-config for local development",
        path.display(),
        path.display(),
        path.display()
    )))
}

/// Loads the file as `serve` does: every guard, the MAC when there is a
/// key, the format, and at least one enabled target.
pub fn load(path: &Path, trust: &Trust) -> Result<TargetsFile, TargetsError> {
    let (bytes, meta) =
        files::read_guarded(path, MAX_TARGETS_FILE).map_err(|e| refused(path, e))?;
    check_mode(path, &meta)?;
    check_owner(path, &meta, trust)?;
    if let Some(key) = &trust.mac_key {
        let mac_file = mac_path(path);
        let (mac, mac_meta) = read_mac(path)?;
        check_mode(&mac_file, &mac_meta)?;
        verify_targets_mac(key, &bytes, &mac).map_err(|_| {
            TargetsError::Refused(format!(
                "{} does not match {}: the file changed after it was authenticated",
                mac_file.display(),
                path.display()
            ))
        })?;
    }
    let file = parse(path, &bytes)?;
    if file.enabled().is_empty() {
        return Err(TargetsError::Refused(format!(
            "{} enables no target: expose one first",
            path.display()
        )));
    }
    Ok(file)
}

fn parse(path: &Path, bytes: &[u8]) -> Result<TargetsFile, TargetsError> {
    let file: TargetsFile = serde_json::from_slice(bytes)
        .map_err(|e| TargetsError::Refused(format!("{}: {e}", path.display())))?;
    file.check()
        .map_err(|e| TargetsError::Refused(format!("{}: {e}", path.display())))?;
    Ok(file)
}

/// Reads the file to show or edit it (`ls`, `expose`, `unexpose`): the same
/// guards on symlinks and modes, and its MAC when a key is given, but not
/// the owner rule (root edits a file the service reads). No file is an
/// empty list.
pub fn read(
    path: &Path,
    mac_key: Option<&[u8; TARGETS_MAC_KEY_LEN]>,
) -> Result<TargetsFile, TargetsError> {
    let (bytes, meta) = match files::read_guarded(path, MAX_TARGETS_FILE) {
        Ok(read) => read,
        Err(FileError::Missing) => return Ok(TargetsFile::default()),
        Err(e) => return Err(refused(path, e)),
    };
    check_mode(path, &meta)?;
    if let Some(key) = mac_key {
        let mac_file = mac_path(path);
        let (mac, _) = read_mac(path)?;
        verify_targets_mac(key, &bytes, &mac).map_err(|_| {
            TargetsError::Refused(format!(
                "{} does not match {}",
                mac_file.display(),
                path.display()
            ))
        })?;
    }
    parse(path, &bytes)
}

/// The owner and mode a new version of the file gets: those of the file it
/// replaces; for a new file made by root on Linux, `root:klav-bridge` when
/// that group exists. Always `0640` (or `0600` if it was).
fn owner_and_mode(path: &Path) -> (Option<(u32, u32)>, u32) {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        let mode = if meta.mode() & 0o777 == 0o600 {
            0o600
        } else {
            0o640
        };
        let me = files::euid();
        let owner = (me == 0).then_some((meta.uid(), meta.gid()));
        return (owner, mode);
    }
    if cfg!(target_os = "linux")
        && files::euid() == 0
        && let Ok(Some(group)) = nix::unistd::Group::from_name(SERVICE_GROUP)
    {
        return (Some((0, group.gid.as_raw())), 0o640);
    }
    (None, 0o640)
}

/// Writes `file` atomically (checked first), and its MAC when there is a
/// key. Without a key, an existing MAC would no longer match: refused, so a
/// MAC'd file is never edited by accident.
pub fn save(
    path: &Path,
    file: &TargetsFile,
    mac_key: Option<&[u8; TARGETS_MAC_KEY_LEN]>,
) -> Result<(), TargetsError> {
    file.check()
        .map_err(|e| TargetsError::Refused(format!("{}: {e}", path.display())))?;
    let mac_file = mac_path(path);
    if mac_key.is_none() && std::fs::symlink_metadata(&mac_file).is_ok() {
        return Err(TargetsError::Refused(format!(
            "{} authenticates {}: pass --targets-mac-key to sign the change",
            mac_file.display(),
            path.display()
        )));
    }
    let bytes = file.to_bytes();
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty())
        && std::fs::symlink_metadata(parent).is_err()
    {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(parent)
            .map_err(|e| TargetsError::Refused(format!("{}: {e}", parent.display())))?;
    }
    let (owner, mode) = owner_and_mode(path);
    if let Some(key) = mac_key {
        let mac = sign_targets_mac(key, &bytes)
            .map_err(|e| TargetsError::Refused(format!("{}: {e}", path.display())))?;
        let (mac_owner, mac_mode) = owner_and_mode(&mac_file);
        files::write_atomic(
            &mac_file,
            &mac,
            mac_mode,
            Existing::Replace,
            mac_owner.or(owner),
        )
        .map_err(|e| refused(&mac_file, e))?;
    }
    files::write_atomic(path, &bytes, mode, Existing::Replace, owner).map_err(|e| refused(path, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    pub(crate) fn target(name: &str, kind: Kind, addr: &str) -> Target {
        Target {
            name: name.into(),
            kind,
            addr: addr.into(),
            enabled: true,
            max_streams: DEFAULT_MAX_STREAMS,
            require_tls: false,
        }
    }

    fn chmod(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
    }

    fn sample() -> TargetsFile {
        let mut file = TargetsFile::default();
        file.upsert(target("qwen4", Kind::Http, "192.168.1.211:8012"));
        file.upsert(target("cliproxy", Kind::Http, "192.168.1.248:8317"));
        file.upsert(target("pg-lan", Kind::Pg, "192.168.1.50:5432"));
        file
    }

    /// T351 and audit A17: a symlink, a world-readable file and a
    /// group-writable file are refused; a file the bridge's own user owns
    /// is refused unless allowed or MAC'd.
    #[test]
    fn serve_refuses_a_file_others_or_itself_could_change() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("targets.json");
        save(&path, &sample(), None).expect("save");
        assert_eq!(
            std::fs::metadata(&path).expect("meta").mode() & 0o777,
            0o640
        );
        let allowed = Trust {
            allow_user_config: true,
            mac_key: None,
        };
        assert_eq!(load(&path, &allowed).expect("loads"), sample());
        if files::euid() != 0 {
            let err = load(&path, &Trust::default()).expect_err("own file");
            assert!(err.to_string().contains("--allow-user-config"), "{err}");
        }
        chmod(&path, 0o644);
        assert!(load(&path, &allowed).is_err(), "world-readable");
        chmod(&path, 0o604);
        assert!(load(&path, &allowed).is_err(), "world-accessible");
        chmod(&path, 0o660);
        assert!(load(&path, &allowed).is_err(), "group-writable");
        chmod(&path, 0o600);
        load(&path, &allowed).expect("0600");
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&path, &link).expect("symlink");
        assert!(load(&link, &allowed).is_err(), "symlink");
        assert!(matches!(
            load(&dir.path().join("none.json"), &allowed),
            Err(TargetsError::Missing(_))
        ));
        // No enabled target: nothing to serve.
        let mut off = sample();
        for t in &mut off.targets {
            t.enabled = false;
        }
        save(&path, &off, None).expect("save");
        assert!(load(&path, &allowed).is_err());
    }

    /// ADR 0058 §3.2 (the Mac): a valid `targets.json.mac` is accepted, and
    /// a tampered file or MAC, or another key, is refused before parsing.
    #[test]
    fn a_mac_vouches_for_the_exact_bytes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("targets.json");
        let key = [7u8; TARGETS_MAC_KEY_LEN];
        save(&path, &sample(), Some(&key)).expect("save");
        let mac_file = mac_path(&path);
        assert_eq!(
            std::fs::read(&mac_file).expect("mac").len(),
            TARGETS_MAC_LEN
        );
        let trust = |k: [u8; 32]| Trust {
            allow_user_config: false,
            mac_key: Some(Zeroizing::new(k)),
        };
        assert_eq!(load(&path, &trust(key)).expect("verified"), sample());
        assert!(load(&path, &trust([8; 32])).is_err(), "another key");
        // A MAC'd file is never edited without the key.
        assert!(save(&path, &sample(), None).is_err());
        // One byte changed in the file (still valid JSON).
        let mut bytes = std::fs::read(&path).expect("read");
        let at = bytes.iter().position(|b| *b == b'1').expect("a digit");
        bytes[at] = b'2';
        files::write_atomic(&path, &bytes, 0o640, Existing::Replace, None).expect("write");
        let err = load(&path, &trust(key)).expect_err("tampered file");
        assert!(err.to_string().contains("does not match"), "{err}");
        // Back to the signed bytes, with the MAC flipped.
        save(&path, &sample(), Some(&key)).expect("save");
        let mut mac = std::fs::read(&mac_file).expect("mac");
        mac[5] ^= 1;
        files::write_atomic(&mac_file, &mac, 0o640, Existing::Replace, None).expect("write");
        assert!(load(&path, &trust(key)).is_err(), "tampered MAC");
        std::fs::remove_file(&mac_file).expect("rm");
        assert!(load(&path, &trust(key)).is_err(), "no MAC");
    }

    #[test]
    fn a_mac_key_file_is_private_hex() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("mac.key");
        let hex = "07".repeat(32);
        files::write_atomic(
            &path,
            format!("{hex}\n").as_bytes(),
            0o600,
            Existing::Keep,
            None,
        )
        .expect("write");
        assert_eq!(*read_mac_key(&path).expect("key"), [7u8; 32]);
        chmod(&path, 0o644);
        assert!(read_mac_key(&path).is_err());
        files::write_atomic(&path, b"0707", 0o600, Existing::Replace, None).expect("write");
        assert!(read_mac_key(&path).is_err());
    }
}
