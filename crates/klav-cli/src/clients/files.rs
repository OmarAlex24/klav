//! Reading and writing client settings files safely (ADR 0033 §3.6, §4):
//! links followed but never replaced, only the user's own files outside
//! system directories, a backup before every change, and atomic writes that
//! keep the file's mode.

use std::path::{Path, PathBuf};

use klav_client::Home;

use super::{ClientId, Env};
use crate::error::{CliError, CliResult};

/// Backups kept per client file.
pub(crate) const KEEP_BACKUPS: usize = 5;

/// A settings file as the client names it and as Klav reads and writes it.
#[derive(Debug, Clone)]
pub(crate) struct Target {
    /// The path the client reads.
    pub(crate) path: PathBuf,
    /// The file behind it: `path`, or where its link points.
    pub(crate) real: PathBuf,
    /// Where `path` points when it is a symbolic link.
    pub(crate) link: Option<PathBuf>,
}

impl Target {
    /// Follows `path` if it is a link. A link to nothing is an error: Klav
    /// would have to create a file somewhere the person did not choose.
    pub(crate) fn resolve(path: &Path) -> CliResult<Self> {
        let is_link = std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink());
        if !is_link {
            return Ok(Self {
                path: path.to_path_buf(),
                real: path.to_path_buf(),
                link: None,
            });
        }
        let real = std::fs::canonicalize(path).map_err(|_| {
            CliError::Other(format!(
                "{} is a link to a file that does not exist; fix the link or remove it",
                path.display()
            ))
        })?;
        Ok(Self {
            path: path.to_path_buf(),
            link: Some(real.clone()),
            real,
        })
    }

    /// The file's bytes, `None` if it does not exist.
    pub(crate) fn read(&self) -> CliResult<Option<Vec<u8>>> {
        match std::fs::read(&self.real) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(CliError::Other(format!("{}: {e}", self.real.display()))),
        }
    }

    /// Why Klav must not write this file, if it must not (ADR 0033 §4):
    /// not a regular file, not the user's, in a system directory, or in a
    /// directory the user cannot write. Klav never asks for an
    /// administrator's password for a client's settings.
    pub(crate) fn refusal(&self, env: &Env) -> Option<String> {
        use std::os::unix::fs::MetadataExt;
        let shown = self.real.display();
        if env.is_system(&self.real) {
            return Some(format!(
                "{shown} is in a system directory; Klav only writes the user's own settings"
            ));
        }
        match std::fs::metadata(&self.real) {
            Ok(meta) => {
                if !meta.is_file() {
                    return Some(format!("{shown} is not a regular file"));
                }
                if meta.uid() != nix::unistd::geteuid().as_raw() {
                    return Some(format!(
                        "{shown} belongs to another user; Klav does not change it"
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Some(format!("{shown}: {e}")),
        }
        let dir = self.real.parent()?;
        if dir.is_dir()
            && nix::unistd::access(
                dir,
                nix::unistd::AccessFlags::W_OK | nix::unistd::AccessFlags::X_OK,
            )
            .is_err()
        {
            return Some(format!(
                "{} cannot be written by this user; Klav does not ask for an administrator's password",
                dir.display()
            ));
        }
        None
    }

    /// Warnings about where a linked file lives (ADR 0033 §4): a git
    /// repository keeps the change, and a dotfiles tool may undo it.
    pub(crate) fn link_warnings(&self, env: &Env) -> Vec<String> {
        let mut out = Vec::new();
        if self.link.is_none() {
            return out;
        }
        if let Some(repo) = self
            .real
            .ancestors()
            .skip(1)
            .find(|dir| dir.join(".git").exists())
        {
            out.push(format!(
                "{} is in the git repository {}: the change stays there",
                self.real.display(),
                repo.display()
            ));
        }
        out.extend(tool_warning(env));
        out
    }

    /// File mode to keep (0600 for a new file).
    pub(crate) fn mode(&self) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(&self.real).map_or(0o600, |m| m.permissions().mode() & 0o7777)
    }
}

/// chezmoi rewrites the files it manages from its templates; a change made
/// outside it is lost on its next apply.
fn tool_warning(env: &Env) -> Option<String> {
    env.home
        .join(".local/share/chezmoi")
        .is_dir()
        .then(|| {
            "chezmoi is set up here: if it manages this file, its next `chezmoi apply` undoes the change (change its template instead)".to_owned()
        })
}

/// Writes `bytes` to `path` through a temporary file in the same directory
/// and an atomic rename, with `mode`.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> CliResult<()> {
    use std::io::Write;
    let dir = path
        .parent()
        .ok_or_else(|| CliError::Other(format!("{} has no directory", path.display())))?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = dir.join(format!(".{name}.klav-{}.tmp", std::process::id()));
    let result = (|| -> CliResult<()> {
        let mut file = klav_client::home::create_private(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        klav_client::home::set_mode(&tmp, mode)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// `$KLAV_HOME/client-backups`.
fn backups_root(home: &Home) -> PathBuf {
    home.dir().join("client-backups")
}

/// `$KLAV_HOME/client-backups/<client>`.
pub(crate) fn backup_dir(home: &Home, client: ClientId) -> PathBuf {
    backups_root(home).join(client.id())
}

/// `$KLAV_HOME/client-backups/skills/<skill>-<SHA-256 of the copy's path>`:
/// the replaced copies of one skill file (ADR 0033 §6). Each copy Klav
/// manages has its own folder, so copies in different clients' folders,
/// and different skills, never prune each other. The name is the bundled
/// skill's and a hex digest, never a part of the path: nothing in the path
/// can lead out of `client-backups/skills`.
pub(crate) fn skill_backup_dir(home: &Home, copy: &Path) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    backups_root(home).join("skills").join(format!(
        "{}-{}",
        crate::skill::for_path(copy).name,
        crate::skill::sha256(copy.as_os_str().as_bytes())
    ))
}

/// Creates `dir` under `$KLAV_HOME/client-backups`, each folder on the way
/// 0700.
fn private_backup_dir(home: &Home, dir: &Path) -> CliResult<()> {
    home.ensure()?;
    std::fs::create_dir_all(dir)?;
    let root = backups_root(home);
    for folder in dir.ancestors().take_while(|d| d.starts_with(&root)) {
        klav_client::home::set_mode(folder, 0o700)?;
    }
    Ok(())
}

/// A new `<time>-<name>` in `dir` that sorts after every backup there, even
/// if the clock went back: a new backup is never the oldest one pruned.
fn next_backup_path(dir: &Path, name: &str, existing: &[PathBuf]) -> PathBuf {
    let newest = existing
        .last()
        .and_then(|p| p.file_name()?.to_str()?.get(..20))
        .and_then(crate::time::parse_file_stamp);
    let mut now = crate::time::now_ms().max(newest.map_or(i64::MIN, |t| t + 1));
    let mut path = dir.join(format!("{}-{name}", crate::time::file_stamp(now)));
    while path.exists() {
        now += 1;
        path = dir.join(format!("{}-{name}", crate::time::file_stamp(now)));
    }
    path
}

/// Removes the oldest backups of `name` in `dir` beyond [`KEEP_BACKUPS`].
fn prune(dir: &Path, name: &str) {
    let all = backups_in(dir, name);
    if all.len() > KEEP_BACKUPS {
        for old in &all[..all.len() - KEEP_BACKUPS] {
            let _ = std::fs::remove_file(old);
        }
    }
}

/// Copies the current `bytes` of a client file to its backups
/// (`<time>-<name>`, directory 0700, file 0600) and keeps the newest
/// [`KEEP_BACKUPS`]. The copy holds other programs' secrets as the original
/// does: it is never printed, synced or logged.
pub(crate) fn backup(
    home: &Home,
    client: ClientId,
    name: &str,
    bytes: &[u8],
) -> CliResult<PathBuf> {
    let dir = backup_dir(home, client);
    private_backup_dir(home, &dir)?;
    let path = next_backup_path(&dir, name, &backups_in(&dir, name));
    klav_client::home::write_private(&path, bytes)?;
    prune(&dir, name);
    Ok(path)
}

/// Keeps the `bytes` of the skill copy at `copy` that Klav is about to
/// replace in its own backups ([`skill_backup_dir`], directory 0700, file
/// 0600, the newest [`KEEP_BACKUPS`]), never in the client's skill folder.
/// A backup with the same bytes is not written twice: it becomes the newest
/// one again, so it is not the next one pruned.
pub(crate) fn backup_skill(home: &Home, copy: &Path, bytes: &[u8]) -> CliResult<PathBuf> {
    let name = crate::skill::FILE;
    let dir = skill_backup_dir(home, copy);
    private_backup_dir(home, &dir)?;
    let all = backups_in(&dir, name);
    let same = all
        .iter()
        .position(|p| std::fs::read(p).is_ok_and(|b| b == bytes));
    let path = match same {
        Some(i) if i + 1 == all.len() => all[i].clone(),
        Some(i) => {
            let path = next_backup_path(&dir, name, &all);
            std::fs::rename(&all[i], &path)?;
            path
        }
        None => {
            let path = next_backup_path(&dir, name, &all);
            klav_client::home::write_private(&path, bytes)?;
            path
        }
    };
    prune(&dir, name);
    Ok(path)
}

/// The backups of one client file, oldest first.
pub(crate) fn backups(home: &Home, client: ClientId, name: &str) -> Vec<PathBuf> {
    backups_in(&backup_dir(home, client), name)
}

/// The `<time>-<name>` backups in `dir`, oldest first.
fn backups_in(dir: &Path, name: &str) -> Vec<PathBuf> {
    let suffix = format!("-{name}");
    let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(&suffix) && n.len() > suffix.len() + 15)
        })
        .collect();
    found.sort();
    found
}

/// The file name backups of a client file use.
pub(crate) fn backup_name(path: &Path) -> String {
    path.file_name()
        .map_or_else(|| "settings".into(), |n| n.to_string_lossy().into_owned())
}

/// The name of what `klav client restore` replaced: kept apart from the
/// backups (and pruned to its own [`KEEP_BACKUPS`]), so a second restore
/// never brings back what the first one undid.
pub(crate) fn replaced_name(path: &Path) -> String {
    format!("{}.before-restore", backup_name(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backups_keep_the_newest_five() {
        let root = tempfile::tempdir().expect("tempdir");
        let home = Home::at(root.path().join("klav"));
        for i in 0..7u8 {
            backup(&home, ClientId::Cursor, "mcp.json", &[i]).expect("backup");
        }
        let all = backups(&home, ClientId::Cursor, "mcp.json");
        assert_eq!(all.len(), KEEP_BACKUPS);
        assert_eq!(std::fs::read(all.last().expect("last")).expect("read"), [6]);
        assert_eq!(std::fs::read(&all[0]).expect("read"), [2]);
        assert_eq!(crate::tests_support::mode(&all[0]), 0o600);
        assert_eq!(
            crate::tests_support::mode(&backup_dir(&home, ClientId::Cursor)),
            0o700
        );
        // Another file of the same client keeps its own five, and so does
        // what `restore` replaced.
        backup(&home, ClientId::Cursor, "other.json", b"x").expect("backup");
        let replaced = replaced_name(Path::new("/h/.cursor/mcp.json"));
        backup(&home, ClientId::Cursor, &replaced, b"y").expect("backup");
        assert_eq!(backups(&home, ClientId::Cursor, "mcp.json").len(), 5);
        assert_eq!(backups(&home, ClientId::Cursor, "other.json").len(), 1);
        assert_eq!(backups(&home, ClientId::Cursor, &replaced).len(), 1);
    }

    /// The contents of the backups in `dir`, oldest first.
    fn kept(dir: &Path) -> Vec<Vec<u8>> {
        backups_in(dir, crate::skill::FILE)
            .iter()
            .map(|p| std::fs::read(p).expect("read"))
            .collect()
    }

    #[test]
    fn skill_backups_are_private_rotated_and_never_duplicated() {
        let root = tempfile::tempdir().expect("tempdir");
        let home = Home::at(root.path().join("klav"));
        let copy = root.path().join("home/.claude/skills/klav/SKILL.md");
        std::fs::create_dir_all(copy.parent().expect("dir")).expect("dir");
        std::fs::write(&copy, b"mine").expect("copy");
        let dir = skill_backup_dir(&home, &copy);
        let skills = home.dir().join("client-backups/skills");
        assert_eq!(dir.parent(), Some(skills.as_path()));

        let mut paths = Vec::new();
        for i in 0..7u8 {
            paths.push(backup_skill(&home, &copy, &[i]).expect("backup"));
        }
        assert!(paths.iter().all(|p| p.parent() == Some(dir.as_path())));
        assert_eq!(kept(&dir), [[2], [3], [4], [5], [6]]);
        for path in backups_in(&dir, crate::skill::FILE) {
            assert_eq!(crate::tests_support::mode(&path), 0o600);
        }
        for folder in [&dir, &skills, &home.dir().join("client-backups")] {
            assert_eq!(crate::tests_support::mode(folder), 0o700, "{folder:?}");
        }
        // Nothing next to the copy.
        let next_to_it: Vec<_> = std::fs::read_dir(copy.parent().expect("dir"))
            .expect("dir")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(next_to_it, ["SKILL.md"]);

        // The newest again: the same file.
        assert_eq!(backup_skill(&home, &copy, &[6]).expect("backup"), paths[6]);
        assert_eq!(kept(&dir), [[2], [3], [4], [5], [6]]);
        // An older one again: moved to the front, not copied.
        let bumped = backup_skill(&home, &copy, &[3]).expect("backup");
        assert!(!paths[3].exists());
        assert_eq!(backups_in(&dir, crate::skill::FILE).last(), Some(&bumped));
        assert_eq!(kept(&dir), [[2], [4], [5], [6], [3]]);
        // So a new one prunes the oldest one, not the one just kept.
        backup_skill(&home, &copy, &[7]).expect("backup");
        assert_eq!(kept(&dir), [[4], [5], [6], [3], [7]]);
        assert_eq!(std::fs::read(&bumped).expect("read"), [3]);
    }

    #[test]
    fn each_skill_copy_has_its_own_backups() {
        let root = tempfile::tempdir().expect("tempdir");
        let home = Home::at(root.path().join("klav"));
        let skills = home.dir().join("client-backups/skills");
        let copies = [
            PathBuf::from("/h/.claude/skills/klav/SKILL.md"),
            PathBuf::from("/h/.agents/skills/klav/SKILL.md"),
            PathBuf::from("/h/.claude/skills/klav-migrate/SKILL.md"),
            PathBuf::from("/h/.claude/skills/klav-setup/SKILL.md"),
            // A path that tries to lead out of the backups stays in them.
            PathBuf::from("/h/../../../etc/klav/SKILL.md"),
            PathBuf::from("../../klav/SKILL.md"),
        ];
        let dirs: Vec<PathBuf> = copies.iter().map(|c| skill_backup_dir(&home, c)).collect();
        for (copy, dir) in copies.iter().zip(&dirs) {
            assert_eq!(dir.parent(), Some(skills.as_path()), "{copy:?}");
            let name = dir.file_name().and_then(|n| n.to_str()).expect("name");
            let (skill, digest) = name.rsplit_once('-').expect("digest");
            assert_eq!(skill, crate::skill::for_path(copy).name);
            assert_eq!(digest.len(), 64);
            assert!(digest.bytes().all(|b| b.is_ascii_hexdigit()));
        }
        let distinct: std::collections::BTreeSet<_> = dirs.iter().collect();
        assert_eq!(distinct.len(), dirs.len());
        // The same bytes in every copy, seven times: five in each, apart.
        for i in 0..7u8 {
            for copy in &copies {
                backup_skill(&home, copy, &[i]).expect("backup");
            }
        }
        for dir in &dirs {
            assert_eq!(kept(dir), [[2], [3], [4], [5], [6]], "{dir:?}");
        }
        assert_eq!(std::fs::read_dir(&skills).expect("dir").count(), dirs.len());
    }

    #[test]
    fn a_new_backup_sorts_last_even_if_the_clock_went_back() {
        let root = tempfile::tempdir().expect("tempdir");
        let home = Home::at(root.path().join("klav"));
        let copy = Path::new("/h/.claude/skills/klav/SKILL.md");
        let dir = skill_backup_dir(&home, copy);
        std::fs::create_dir_all(&dir).expect("dir");
        let future = dir.join("29991231T235959.998Z-SKILL.md");
        std::fs::write(&future, b"later").expect("future");
        let first = backup_skill(&home, copy, b"now").expect("backup");
        assert_eq!(
            first.file_name().and_then(|n| n.to_str()),
            Some("29991231T235959.999Z-SKILL.md")
        );
        // Bumping an older one also goes after the newest.
        let bumped = backup_skill(&home, copy, b"later").expect("backup");
        assert!(!future.exists());
        assert_eq!(
            bumped.file_name().and_then(|n| n.to_str()),
            Some("30000101T000000.000Z-SKILL.md")
        );
        assert_eq!(kept(&dir), [b"now".to_vec(), b"later".to_vec()]);
    }

    #[test]
    fn writes_keep_the_mode_and_leave_no_temporary_file() {
        let root = tempfile::tempdir().expect("tempdir");
        let path = root.path().join("mcp.json");
        std::fs::write(&path, b"{}").expect("write");
        klav_client::home::set_mode(&path, 0o640).expect("mode");
        let target = Target::resolve(&path).expect("resolve");
        write_atomic(&target.real, b"{ }", target.mode()).expect("write");
        assert_eq!(std::fs::read(&path).expect("read"), b"{ }");
        assert_eq!(crate::tests_support::mode(&path), 0o640);
        assert_eq!(std::fs::read_dir(root.path()).expect("dir").count(), 1);
    }

    #[test]
    fn links_are_followed_and_dangling_ones_refused() {
        let root = tempfile::tempdir().expect("tempdir");
        let real = root.path().join("dotfiles/mcp.json");
        std::fs::create_dir_all(real.parent().expect("dir")).expect("dir");
        std::fs::create_dir_all(root.path().join("dotfiles/.git")).expect("git");
        std::fs::write(&real, b"{}").expect("write");
        let link = root.path().join("mcp.json");
        std::os::unix::fs::symlink(&real, &link).expect("link");
        let target = Target::resolve(&link).expect("resolve");
        assert_eq!(
            target.link.as_deref(),
            Some(std::fs::canonicalize(&real).expect("real").as_path())
        );
        let env = Env {
            home: root.path().join("home"),
            codex_home: root.path().join("home/.codex"),
            claude_dir: None,
            root: root.path().join("system"),
            path: None,
        };
        let warnings = target.link_warnings(&env);
        assert!(warnings[0].contains("git repository"), "{warnings:?}");
        std::fs::remove_file(&real).expect("rm");
        assert!(Target::resolve(&link).is_err());
    }
}
