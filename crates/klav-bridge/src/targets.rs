//! The local target allowlist, `targets.json` (ADR 0058 §3.2, audit A5 and
//! A17, T332, T339).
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
//! server know only its logical name. Strict (`deny_unknown_fields`, `v:
//! 1`): 0–32 targets with unique valid names (`bridge_target_name_ok`),
//! `kind` `http` (HTTP, SSE, MCP and WebSockets) or `pg`, `max_streams`
//! 1–64 (32 by default), and `addr` an IP literal unless `require_tls`.
//! `serve` needs at least one enabled target.
//!
//! **Read-only to the bridge.** `serve` refuses a file that is a symlink,
//! that other users may read or write, or that its group may write; on a
//! Linux service it must also not be the bridge user's own (`root:
//! klav-bridge`, `0640`: `sudo klav-bridge expose …` edits it), unless
//! `--allow-user-config` (local development) or a valid
//! `targets.json.mac` under `--targets-mac-key` (the Mac, whose
//! LaunchAgent runs as the person) vouches for its exact bytes. The MAC is
//! checked with `klav-core` before a byte is parsed.

use std::collections::BTreeSet;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

use klav_core::bridge::{MAX_BRIDGE_TARGETS, bridge_target_name_ok};
use klav_core::crypto::bridge::{
    MAX_TARGETS_FILE, TARGETS_MAC_KEY_LEN, TARGETS_MAC_LEN, sign_targets_mac, verify_targets_mac,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::addr::TargetAddr;
use crate::files::{self, Existing, FileError};

/// Format version of `targets.json`.
pub const TARGETS_VERSION: u32 = 1;
/// `max_streams` when the file does not say.
pub const DEFAULT_MAX_STREAMS: u16 = 32;
/// The most streams one target may hold (the connection's own cap).
pub const MAX_STREAMS: u16 = 64;
/// The group that may read `targets.json` on a Linux service.
pub const SERVICE_GROUP: &str = "klav-bridge";

/// What a target speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// HTTP, SSE and MCP, and WebSocket tunnels (`x-klav-stream-kind`
    /// `http` or `ws`).
    Http,
    /// Postgres (`x-klav-stream-kind: pg` only).
    Pg,
}

impl Kind {
    /// Its name in the file.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Pg => "pg",
        }
    }
}

fn yes() -> bool {
    true
}

fn default_max_streams() -> u16 {
    DEFAULT_MAX_STREAMS
}

/// One target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    /// Its logical name, as the grant and the proxy name it.
    pub name: String,
    /// What it speaks.
    pub kind: Kind,
    /// Where it is: `IPv4:port`, `[IPv6]:port`, or `host:port` with
    /// `require_tls`.
    pub addr: String,
    /// Whether the bridge serves it.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Streams to it at once, at most (1–64).
    #[serde(default = "default_max_streams")]
    pub max_streams: u16,
    /// Its profile makes the proxy verify the service's certificate inside
    /// the stream; the only way to name it by a host name.
    #[serde(default)]
    pub require_tls: bool,
}

impl Target {
    /// Its address, parsed and checked against the deny-list.
    pub fn address(&self) -> Result<TargetAddr, String> {
        TargetAddr::parse(&self.addr, self.require_tls)
            .map_err(|e| format!("target {}: {e}", self.name))
    }
}

/// `targets.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetsFile {
    /// Format version ([`TARGETS_VERSION`]).
    pub v: u32,
    /// The targets, by name.
    pub targets: Vec<Target>,
}

impl Default for TargetsFile {
    fn default() -> Self {
        Self {
            v: TARGETS_VERSION,
            targets: Vec::new(),
        }
    }
}

impl TargetsFile {
    /// Every rule of the format: version 1, at most 32 targets, valid
    /// unique names, `max_streams` 1–64 and an address [`TargetAddr::parse`]
    /// takes.
    pub fn check(&self) -> Result<(), String> {
        if self.v != TARGETS_VERSION {
            return Err(format!(
                "targets.json is version {}; this klav-bridge reads version {TARGETS_VERSION}",
                self.v
            ));
        }
        if self.targets.len() > MAX_BRIDGE_TARGETS {
            return Err(format!(
                "targets.json lists {} targets; a bridge serves at most {MAX_BRIDGE_TARGETS}",
                self.targets.len()
            ));
        }
        let mut seen = BTreeSet::new();
        for target in &self.targets {
            if !bridge_target_name_ok(&target.name) {
                return Err(format!(
                    "{:?} is not a target name: 1-32 lower-case letters, digits or -, starting with a letter",
                    target.name
                ));
            }
            if !seen.insert(target.name.as_str()) {
                return Err(format!("target {} is listed twice", target.name));
            }
            if !(1..=MAX_STREAMS).contains(&target.max_streams) {
                return Err(format!(
                    "target {}: max_streams is 1-{MAX_STREAMS}",
                    target.name
                ));
            }
            target.address()?;
        }
        Ok(())
    }

    /// The enabled targets, by name (what an attach names).
    pub fn enabled(&self) -> Vec<&Target> {
        let mut on: Vec<&Target> = self.targets.iter().filter(|t| t.enabled).collect();
        on.sort_by(|a, b| a.name.cmp(&b.name));
        on
    }

    /// Adds `target`, or replaces the one of its name. Returns whether it
    /// replaced one. The list stays sorted by name.
    pub fn upsert(&mut self, target: Target) -> bool {
        let replaced = self.remove(&target.name);
        self.targets.push(target);
        self.targets.sort_by(|a, b| a.name.cmp(&b.name));
        replaced
    }

    /// Removes the target `name`. Returns whether there was one.
    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.targets.len();
        self.targets.retain(|t| t.name != name);
        self.targets.len() != before
    }

    /// The file's bytes: pretty JSON, sorted by name, every field written.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut sorted = self.clone();
        sorted.targets.sort_by(|a, b| a.name.cmp(&b.name));
        let mut bytes = serde_json::to_vec_pretty(&sorted).expect("serializes");
        bytes.push(b'\n');
        bytes
    }
}

/// The MAC file next to `targets`: `targets.json.mac`.
pub fn mac_path(targets: &Path) -> PathBuf {
    let mut name = targets
        .file_name()
        .map(std::ffi::OsStr::to_os_string)
        .unwrap_or_default();
    name.push(".mac");
    targets.with_file_name(name)
}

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
/// (T339): a non-root `serve` refuses a file it owns, unless the person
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

    #[test]
    fn the_schema_is_strict() {
        let good =
            br#"{"v":1,"targets":[{"name":"cliproxy","kind":"http","addr":"192.168.1.248:8317"}]}"#;
        let file: TargetsFile = serde_json::from_slice(good).expect("parses");
        file.check().expect("valid");
        assert!(file.targets[0].enabled);
        assert_eq!(file.targets[0].max_streams, 32);
        assert!(!file.targets[0].require_tls);
        for bad in [
            r#"{"v":2,"targets":[]}"#,
            r#"{"v":1,"targets":[],"extra":1}"#,
            r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"10.0.0.1:80","port":1}]}"#,
            r#"{"v":1,"targets":[{"name":"a","kind":"tcp","addr":"10.0.0.1:80"}]}"#,
            r#"{"v":1,"targets":[{"name":"A","kind":"http","addr":"10.0.0.1:80"}]}"#,
            r#"{"v":1,"targets":[{"name":"../etc","kind":"http","addr":"10.0.0.1:80"}]}"#,
            r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"10.0.0.1:80"},{"name":"a","kind":"pg","addr":"10.0.0.2:5432"}]}"#,
            r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"10.0.0.1:80","max_streams":0}]}"#,
            r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"10.0.0.1:80","max_streams":65}]}"#,
            r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"169.254.169.254:80"}]}"#,
            r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"[fd00:ec2::254]:80"}]}"#,
            r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"10.0.0.1:0"}]}"#,
            r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"api.lan:443"}]}"#,
        ] {
            let refused = serde_json::from_str::<TargetsFile>(bad)
                .map_err(|e| e.to_string())
                .and_then(|f| f.check());
            assert!(refused.is_err(), "{bad}");
        }
        let host = r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"api.lan:443","require_tls":true}]}"#;
        serde_json::from_str::<TargetsFile>(host)
            .expect("parses")
            .check()
            .expect("a host name with require_tls");
        let mut many = TargetsFile::default();
        for i in 0..33 {
            many.targets
                .push(target(&format!("t{i}"), Kind::Http, "10.0.0.1:80"));
        }
        assert!(many.check().is_err());
        many.targets.pop();
        many.check().expect("32 targets");
    }

    #[test]
    fn upsert_and_remove_keep_one_sorted_list() {
        let mut file = sample();
        let names: Vec<&str> = file.targets.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, ["cliproxy", "pg-lan", "qwen4"]);
        assert!(file.upsert(target("qwen4", Kind::Http, "192.168.1.211:9000")));
        assert_eq!(file.targets.len(), 3);
        assert!(file.remove("pg-lan"));
        assert!(!file.remove("pg-lan"));
        file.targets[0].enabled = false;
        let on: Vec<&str> = file.enabled().iter().map(|t| t.name.as_str()).collect();
        assert_eq!(on, ["qwen4"]);
    }

    /// T339 and audit A17: a symlink, a world-readable file and a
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
