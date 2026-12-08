//! The bridge's state directory (ADR 0058 §2.1, §5.1): its key, its agent
//! ID and name, and its descriptor. Nothing here is a vault secret: the
//! key is the bridge's own identity (`kag1_`, kind `0x07`), which signs
//! only its attaches.
//!
//! | File | Mode | What |
//! |---|---|---|
//! | `bridge.key` | `0600` | `kag1_…`: its X25519 and Ed25519 keys |
//! | `bridge.json` | `0600` | `{v, agent_id, name, public_identity}` |
//! | `descriptor` | `0600` | `kbr1_…`: the proxy's account, ID, pin and address |
//! | `status.json` | `0600` | what `serve` is doing, for `status` |

use std::path::{Path, PathBuf};

use data_encoding::BASE64URL_NOPAD;
use klav_core::crypto::agent::{
    PAIRING_WORDS, decode_agent_secret, encode_agent_secret, pairing_words,
};
use klav_core::crypto::bridge::BridgeDescriptor;
use klav_core::crypto::identity::{IdentityKeyPair, PublicIdentity};
use klav_core::ids::AgentId;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::files::{self, Existing, FileError};

/// The key file.
pub const KEY_FILE: &str = "bridge.key";
/// The agent ID, name and public identity.
pub const INFO_FILE: &str = "bridge.json";
/// The `kbr1_` descriptor.
pub const DESCRIPTOR_FILE: &str = "descriptor";
/// What `serve` is doing.
pub const STATUS_FILE: &str = "status.json";
/// Format version of `bridge.json`.
pub const INFO_VERSION: u32 = 1;
/// Longest name.
pub const MAX_NAME: usize = 64;
/// Largest file of the state directory the bridge reads.
const MAX_FILE: usize = 8 * 1024;

/// `bridge.json`: who the bridge is. Not secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeInfo {
    /// Format version ([`INFO_VERSION`]).
    pub v: u32,
    /// The bridge agent's ID: what the person's grant and the descriptor
    /// name.
    pub agent_id: AgentId,
    /// The name it registers with.
    pub name: String,
    /// Its public identity (`0x05`), base64url: what the proxy's grant
    /// carries in `bridges[].public_identity`.
    pub public_identity: String,
}

impl BridgeInfo {
    /// The 6 words the person compares when they approve the bridge
    /// (spec §13.1).
    pub fn words(&self) -> Result<[&'static str; PAIRING_WORDS], String> {
        let bytes = BASE64URL_NOPAD
            .decode(self.public_identity.as_bytes())
            .map_err(|_| "bridge.json: public_identity is not base64url".to_owned())?;
        let public = PublicIdentity::decode(&bytes)
            .map_err(|e| format!("bridge.json: public_identity: {e}"))?;
        Ok(pairing_words(&public))
    }
}

/// Whether `name` is a bridge's name: 1–64 characters, no control or hidden
/// character, no space around it.
pub fn name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= MAX_NAME
        && name.trim() == name
        && !name
            .chars()
            .any(|c| c.is_control() || klav_core::text::is_hidden(c))
}

/// Why the state directory cannot be used.
#[derive(Debug)]
pub enum StateError {
    /// `init` has not run (or the key is gone).
    NotInitialized(PathBuf),
    /// `pair` has not run.
    NotPaired(PathBuf),
    /// A file is refused or cannot be read or written.
    File(PathBuf, FileError),
    /// A file's content is wrong.
    Invalid(String),
}

impl std::fmt::Display for StateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotInitialized(dir) => write!(
                f,
                "no bridge key in {}: run `klav-bridge init` first",
                dir.display()
            ),
            Self::NotPaired(dir) => write!(
                f,
                "no descriptor in {}: run `klav-bridge pair --descriptor kbr1_…` with the descriptor `klav bridge pair` gave",
                dir.display()
            ),
            Self::File(path, e) => write!(f, "{}: {e}", path.display()),
            Self::Invalid(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for StateError {}

/// What `init` made.
pub struct Initialized {
    /// `bridge.json`.
    pub info: BridgeInfo,
    /// The 6 words.
    pub words: [&'static str; PAIRING_WORDS],
}

/// A bridge's state directory.
#[derive(Debug, Clone)]
pub struct StateDir {
    dir: PathBuf,
}

impl StateDir {
    /// The directory at `dir`.
    pub fn at(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Its path.
    pub fn path(&self) -> &Path {
        &self.dir
    }

    /// The path of one of its files.
    pub fn file(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn file_error(&self, name: &str, e: FileError) -> StateError {
        match e {
            FileError::Missing if name == KEY_FILE || name == INFO_FILE => {
                StateError::NotInitialized(self.dir.clone())
            }
            FileError::Missing if name == DESCRIPTOR_FILE => {
                StateError::NotPaired(self.dir.clone())
            }
            e => StateError::File(self.file(name), e),
        }
    }

    /// Makes a new identity: a fresh key pair and agent ID, the key written
    /// `0600` and `bridge.json` next to it. Refuses to replace an existing
    /// key unless `replace` (the old one is then gone for good: the person
    /// approves the new one again). The directory is made `0700`, and one
    /// that others may write into is refused.
    pub fn init(&self, name: &str, replace: bool) -> Result<Initialized, StateError> {
        if !name_ok(name) {
            return Err(StateError::Invalid(format!(
                "a bridge's name is 1-{MAX_NAME} characters, without control characters or spaces around it"
            )));
        }
        files::ensure_private_dir(&self.dir).map_err(|e| StateError::File(self.dir.clone(), e))?;
        let existing = if replace {
            Existing::Replace
        } else {
            Existing::Keep
        };
        let key_path = self.file(KEY_FILE);
        if !replace && std::fs::symlink_metadata(&key_path).is_ok() {
            return Err(StateError::Invalid(format!(
                "{} already holds a bridge key: pass --force to replace it (the person then approves the new bridge again)",
                key_path.display()
            )));
        }
        let keys = IdentityKeyPair::generate();
        let info = BridgeInfo {
            v: INFO_VERSION,
            agent_id: AgentId::generate(),
            name: name.to_owned(),
            public_identity: BASE64URL_NOPAD.encode(&keys.public().encode()),
        };
        let secret = encode_agent_secret(&keys);
        let mut text = Zeroizing::new(secret.as_bytes().to_vec());
        text.push(b'\n');
        files::write_atomic(&key_path, &text, 0o600, existing, None)
            .map_err(|e| StateError::File(key_path.clone(), e))?;
        let mut json = serde_json::to_vec_pretty(&info).expect("serializes");
        json.push(b'\n');
        files::write_atomic(&self.file(INFO_FILE), &json, 0o600, Existing::Replace, None)
            .map_err(|e| StateError::File(self.file(INFO_FILE), e))?;
        // A descriptor names the old agent: it would never match again.
        let _ = std::fs::remove_file(self.file(DESCRIPTOR_FILE));
        Ok(Initialized {
            words: pairing_words(keys.public()),
            info,
        })
    }

    /// `bridge.json`.
    pub fn info(&self) -> Result<BridgeInfo, StateError> {
        let path = self.file(INFO_FILE);
        let (bytes, meta) =
            files::read_guarded(&path, MAX_FILE).map_err(|e| self.file_error(INFO_FILE, e))?;
        // Not secret, but its public identity must match the key.
        files::check_not_shared_writable(&path, &meta)
            .map_err(|e| StateError::File(path.clone(), e))?;
        let info: BridgeInfo = serde_json::from_slice(&bytes)
            .map_err(|e| StateError::Invalid(format!("{}: {e}", path.display())))?;
        if info.v != INFO_VERSION || !name_ok(&info.name) {
            return Err(StateError::Invalid(format!(
                "{}: not a bridge's identity (version {})",
                path.display(),
                info.v
            )));
        }
        info.words()
            .map_err(|e| StateError::Invalid(format!("{}: {e}", path.display())))?;
        Ok(info)
    }

    /// The bridge's keys and identity. The key file must be private
    /// (`0600`, this user's) and match `bridge.json`.
    pub fn keys(&self) -> Result<(BridgeInfo, IdentityKeyPair), StateError> {
        let info = self.info()?;
        let path = self.file(KEY_FILE);
        let (bytes, meta) =
            files::read_guarded(&path, MAX_FILE).map_err(|e| self.file_error(KEY_FILE, e))?;
        let bytes = Zeroizing::new(bytes);
        files::check_private(&path, &meta).map_err(|e| StateError::File(path.clone(), e))?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| StateError::Invalid(format!("{}: not a kag1_ key", path.display())))?;
        let keys = decode_agent_secret(text)
            .map_err(|e| StateError::Invalid(format!("{}: {e}", path.display())))?;
        if BASE64URL_NOPAD.encode(&keys.public().encode()) != info.public_identity {
            return Err(StateError::Invalid(format!(
                "{} is not the key of {}: run `klav-bridge init --force` and approve the bridge again",
                path.display(),
                self.file(INFO_FILE).display()
            )));
        }
        Ok((info, keys))
    }

    /// Saves `descriptor` after checking it is for this bridge and names
    /// the proxy's channel by a host name (the attach is signed for that
    /// name and sent as its SNI). Returns whether one was replaced.
    pub fn pair(&self, descriptor: &BridgeDescriptor) -> Result<bool, StateError> {
        let info = self.info()?;
        check_descriptor(&info, descriptor)?;
        files::check_dir(&self.dir).map_err(|e| StateError::File(self.dir.clone(), e))?;
        let path = self.file(DESCRIPTOR_FILE);
        let replaced = std::fs::symlink_metadata(&path).is_ok();
        let text = descriptor
            .encode()
            .map_err(|e| StateError::Invalid(format!("the descriptor: {e}")))?;
        files::write_atomic(
            &path,
            format!("{text}\n").as_bytes(),
            0o600,
            Existing::Replace,
            None,
        )
        .map_err(|e| StateError::File(path.clone(), e))?;
        Ok(replaced)
    }

    /// The saved descriptor, checked against `bridge.json` again.
    pub fn descriptor(&self) -> Result<BridgeDescriptor, StateError> {
        let info = self.info()?;
        let path = self.file(DESCRIPTOR_FILE);
        let (bytes, meta) = files::read_guarded(&path, MAX_FILE)
            .map_err(|e| self.file_error(DESCRIPTOR_FILE, e))?;
        // Not secret, but it decides which proxy the bridge trusts: no one
        // but this user (or root) may write it, now or later.
        files::check_not_shared_writable(&path, &meta)
            .and_then(|()| files::check_owner(&path, &meta))
            .map_err(|e| StateError::File(path.clone(), e))?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| StateError::Invalid(format!("{}: not a descriptor", path.display())))?;
        let descriptor = BridgeDescriptor::decode(text)
            .map_err(|e| StateError::Invalid(format!("{}: {e}", path.display())))?;
        check_descriptor(&info, &descriptor)?;
        Ok(descriptor)
    }
}

/// The host of a descriptor's `tls://host:port`, and its port.
pub fn descriptor_host(descriptor: &BridgeDescriptor) -> Option<(&str, u16)> {
    let rest = descriptor.proxy_url.strip_prefix("tls://")?;
    let (host, port) = rest.rsplit_once(':')?;
    Some((host, port.parse().ok()?))
}

/// A descriptor this bridge can use: its own agent ID, and a proxy named by
/// a host name (an IP literal sends no SNI, and the proxy attaches a bridge
/// only on a named channel).
pub fn check_descriptor(
    info: &BridgeInfo,
    descriptor: &BridgeDescriptor,
) -> Result<(), StateError> {
    if descriptor.bridge != info.agent_id {
        return Err(StateError::Invalid(format!(
            "this descriptor is for bridge {}, and this bridge is {}: pair the descriptor made for it",
            descriptor.bridge, info.agent_id
        )));
    }
    let Some((host, _)) = descriptor_host(descriptor) else {
        return Err(StateError::Invalid(
            "the descriptor's proxy address is not tls://host:port".into(),
        ));
    };
    if host.starts_with('[') || host.parse::<std::net::IpAddr>().is_ok() {
        return Err(StateError::Invalid(format!(
            "the descriptor names the proxy by an IP address ({host}): a bridge attaches on the proxy's channel by name (its SNI), so the proxy's address must be a host name"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use klav_core::crypto::sandbox::proxy_pin;
    use klav_core::ids::AccountId;
    use std::os::unix::fs::MetadataExt;

    pub(crate) fn descriptor_for(bridge: AgentId, url: &str) -> BridgeDescriptor {
        BridgeDescriptor {
            account: AccountId::generate(),
            proxy: AgentId::generate(),
            bridge,
            proxy_pin: proxy_pin(IdentityKeyPair::generate().public()),
            proxy_url: url.into(),
        }
    }

    #[test]
    fn init_writes_a_private_key_and_refuses_to_overwrite_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state = StateDir::at(dir.path().join("bridge"));
        let made = state.init("home-lan", false).expect("init");
        assert_eq!(made.words.len(), 6);
        assert_eq!(made.info.words().expect("words"), made.words);
        let key = state.file(KEY_FILE);
        let meta = std::fs::metadata(&key).expect("key");
        assert_eq!(meta.mode() & 0o777, 0o600);
        assert_eq!(
            std::fs::metadata(state.path()).expect("dir").mode() & 0o777,
            0o700
        );
        let text = std::fs::read_to_string(&key).expect("read");
        assert!(text.starts_with("kag1_"));
        let (info, keys) = state.keys().expect("keys");
        assert_eq!(info, made.info);
        assert_eq!(
            BASE64URL_NOPAD.encode(&keys.public().encode()),
            info.public_identity
        );
        // Never overwritten by accident.
        assert!(state.init("home-lan", false).is_err());
        assert_eq!(std::fs::read_to_string(&key).expect("read"), text);
        let again = state.init("home-lan", true).expect("replaced");
        assert_ne!(again.info.agent_id, made.info.agent_id);
        assert_ne!(std::fs::read_to_string(&key).expect("read"), text);
        // A key others may read is refused.
        std::fs::set_permissions(&key, std::os::unix::fs::PermissionsExt::from_mode(0o640))
            .expect("chmod");
        assert!(matches!(
            state.keys(),
            Err(StateError::File(_, FileError::Refused(_)))
        ));
        // A key replaced by a symlink is refused.
        std::fs::remove_file(&key).expect("rm");
        std::os::unix::fs::symlink(dir.path().join("elsewhere"), &key).expect("symlink");
        assert!(matches!(
            state.keys(),
            Err(StateError::File(_, FileError::Refused(_)))
        ));
        assert!(!name_ok(""));
        assert!(!name_ok(" lan"));
        assert!(!name_ok("lan\n"));
        assert!(!name_ok(&"x".repeat(65)));
        assert!(name_ok("Ana's Mac mini"));
    }

    #[test]
    fn a_loose_state_directory_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("bridge");
        std::fs::create_dir(&path).expect("mkdir");
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o777))
            .expect("chmod");
        assert!(StateDir::at(&path).init("lan", false).is_err());
        assert!(std::fs::symlink_metadata(path.join(KEY_FILE)).is_err());
    }

    #[test]
    fn pair_takes_only_this_bridges_descriptor_with_a_named_proxy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state = StateDir::at(dir.path().join("bridge"));
        assert!(matches!(
            state.descriptor(),
            Err(StateError::NotInitialized(_))
        ));
        let made = state.init("lan", false).expect("init");
        assert!(matches!(state.descriptor(), Err(StateError::NotPaired(_))));
        let other = descriptor_for(AgentId::generate(), "tls://proxy.example.com:443");
        assert!(state.pair(&other).is_err());
        let ip = descriptor_for(made.info.agent_id, "tls://192.168.1.10:8443");
        assert!(state.pair(&ip).is_err());
        let ip6 = descriptor_for(made.info.agent_id, "tls://[::1]:8443");
        assert!(state.pair(&ip6).is_err());
        let good = descriptor_for(
            made.info.agent_id,
            "tls://a0123456789abcdef0123456789abcdef.proxy.klav.dev:443",
        );
        assert!(!state.pair(&good).expect("paired"));
        assert_eq!(state.descriptor().expect("read"), good);
        let meta = std::fs::metadata(state.file(DESCRIPTOR_FILE)).expect("meta");
        assert_eq!(meta.mode() & 0o777, 0o600);
        assert!(state.pair(&good).expect("again"), "replaced");
        // A new identity drops the old descriptor.
        state.init("lan", true).expect("re-init");
        assert!(matches!(state.descriptor(), Err(StateError::NotPaired(_))));
    }
}
