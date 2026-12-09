//! The tag of a private bridge's local targets on a Mac (ADR 0058 §3.2):
//! `targets.json.mac`, `0x01 ‖ HMAC-SHA256` over the exact bytes of
//! `targets.json` (`klav_core::crypto::bridge::sign_targets_mac`), so the
//! bridge's LaunchAgent loads only targets the person confirmed with Touch
//! ID here, and an accidental or naive edit of the file is refused.
//!
//! The key is this Mac's: 32 random bytes made on first use and kept in the
//! login keychain ([`Keychain`]), where `klav-bridge serve
//! --targets-mac-keychain` reads it. Elsewhere there is no keychain and
//! nothing is signed: a Linux bridge's `targets.json` is root's (`0640
//! root:klav-bridge`), which needs no tag. The store is a trait so the
//! signing is tested without a keychain.
//!
//! **Defense in depth, not a boundary against the person's own user**
//! (T351, residual risk 161): the login keychain lets any program of the
//! same user delete the item and add another, and `klav-bridge` runs as that
//! user with its key in a `0600` file, so same-UID malware can put back a
//! pair this key signed before, or read the bridge's key. The OS-level
//! isolation of T351 is the Linux service's `root:klav-bridge` `0640` file.
//!
//! One owner of the format: the file is read with
//! `klav_core::bridge::targets` (`TargetsFile::check`, the deny-list
//! included), which `klav-bridge` uses too, so `klavd` refuses before any
//! prompt exactly what the bridge would refuse to serve. `klavd` does not
//! depend on `klav-bridge`: the bridge stays out of `klav-sdk`, `klav-proxy`
//! and the enclave.
//!
//! What it signs is compared with the file it replaces, which `klavd` reads
//! itself from the bridge's folder ([`Disk`]), never from the caller: a
//! caller cannot name an older signed file to skip the prompt. Signing asks
//! for presence, naming every target it adds, moves or turns on, in full;
//! with no verified file before it, every enabled target, and it says when
//! the file on disk could not be verified. Only a file that strictly takes
//! away from a verified one asks nothing ([`narrows`]: disabling, removing,
//! fewer streams; ADR 0058 §3.3).

use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use klav_core::bridge::targets::{Target, TargetsFile, mac_path};
use klav_core::bridge::{TARGETS_MAC_KEYCHAIN_ACCOUNT, TARGETS_MAC_KEYCHAIN_SERVICE};
use klav_core::crypto::bridge::{
    MAX_TARGETS_FILE, TARGETS_MAC_KEY_LEN, TARGETS_MAC_LEN, sign_targets_mac, verify_targets_mac,
};
use zeroize::Zeroizing;

use crate::prompt::{Prompt, ShownTarget, TargetsBefore};

/// The keychain item of the key (`klav-bridge` reads the same one).
const KEYCHAIN_SERVICE: &str = TARGETS_MAC_KEYCHAIN_SERVICE;
/// Its account (one key per Mac user).
const KEYCHAIN_ACCOUNT: &str = TARGETS_MAC_KEYCHAIN_ACCOUNT;
/// Where the Klav app's bridge keeps `targets.json`, under `HOME`: the
/// default of `klav-bridge` on a Mac, where its LaunchAgent reads it.
const MAC_TARGETS: &str = "Library/Application Support/Klav/bridge/targets.json";

/// Where the key lives.
pub(crate) trait KeyStore {
    /// The key, or `None` when there is none yet.
    fn load(&self) -> Result<Option<Zeroizing<Vec<u8>>>, String>;
    /// Keeps a new key.
    fn store(&self, key: &[u8]) -> Result<(), String>;
}

/// The login keychain (a Mac with the Secure Enclave shim): `Unavailable`
/// everywhere else, which [`available`] reports before any prompt.
pub(crate) struct Keychain;

impl KeyStore for Keychain {
    fn load(&self) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        match klav_touchid::keychain_load(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT) {
            Ok(key) => Ok(Some(key)),
            Err(klav_touchid::Error::NotFound) => Ok(None),
            Err(e) => Err(format!("the bridge's key in the keychain: {e}")),
        }
    }

    fn store(&self, key: &[u8]) -> Result<(), String> {
        klav_touchid::keychain_store(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT, key)
            .map_err(|e| format!("keeping the bridge's key in the keychain: {e}"))
    }
}

/// The bridge's files as they are now: `None` for one that is not there.
#[derive(Debug, Default)]
pub(crate) struct OnDisk {
    pub(crate) targets: Option<Vec<u8>>,
    pub(crate) mac: Option<Vec<u8>>,
}

/// Where `klavd` reads the files a new `targets.json` replaces.
pub(crate) trait Disk {
    /// `targets.json` and `targets.json.mac`; an error for one that is
    /// there but refused (a symlink, too large, unreadable).
    fn read(&self) -> Result<OnDisk, String>;
}

/// The files themselves, read as `klav-bridge` reads them: never through a
/// symlink (`O_NOFOLLOW`), only a regular file, at most their size.
pub(crate) struct Files {
    targets: PathBuf,
}

impl Files {
    /// The Klav app's bridge: `KLAV_BRIDGE_TARGETS` when set (the variable
    /// `klav-bridge` reads too), else `targets.json` in
    /// `~/Library/Application Support/Klav/bridge`.
    pub(crate) fn mac() -> Result<Self, String> {
        if let Some(path) = std::env::var_os("KLAV_BRIDGE_TARGETS").filter(|p| !p.is_empty()) {
            return Ok(Self::at(PathBuf::from(path)));
        }
        let home = std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .ok_or("HOME is not set: klavd can't find the private bridge's targets.json")?;
        Ok(Self::at(PathBuf::from(home).join(MAC_TARGETS)))
    }

    /// `targets` and its `targets.json.mac`.
    pub(crate) fn at(targets: PathBuf) -> Self {
        Self { targets }
    }
}

impl Disk for Files {
    fn read(&self) -> Result<OnDisk, String> {
        Ok(OnDisk {
            targets: read_guarded(&self.targets, MAX_TARGETS_FILE)?,
            mac: read_guarded(&mac_path(&self.targets), TARGETS_MAC_LEN)?,
        })
    }
}

/// Reads `path` whole as `klav-bridge` does: never through a symlink
/// (`O_NOFOLLOW`; `O_NONBLOCK` so a FIFO can't hold it), only a regular
/// file (checked on the file opened), at most `max` bytes. `None` when it
/// isn't there.
fn read_guarded(path: &Path, max: usize) -> Result<Option<Vec<u8>>, String> {
    let shown = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(shown(&e)),
    };
    let meta = file.metadata().map_err(|e| shown(&e))?;
    if !meta.is_file() {
        return Err(shown(&"not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| shown(&e))?;
    if bytes.len() > max {
        return Err(shown(&format!("larger than {max} bytes")));
    }
    Ok(Some(bytes))
}

/// Whether this `klavd` can sign: only on a Mac.
pub(crate) fn available() -> Result<(), String> {
    if cfg!(target_os = "macos") {
        Ok(())
    } else {
        Err("targets.json.mac is for a private bridge run by the Klav app on a Mac; on Linux the bridge's targets.json belongs to root (`sudo klav-bridge expose …`) and needs no tag".into())
    }
}

/// Reads `bytes` as `klav-bridge` does: strict JSON and every rule of the
/// format (`TargetsFile::check`: the version, at most 32 targets, unique
/// valid names, the streams, and an address the deny-list allows, a host
/// name only with `require_tls`).
pub(crate) fn parse(bytes: &[u8]) -> Result<TargetsFile, String> {
    if bytes.len() > MAX_TARGETS_FILE {
        return Err(format!(
            "targets.json is larger than {MAX_TARGETS_FILE} bytes"
        ));
    }
    let file: TargetsFile =
        serde_json::from_slice(bytes).map_err(|e| format!("targets.json: {e}"))?;
    file.check().map_err(|e| format!("targets.json: {e}"))?;
    Ok(file)
}

/// The file a new one replaces, as `klavd` found it on disk.
#[derive(Debug)]
pub(crate) enum Before {
    /// No `targets.json` yet: the first one.
    Nothing,
    /// A valid `targets.json` whose `targets.json.mac` this Mac's key
    /// verifies.
    Verified(TargetsFile),
    /// A `targets.json` that could not be verified, and why.
    Unverified(String),
}

impl Before {
    fn shown(&self) -> TargetsBefore {
        match self {
            Self::Nothing => TargetsBefore::Nothing,
            Self::Verified(_) => TargetsBefore::Verified,
            Self::Unverified(_) => TargetsBefore::Unverified,
        }
    }
}

/// The key in `store`, if there is one. A key of the wrong length is an
/// error: nothing can be signed with it.
fn key(store: &dyn KeyStore) -> Result<Option<Zeroizing<[u8; TARGETS_MAC_KEY_LEN]>>, String> {
    let Some(bytes) = store.load()? else {
        return Ok(None);
    };
    let key: [u8; TARGETS_MAC_KEY_LEN] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| "the bridge's key in the keychain has the wrong length".to_owned())?;
    Ok(Some(Zeroizing::new(key)))
}

/// What is on `disk` now, verified with the key in `store`. A file there
/// that does not verify, or cannot be read, is [`Before::Unverified`]: it
/// proves nothing, and the person sees every target again.
pub(crate) fn before(store: &dyn KeyStore, disk: &dyn Disk) -> Result<Before, String> {
    let on_disk = match disk.read() {
        Ok(on_disk) => on_disk,
        Err(why) => return Ok(Before::Unverified(why)),
    };
    let Some(targets) = on_disk.targets else {
        return Ok(Before::Nothing);
    };
    let Some(mac) = on_disk.mac else {
        return Ok(Before::Unverified("it has no targets.json.mac".into()));
    };
    let Some(key) = key(store)? else {
        return Ok(Before::Unverified(
            "this Mac has no bridge key to verify it".into(),
        ));
    };
    if verify_targets_mac(&key, &targets, &mac).is_err() {
        return Ok(Before::Unverified(
            "its targets.json.mac doesn't match it".into(),
        ));
    }
    Ok(match parse(&targets) {
        Ok(file) => Before::Verified(file),
        Err(why) => Before::Unverified(why),
    })
}

/// Whether `before` already let the bridge do everything `target` lets it:
/// listed there by the same name with the same kind, address and TLS
/// requirement and at least as many streams, and enabled there if it is
/// enabled here. A disabled target counts too: adding one, or moving one,
/// is not taking away.
fn covered(before: &TargetsFile, target: &Target) -> bool {
    before.targets.iter().any(|b| {
        b.name == target.name
            && b.kind == target.kind
            && b.addr == target.addr
            && b.require_tls == target.require_tls
            && target.max_streams <= b.max_streams
            && (b.enabled || !target.enabled)
    })
}

/// Whether `after` strictly takes away from `before`: `before` is a valid
/// file this Mac's key verified, and every target of `after` is
/// [`covered`] by it (disabled, removed or with fewer streams, nothing
/// else). Then signing it asks for nothing (ADR 0058 §3.3).
///
/// It vouches for nothing a person did not sign already, and no more than
/// the login keychain allows (residual risk 161): any file the key signed
/// keeps its MAC, so what it signs could have been put back from that file.
pub(crate) fn narrows(before: &Before, after: &TargetsFile) -> bool {
    match before {
        Before::Verified(old) => after.targets.iter().all(|t| covered(old, t)),
        Before::Nothing | Before::Unverified(_) => false,
    }
}

fn shown(target: &Target) -> ShownTarget {
    ShownTarget {
        name: target.name.clone(),
        addr: target.addr.clone(),
        enabled: target.enabled,
    }
}

/// What the prompt names for `after`, every one in full, sorted by name:
/// after a verified file, every target it adds, moves, turns on or gives
/// more streams; otherwise every target of the file. Disabled targets are
/// named too, as such (`turned off`), in every case.
pub(crate) fn named(before: &Before, after: &TargetsFile) -> Vec<ShownTarget> {
    let mut named: Vec<ShownTarget> = match before {
        Before::Verified(old) => after
            .targets
            .iter()
            .filter(|t| !covered(old, t))
            .map(shown)
            .collect(),
        Before::Nothing | Before::Unverified(_) => after.targets.iter().map(shown).collect(),
    };
    named.sort_by(|a, b| a.name.cmp(&b.name));
    named
}

/// What signing `targets_json` over `disk` comes to, before anything is
/// asked or signed: the checked file, what is on disk, whether presence is
/// needed and what the prompt names. The same for `bridge_targets_check`
/// (shown before the password sheet) and `bridge_targets_mac` (which signs).
pub(crate) struct Plan {
    pub(crate) file: TargetsFile,
    pub(crate) before: Before,
    pub(crate) asks: bool,
    pub(crate) named: Vec<ShownTarget>,
}

impl Plan {
    /// Refuses what `klav-bridge` would refuse, reads and verifies the file
    /// on `disk` with the key in `store`, and compares.
    pub(crate) fn of(
        store: &dyn KeyStore,
        disk: &dyn Disk,
        targets_json: &str,
    ) -> Result<Self, String> {
        let file = parse(targets_json.as_bytes())?;
        let before = before(store, disk)?;
        let asks = !narrows(&before, &file);
        let named = if asks {
            named(&before, &file)
        } else {
            Vec::new()
        };
        Ok(Self {
            file,
            before,
            asks,
            named,
        })
    }

    /// The prompt, when it asks.
    fn prompt(&self) -> Option<Prompt<'_>> {
        self.asks.then(|| Prompt::BridgeTargetsMac {
            targets: &self.named,
            before: self.before.shown(),
        })
    }

    fn unverified(&self) -> Option<String> {
        match &self.before {
            Before::Unverified(why) => Some(why.clone()),
            Before::Nothing | Before::Verified(_) => None,
        }
    }
}

/// `bridge_targets_check` (ADR 0058 §3.2): what `bridge_targets_mac` would
/// do with `targets_json`, asking and signing nothing, so the Mac app's
/// password sheet (a Mac without Touch ID) names exactly what Touch ID
/// would, and the app never starts from a file `klavd` can't verify.
/// `prompt` is the prompt's text in `lang`.
pub(crate) fn check_targets(
    store: &dyn KeyStore,
    disk: &dyn Disk,
    targets_json: &str,
    lang: crate::prompt::Lang,
) -> Result<crate::protocol::BridgeTargetsCheck, String> {
    let plan = Plan::of(store, disk, targets_json)?;
    Ok(crate::protocol::BridgeTargetsCheck {
        before: match plan.before {
            Before::Nothing => crate::protocol::TargetsOnDisk::Nothing,
            Before::Verified(_) => crate::protocol::TargetsOnDisk::Verified,
            Before::Unverified(_) => crate::protocol::TargetsOnDisk::Unverified,
        },
        unverified: plan.unverified(),
        asks: plan.asks,
        named: plan
            .named
            .iter()
            .map(|t| crate::protocol::NamedTarget {
                name: t.name.clone(),
                addr: t.addr.clone(),
                enabled: t.enabled,
            })
            .collect(),
        prompt: plan.prompt().map(|p| p.reason(lang, None)),
    })
}

/// `0x01 ‖ HMAC-SHA256(key, tuple(label, targets_json))` with the key in
/// `store`, made (and kept) on first use.
pub(crate) fn sign(
    store: &dyn KeyStore,
    targets_json: &[u8],
) -> Result<[u8; TARGETS_MAC_LEN], String> {
    let key = match key(store)? {
        Some(key) => key,
        None => {
            let key = Zeroizing::new(klav_core::crypto::random::array::<TARGETS_MAC_KEY_LEN>());
            store.store(key.as_slice())?;
            key
        }
    };
    sign_targets_mac(&key, targets_json).map_err(|e| format!("signing targets.json: {e}"))
}

/// `bridge_targets_mac` (ADR 0058 §3.2), apart from the socket so it is
/// tested: refuses what `klav-bridge` would refuse, before any prompt
/// (`invalid`); reads the file it replaces from `disk` and verifies it with
/// the key in `store`; asks with `confirm` unless the new file
/// [`narrows`] the verified one; then signs.
pub(crate) fn sign_targets<E>(
    store: &dyn KeyStore,
    disk: &dyn Disk,
    targets_json: &str,
    invalid: impl Fn(String) -> E,
    confirm: impl FnOnce(Prompt<'_>) -> Result<(), E>,
) -> Result<crate::protocol::BridgeTargetsMac, E> {
    let plan = Plan::of(store, disk, targets_json).map_err(&invalid)?;
    if let Some(prompt) = plan.prompt() {
        confirm(prompt)?;
    }
    let mac = sign(store, targets_json.as_bytes()).map_err(&invalid)?;
    Ok(crate::protocol::BridgeTargetsMac {
        mac: klav_proto::Blob::new(mac.to_vec()),
        targets: plan
            .file
            .enabled()
            .iter()
            .map(|t| format!("{} ({})", t.name, t.addr))
            .collect(),
        unverified: plan.unverified(),
    })
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use super::*;
    use crate::prompt::Lang;

    #[derive(Default)]
    struct Memory(RefCell<Option<Vec<u8>>>);

    impl KeyStore for Memory {
        fn load(&self) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
            Ok(self.0.borrow().clone().map(Zeroizing::new))
        }
        fn store(&self, key: &[u8]) -> Result<(), String> {
            *self.0.borrow_mut() = Some(key.to_vec());
            Ok(())
        }
    }

    /// The bridge's folder in memory, or one that cannot be read.
    #[derive(Default)]
    struct Folder {
        targets: Option<String>,
        mac: Option<Vec<u8>>,
        refused: bool,
    }

    impl Folder {
        fn signed(store: &Memory, json: &str) -> Self {
            Self {
                targets: Some(json.to_owned()),
                mac: Some(sign(store, json.as_bytes()).expect("sign").to_vec()),
                refused: false,
            }
        }
    }

    impl Disk for Folder {
        fn read(&self) -> Result<OnDisk, String> {
            if self.refused {
                return Err("targets.json: it is a symlink".into());
            }
            Ok(OnDisk {
                targets: self.targets.clone().map(String::into_bytes),
                mac: self.mac.clone(),
            })
        }
    }

    const FILE: &str = r#"{"v":1,"targets":[{"name":"ollama","kind":"http","addr":"127.0.0.1:11434","enabled":true},{"name":"pg-lan","kind":"pg","addr":"192.168.1.50:5432","enabled":false}]}"#;
    const TWO: &str = r#"{"v":1,"targets":[{"name":"ollama","kind":"http","addr":"127.0.0.1:11434","enabled":true,"max_streams":16},{"name":"llm","kind":"http","addr":"127.0.0.1:8080","enabled":true}]}"#;

    fn file(json: &str) -> TargetsFile {
        parse(json.as_bytes()).expect("a targets file")
    }

    /// What `sign_targets` did: the prompt's English text when it asked,
    /// the MAC it made, and why the file on disk was not verified.
    struct Signed {
        asked: Option<String>,
        mac: Vec<u8>,
        unverified: Option<String>,
    }

    /// `sign_targets` with `json` over `folder`, recording the prompt.
    fn run(store: &Memory, folder: &Folder, json: &str) -> Result<Signed, String> {
        let asked = RefCell::new(None);
        let signed = sign_targets(
            store,
            folder,
            json,
            |m| m,
            |prompt: Prompt<'_>| {
                *asked.borrow_mut() = Some(prompt.reason(Lang::En, None));
                Ok(())
            },
        )?;
        Ok(Signed {
            asked: asked.into_inner(),
            mac: signed.mac.as_bytes().to_vec(),
            unverified: signed.unverified,
        })
    }

    #[test]
    fn the_key_is_made_once_and_the_tag_verifies_with_it() {
        let store = Memory::default();
        let first = sign(&store, FILE.as_bytes()).expect("sign");
        let key: [u8; TARGETS_MAC_KEY_LEN] = store
            .0
            .borrow()
            .clone()
            .expect("kept")
            .try_into()
            .expect("32 bytes");
        verify_targets_mac(&key, FILE.as_bytes(), &first).expect("verifies with the kept key");
        assert_eq!(
            sign(&store, FILE.as_bytes()).expect("again"),
            first,
            "same key"
        );
        let edited = FILE.replace("11434", "11435");
        assert!(verify_targets_mac(&key, edited.as_bytes(), &first).is_err());
    }

    /// One owner of the format: `klavd` refuses, before any prompt, what
    /// `klav-bridge` would never serve, the deny-list included.
    #[test]
    fn klavd_refuses_what_the_bridge_refuses_before_asking() {
        let store = Memory::default();
        for bad in [
            "not json",
            r#"{"v":2,"targets":[]}"#,
            r#"{"v":1}"#,
            r#"{"v":1,"targets":[],"extra":1}"#,
            r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"10.0.0.1:80","port":1}]}"#,
            r#"{"v":1,"targets":[{"name":"Bad_Name","kind":"http","addr":"127.0.0.1:1"}]}"#,
            r#"{"v":1,"targets":[{"name":"ok"}]}"#,
            r#"{"v":1,"targets":[{"name":"a","kind":"tcp","addr":"10.0.0.1:80"}]}"#,
            r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"10.0.0.1:80"},{"name":"a","kind":"pg","addr":"10.0.0.2:5432"}]}"#,
            r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"10.0.0.1:80","max_streams":65}]}"#,
            // The deny-list: this network, the cloud metadata services,
            // multicast, link-local IPv6 and AWS's IPv6 metadata service.
            r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"0.0.0.0:8080"}]}"#,
            r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"169.254.169.254:80"}]}"#,
            r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"100.100.100.200:80"}]}"#,
            r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"224.0.0.1:80"}]}"#,
            r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"[fe80::1]:80"}]}"#,
            r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"[fd00:ec2::254]:80"}]}"#,
            // Not an address, port 0, a host name without require_tls.
            r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"not an address"}]}"#,
            r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"10.0.0.1"}]}"#,
            r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"10.0.0.1:0"}]}"#,
            r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"api.lan:443"}]}"#,
        ] {
            let asked = Cell::new(false);
            let refused = sign_targets(
                &store,
                &Folder::default(),
                bad,
                |m| m,
                |_prompt: Prompt<'_>| {
                    asked.set(true);
                    Ok::<(), String>(())
                },
            );
            assert!(refused.is_err(), "{bad}");
            assert!(!asked.get(), "refused before any prompt: {bad}");
        }
        assert!(store.0.borrow().is_none(), "nothing signed, no key made");
        // A host name with require_tls is a target.
        parse(br#"{"v":1,"targets":[{"name":"api","kind":"http","addr":"api.lan:443","require_tls":true}]}"#)
            .expect("a host name with require_tls");
    }

    /// The first file asks, naming every enabled target; a file that only
    /// takes away from the verified one on disk asks nothing.
    #[test]
    fn the_prompt_is_skipped_only_for_strict_narrowing_of_the_verified_file() {
        let store = Memory::default();
        // The first file: no file before it.
        let Signed {
            asked, unverified, ..
        } = run(&store, &Folder::default(), FILE).expect("first");
        assert_eq!(unverified, None, "no file before it: nothing to verify");
        assert_eq!(
            asked.as_deref(),
            Some(
                "let the private bridge on this Mac reach ollama (127.0.0.1:11434) and pg-lan (192.168.1.50:5432, turned off)"
            ),
            "the first file names every target, a disabled one as such"
        );
        let on_disk = Folder::signed(&store, TWO);
        let narrower = [
            // Disabled, removed, fewer streams, the same file again, none.
            TWO.replace(
                r#""addr":"127.0.0.1:8080","enabled":true"#,
                r#""addr":"127.0.0.1:8080","enabled":false"#,
            ),
            r#"{"v":1,"targets":[{"name":"ollama","kind":"http","addr":"127.0.0.1:11434","max_streams":16}]}"#.to_owned(),
            TWO.replace(r#""max_streams":16"#, r#""max_streams":8"#),
            r#"{"v":1,"targets":[]}"#.to_owned(),
            TWO.to_owned(),
        ];
        for after in &narrower {
            let Signed {
                asked,
                mac,
                unverified,
            } = run(&store, &on_disk, after).expect("narrows");
            assert_eq!(unverified, None);
            assert_eq!(asked, None, "{after}");
            assert_eq!(mac, sign(&store, after.as_bytes()).expect("sign").to_vec());
        }
    }

    /// Widening asks and names exactly what widens, in full: a target
    /// added, moved, turned on, given another kind, more streams, or its
    /// TLS requirement dropped, and a disabled target added or moved.
    #[test]
    fn widening_names_each_added_moved_or_re_enabled_target() {
        let store = Memory::default();
        let on_disk = Folder::signed(&store, TWO);
        let cases = [
            (
                TWO.replace(
                    r#"{"name":"llm""#,
                    r#"{"name":"pg","kind":"pg","addr":"127.0.0.1:5432"},{"name":"llm""#,
                ),
                "pg (127.0.0.1:5432)",
            ),
            (
                TWO.replace("127.0.0.1:8080", "127.0.0.1:8081"),
                "llm (127.0.0.1:8081)",
            ),
            (
                TWO.replace(
                    r#""kind":"http","addr":"127.0.0.1:8080""#,
                    r#""kind":"pg","addr":"127.0.0.1:8080""#,
                ),
                "llm (127.0.0.1:8080)",
            ),
            (
                TWO.replace(r#""max_streams":16"#, r#""max_streams":17"#),
                "ollama (127.0.0.1:11434)",
            ),
            (
                TWO.replace(
                    r#"{"name":"llm""#,
                    r#"{"name":"pg","kind":"pg","addr":"10.0.0.5:5432","enabled":false},{"name":"llm""#,
                ),
                "pg (10.0.0.5:5432, turned off)",
            ),
        ];
        for (after, named) in &cases {
            let Signed { asked, .. } = run(&store, &on_disk, after).expect("asks");
            assert_eq!(
                asked.as_deref(),
                Some(format!("let the private bridge on this Mac reach {named}").as_str()),
                "{after}"
            );
        }
        // A disabled target turned on.
        let off = Folder::signed(&store, FILE);
        let on = FILE.replace(r#""enabled":false"#, r#""enabled":true"#);
        let Signed { asked, .. } = run(&store, &off, &on).expect("re-enabled");
        assert_eq!(
            asked.as_deref(),
            Some("let the private bridge on this Mac reach pg-lan (192.168.1.50:5432)")
        );
        // A disabled target moved, while still off.
        let moved = FILE.replace("192.168.1.50:5432", "192.168.1.51:5432");
        assert!(run(&store, &off, &moved).expect("moved").asked.is_some());
        // Dropping require_tls.
        let required = r#"{"v":1,"targets":[{"name":"api","kind":"http","addr":"10.0.0.9:443","require_tls":true}]}"#;
        let tls = Folder::signed(&store, required);
        let Signed { asked, .. } = run(
            &store,
            &tls,
            &required.replace(r#","require_tls":true"#, ""),
        )
        .expect("tls");
        assert_eq!(
            asked.as_deref(),
            Some("let the private bridge on this Mac reach api (10.0.0.9:443)")
        );
    }

    /// A file on disk that does not verify proves nothing, whatever it
    /// says: the prompt names every enabled target and says the file
    /// couldn't be verified. A caller can no longer name an older signed
    /// file: `klavd` reads what is on disk.
    #[test]
    fn an_unverified_file_on_disk_asks_with_every_target() {
        let store = Memory::default();
        let narrower = r#"{"v":1,"targets":[{"name":"ollama","kind":"http","addr":"127.0.0.1:11434","max_streams":16}]}"#;
        let note = "let the private bridge on this Mac reach ollama (127.0.0.1:11434) (its targets file on this Mac couldn’t be verified, so every service in the new file is named)";
        // No key yet, though a file and a tag are there.
        let other = Memory::default();
        let foreign = Folder::signed(&other, TWO);
        assert_eq!(
            run(&store, &foreign, narrower)
                .expect("no key")
                .asked
                .as_deref(),
            Some(note)
        );
        // Another key's tag, a tampered file, no tag, a file the key
        // signed but that isn't valid, a folder that can't be read.
        sign(&store, b"{}").expect("make the key");
        let mut tampered = Folder::signed(&store, TWO);
        tampered.targets = Some(TWO.replace("127.0.0.1:8080", "127.0.0.1:8081"));
        let mut untagged = Folder::signed(&store, TWO);
        untagged.mac = None;
        let invalid = Folder::signed(
            &store,
            r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"169.254.169.254:80"}]}"#,
        );
        let refused = Folder {
            refused: true,
            ..Folder::default()
        };
        for folder in [&foreign, &tampered, &untagged, &invalid, &refused] {
            let before = before(&store, folder).expect("read");
            assert!(matches!(before, Before::Unverified(_)), "{before:?}");
            assert!(!narrows(&before, &file(narrower)));
            let Signed {
                asked, unverified, ..
            } = run(&store, folder, narrower).expect("asks");
            assert_eq!(asked.as_deref(), Some(note));
            assert!(unverified.is_some(), "the app is told why");
        }
        // With nothing enabled, it still asks, and says so.
        let Signed { asked, .. } = run(&store, &tampered, r#"{"v":1,"targets":[]}"#).expect("none");
        assert_eq!(
            asked.as_deref(),
            Some(
                "sign the targets of the private bridge on this Mac, which reach no service (its targets file on this Mac couldn’t be verified, so every service in the new file is named)"
            )
        );
    }

    /// The real files: read with `O_NOFOLLOW`, a symlink refused (so
    /// unverified), a missing file the first one.
    #[test]
    fn files_on_disk_are_read_without_following_a_symlink() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Memory::default();
        let path = dir.path().join("targets.json");
        let files = Files::at(path.clone());
        assert!(matches!(
            before(&store, &files).expect("none"),
            Before::Nothing
        ));
        std::fs::write(&path, TWO).expect("write");
        let mac = sign(&store, TWO.as_bytes()).expect("sign");
        std::fs::write(mac_path(&path), mac).expect("write");
        assert!(matches!(
            before(&store, &files).expect("verified"),
            Before::Verified(f) if f == file(TWO)
        ));
        let real = dir.path().join("real.json");
        std::fs::rename(&path, &real).expect("move");
        std::os::unix::fs::symlink(&real, &path).expect("symlink");
        assert!(matches!(
            before(&store, &files).expect("symlink"),
            Before::Unverified(why) if why.contains("targets.json")
        ));
    }

    /// Finding 2.2 of the re-check: a disabled target is named, as such,
    /// whatever was on disk.
    #[test]
    fn a_disabled_target_is_named_in_every_case() {
        let store = Memory::default();
        let both = r#"{"v":1,"targets":[{"name":"ollama","kind":"http","addr":"127.0.0.1:11434"},{"name":"pg-lan","kind":"pg","addr":"192.168.1.50:5432","enabled":false}]}"#;
        let named = |folder: &Folder| {
            run(&store, folder, both)
                .expect("asks")
                .asked
                .expect("a prompt")
        };
        // No file before it.
        assert!(named(&Folder::default()).contains("pg-lan (192.168.1.50:5432, turned off)"));
        // A file that doesn't verify.
        let mut unverified = Folder::signed(&store, TWO);
        unverified.mac = None;
        assert!(named(&unverified).contains("pg-lan (192.168.1.50:5432, turned off)"));
        // A verified file without it: a disabled target added.
        let verified = Folder::signed(
            &store,
            r#"{"v":1,"targets":[{"name":"ollama","kind":"http","addr":"127.0.0.1:11434"}]}"#,
        );
        let text = named(&verified);
        assert!(
            text.contains("pg-lan (192.168.1.50:5432, turned off)"),
            "{text}"
        );
        assert!(!text.contains("ollama"), "unchanged: {text}");
    }

    /// Finding 1.2 of the re-check: `bridge_targets_check` says, asking and
    /// signing nothing, exactly what signing would ask, so a password sheet
    /// names what Touch ID would.
    #[test]
    fn the_check_says_what_signing_would_ask_without_signing() {
        let store = Memory::default();
        let check = |folder: &Folder, json: &str| {
            check_targets(&store, folder, json, Lang::En).expect("a targets file")
        };
        let first = check(&Folder::default(), FILE);
        assert_eq!(first.before, crate::protocol::TargetsOnDisk::Nothing);
        assert!(first.asks);
        assert_eq!(first.named.len(), 2, "a disabled target too");
        assert_eq!(
            first.prompt.as_deref(),
            Some(
                "let the private bridge on this Mac reach ollama (127.0.0.1:11434) and pg-lan (192.168.1.50:5432, turned off)"
            )
        );
        assert!(store.0.borrow().is_none(), "no key made: nothing signed");

        let on_disk = Folder::signed(&store, TWO);
        let narrower = TWO.replace(r#""max_streams":16"#, r#""max_streams":8"#);
        let quiet = check(&on_disk, &narrower);
        assert_eq!(quiet.before, crate::protocol::TargetsOnDisk::Verified);
        assert!(!quiet.asks && quiet.named.is_empty() && quiet.prompt.is_none());

        let wider = TWO.replace("127.0.0.1:8080", "127.0.0.1:8081");
        let asks = check(&on_disk, &wider);
        assert!(asks.asks);
        assert_eq!(
            asks.named,
            [crate::protocol::NamedTarget {
                name: "llm".into(),
                addr: "127.0.0.1:8081".into(),
                enabled: true
            }]
        );
        assert_eq!(
            asks.prompt,
            run(&store, &on_disk, &wider).expect("signs").asked,
            "the same text as the prompt signing shows"
        );

        let mut tampered = Folder::signed(&store, TWO);
        tampered.targets = Some(wider.clone());
        let unverified = check(&tampered, &narrower);
        assert_eq!(
            unverified.before,
            crate::protocol::TargetsOnDisk::Unverified
        );
        assert!(unverified.unverified.is_some() && unverified.asks);
        assert!(
            check_targets(
                &store,
                &tampered,
                r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"0.0.0.0:80"}]}"#,
                Lang::En
            )
            .is_err()
        );
    }

    #[test]
    fn only_a_mac_signs() {
        assert_eq!(available().is_ok(), cfg!(target_os = "macos"));
    }
}
