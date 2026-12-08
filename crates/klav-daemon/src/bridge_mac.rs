//! The tag of a private bridge's local targets on a Mac (ADR 0058 §3.2):
//! `targets.json.mac`, `0x01 ‖ HMAC-SHA256` over the exact bytes of
//! `targets.json` (`klav_core::crypto::bridge::sign_targets_mac`), so the
//! bridge's LaunchAgent, which runs as the person and could otherwise be
//! fed any file by malware of the same user, loads only targets the person
//! approved with Touch ID in `klavd`.
//!
//! The key is this Mac's: 32 random bytes made on first use and kept in
//! the login keychain ([`Keychain`]). Elsewhere there is no keychain and
//! nothing is signed: a Linux bridge's `targets.json` is root's (`0640
//! root:klav-bridge`), which needs no tag. The store is a trait so the
//! signing is tested without a keychain.

use klav_core::crypto::bridge::{
    MAX_TARGETS_FILE, TARGETS_MAC_KEY_LEN, TARGETS_MAC_LEN, sign_targets_mac,
};
use zeroize::Zeroizing;

/// The keychain item of the key.
const KEYCHAIN_SERVICE: &str = "dev.klav.bridge.targets-mac";
/// Its account (one key per Mac user).
const KEYCHAIN_ACCOUNT: &str = "targets-mac-key";
/// Most targets a file lists (`klav-bridge`'s limit).
const MAX_TARGETS: usize = 32;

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

/// Whether this `klavd` can sign: only on a Mac.
pub(crate) fn available() -> Result<(), String> {
    if cfg!(target_os = "macos") {
        Ok(())
    } else {
        Err("targets.json.mac is for a private bridge run by the Klav app on a Mac; on Linux the bridge's targets.json belongs to root (`sudo klav-bridge expose …`) and needs no tag".into())
    }
}

/// What the presence prompt names: each enabled target of `targets_json`
/// as `name (address)`, read without trusting the file further (the bridge
/// checks the rest before it loads it). Refuses what is not a targets file.
pub(crate) fn targets_shown(targets_json: &str) -> Result<Vec<String>, String> {
    if targets_json.len() > MAX_TARGETS_FILE {
        return Err(format!(
            "targets.json is larger than {MAX_TARGETS_FILE} bytes"
        ));
    }
    let value: serde_json::Value =
        serde_json::from_str(targets_json).map_err(|e| format!("targets.json is not JSON: {e}"))?;
    if value.get("v").and_then(serde_json::Value::as_u64) != Some(1) {
        return Err("targets.json is not version 1".into());
    }
    let targets = value
        .get("targets")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "targets.json has no targets list".to_owned())?;
    if targets.len() > MAX_TARGETS {
        return Err(format!(
            "targets.json lists more than {MAX_TARGETS} targets"
        ));
    }
    let mut shown = Vec::new();
    for t in targets {
        let name = t.get("name").and_then(serde_json::Value::as_str);
        let addr = t.get("addr").and_then(serde_json::Value::as_str);
        let (Some(name), Some(addr)) = (name, addr) else {
            return Err("every target of targets.json has a name and an address".into());
        };
        if !klav_core::bridge::bridge_target_name_ok(name) {
            return Err(format!("target {name:?} is not a target name"));
        }
        if t.get("enabled").and_then(serde_json::Value::as_bool) != Some(false) {
            shown.push(format!("{name} ({addr})"));
        }
    }
    Ok(shown)
}

/// `0x01 ‖ HMAC-SHA256(key, tuple(label, targets_json))` with the key in
/// `store`, made (and kept) on first use.
pub(crate) fn sign(
    store: &dyn KeyStore,
    targets_json: &[u8],
) -> Result<[u8; TARGETS_MAC_LEN], String> {
    let key: Zeroizing<[u8; TARGETS_MAC_KEY_LEN]> = match store.load()? {
        Some(bytes) => Zeroizing::new(
            bytes
                .as_slice()
                .try_into()
                .map_err(|_| "the bridge's key in the keychain has the wrong length".to_owned())?,
        ),
        None => {
            let key = Zeroizing::new(klav_core::crypto::random::array::<TARGETS_MAC_KEY_LEN>());
            store.store(key.as_slice())?;
            key
        }
    };
    sign_targets_mac(&key, targets_json).map_err(|e| format!("signing targets.json: {e}"))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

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

    const FILE: &str = r#"{"v":1,"targets":[{"name":"ollama","kind":"http","addr":"127.0.0.1:11434","enabled":true},{"name":"pg-lan","kind":"pg","addr":"192.168.1.50:5432","enabled":false}]}"#;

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
        klav_core::crypto::bridge::verify_targets_mac(&key, FILE.as_bytes(), &first)
            .expect("verifies with the kept key");
        assert_eq!(
            sign(&store, FILE.as_bytes()).expect("again"),
            first,
            "same key"
        );
        let edited = FILE.replace("11434", "11435");
        assert!(
            klav_core::crypto::bridge::verify_targets_mac(&key, edited.as_bytes(), &first).is_err()
        );
    }

    #[test]
    fn the_prompt_names_each_enabled_target_and_refuses_other_files() {
        assert_eq!(
            targets_shown(FILE).expect("shown"),
            ["ollama (127.0.0.1:11434)"]
        );
        for bad in [
            "not json",
            r#"{"v":2,"targets":[]}"#,
            r#"{"v":1}"#,
            r#"{"v":1,"targets":[{"name":"Bad_Name","addr":"127.0.0.1:1"}]}"#,
            r#"{"v":1,"targets":[{"name":"ok"}]}"#,
        ] {
            assert!(targets_shown(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_a_mac_signs() {
        assert_eq!(available().is_ok(), cfg!(target_os = "macos"));
    }
}
