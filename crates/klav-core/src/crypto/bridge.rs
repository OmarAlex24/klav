//! Private bridges (ADR 0058 §2, spec §13.19): the digest of the targets a
//! bridge exposes, the attach it signs on every connection to the
//! credential proxy, and its connection descriptor (`kbr1_…`).
//!
//! ```text
//! targets_digest = SHA-256(tuple("klav/v1/bridge/targets", t_1, …, t_k))
//!                  t_1 < … < t_k: the names sorted by bytes, 1 ≤ k ≤ 32
//! attach         = tuple("klav/v1/sig/bridge-attach",
//!                        account_id(16), proxy_agent_id(16), bridge_agent_id(16),
//!                        channel_key_digest(32), channel_name, instance_id(16),
//!                        u64_be(conn_seq), u64_be(at_ms), nonce(16),
//!                        targets_digest(32))
//! descriptor     = 0x01 ‖ account_id(16) ‖ proxy_agent_id(16)
//!                       ‖ bridge_agent_id(16) ‖ proxy_pin(32) ‖ lp(proxy_url)
//! text           = "kbr1_" ‖ BASE64URL-NO-PAD(descriptor)
//! targets mac    = 0x01 ‖ HMAC-SHA256(key(32),
//!                         tuple("klav/v1/bridge/targets-mac", targets_json))
//! ```
//!
//! A list of targets that repeats a name is refused, never deduplicated:
//! what the bridge signs is exactly what it sent. The descriptor carries no
//! secret: the bridge's key stays in its own `kag1_` file.
//!
//! The targets MAC (ADR 0058 §3.2, `targets.json.mac`) authenticates the
//! exact bytes of a bridge's local `targets.json` where the file cannot be
//! read-only to the bridge (a Mac's LaunchAgent runs as the person): the
//! key stays on the device (on a Mac, a login-keychain item `klavd` signs
//! with only after checking the file and, when it widens, after presence;
//! defense in depth, since a program of the same user can replace the item:
//! ADR 0058 §3.2, residual risk 153), and `klav-bridge` checks the tag
//! before it parses a byte of the file.

use data_encoding::BASE64URL_NOPAD;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

use super::CryptoError;
use super::encoding::Tuple;
use super::identity::{IdentityKeyPair, PublicIdentity};
use super::sandbox::{PIN_LEN, check_proxy_url};
use super::sign::{self, Signature};
use crate::bridge::{MAX_BRIDGE_TARGETS, bridge_target_name_ok};
use crate::ids::{AccountId, AgentId, BridgeInstanceId};

/// Label of the digest of a bridge's targets (spec §2.3).
pub const LABEL_BRIDGE_TARGETS: &str = "klav/v1/bridge/targets";
/// Label of the attach a bridge signs (spec §2.3).
pub const LABEL_BRIDGE_ATTACH: &str = "klav/v1/sig/bridge-attach";
/// Length of an attach's nonce.
pub const NONCE_LEN: usize = 16;
/// Prefix of the text form of a bridge connection descriptor.
pub const DESCRIPTOR_PREFIX: &str = "kbr1_";
/// First byte of a descriptor: its format version.
pub const DESCRIPTOR_VERSION: u8 = 0x01;
/// Bytes before the URL: version, the three IDs and the pin.
const DESCRIPTOR_FIXED_LEN: usize = 1 + 16 + 16 + 16 + PIN_LEN;
/// Label of the MAC over a bridge's `targets.json` (spec §2.3).
pub const LABEL_TARGETS_MAC: &str = "klav/v1/bridge/targets-mac";
/// First byte of a `targets.json.mac`: its format version.
pub const TARGETS_MAC_VERSION: u8 = 0x01;
/// Length of the key of a `targets.json.mac`.
pub const TARGETS_MAC_KEY_LEN: usize = 32;
/// Length of a `targets.json.mac`: the version and the HMAC-SHA256 tag.
pub const TARGETS_MAC_LEN: usize = 1 + 32;
/// Largest `targets.json` a MAC covers (and a bridge reads).
pub const MAX_TARGETS_FILE: usize = 64 * 1024;

/// The sorted targets, or why they are not a bridge's list: 1 to
/// [`MAX_BRIDGE_TARGETS`] names, each [`bridge_target_name_ok`], none twice.
fn sorted_targets<S: AsRef<str>>(targets: &[S]) -> Result<Vec<&str>, CryptoError> {
    if targets.is_empty() || targets.len() > MAX_BRIDGE_TARGETS {
        return Err(CryptoError::Malformed("a bridge names 1 to 32 targets"));
    }
    let mut sorted: Vec<&str> = targets.iter().map(AsRef::as_ref).collect();
    if !sorted.iter().all(|t| bridge_target_name_ok(t)) {
        return Err(CryptoError::Malformed(
            "a bridge target name is 1-32 of a-z, 0-9 and -, starting with a letter",
        ));
    }
    sorted.sort_unstable();
    if sorted.windows(2).any(|w| w[0] == w[1]) {
        return Err(CryptoError::Malformed("a bridge names a target twice"));
    }
    Ok(sorted)
}

/// The bytes [`targets_digest`] hashes: `tuple("klav/v1/bridge/targets",
/// t_1, …, t_k)` with the names sorted by bytes (test vectors).
pub fn targets_digest_input<S: AsRef<str>>(targets: &[S]) -> Result<Vec<u8>, CryptoError> {
    let mut tuple = Tuple::new(LABEL_BRIDGE_TARGETS);
    for target in sorted_targets(targets)? {
        tuple.push(target.as_bytes());
    }
    Ok(tuple.into_bytes())
}

/// `SHA-256(tuple("klav/v1/bridge/targets", t_1, …, t_k))` of the targets
/// sorted by bytes, so the order they are listed in does not matter.
/// Refuses an empty list, more than [`MAX_BRIDGE_TARGETS`], an invalid name
/// and a repeated one.
pub fn targets_digest<S: AsRef<str>>(targets: &[S]) -> Result<[u8; 32], CryptoError> {
    Ok(Sha256::digest(targets_digest_input(targets)?).into())
}

/// What a bridge signs on each connection to the credential proxy (spec
/// §13.19, ADR 0058 §2.3). Bound to the proxy's live channel: the digest of
/// the bridge's TLS key and the exact channel name, so a stolen attach is
/// worthless on another connection or another account's channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeAttachToSign<'a> {
    /// The account.
    pub account: AccountId,
    /// The credential proxy the bridge attaches to.
    pub proxy: AgentId,
    /// The bridge agent.
    pub bridge: AgentId,
    /// `SHA-256` of the DER SPKI of the bridge's ephemeral TLS channel key
    /// ([`super::sandbox::channel_key_digest`]).
    pub channel_key_digest: [u8; 32],
    /// The exact SNI and `Host` of the channel.
    pub channel_name: &'a str,
    /// The bridge process.
    pub instance: BridgeInstanceId,
    /// Grows by one with each connection of that process.
    pub conn_seq: u64,
    /// When the bridge signed it (Unix ms).
    pub at_ms: u64,
    /// Random, single use.
    pub nonce: [u8; NONCE_LEN],
    /// [`targets_digest`] of the targets it serves.
    pub targets_digest: [u8; 32],
}

impl BridgeAttachToSign<'_> {
    fn fields(&self) -> [Vec<u8>; 10] {
        [
            self.account.as_bytes().to_vec(),
            self.proxy.as_bytes().to_vec(),
            self.bridge.as_bytes().to_vec(),
            self.channel_key_digest.to_vec(),
            self.channel_name.as_bytes().to_vec(),
            self.instance.as_bytes().to_vec(),
            self.conn_seq.to_be_bytes().to_vec(),
            self.at_ms.to_be_bytes().to_vec(),
            self.nonce.to_vec(),
            self.targets_digest.to_vec(),
        ]
    }

    /// The signed message (test vectors).
    pub fn message(&self) -> Vec<u8> {
        let fields = self.fields();
        let refs: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
        sign::signed_message(LABEL_BRIDGE_ATTACH, &refs).expect("valid label")
    }
}

/// Signs an attach with the bridge agent's identity (its long-term key,
/// never the TLS channel key).
pub fn sign_bridge_attach(bridge: &IdentityKeyPair, attach: &BridgeAttachToSign<'_>) -> Signature {
    let fields = attach.fields();
    let refs: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
    sign::sign(bridge, LABEL_BRIDGE_ATTACH, &refs).expect("valid label")
}

/// Verifies [`sign_bridge_attach`] under the bridge's public identity, as
/// the account signed it into the proxy's grant.
pub fn verify_bridge_attach(
    bridge: &PublicIdentity,
    attach: &BridgeAttachToSign<'_>,
    signature: &Signature,
) -> Result<(), CryptoError> {
    let fields = attach.fields();
    let refs: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
    sign::verify(bridge, LABEL_BRIDGE_ATTACH, &refs, signature)
}

/// The bytes the targets MAC covers: `tuple("klav/v1/bridge/targets-mac",
/// targets_json)`, with the file's exact bytes (test vectors).
pub fn targets_mac_input(targets_json: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if targets_json.len() > MAX_TARGETS_FILE {
        return Err(CryptoError::Malformed(
            "a bridge's targets file is at most 64 KiB",
        ));
    }
    let mut tuple = Tuple::new(LABEL_TARGETS_MAC);
    tuple.push(targets_json);
    Ok(tuple.into_bytes())
}

fn targets_mac_state(
    key: &[u8; TARGETS_MAC_KEY_LEN],
    targets_json: &[u8],
) -> Result<Hmac<Sha256>, CryptoError> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes a 32-byte key");
    mac.update(&targets_mac_input(targets_json)?);
    Ok(mac)
}

/// The `targets.json.mac` of `targets_json` under `key` (ADR 0058 §3.2):
/// `0x01 ‖ HMAC-SHA256(key, tuple("klav/v1/bridge/targets-mac",
/// targets_json))`. Refuses a file over [`MAX_TARGETS_FILE`].
pub fn sign_targets_mac(
    key: &[u8; TARGETS_MAC_KEY_LEN],
    targets_json: &[u8],
) -> Result<[u8; TARGETS_MAC_LEN], CryptoError> {
    let tag = targets_mac_state(key, targets_json)?
        .finalize()
        .into_bytes();
    let mut out = [0u8; TARGETS_MAC_LEN];
    out[0] = TARGETS_MAC_VERSION;
    out[1..].copy_from_slice(&tag);
    Ok(out)
}

/// Checks a `targets.json.mac` over the exact bytes of `targets_json`, in
/// constant time. Refuses another length, another version, a file over
/// [`MAX_TARGETS_FILE`], another key and any changed byte.
pub fn verify_targets_mac(
    key: &[u8; TARGETS_MAC_KEY_LEN],
    targets_json: &[u8],
    mac: &[u8],
) -> Result<(), CryptoError> {
    if mac.len() != TARGETS_MAC_LEN {
        return Err(CryptoError::Malformed(
            "a targets MAC is 33 bytes: its version and the tag",
        ));
    }
    if mac[0] != TARGETS_MAC_VERSION {
        return Err(CryptoError::UnsupportedVersion(mac[0]));
    }
    targets_mac_state(key, targets_json)?
        .verify_slice(&mac[1..])
        .map_err(|_| CryptoError::Decryption)
}

/// A bridge connection descriptor (`kbr1_…`, ADR 0058 §2.1): where a bridge
/// reaches its credential proxy and which key that proxy must present.
/// Nothing in it is secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeDescriptor {
    /// The account.
    pub account: AccountId,
    /// The credential proxy.
    pub proxy: AgentId,
    /// The bridge agent.
    pub bridge: AgentId,
    /// `SHA-256(SPKI)` of the proxy's Ed25519 identity key
    /// ([`super::sandbox::proxy_pin`]).
    pub proxy_pin: [u8; PIN_LEN],
    /// `tls://host:port` ([`check_proxy_url`]).
    pub proxy_url: String,
}

impl BridgeDescriptor {
    fn check(&self) -> Result<(), CryptoError> {
        if self.proxy == self.bridge {
            return Err(CryptoError::Malformed(
                "a bridge descriptor names two different agents",
            ));
        }
        check_proxy_url(&self.proxy_url)
    }

    /// The binary form, without the text prefix (test vectors).
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        self.check()?;
        let url = self.proxy_url.as_bytes();
        let url_len = u32::try_from(url.len()).expect("checked by check_proxy_url");
        let mut blob = Vec::with_capacity(DESCRIPTOR_FIXED_LEN + 4 + url.len());
        blob.push(DESCRIPTOR_VERSION);
        blob.extend_from_slice(self.account.as_bytes());
        blob.extend_from_slice(self.proxy.as_bytes());
        blob.extend_from_slice(self.bridge.as_bytes());
        blob.extend_from_slice(&self.proxy_pin);
        blob.extend_from_slice(&url_len.to_be_bytes());
        blob.extend_from_slice(url);
        Ok(blob)
    }

    /// The text form, `kbr1_…`. Refuses an address [`check_proxy_url`]
    /// refuses and a proxy that is the bridge itself.
    pub fn encode(&self) -> Result<String, CryptoError> {
        let blob = self.to_bytes()?;
        let mut text =
            String::with_capacity(DESCRIPTOR_PREFIX.len() + BASE64URL_NOPAD.encode_len(blob.len()));
        text.push_str(DESCRIPTOR_PREFIX);
        BASE64URL_NOPAD.encode_append(&blob, &mut text);
        Ok(text)
    }

    /// Decodes [`BridgeDescriptor::encode`]. Surrounding whitespace is
    /// ignored. Rejects another prefix, invalid base64url, another version,
    /// a short descriptor, a URL length that does not match what follows,
    /// an address [`check_proxy_url`] refuses and a proxy that is the bridge.
    pub fn decode(text: &str) -> Result<Self, CryptoError> {
        let body = text
            .trim()
            .strip_prefix(DESCRIPTOR_PREFIX)
            .ok_or(CryptoError::Malformed(
                "bridge descriptor must start with kbr1_",
            ))?;
        let blob = BASE64URL_NOPAD
            .decode(body.as_bytes())
            .map_err(|_| CryptoError::Malformed("bridge descriptor is not base64url"))?;
        if blob.first() != Some(&DESCRIPTOR_VERSION) {
            return Err(CryptoError::Malformed("unknown bridge descriptor version"));
        }
        if blob.len() < DESCRIPTOR_FIXED_LEN + 4 {
            return Err(CryptoError::Malformed("bridge descriptor is too short"));
        }
        let mut at = 1;
        let mut take = |n: usize| {
            let part = &blob[at..at + n];
            at += n;
            part
        };
        let account = AccountId::from_bytes(take(16).try_into().expect("16 bytes"));
        let proxy = AgentId::from_bytes(take(16).try_into().expect("16 bytes"));
        let bridge = AgentId::from_bytes(take(16).try_into().expect("16 bytes"));
        let proxy_pin: [u8; PIN_LEN] = take(PIN_LEN).try_into().expect("32 bytes");
        let url_len = u32::from_be_bytes(take(4).try_into().expect("4 bytes"));
        let url = &blob[at..];
        if usize::try_from(url_len).ok() != Some(url.len()) {
            return Err(CryptoError::Malformed(
                "bridge descriptor address length does not match",
            ));
        }
        let proxy_url = String::from_utf8(url.to_vec())
            .map_err(|_| CryptoError::Malformed("bridge descriptor address is not text"))?;
        let descriptor = Self {
            account,
            proxy,
            bridge,
            proxy_pin,
            proxy_url,
        };
        descriptor.check()?;
        Ok(descriptor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attach(targets_digest: [u8; 32]) -> BridgeAttachToSign<'static> {
        BridgeAttachToSign {
            account: AccountId::from_bytes([1; 16]),
            proxy: AgentId::from_bytes([2; 16]),
            bridge: AgentId::from_bytes([3; 16]),
            channel_key_digest: [4; 32],
            channel_name: "a02020202020202020202020202020202.proxy.klav.dev",
            instance: BridgeInstanceId::from_bytes([5; 16]),
            conn_seq: 1,
            at_ms: 1_796_600_000_000,
            nonce: [6; NONCE_LEN],
            targets_digest,
        }
    }

    #[test]
    fn the_targets_digest_ignores_order_and_refuses_repeats() {
        let a = targets_digest(&["qwen4", "cliproxy", "pg-lan"]).unwrap();
        let b = targets_digest(&["pg-lan", "qwen4", "cliproxy"]).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, targets_digest(&["qwen4", "cliproxy"]).unwrap());
        assert!(targets_digest::<&str>(&[]).is_err());
        assert!(targets_digest(&["qwen4", "qwen4"]).is_err());
        assert!(targets_digest(&["qwen4", "Qwen4"]).is_err());
        assert!(targets_digest(&["pg_lan"]).is_err());
        let many: Vec<String> = (0..33).map(|i| format!("t{i}")).collect();
        assert!(targets_digest(&many).is_err());
        assert!(targets_digest(&many[..32]).is_ok());
    }

    #[test]
    fn an_attach_binds_every_field() {
        let keys = IdentityKeyPair::generate();
        let digest = targets_digest(&["qwen4"]).unwrap();
        let signed = attach(digest);
        let signature = sign_bridge_attach(&keys, &signed);
        assert!(verify_bridge_attach(keys.public(), &signed, &signature).is_ok());
        let tampered = [
            BridgeAttachToSign {
                account: AccountId::from_bytes([9; 16]),
                ..signed
            },
            BridgeAttachToSign {
                proxy: AgentId::from_bytes([9; 16]),
                ..signed
            },
            BridgeAttachToSign {
                bridge: AgentId::from_bytes([9; 16]),
                ..signed
            },
            BridgeAttachToSign {
                channel_key_digest: [9; 32],
                ..signed
            },
            BridgeAttachToSign {
                channel_name: "a09.proxy.klav.dev",
                ..signed
            },
            BridgeAttachToSign {
                instance: BridgeInstanceId::from_bytes([9; 16]),
                ..signed
            },
            BridgeAttachToSign {
                conn_seq: 2,
                ..signed
            },
            BridgeAttachToSign {
                at_ms: signed.at_ms + 1,
                ..signed
            },
            BridgeAttachToSign {
                nonce: [9; NONCE_LEN],
                ..signed
            },
            BridgeAttachToSign {
                targets_digest: targets_digest(&["qwen4", "pg-lan"]).unwrap(),
                ..signed
            },
        ];
        for other in tampered {
            assert!(verify_bridge_attach(keys.public(), &other, &signature).is_err());
        }
        let stranger = IdentityKeyPair::generate();
        assert!(verify_bridge_attach(stranger.public(), &signed, &signature).is_err());
    }

    #[test]
    fn a_targets_mac_covers_every_byte_under_its_key() {
        let key = [7u8; TARGETS_MAC_KEY_LEN];
        let file = br#"{"v":1,"targets":[]}"#;
        let mac = sign_targets_mac(&key, file).unwrap();
        assert_eq!(mac[0], TARGETS_MAC_VERSION);
        assert!(verify_targets_mac(&key, file, &mac).is_ok());
        assert!(verify_targets_mac(&key, br#"{"v":1,"targets":[] }"#, &mac).is_err());
        assert!(verify_targets_mac(&[8; TARGETS_MAC_KEY_LEN], file, &mac).is_err());
        let mut flipped = mac;
        flipped[TARGETS_MAC_LEN - 1] ^= 1;
        assert!(verify_targets_mac(&key, file, &flipped).is_err());
        let mut other = mac;
        other[0] = 0x02;
        assert_eq!(
            verify_targets_mac(&key, file, &other),
            Err(CryptoError::UnsupportedVersion(0x02))
        );
        assert!(verify_targets_mac(&key, file, &mac[..32]).is_err());
        assert!(verify_targets_mac(&key, file, &[mac.as_slice(), &[0]].concat()).is_err());
        let big = vec![b' '; MAX_TARGETS_FILE + 1];
        assert!(sign_targets_mac(&key, &big).is_err());
        assert!(sign_targets_mac(&key, &big[..MAX_TARGETS_FILE]).is_ok());
    }

    #[test]
    fn a_descriptor_survives_its_text_form() {
        let descriptor = BridgeDescriptor {
            account: AccountId::generate(),
            proxy: AgentId::generate(),
            bridge: AgentId::generate(),
            proxy_pin: [8; PIN_LEN],
            proxy_url: "tls://proxy.example.com:443".into(),
        };
        let text = descriptor.encode().unwrap();
        assert!(text.starts_with(DESCRIPTOR_PREFIX));
        assert_eq!(
            BridgeDescriptor::decode(&format!(" {text}\n")).unwrap(),
            descriptor
        );
        let same = BridgeDescriptor {
            bridge: descriptor.proxy,
            ..descriptor.clone()
        };
        assert!(same.encode().is_err());
        let https = BridgeDescriptor {
            proxy_url: "https://proxy.example.com:443".into(),
            ..descriptor
        };
        assert!(https.encode().is_err());
    }
}
