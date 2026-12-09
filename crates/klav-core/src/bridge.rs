//! Private bridges (`klav-bridge`, ADR 0058): the names a bridge gives its
//! local targets, how a policy rule names one ([`BridgeTargetRef`]), and how
//! the credential proxy protects the last hop to it ([`BridgeTls`]).
//!
//! The signed attach, the digest of a bridge's targets and the bridge
//! connection descriptor (`kbr1_…`) are in `crate::crypto::bridge`; a
//! bridge's local `targets.json` and the addresses it never dials are in
//! [`targets`].
//!
//! Nothing here is secret: a bridge holds no vault, project or item key,
//! and the grant names its targets only by their logical names, never by
//! an address (ADR 0058 §2.1).

use std::fmt;
use std::str::FromStr;

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::ids::AgentId;
use crate::policy::{is_ip_literal, normalize_host};

pub mod targets;

/// Longest target name.
pub const MAX_TARGET_NAME: usize = 32;
/// Most targets one bridge may expose in a grant, and one attach may name
/// (ADR 0058 §2.1).
pub const MAX_BRIDGE_TARGETS: usize = 32;
/// Most bridge targets one policy rule may name (ADR 0058 §3.3).
pub const MAX_SCOPE_BRIDGE_TARGETS: usize = 16;
/// Length of the SPKI pin of [`BridgeTls::PinnedSpki`].
pub const SPKI_PIN_LEN: usize = 32;
/// Where a Mac keeps the key of its bridge's `targets.json.mac` (ADR 0058
/// §3.2): a generic password of the login keychain, made by `klavd` the
/// first time it signs and read by `klav-bridge serve
/// --targets-mac-keychain`. Names only, never the key.
pub const TARGETS_MAC_KEYCHAIN_SERVICE: &str = "dev.klav.bridge.targets-mac";
/// Its account: one key per Mac user.
pub const TARGETS_MAC_KEYCHAIN_ACCOUNT: &str = "targets-mac-key";
/// Length of the bridge ID part of a [`BridgeTargetRef`]: the agent ID's 16
/// bytes in lower-case hex, as in a channel name (ADR 0051 §3.4).
const BRIDGE_HEX_LEN: usize = 32;

/// Whether `name` is a bridge target's name: `[a-z][a-z0-9-]{0,31}`, 1 to
/// [`MAX_TARGET_NAME`] lower-case ASCII letters, digits or `-`, starting
/// with a letter. The grammar of a profile's name, so a target name never
/// carries `/`, `.`, `_`, `%` or upper case. A trailing `-` is accepted, so
/// a target name is not always a valid DNS label: it is never used as one.
pub fn bridge_target_name_ok(name: &str) -> bool {
    (1..=MAX_TARGET_NAME).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Error parsing a [`BridgeTargetRef`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error(
    "invalid bridge target {0:?}: write <bridge agent ID as 32 lower-case hex digits>/<target name>"
)]
pub struct BridgeTargetRefError(pub String);

/// One target of one bridge, as a policy rule names it (ADR 0058 §3.3):
/// `"<bridge_id_hex>/<target>"`, where `bridge_id_hex` is the bridge
/// agent's 16-byte ID in 32 lower-case hex digits (no hyphens) and
/// `target` follows [`bridge_target_name_ok`].
///
/// The text form is the only one: parsing accepts exactly what
/// [`fmt::Display`] writes (no upper case, no hyphenated UUID, no spaces,
/// nothing after the target), so two different texts never name the same
/// target.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BridgeTargetRef {
    bridge: AgentId,
    target: String,
}

impl BridgeTargetRef {
    /// The target `target` of the bridge `bridge`, if the name is valid.
    pub fn new(bridge: AgentId, target: &str) -> Result<Self, BridgeTargetRefError> {
        if !bridge_target_name_ok(target) {
            return Err(BridgeTargetRefError(format!(
                "{}/{target}",
                HEXLOWER.encode(bridge.as_bytes())
            )));
        }
        Ok(Self {
            bridge,
            target: target.to_owned(),
        })
    }

    /// The bridge agent.
    pub fn bridge(&self) -> AgentId {
        self.bridge
    }

    /// The target's name.
    pub fn target(&self) -> &str {
        &self.target
    }
}

impl FromStr for BridgeTargetRef {
    type Err = BridgeTargetRefError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let err = || BridgeTargetRefError(text.to_owned());
        let (hex, target) = text.split_once('/').ok_or_else(err)?;
        if hex.len() != BRIDGE_HEX_LEN
            || !hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || !bridge_target_name_ok(target)
        {
            return Err(err());
        }
        let bytes: [u8; 16] = HEXLOWER
            .decode(hex.as_bytes())
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(err)?;
        Ok(Self {
            bridge: AgentId::from_bytes(bytes),
            target: target.to_owned(),
        })
    }
}

impl fmt::Display for BridgeTargetRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}/{}",
            HEXLOWER.encode(self.bridge.as_bytes()),
            self.target
        )
    }
}

impl Serialize for BridgeTargetRef {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for BridgeTargetRef {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// Whether `name` is a TLS server name a bridge profile may verify: a
/// normalized host name ([`normalize_host`]: lower case, no trailing dot,
/// labels of `a-z 0-9 -`) that is not an IP address ([`is_ip_literal`]).
/// TLS's `server_name` never carries an IP address (RFC 6066 §3).
pub fn sni_ok(name: &str) -> bool {
    normalize_host(name).as_deref() == Some(name) && !is_ip_literal(name)
}

/// How the credential proxy protects the last hop to a bridge target
/// (ADR 0058 §3.1). Only `klav-proxy` ever terminates this TLS: the bridge
/// passes bytes and never sees a credential in clear unless the profile
/// carries none.
///
/// In JSON: `{"verify-full": {"sni": …}}`, `{"pinned-spki": {"sni": …,
/// "spki_sha256": <base64url, 32 bytes>}}` or `"none"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum BridgeTls {
    /// TLS 1.3 or 1.2 through the bridge, verified against the system's web
    /// PKI roots for `sni`.
    #[serde(rename = "verify-full")]
    VerifyFull {
        /// The name sent and verified ([`sni_ok`]).
        sni: String,
    },
    /// TLS through the bridge, accepting only a leaf whose SPKI hashes to
    /// `spki_sha256` (a self-signed or private-CA service on the LAN).
    #[serde(rename = "pinned-spki")]
    PinnedSpki {
        /// The name sent ([`sni_ok`]).
        sni: String,
        /// `SHA-256` of the leaf's DER `SubjectPublicKeyInfo`, checked with
        /// [`crate::crypto::sandbox::spki_matches_pin`].
        #[serde(with = "spki_pin")]
        spki_sha256: [u8; SPKI_PIN_LEN],
    },
    /// Plain bytes on the last hop. Only on a profile that injects no
    /// credential (`auth_none`): never with an item.
    #[serde(rename = "none")]
    Off,
}

/// A [`BridgeTls`] that breaks its rules.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("bridge TLS server name {0:?} must be a lower-case host name, not an IP address")]
pub struct BridgeTlsError(pub String);

impl BridgeTls {
    /// The server name, if TLS is on.
    pub fn sni(&self) -> Option<&str> {
        match self {
            Self::VerifyFull { sni } | Self::PinnedSpki { sni, .. } => Some(sni),
            Self::Off => None,
        }
    }

    /// Whether the proxy terminates TLS toward the target itself, so a
    /// credential it injects never crosses the bridge host in clear (ADR
    /// 0058 §3.1). Only such a hop may carry an item's value.
    pub fn protects_credentials(&self) -> bool {
        !matches!(self, Self::Off)
    }

    /// Checks the server name ([`sni_ok`]).
    pub fn check(&self) -> Result<(), BridgeTlsError> {
        match self.sni() {
            Some(sni) if !sni_ok(sni) => Err(BridgeTlsError(sni.to_owned())),
            _ => Ok(()),
        }
    }
}

/// `[u8; 32]` as base64url without padding, the way every 32-byte digest
/// travels in Klav's JSON. Decoding is canonical: exactly 43 characters
/// whose last one carries no stray bits. Shared with the Postgres
/// `pinned-spki` TLS mode (`klav_proto::agent::PgTls`), so both pins read
/// and write one shape.
pub mod spki_pin {
    use super::{BASE64URL_NOPAD, SPKI_PIN_LEN};
    use serde::{Deserialize, Deserializer, Serializer};

    /// Writes the pin.
    pub fn serialize<S: Serializer>(
        pin: &[u8; SPKI_PIN_LEN],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&BASE64URL_NOPAD.encode(pin))
    }

    /// Reads the pin, canonically.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<[u8; SPKI_PIN_LEN], D::Error> {
        let text = <std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        BASE64URL_NOPAD
            .decode(text.as_bytes())
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| {
                serde::de::Error::custom(
                    "spki_sha256 must be 32 bytes in base64url without padding",
                )
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bridge() -> AgentId {
        AgentId::from_bytes([
            0x6f, 0x3e, 0x2c, 0x1a, 0x8b, 0x7d, 0x4e, 0x5f, 0x9a, 0x0b, 0x1c, 0x2d, 0x3e, 0x4f,
            0x5a, 0x6b,
        ])
    }

    #[test]
    fn target_names_follow_the_profile_grammar() {
        for ok in ["a", "cliproxy", "qwen4", "pg-lan", "a-", &"a".repeat(32)] {
            assert!(bridge_target_name_ok(ok), "{ok}");
        }
        for bad in [
            "",
            "4qwen",
            "-a",
            "Qwen",
            "pg_lan",
            "pg.lan",
            "pg/lan",
            "pg lan",
            "pg%2flan",
            "qwén",
            &"a".repeat(33),
        ] {
            assert!(!bridge_target_name_ok(bad), "{bad}");
        }
    }

    #[test]
    fn a_target_ref_has_one_text_form() {
        let text = "6f3e2c1a8b7d4e5f9a0b1c2d3e4f5a6b/qwen4";
        let parsed: BridgeTargetRef = text.parse().unwrap();
        assert_eq!(parsed.bridge(), bridge());
        assert_eq!(parsed.target(), "qwen4");
        assert_eq!(parsed.to_string(), text);
        assert_eq!(BridgeTargetRef::new(bridge(), "qwen4").unwrap(), parsed);
        let json = serde_json::to_string(&parsed).unwrap();
        assert_eq!(json, format!("\"{text}\""));
        assert_eq!(
            serde_json::from_str::<BridgeTargetRef>(&json).unwrap(),
            parsed
        );
        for bad in [
            "",
            "qwen4",
            "/qwen4",
            "6f3e2c1a8b7d4e5f9a0b1c2d3e4f5a6b/",
            "6f3e2c1a8b7d4e5f9a0b1c2d3e4f5a6b",
            "6F3E2C1A8B7D4E5F9A0B1C2D3E4F5A6B/qwen4",
            "6f3e2c1a-8b7d-4e5f-9a0b-1c2d3e4f5a6b/qwen4",
            "6f3e2c1a8b7d4e5f9a0b1c2d3e4f5a6/qwen4",
            "6f3e2c1a8b7d4e5f9a0b1c2d3e4f5a6b0/qwen4",
            "6f3e2c1a8b7d4e5f9a0b1c2d3e4f5a6g/qwen4",
            "6f3e2c1a8b7d4e5f9a0b1c2d3e4f5a6b/Qwen4",
            "6f3e2c1a8b7d4e5f9a0b1c2d3e4f5a6b/qwen4/x",
            "6f3e2c1a8b7d4e5f9a0b1c2d3e4f5a6b//qwen4",
            " 6f3e2c1a8b7d4e5f9a0b1c2d3e4f5a6b/qwen4",
            "6f3e2c1a8b7d4e5f9a0b1c2d3e4f5a6b/qwen4 ",
            "6f3e2c1a8b7d4e5f9a0b1c2d3e4f5a6b/pg_lan",
        ] {
            assert!(bad.parse::<BridgeTargetRef>().is_err(), "{bad:?}");
            assert!(
                serde_json::from_value::<BridgeTargetRef>(serde_json::json!(bad)).is_err(),
                "{bad:?}"
            );
        }
        assert!(BridgeTargetRef::new(bridge(), "Qwen4").is_err());
    }

    #[test]
    fn bridge_tls_reads_and_writes_one_shape() {
        let pin = [7u8; 32];
        let cases = [
            (
                BridgeTls::VerifyFull {
                    sni: "api.internal.lan".into(),
                },
                serde_json::json!({"verify-full": {"sni": "api.internal.lan"}}),
            ),
            (
                BridgeTls::PinnedSpki {
                    sni: "qwen4.lan".into(),
                    spki_sha256: pin,
                },
                serde_json::json!({"pinned-spki": {
                    "sni": "qwen4.lan",
                    "spki_sha256": BASE64URL_NOPAD.encode(&pin),
                }}),
            ),
            (BridgeTls::Off, serde_json::json!("none")),
        ];
        for (tls, json) in cases {
            assert_eq!(serde_json::to_value(&tls).unwrap(), json);
            assert_eq!(serde_json::from_value::<BridgeTls>(json).unwrap(), tls);
            assert!(tls.check().is_ok());
        }
        assert!(BridgeTls::Off.sni().is_none());
        assert!(!BridgeTls::Off.protects_credentials());
        // Unknown fields, another variant, a short, long or non-canonical
        // pin, and padding are refused.
        for bad in [
            serde_json::json!({"verify-full": {"sni": "a.lan", "port": 1}}),
            serde_json::json!({"verify-full": {}}),
            serde_json::json!("off"),
            serde_json::json!("verify-full"),
            serde_json::json!({"pinned-spki": {"sni": "a.lan", "spki_sha256": BASE64URL_NOPAD.encode(&[1u8; 31])}}),
            serde_json::json!({"pinned-spki": {"sni": "a.lan", "spki_sha256": BASE64URL_NOPAD.encode(&[1u8; 33])}}),
            serde_json::json!({"pinned-spki": {"sni": "a.lan", "spki_sha256": format!("{}=", BASE64URL_NOPAD.encode(&pin))}}),
            serde_json::json!({"pinned-spki": {"sni": "a.lan", "spki_sha256": "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwd"}}),
            serde_json::json!({"pinned-spki": {"sni": "a.lan"}}),
        ] {
            assert!(
                serde_json::from_value::<BridgeTls>(bad.clone()).is_err(),
                "{bad}"
            );
        }
        // The canonical form of [7; 32] ends in `c`, not `d`.
        assert!(BASE64URL_NOPAD.encode(&pin).ends_with('c'));
    }

    #[test]
    fn the_server_name_is_a_host_name() {
        for ok in ["qwen4.lan", "localhost", "api.internal.example.com"] {
            assert!(sni_ok(ok), "{ok}");
        }
        for bad in [
            "",
            "Qwen4.lan",
            "qwen4.lan.",
            "192.168.1.211",
            "127.1",
            "[::1]",
            "::1",
            "qwen4.lan:443",
            "https://qwen4.lan",
            "qwen4 .lan",
            "qwen\u{7f}.lan",
            "qwen_4.lan",
        ] {
            assert!(!sni_ok(bad), "{bad:?}");
            assert!(
                BridgeTls::VerifyFull { sni: bad.into() }.check().is_err(),
                "{bad:?}"
            );
        }
    }
}
