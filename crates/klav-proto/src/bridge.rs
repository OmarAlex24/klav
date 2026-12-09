//! Private bridges on the wire (ADR 0058 §2.3, §7): the attach a bridge
//! sends the credential proxy, the proxy's report of it to the server, and
//! the proxy's report of a clone.
//!
//! The bridge never talks to the server: it signs its attach with its own
//! identity (`klav/v1/sig/bridge-attach`, spec §13.19), the proxy checks it
//! against its grant's `bridges`, and forwards it inside its own signed
//! request, so `klav log verify` checks both signatures.

use klav_core::bridge::{MAX_BRIDGE_TARGETS, bridge_target_name_ok};
use klav_core::crypto::bridge::{BridgeAttachToSign, NONCE_LEN, targets_digest};
use klav_core::crypto::identity::PublicIdentity;
use klav_core::crypto::sign::{SIGNATURE_LEN, Signature};
use klav_core::ids::{AccountId, AgentId, BridgeInstanceId};
use serde::{Deserialize, Serialize};

use crate::Blob;

/// `POST /_klav/bridge/attach?channel=<channel_name>` on the proxy's
/// channel, with `Upgrade: klav-bridge/1` (ADR 0058 §2.3).
pub const PATH_ATTACH: &str = "/_klav/bridge/attach";
/// `GET /_klav/bridge/boot?channel=<channel_name>` on the proxy's channel:
/// the proxy's boot ID in `X-Klav-Enclave-Boot`, without attaching (a
/// bridge's failover probe, ADR 0058 §2.5 step 3).
pub const PATH_BOOT: &str = "/_klav/bridge/boot";
/// The protocol a bridge upgrades the channel connection to.
pub const UPGRADE_PROTOCOL: &str = "klav-bridge/1";
/// `POST /v1/agent/bridge/attached`: the proxy reports a verified attach
/// (`bridge.connected`, ADR 0058 §2.3 step 6).
pub const PATH_ATTACHED: &str = "/v1/agent/bridge/attached";
/// `POST /v1/agent/bridge/conflict`: the proxy reports two live instances
/// of one bridge (`bridge.conflict`, ADR 0058 §2.3 step 7).
pub const PATH_CONFLICT: &str = "/v1/agent/bridge/conflict";
/// Format version of [`BridgeAttachRequest`].
pub const ATTACH_VERSION: u32 = 1;
/// Largest attach body the proxy reads.
pub const MAX_ATTACH_BODY: usize = 8 * 1024;
/// How far an attach's `at_ms` may be from the proxy's clock (ADR 0058
/// §2.3 step 4).
pub const ATTACH_CLOCK_SKEW_MS: u64 = 5 * 60 * 1000;
/// Length of [`BridgeAttachedRequest::channel_key_sha256`].
pub const CHANNEL_KEY_DIGEST_LEN: usize = 32;

/// The body of `POST /_klav/bridge/attach` (ADR 0058 §2.3): what a bridge
/// signs on each connection, and the signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeAttachRequest {
    /// Format version ([`ATTACH_VERSION`]).
    pub v: u32,
    /// The bridge agent.
    pub bridge_agent_id: AgentId,
    /// The bridge process, random per start.
    pub instance_id: BridgeInstanceId,
    /// Grows by one with each connection of that process, from 1.
    pub conn_seq: u64,
    /// When the bridge signed it (Unix ms).
    pub at_ms: u64,
    /// 16 random bytes, single use.
    pub nonce: Blob,
    /// The targets it serves: 1–32 names in ascending byte order, each
    /// once, so one list has one form.
    pub targets: Vec<String>,
    /// Ed25519 signature by the bridge's identity over
    /// `klav/v1/sig/bridge-attach` (64 bytes).
    pub signature: Blob,
}

impl BridgeAttachRequest {
    /// The rules every reader applies: version 1, a `conn_seq` and an
    /// `at_ms` above 0, a 16-byte nonce, a 64-byte signature, and 1–32
    /// valid target names in strictly ascending order.
    pub fn check_format(&self) -> Result<(), String> {
        if self.v != ATTACH_VERSION {
            return Err(format!("unsupported bridge attach version {}", self.v));
        }
        if self.conn_seq == 0 || self.at_ms == 0 {
            return Err("conn_seq and at_ms start at 1".into());
        }
        if self.nonce.len() != NONCE_LEN {
            return Err(format!("the nonce is {NONCE_LEN} bytes"));
        }
        if self.signature.len() != SIGNATURE_LEN {
            return Err(format!("the signature is {SIGNATURE_LEN} bytes"));
        }
        if self.targets.is_empty() || self.targets.len() > MAX_BRIDGE_TARGETS {
            return Err(format!("a bridge names 1–{MAX_BRIDGE_TARGETS} targets"));
        }
        if !self.targets.iter().all(|t| bridge_target_name_ok(t))
            || !self.targets.windows(2).all(|w| w[0] < w[1])
        {
            return Err(
                "targets are target names (1–32 lower-case letters, digits or -, starting with a letter), each once, in ascending order"
                    .into(),
            );
        }
        Ok(())
    }

    /// Whether `at_ms` is within [`ATTACH_CLOCK_SKEW_MS`] of `now_ms`.
    pub fn fresh_at(&self, now_ms: u64) -> bool {
        self.at_ms.abs_diff(now_ms) <= ATTACH_CLOCK_SKEW_MS
    }

    /// What the bridge signed, on the channel named `channel_name` whose
    /// client key digests to `channel_key_digest`, for `account`'s
    /// `proxy`. Refuses a body [`BridgeAttachRequest::check_format`]
    /// refuses.
    pub fn to_sign<'a>(
        &self,
        account: AccountId,
        proxy: AgentId,
        channel_key_digest: [u8; 32],
        channel_name: &'a str,
    ) -> Result<BridgeAttachToSign<'a>, String> {
        self.check_format()?;
        let nonce: [u8; NONCE_LEN] = self
            .nonce
            .as_bytes()
            .try_into()
            .map_err(|_| "the nonce is 16 bytes".to_owned())?;
        Ok(BridgeAttachToSign {
            account,
            proxy,
            bridge: self.bridge_agent_id,
            channel_key_digest,
            channel_name,
            instance: self.instance_id,
            conn_seq: self.conn_seq,
            at_ms: self.at_ms,
            nonce,
            targets_digest: targets_digest(&self.targets).map_err(|e| e.to_string())?,
        })
    }

    /// Checks the format and the bridge's signature under `bridge`, its
    /// identity in the proxy's grant.
    pub fn verify(
        &self,
        bridge: &PublicIdentity,
        account: AccountId,
        proxy: AgentId,
        channel_key_digest: [u8; 32],
        channel_name: &str,
    ) -> Result<(), String> {
        let signed = self.to_sign(account, proxy, channel_key_digest, channel_name)?;
        let signature: [u8; SIGNATURE_LEN] = self
            .signature
            .as_bytes()
            .try_into()
            .map_err(|_| "the signature is 64 bytes".to_owned())?;
        klav_core::crypto::bridge::verify_bridge_attach(
            bridge,
            &signed,
            &Signature::from_bytes(signature),
        )
        .map_err(|_| "the attach is not signed by the bridge".to_owned())
    }
}

/// `POST /v1/agent/bridge/attached`: the proxy verified a bridge's attach
/// on its channel and reports it (`bridge.connected`, ADR 0058 §2.3 step
/// 6). Signed as the proxy like any agent request; the bridge's own
/// signature travels inside, so the log proves both.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeAttachedRequest {
    /// The bridge's attach, as it sent it.
    pub attach: BridgeAttachRequest,
    /// The channel name it arrived on (its SNI and `Host`).
    pub channel_name: String,
    /// SHA-256 of the DER `SubjectPublicKeyInfo` of the bridge's TLS key
    /// (spec §13.10, the construction of `sandbox.claimed`).
    pub channel_key_sha256: Blob,
}

impl BridgeAttachedRequest {
    /// The attach's format, a channel name in normal form and a 32-byte
    /// key digest.
    pub fn check_format(&self) -> Result<(), String> {
        self.attach.check_format()?;
        if klav_core::policy::normalize_host(&self.channel_name).as_deref()
            != Some(self.channel_name.as_str())
        {
            return Err("the channel name is a host name in normal form".into());
        }
        if self.channel_key_sha256.len() != CHANNEL_KEY_DIGEST_LEN {
            return Err(format!(
                "channel_key_sha256 is {CHANNEL_KEY_DIGEST_LEN} bytes"
            ));
        }
        Ok(())
    }

    /// Checks the format and the bridge's signature, for the `proxy` of
    /// `account` that sent it.
    pub fn verify(
        &self,
        bridge: &PublicIdentity,
        account: AccountId,
        proxy: AgentId,
    ) -> Result<(), String> {
        self.check_format()?;
        let digest: [u8; CHANNEL_KEY_DIGEST_LEN] = self
            .channel_key_sha256
            .as_bytes()
            .try_into()
            .map_err(|_| "channel_key_sha256 is 32 bytes".to_owned())?;
        self.attach
            .verify(bridge, account, proxy, digest, &self.channel_name)
    }
}

/// `POST /v1/agent/bridge/conflict`: two live instances of one bridge
/// attached to the proxy, so it closed both (`bridge.conflict`, ADR 0058
/// §2.3 step 7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeConflictRequest {
    /// The bridge agent.
    pub bridge_agent_id: AgentId,
    /// The instance that was attached and still answered.
    pub live_instance_id: BridgeInstanceId,
    /// The instance that tried to attach.
    pub new_instance_id: BridgeInstanceId,
}

impl BridgeConflictRequest {
    /// Two different instances.
    pub fn check_format(&self) -> Result<(), String> {
        if self.live_instance_id == self.new_instance_id {
            return Err("a conflict names two different instances".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use klav_core::crypto::bridge::sign_bridge_attach;
    use klav_core::crypto::identity::IdentityKeyPair;

    use super::*;

    const CHANNEL: &str = "a0202020202020202020202020202020202.proxy.klav.dev";

    fn signed(keys: &IdentityKeyPair, account: AccountId, proxy: AgentId) -> BridgeAttachRequest {
        let mut attach = BridgeAttachRequest {
            v: ATTACH_VERSION,
            bridge_agent_id: AgentId::from_bytes([3; 16]),
            instance_id: BridgeInstanceId::from_bytes([5; 16]),
            conn_seq: 1,
            at_ms: 1_796_600_000_000,
            nonce: Blob::new(vec![6; NONCE_LEN]),
            targets: vec!["cliproxy".into(), "pg-lan".into(), "qwen4".into()],
            signature: Blob::new(vec![0; SIGNATURE_LEN]),
        };
        let to_sign = attach.to_sign(account, proxy, [4; 32], CHANNEL).unwrap();
        attach.signature = Blob::new(sign_bridge_attach(keys, &to_sign).to_bytes().to_vec());
        attach
    }

    #[test]
    fn an_attach_verifies_only_on_its_channel() {
        let keys = IdentityKeyPair::generate();
        let (account, proxy) = (AccountId::from_bytes([1; 16]), AgentId::from_bytes([2; 16]));
        let attach = signed(&keys, account, proxy);
        let json = serde_json::to_value(&attach).unwrap();
        let back: BridgeAttachRequest = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(back, attach);
        assert!(
            attach
                .verify(keys.public(), account, proxy, [4; 32], CHANNEL)
                .is_ok()
        );
        assert!(
            attach
                .verify(keys.public(), account, proxy, [9; 32], CHANNEL)
                .is_err()
        );
        assert!(
            attach
                .verify(keys.public(), account, proxy, [4; 32], "a09.proxy.klav.dev")
                .is_err()
        );
        assert!(
            attach
                .verify(
                    keys.public(),
                    account,
                    AgentId::from_bytes([9; 16]),
                    [4; 32],
                    CHANNEL
                )
                .is_err()
        );
        let report = BridgeAttachedRequest {
            attach: attach.clone(),
            channel_name: CHANNEL.into(),
            channel_key_sha256: Blob::new(vec![4; 32]),
        };
        assert!(report.verify(keys.public(), account, proxy).is_ok());
        let other = IdentityKeyPair::generate();
        assert!(report.verify(other.public(), account, proxy).is_err());
        let mut wire = serde_json::to_value(&report).unwrap();
        wire["extra"] = serde_json::json!(1);
        assert!(serde_json::from_value::<BridgeAttachedRequest>(wire).is_err());
        let mut wire = json;
        wire["targets"] = serde_json::json!(["qwen4", "cliproxy", "pg-lan"]);
        let reordered: BridgeAttachRequest = serde_json::from_value(wire).unwrap();
        assert!(reordered.check_format().is_err());
        assert!(attach.fresh_at(attach.at_ms + ATTACH_CLOCK_SKEW_MS));
        assert!(!attach.fresh_at(attach.at_ms + ATTACH_CLOCK_SKEW_MS + 1));
        assert!(attach.fresh_at(attach.at_ms - ATTACH_CLOCK_SKEW_MS));
    }

    #[test]
    fn attach_bodies_keep_their_shape() {
        let keys = IdentityKeyPair::generate();
        let good = signed(
            &keys,
            AccountId::from_bytes([1; 16]),
            AgentId::from_bytes([2; 16]),
        );
        assert!(good.check_format().is_ok());
        let bad: Vec<BridgeAttachRequest> = vec![
            BridgeAttachRequest {
                v: 2,
                ..good.clone()
            },
            BridgeAttachRequest {
                conn_seq: 0,
                ..good.clone()
            },
            BridgeAttachRequest {
                at_ms: 0,
                ..good.clone()
            },
            BridgeAttachRequest {
                nonce: Blob::new(vec![6; 15]),
                ..good.clone()
            },
            BridgeAttachRequest {
                signature: Blob::new(vec![0; 63]),
                ..good.clone()
            },
            BridgeAttachRequest {
                targets: Vec::new(),
                ..good.clone()
            },
            BridgeAttachRequest {
                targets: vec!["qwen4".into(), "qwen4".into()],
                ..good.clone()
            },
            BridgeAttachRequest {
                targets: vec!["Qwen4".into()],
                ..good.clone()
            },
            BridgeAttachRequest {
                targets: (0..33).map(|i| format!("t{i:02}")).collect(),
                ..good.clone()
            },
        ];
        for attach in bad {
            assert!(attach.check_format().is_err(), "{attach:?}");
        }
        let conflict = BridgeConflictRequest {
            bridge_agent_id: AgentId::from_bytes([3; 16]),
            live_instance_id: BridgeInstanceId::from_bytes([5; 16]),
            new_instance_id: BridgeInstanceId::from_bytes([7; 16]),
        };
        assert!(conflict.check_format().is_ok());
        assert!(
            BridgeConflictRequest {
                new_instance_id: conflict.live_instance_id,
                ..conflict
            }
            .check_format()
            .is_err()
        );
    }

    /// The attach body of `docs/vectores/bridge.json` reads as a
    /// [`BridgeAttachRequest`] and verifies on its channel only.
    #[test]
    fn the_attach_vector_verifies() {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/vectores/bridge.json"
        ))
        .expect("vector file");
        let file: serde_json::Value = serde_json::from_str(&text).expect("json");
        let case = file["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "bridge-attach")
            .expect("bridge-attach case");
        let hex16 = |key: &str| -> [u8; 16] {
            let s = case[key].as_str().unwrap();
            (0..16)
                .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
                .collect::<Vec<u8>>()
                .try_into()
                .unwrap()
        };
        let hex = |key: &str| -> Vec<u8> {
            let s = case[key].as_str().unwrap();
            (0..s.len() / 2)
                .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
                .collect()
        };
        let attach: BridgeAttachRequest =
            serde_json::from_str(case["attach_body"].as_str().unwrap()).expect("an attach");
        attach.check_format().expect("canonical");
        let bridge = PublicIdentity::decode(&hex("bridge_public_identity")).unwrap();
        let account = AccountId::from_bytes(hex16("account_id"));
        let proxy = AgentId::from_bytes(hex16("proxy_agent_id"));
        let channel: [u8; 32] = hex("channel_key_digest").try_into().unwrap();
        let name = case["channel_name"].as_str().unwrap();
        attach
            .verify(&bridge, account, proxy, channel, name)
            .expect("verifies");
        let report = BridgeAttachedRequest {
            attach: attach.clone(),
            channel_name: name.into(),
            channel_key_sha256: Blob::new(channel.to_vec()),
        };
        report.verify(&bridge, account, proxy).expect("verifies");
        assert!(
            attach
                .verify(&bridge, account, proxy, [0; 32], name)
                .is_err()
        );
    }
}
