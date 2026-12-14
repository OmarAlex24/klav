//! Orchestrator callers on the wire (ADR 0059 §5.2): the attach a caller
//! signs to bind its pinned-channel key, on `POST /_klav/caller/attach`.
//!
//! The caller never talks to the server: it signs its attach with its own
//! identity (`klav/v1/sig/caller-attach`, spec §13.21), and the proxy checks
//! it against its grant's `callers`. Unlike a private bridge, a caller
//! upgrades nothing: the attach is a plain answered POST, and from then on
//! every connection with that channel key may call
//! `/_klav/caller/<profile>/*` (pooled connections included, audit A17).

use klav_core::crypto::caller::{CallerAttachToSign, NONCE_LEN};
use klav_core::crypto::identity::PublicIdentity;
use klav_core::crypto::sign::{SIGNATURE_LEN, Signature};
use klav_core::ids::{AccountId, AgentId};
use serde::{Deserialize, Serialize};

use crate::Blob;

/// `POST /_klav/caller/attach?channel=<channel_name>` on the proxy's
/// channel (ADR 0059 §5.2).
pub const PATH_ATTACH: &str = "/_klav/caller/attach";
/// The prefix of a caller's profile calls: `/_klav/caller/<profile>` and
/// `/_klav/caller/<profile>/<path>`.
pub const PATH_CALLER_PREFIX: &str = "/_klav/caller/";
/// Format version of [`CallerAttachRequest`].
pub const ATTACH_VERSION: u32 = 1;
/// Largest attach body the proxy reads.
pub const MAX_ATTACH_BODY: usize = 4 * 1024;
/// How far an attach's `at_ms` may be from the proxy's clock (ADR 0059
/// §5.2: ±60 s, tighter than a bridge's).
pub const ATTACH_CLOCK_SKEW_MS: u64 = 60 * 1000;

/// The body of `POST /_klav/caller/attach` (ADR 0059 §5.2): what an
/// orchestrator caller signs on each channel key, and the signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallerAttachRequest {
    /// Format version ([`ATTACH_VERSION`]).
    pub v: u32,
    /// The orchestrator caller agent.
    pub caller_agent_id: AgentId,
    /// When the caller signed it (Unix ms).
    pub at_ms: u64,
    /// 16 random bytes, single use.
    pub nonce: Blob,
    /// Ed25519 signature by the caller's identity over
    /// `klav/v1/sig/caller-attach` (64 bytes).
    pub signature: Blob,
}

impl CallerAttachRequest {
    /// The rules every reader applies: version 1, an `at_ms` above 0, a
    /// 16-byte nonce and a 64-byte signature.
    pub fn check_format(&self) -> Result<(), String> {
        if self.v != ATTACH_VERSION {
            return Err(format!("unsupported caller attach version {}", self.v));
        }
        if self.at_ms == 0 {
            return Err("at_ms starts at 1".into());
        }
        if self.nonce.len() != NONCE_LEN {
            return Err(format!("the nonce is {NONCE_LEN} bytes"));
        }
        if self.signature.len() != SIGNATURE_LEN {
            return Err(format!("the signature is {SIGNATURE_LEN} bytes"));
        }
        Ok(())
    }

    /// Whether `at_ms` is within [`ATTACH_CLOCK_SKEW_MS`] of `now_ms`.
    pub fn fresh_at(&self, now_ms: u64) -> bool {
        self.at_ms.abs_diff(now_ms) <= ATTACH_CLOCK_SKEW_MS
    }

    /// What the caller signed, on the channel named `channel_name` whose
    /// client key digests to `channel_key_digest`, for `account`'s
    /// `proxy`. Refuses a body [`CallerAttachRequest::check_format`]
    /// refuses.
    pub fn to_sign<'a>(
        &self,
        account: AccountId,
        proxy: AgentId,
        channel_key_digest: [u8; 32],
        channel_name: &'a str,
    ) -> Result<CallerAttachToSign<'a>, String> {
        self.check_format()?;
        let nonce: [u8; NONCE_LEN] = self
            .nonce
            .as_bytes()
            .try_into()
            .map_err(|_| "the nonce is 16 bytes".to_owned())?;
        Ok(CallerAttachToSign {
            account,
            proxy,
            caller: self.caller_agent_id,
            channel_key_digest,
            channel_name,
            at_ms: self.at_ms,
            nonce,
        })
    }

    /// Checks the format and the caller's signature under `caller`, its
    /// identity in the proxy's grant.
    pub fn verify(
        &self,
        caller: &PublicIdentity,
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
        klav_core::crypto::caller::verify_caller_attach(
            caller,
            &signed,
            &Signature::from_bytes(signature),
        )
        .map_err(|_| "the attach is not signed by the caller".to_owned())
    }
}

/// The answer of a caller attach that went through: `200` with the
/// caller's agent ID and the profiles its signed grant entry names, so a
/// caller learns early that it attached to the right proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallerAttached {
    /// The caller agent, as verified.
    pub caller_agent_id: AgentId,
    /// The profiles its calls may use, of the grant in force. The
    /// reserved `attach` name below the caller prefix is never included,
    /// even if a handcrafted grant names such a profile.
    pub profiles: Vec<String>,
}

#[cfg(test)]
mod tests {
    use klav_core::crypto::caller::sign_caller_attach;
    use klav_core::crypto::identity::IdentityKeyPair;

    use super::*;

    const CHANNEL: &str = "a0202020202020202020202020202020202.proxy.klav.dev";

    fn signed(keys: &IdentityKeyPair, account: AccountId, proxy: AgentId) -> CallerAttachRequest {
        let mut attach = CallerAttachRequest {
            v: ATTACH_VERSION,
            caller_agent_id: AgentId::from_bytes([3; 16]),
            at_ms: 1_796_600_000_000,
            nonce: Blob::new(vec![6; NONCE_LEN]),
            signature: Blob::new(vec![0; SIGNATURE_LEN]),
        };
        let to_sign = attach.to_sign(account, proxy, [4; 32], CHANNEL).unwrap();
        attach.signature = Blob::new(sign_caller_attach(keys, &to_sign).to_bytes().to_vec());
        attach
    }

    #[test]
    fn an_attach_verifies_only_on_its_channel() {
        let keys = IdentityKeyPair::generate();
        let (account, proxy) = (AccountId::from_bytes([1; 16]), AgentId::from_bytes([2; 16]));
        let attach = signed(&keys, account, proxy);
        let json = serde_json::to_value(&attach).unwrap();
        let back: CallerAttachRequest = serde_json::from_value(json).unwrap();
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
        let other = IdentityKeyPair::generate();
        assert!(
            attach
                .verify(other.public(), account, proxy, [4; 32], CHANNEL)
                .is_err()
        );
        assert!(attach.fresh_at(attach.at_ms + ATTACH_CLOCK_SKEW_MS));
        assert!(!attach.fresh_at(attach.at_ms + ATTACH_CLOCK_SKEW_MS + 1));
        assert!(attach.fresh_at(attach.at_ms - ATTACH_CLOCK_SKEW_MS));
        let mut wire = serde_json::to_value(&attach).unwrap();
        wire["extra"] = serde_json::json!(1);
        assert!(serde_json::from_value::<CallerAttachRequest>(wire).is_err());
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
        let bad: Vec<CallerAttachRequest> = vec![
            CallerAttachRequest {
                v: 2,
                ..good.clone()
            },
            CallerAttachRequest {
                at_ms: 0,
                ..good.clone()
            },
            CallerAttachRequest {
                nonce: Blob::new(vec![6; 15]),
                ..good.clone()
            },
            CallerAttachRequest {
                signature: Blob::new(vec![0; 63]),
                ..good.clone()
            },
        ];
        for attach in bad {
            assert!(attach.check_format().is_err(), "{attach:?}");
        }
    }
}
