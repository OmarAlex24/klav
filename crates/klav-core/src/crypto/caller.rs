//! Orchestrator caller channel binding (ADR 0059 §5.2, spec §13.20).
//!
//! `klav caller up` signs the digest of its ephemeral TLS channel key, the
//! exact channel name, time and nonce with the caller agent's long-term
//! identity. A stolen attach is worthless on another channel.

use super::CryptoError;
use super::identity::{IdentityKeyPair, PublicIdentity};
use super::sign::{self, Signature};
use crate::ids::{AccountId, AgentId};

/// Label of the attach an orchestrator caller signs (spec §2.3).
pub const LABEL_CALLER_ATTACH: &str = "klav/v1/sig/caller-attach";
/// Length of an attach's nonce.
pub const NONCE_LEN: usize = 16;

/// What an orchestrator caller signs when attaching its channel (ADR 0059
/// §5.2). Bound to the proxy's live channel key digest and exact channel name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallerAttachToSign<'a> {
    /// The account.
    pub account: AccountId,
    /// The credential proxy the caller attaches to.
    pub proxy: AgentId,
    /// The orchestrator caller agent.
    pub caller: AgentId,
    /// `SHA-256` of the DER SPKI of the caller's ephemeral TLS channel key.
    pub channel_key_digest: [u8; 32],
    /// The exact SNI and `Host` of the channel.
    pub channel_name: &'a str,
    /// When the caller signed it (Unix ms).
    pub at_ms: u64,
    /// Random, single use.
    pub nonce: [u8; NONCE_LEN],
}

impl CallerAttachToSign<'_> {
    fn fields(&self) -> [Vec<u8>; 7] {
        [
            self.account.as_bytes().to_vec(),
            self.proxy.as_bytes().to_vec(),
            self.caller.as_bytes().to_vec(),
            self.channel_key_digest.to_vec(),
            self.channel_name.as_bytes().to_vec(),
            self.at_ms.to_be_bytes().to_vec(),
            self.nonce.to_vec(),
        ]
    }

    /// The signed message (test vectors).
    pub fn message(&self) -> Vec<u8> {
        let fields = self.fields();
        let refs: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
        sign::signed_message(LABEL_CALLER_ATTACH, &refs).expect("valid label")
    }
}

/// Signs an attach with the caller agent's long-term identity.
pub fn sign_caller_attach(caller: &IdentityKeyPair, attach: &CallerAttachToSign<'_>) -> Signature {
    let fields = attach.fields();
    let refs: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
    sign::sign(caller, LABEL_CALLER_ATTACH, &refs).expect("valid label")
}

/// Verifies [`sign_caller_attach`] under the caller public identity signed
/// into the proxy's grant.
pub fn verify_caller_attach(
    caller: &PublicIdentity,
    attach: &CallerAttachToSign<'_>,
    signature: &Signature,
) -> Result<(), CryptoError> {
    let fields = attach.fields();
    let refs: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
    sign::verify(caller, LABEL_CALLER_ATTACH, &refs, signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caller_attach_roundtrip_and_binding() {
        let keys = IdentityKeyPair::generate();
        let attach = CallerAttachToSign {
            account: AccountId::from_bytes([1; 16]),
            proxy: AgentId::from_bytes([2; 16]),
            caller: AgentId::from_bytes([3; 16]),
            channel_key_digest: [4; 32],
            channel_name: "proxy.example",
            at_ms: 123,
            nonce: [5; 16],
        };
        let sig = sign_caller_attach(&keys, &attach);
        assert_eq!(verify_caller_attach(keys.public(), &attach, &sig), Ok(()));
        let mut wrong = attach;
        wrong.at_ms += 1;
        assert!(verify_caller_attach(keys.public(), &wrong, &sig).is_err());
    }
}
