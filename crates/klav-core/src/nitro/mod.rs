//! Klav Cloud's hosted proxy: what a device verifies before it wraps any
//! credential for it, and the keys the enclave derives (ADR 0051, spec §15).
//!
//! Behind the non-default feature `nitro-attestation`. `klav-wasm` never
//! turns it on: the extension never wraps for a proxy.
//!
//! * [`verify_document`]: strict CBOR and `COSE_Sign1` decoding, the chain
//!   to the pinned AWS Nitro Enclaves Root-G1 ([`AWS_NITRO_ROOT_G1`]), and
//!   the ES384 signature (ADR 0051 §2.2 steps 2–4).
//! * [`verify_hosted_proxy`]: those steps plus the nonce, freshness, the
//!   binding in `user_data`, nonzero PCRs and the manifest (steps 2–6).
//! * [`verify_handoff_peer`]: what an enclave checks of a peer before it
//!   hands over the seed (§4.2), and [`verify_handoff_peer_any`], the same
//!   for a holder that also seals in v2 (ADR 0057 §4.2).
//! * [`verify_manifest`]: the signed Klav Enclave Transparency Manifest
//!   (§2.4), against [`RELEASE_AUTHORITY_KEYS`]: the release authority's
//!   active and backup keys.
//! * [`verify_handoff_holder`]: what a joining enclave checks of the holder
//!   (§4.2 step 3).
//! * [`derive_account_keys`], [`enclave_binding`], [`handoff_info`],
//!   [`sign_enroll`]: the per-account keys and the labels (§3.1, §4.2, §6.1).
//! * [`seal_handoff`] and [`open_handoff`] (kind `0x28`), and in v2 (ADR 0057
//!   §4.2) [`seal_handoff_v2`], [`open_handoff_v2`] and [`handoff_info_v2`]: the seed and the
//!   enclave's state, sealed to a verified peer (§4.2 step 4). A holder seals
//!   to a joiner of either version with [`seal_handoff_any`]; a joiner picks
//!   its key by the holder's attested version with [`JoinerHandoffKey`].
//! * [`hosted_service_keys`] and [`sign_hosted_registration`]: the mark on a
//!   hosted agent's registration (§8).
//! * [`fake`], only with the feature `nitro-testkit`: a fake NSM with a test
//!   P-384 chain, for tests of other crates. Never in a release build.

#[cfg(all(feature = "nitro-testkit", not(debug_assertions)))]
compile_error!("`nitro-testkit` is for tests only: it must never be in a release build");

mod attestation;
mod cbor;
mod chain;
mod error;
mod hosted;
mod manifest;

#[cfg(any(test, feature = "nitro-testkit"))]
pub mod fake;
#[cfg(any(test, feature = "nitro-testkit"))]
mod testkit;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub use attestation::{
    COSE_SIGN1_TAG, FRESHNESS_MS, HANDOFF_HELLO_V2, HandoffHolder, HandoffPeer, HandoffPeerAny,
    HandoffPeerKey, HostedProxyExpectation, MAX_DOCUMENT_LEN, MAX_OPTIONAL_FIELD_LEN, Measurement,
    PCR_COUNT, PCR_LEN, PROTECTED_ES384, Pcr, SIGNATURE_LEN, VerifiedDocument, verify_document,
    verify_handoff_holder, verify_handoff_peer, verify_handoff_peer_any, verify_hosted_proxy,
};
pub use chain::{AWS_NITRO_ROOT_G1, AWS_NITRO_ROOT_G1_SHA256, MAX_CERTIFICATE_LEN, MAX_CHAIN};
pub use error::{CborError, NitroError};
#[cfg(test)]
pub(crate) use hosted::seal_handoff_v2_with_rng;
pub use hosted::{
    HANDOFF_OVERHEAD, HandoffKey, HostedSeed, JoinerHandoffKey, LABEL_ENCLAVE_BINDING,
    LABEL_ENCLAVE_HANDOFF, LABEL_ENCLAVE_HANDOFF_V2, LABEL_HOSTED_ACCOUNT,
    LABEL_HOSTED_PROXY_ENROLL, LABEL_HOSTED_PROXY_REGISTRATION, LABEL_HOSTED_SEED,
    LABEL_HOSTED_SERVICE, MAX_HANDOFF_STATE, SEED_LEN, derive_account_keys, enclave_binding,
    handoff_info, handoff_info_v2, hosted_account_info, hosted_service_keys, open_handoff,
    open_handoff_v2, seal_handoff, seal_handoff_any, seal_handoff_v2, sign_enroll,
    sign_hosted_registration, verify_enroll, verify_hosted_registration,
};
pub use manifest::{
    ImageStatus, LABEL_ENCLAVE_MANIFEST, MANIFEST_CLOCK_SKEW_MS, MANIFEST_VERSION, MAX_EGRESS,
    MAX_MANIFEST_LEN, MAX_MANIFEST_LIFETIME_MS, ManifestImage, RELEASE_AUTHORITY_KEYS,
    VerifiedManifest, manifest_message, verify_manifest,
};
