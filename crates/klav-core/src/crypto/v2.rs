//! Version-2 formats of ADR 0057 (spec §17): sizes, labels, the X-Wing
//! identity and the version-2 HPKE suite and envelopes.
//!
//! Later layers of ADR 0057 wire these pieces in: sharing with agents in
//! 07 ([`ShareRecipient`], [`SharedKeyOpener`]), secret requests and
//! Postgres statements in 08 ([`open_secret_request_any`],
//! [`open_pg_statement_any`]), device linking in 09, the enclave hand-off
//! in 10. What this module fixes, so the bytes are pinned by vectors
//! before any of them ship:
//!
//! - the v2 sizes of every changed kind (spec §17.1);
//! - [`derive_kem_seed`]: the 32-byte X-Wing seed from an identity's
//!   private halves, and [`IdentityKeyPairV2`], the X-Wing key pair it
//!   instantiates with `PrivateKey::from_bytes` (ADR 0057 §3.3);
//! - [`PublicIdentityV2`]: `0x02 ‖ 0x05 ‖ xwing_pk(1216) ‖ ed25519_pk(32)`,
//!   its fingerprint and its six words;
//! - the `klav/v2/sig/identity` cross-signature, by which the pinned v1
//!   Ed25519 key vouches for the v2 identity ([`sign_identity_v2`],
//!   [`verify_identity_v2`]);
//! - the `KD2-` mode-A device-link offer, which carries a 32-byte
//!   commitment to `pk_N` instead of the key ([`DeviceLinkOfferAV2`],
//!   ADR 0057 §4.1), the mode-B offer in v2 ([`DeviceLinkOfferV2`]), the
//!   six words over the 1216-byte `pk_N` and the `klav/v2/sig/device-link`
//!   account signature (layer 09);
//! - the 34-byte commitment a joining Nitro enclave attests in place of its
//!   1216-byte hand-off key ([`handoff_key_commitment_v2`], ADR 0057 §4.2);
//! - the v2 HPKE suite, `XWingRejectNonContrib` + HKDF-SHA256 +
//!   ChaCha20-Poly1305 in mode `base` ([`XWingKeyPair`], spec §17.9), and
//!   the v2 envelopes `0x21`, `0x23`, `0x22`, `0x25` and `0x29` (spec
//!   §17.10; `0x28` is in `nitro::hosted`).
//!
//! The X-Wing public keys of [`PublicIdentityV2`] and of the commitments
//! are bytes of the right length: decoding does not validate them. Every
//! seal does, before it encapsulates: the ML-KEM half must pass FIPS 203's
//! modulus check and the X25519 half must not be a low-order point.

use hkdf::Hkdf;
use secrecy::{ExposeSecret, SecretBox};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::CryptoError;
use super::agent::{self, PAIRING_WORDS};
use super::device::{
    self, DeviceLinkMode, DeviceLinkOfferB, DeviceLinkPayload, LINK_ID_LEN, LinkId,
    MAX_PAYLOAD_PLAINTEXT_LEN, MODE_A_BYTE, MODE_B_BYTE, OFFER_A_LEN, SERVER_HASH_LEN,
};
use super::encoding::{FORMAT_VERSION_V2, Kind, Tuple, strip_header_for};
use super::identity::{IdentityKeyPair, PublicIdentity};
use super::keys::KEY_LEN;
use super::sign::{self, Signature};
use crate::ids::{AccountId, DeviceId};

mod dual;
mod envelopes;
mod suite;

pub use dual::{
    AnyDeviceLinkOffer, DeviceLinkPublicKey, ShareRecipient, SharedKeyOpener,
    device_link_signature_message_any, open_pg_statement_any, open_secret_request_any,
    shared_key_version, verify_device_link_any,
};

pub use envelopes::{
    open_device_link_payload_v2, open_pg_statement_v2, open_secret_request_v2,
    open_shared_item_key_v2, open_shared_project_key_v2, seal_device_link_payload_v2,
    seal_pg_statement_v2, seal_secret_request_v2, share_item_key_v2, share_project_key_v2,
};
pub use suite::{AEAD_ID_V2, KDF_ID_V2, KEM_ID_V2, XWingKeyPair};

#[cfg(test)]
pub(crate) use envelopes::{
    item_info_v2, link_payload_info_v2, pg_statement_info_v2, project_info_v2,
    seal_device_link_payload_v2_with_rng, seal_key_v2, seal_pg_statement_v2_with_rng,
    seal_secret_request_v2_with_rng, secret_request_info_v2,
};
#[cfg(test)]
pub(crate) use suite::{XWingKem, hpke_open_v2, hpke_seal_v2};
#[cfg(any(test, feature = "nitro-attestation"))]
pub(crate) use suite::{open_blob_v2, seal_blob_v2};

/// X-Wing (ML-KEM-768 + X25519) encapsulation key: `pk_M(1184) ‖ pk_X(32)`.
pub const XWING_PUBLIC_KEY_LEN: usize = 1216;
/// X-Wing encapsulated key (HPKE `enc`): `ct_M(1088) ‖ ct_X(32)`.
pub const XWING_ENC_LEN: usize = 1120;
/// X-Wing private-key seed.
pub const XWING_SEED_LEN: usize = 32;
/// ChaCha20-Poly1305 tag of the v2 HPKE suite.
const TAG_LEN: usize = 16;

/// `0x02 ‖ 0x05 ‖ xwing_pk(1216) ‖ ed25519_pk(32)`.
pub const PUBLIC_IDENTITY_V2_LEN: usize = 2 + XWING_PUBLIC_KEY_LEN + 32;
/// Every v2 HPKE blob: `header(2) ‖ enc(1120) ‖ ciphertext ‖ tag(16)`.
pub const HPKE_V2_OVERHEAD: usize = 2 + XWING_ENC_LEN + TAG_LEN;
/// `0x21` and `0x23` in v2: the overhead around a 32-byte key.
pub const SHARED_KEY_V2_LEN: usize = HPKE_V2_OVERHEAD + KEY_LEN;
/// `0x22` in v2: the overhead around the package JSON.
pub const LINK_PAYLOAD_V2_OVERHEAD: usize = HPKE_V2_OVERHEAD;
/// Largest `0x22` in v2: the v1 plaintext budget (4096 bytes) kept.
pub const MAX_LINK_PAYLOAD_V2_BLOB_LEN: usize =
    LINK_PAYLOAD_V2_OVERHEAD + MAX_PAYLOAD_PLAINTEXT_LEN;
/// `0x25` in v2: the overhead around the proposal JSON.
pub const SECRET_REQUEST_V2_OVERHEAD: usize = HPKE_V2_OVERHEAD;
/// Largest `0x25` in v2: the v1 plaintext budget kept.
pub const MAX_SECRET_REQUEST_V2_BLOB_LEN: usize = SECRET_REQUEST_V2_OVERHEAD
    + (agent::MAX_SECRET_REQUEST_BLOB_LEN - agent::SECRET_REQUEST_BLOB_OVERHEAD);
/// `0x29` in v2: the overhead around the statement JSON (same plaintext
/// maximum as v1).
pub const PG_STATEMENT_V2_OVERHEAD: usize = HPKE_V2_OVERHEAD;
/// `0x28` in v2: the overhead around the enclave state, the 32-byte seed
/// included.
pub const HANDOFF_V2_OVERHEAD: usize = HPKE_V2_OVERHEAD + 32;
/// The commitment a joining enclave attests in `public_key`:
/// `0x02 ‖ 0x28 ‖ SHA-256(…)`. Never 32 bytes, so a v1 holder that expects
/// an X25519 key refuses it.
pub const HANDOFF_COMMITMENT_V2_LEN: usize = 2 + 32;
/// The mode-A offer in v2: the length of v1's, with a commitment in the
/// place of `pk_N`.
pub const LINK_OFFER_A_V2_LEN: usize = OFFER_A_LEN;
/// Text prefix of a v2 offer.
pub const OFFER_V2_TEXT_PREFIX: &str = "KD2-";

/// `info` of HKDF (inside `tuple`) of the X-Wing seed.
pub const LABEL_KEM_SEED: &str = "klav/v2/identity/kem-seed";
/// Fingerprint of a v2 public identity.
pub const LABEL_FINGERPRINT_V2: &str = "klav/v2/identity/fingerprint";
/// The v1 identity signs its v2 identity.
pub const LABEL_IDENTITY_CROSS_SIG: &str = "klav/v2/sig/identity";
/// Commitment to `pk_N` in a mode-A `KD2-` offer.
pub const LABEL_LINK_PK_V2: &str = "klav/v2/link/pk";
/// Digest of the six words of a v2 device link (offer and 1216-byte
/// `pk_N`).
pub const LABEL_LINK_WORDS_V2: &str = "klav/v2/link/words";
/// The account's approval of a v2 device link, over the 1216-byte `pk_N`.
pub const LABEL_DEVICE_LINK_SIGNATURE_V2: &str = "klav/v2/sig/device-link";
/// Commitment to a joining enclave's X-Wing hand-off key.
pub const LABEL_HANDOFF_KEY_V2: &str = "klav/v2/proxy/handoff-key";
/// HPKE `info` of a project key shared in v2 (`0x21`).
pub const LABEL_PROJECT_KEY_V2: &str = "klav/v2/share/project-key";
/// HPKE `info` of an item key shared in v2 (`0x23`).
pub const LABEL_ITEM_KEY_V2: &str = "klav/v2/share/item-key";
/// HPKE `info` of a device-link package in v2 (`0x22`).
pub const LABEL_LINK_PAYLOAD_V2: &str = "klav/v2/link/payload";
/// HPKE `info` of a secret-request proposal in v2 (`0x25`).
pub const LABEL_SECRET_REQUEST_V2: &str = "klav/v2/agent/secret-request";
/// HPKE `info` of the enclave hand-off in v2 (`0x28`).
pub const LABEL_ENCLAVE_HANDOFF_V2: &str = "klav/v2/proxy/enclave-handoff";
/// HPKE `info` of a sealed Postgres statement in v2 (`0x29`).
pub const LABEL_PG_STATEMENT_SEAL_V2: &str = "klav/v2/proxy/pg-statement-seal";

/// The X-Wing private-key seed of an identity (ADR 0057 §3.3):
///
/// `HKDF-SHA256(salt = ∅, ikm = x25519_sk ‖ ed25519_seed,
/// info = tuple("klav/v2/identity/kem-seed"), L = 32)`
///
/// `x25519_sk` is the stored, clamped key (spec §6.1). Crate-private: only
/// the core turns it into an X-Wing key ([`IdentityKeyPair::v2`]).
pub(crate) fn derive_kem_seed(keys: &IdentityKeyPair) -> SecretBox<[u8; XWING_SEED_LEN]> {
    let ikm = keys.secrets_plaintext();
    let info = Tuple::new(LABEL_KEM_SEED);
    let hkdf = Hkdf::<Sha256>::new(None, ikm.as_ref());
    SecretBox::init_with_mut(|seed: &mut [u8; XWING_SEED_LEN]| {
        hkdf.expand(info.as_bytes(), seed)
            .expect("32 bytes is a valid HKDF-SHA256 output length");
    })
}

/// The version-2 half of an identity (ADR 0057 §3.3): the X-Wing key pair
/// instantiated from [`derive_kem_seed`] with `PrivateKey::from_bytes`, and
/// the 1250-byte public identity it forms with the identity's own Ed25519
/// key. Derived in memory after unlock, never stored: a device keeps one
/// identity, and biometric unlock does not change. Not `Debug`, `Display`
/// or `Clone`.
pub struct IdentityKeyPairV2 {
    xwing: XWingKeyPair,
    public: PublicIdentityV2,
}

impl IdentityKeyPairV2 {
    /// The 1250-byte public identity: what the account or agent publishes,
    /// with its [`sign_identity_v2`] cross-signature.
    pub fn public(&self) -> &PublicIdentityV2 {
        &self.public
    }

    pub(crate) fn xwing(&self) -> &XWingKeyPair {
        &self.xwing
    }
}

impl IdentityKeyPair {
    /// The identity's version-2 half: an X-Wing key pair derived from its
    /// two private keys (spec §17.3), the same on every device that holds
    /// them, and the v2 public identity.
    pub fn v2(&self) -> IdentityKeyPairV2 {
        let seed = derive_kem_seed(self);
        let xwing = XWingKeyPair::from_seed(seed.expose_secret());
        let public = PublicIdentityV2 {
            xwing: Box::new(*xwing.public_key()),
            ed25519: *self.public().ed25519(),
        };
        IdentityKeyPairV2 { xwing, public }
    }
}

/// A version-2 public identity: an X-Wing encapsulation key and the same
/// Ed25519 key as the identity's v1 form. The X-Wing key lives in a `Box`
/// so it is never copied on the stack (ADR 0057 §3.4).
#[derive(Clone, PartialEq, Eq)]
pub struct PublicIdentityV2 {
    xwing: Box<[u8; XWING_PUBLIC_KEY_LEN]>,
    ed25519: [u8; 32],
}

impl std::fmt::Debug for PublicIdentityV2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublicIdentityV2")
            .field("fingerprint", &hex_prefix(&self.fingerprint()))
            .finish_non_exhaustive()
    }
}

fn hex_prefix(bytes: &[u8; 32]) -> String {
    bytes[..8].iter().map(|b| format!("{b:02x}")).collect()
}

impl PublicIdentityV2 {
    /// Pairs an X-Wing key with an Ed25519 key, which must be a valid,
    /// not small-order point.
    pub fn new(
        xwing_public_key: Box<[u8; XWING_PUBLIC_KEY_LEN]>,
        ed25519: [u8; 32],
    ) -> Result<Self, CryptoError> {
        let identity = Self {
            xwing: xwing_public_key,
            ed25519,
        };
        identity.verifying_key()?;
        Ok(identity)
    }

    /// `0x02 ‖ 0x05 ‖ xwing_pk(1216) ‖ ed25519_pk(32)`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PUBLIC_IDENTITY_V2_LEN);
        out.extend_from_slice(&Kind::PublicIdentity.header_for(FORMAT_VERSION_V2));
        out.extend_from_slice(self.xwing.as_slice());
        out.extend_from_slice(&self.ed25519);
        out
    }

    /// Decodes a v2 public identity: the header first (a v1 identity is
    /// `UnsupportedVersion(1)` here), then the length, then the Ed25519
    /// key.
    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        let body = strip_header_for(bytes, Kind::PublicIdentity, FORMAT_VERSION_V2)?;
        if bytes.len() != PUBLIC_IDENTITY_V2_LEN {
            return Err(CryptoError::Malformed("public identity v2 length"));
        }
        let (xwing, ed25519) = body.split_at(XWING_PUBLIC_KEY_LEN);
        let xwing: Box<[u8; XWING_PUBLIC_KEY_LEN]> = Box::new(
            xwing
                .try_into()
                .expect("split at the X-Wing public key length"),
        );
        Self::new(
            xwing,
            ed25519.try_into().expect("the rest is 32 bytes by length"),
        )
    }

    /// The X-Wing encapsulation key.
    pub fn xwing_public_key(&self) -> &[u8; XWING_PUBLIC_KEY_LEN] {
        &self.xwing
    }

    /// The Ed25519 public key (the same as the v1 identity's).
    pub fn ed25519(&self) -> &[u8; 32] {
        &self.ed25519
    }

    /// Checks the X-Wing key the way every seal does before encapsulating
    /// (spec §17.9): the ML-KEM half must pass FIPS 203's modulus check and
    /// the X25519 half must not be a low-order point
    /// ([`CryptoError::InvalidPublicKey`]). [`PublicIdentityV2::decode`]
    /// does not, so a server can refuse a published identity up front.
    pub fn check_xwing_key(&self) -> Result<(), CryptoError> {
        suite::recipient_key(&self.xwing).map(drop)
    }

    /// `SHA-256(tuple("klav/v2/identity/fingerprint", xwing_pk(1216),
    /// ed25519_pk(32)))`.
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut tuple = Tuple::new(LABEL_FINGERPRINT_V2);
        tuple.push(self.xwing.as_slice()).push(&self.ed25519);
        Sha256::digest(tuple.as_bytes()).into()
    }

    /// The six EFF words of the v2 fingerprint (spec §13.1's rule).
    pub fn pairing_words(&self) -> [&'static str; PAIRING_WORDS] {
        agent::words_from_digest(&self.fingerprint())
    }

    /// The six words joined by spaces.
    pub fn pairing_code(&self) -> String {
        self.pairing_words().join(" ")
    }

    fn verifying_key(&self) -> Result<ed25519_dalek::VerifyingKey, CryptoError> {
        let key = ed25519_dalek::VerifyingKey::from_bytes(&self.ed25519)
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        if key.is_weak() {
            return Err(CryptoError::InvalidPublicKey);
        }
        Ok(key)
    }
}

/// The fields of the cross-signature: `subject_id(16)`,
/// `public_identity_v1(66)` and `public_identity_v2(1250)`.
fn cross_sig_fields<'a>(subject_id: &'a [u8; 16], v1: &'a [u8], v2: &'a [u8]) -> [&'a [u8]; 3] {
    [subject_id, v1, v2]
}

/// The signed message of the cross-signature:
/// `tuple("klav/v2/sig/identity", subject_id(16), public_identity_v1(66),
/// public_identity_v2(1250))`. `subject_id` is the account's or the
/// agent's ID.
pub fn identity_cross_sig_message(
    subject_id: &[u8; 16],
    v1: &PublicIdentity,
    v2: &PublicIdentityV2,
) -> Vec<u8> {
    sign::signed_message(
        LABEL_IDENTITY_CROSS_SIG,
        &cross_sig_fields(subject_id, &v1.encode(), &v2.encode()),
    )
    .expect("a klav/v2/sig/ label")
}

/// The identity's Ed25519 key signs its v2 identity (ADR 0057 §3.4), so a
/// server can neither swap the X-Wing half nor serve an unsigned one. The
/// v2 identity must carry this identity's own Ed25519 key.
pub fn sign_identity_v2(
    keys: &IdentityKeyPair,
    subject_id: &[u8; 16],
    v2: &PublicIdentityV2,
) -> Result<Signature, CryptoError> {
    if v2.ed25519() != keys.public().ed25519() {
        return Err(CryptoError::KeyMismatch);
    }
    sign::sign(
        keys,
        LABEL_IDENTITY_CROSS_SIG,
        &cross_sig_fields(subject_id, &keys.public().encode(), &v2.encode()),
    )
}

/// Verifies [`sign_identity_v2`] against `v1`, the identity the caller
/// already pinned (from its sealed identity, a pairing or a grant), never
/// one the server just sent: the v2 identity must carry `v1`'s Ed25519 key
/// ([`CryptoError::KeyMismatch`]) and the signature must verify strictly
/// with it over this subject and both encodings
/// ([`CryptoError::Signature`]).
pub fn verify_identity_v2(
    v1: &PublicIdentity,
    subject_id: &[u8; 16],
    v2: &PublicIdentityV2,
    signature: &Signature,
) -> Result<(), CryptoError> {
    if !bool::from(v2.ed25519().ct_eq(v1.ed25519())) {
        return Err(CryptoError::KeyMismatch);
    }
    sign::verify(
        v1,
        LABEL_IDENTITY_CROSS_SIG,
        &cross_sig_fields(subject_id, &v1.encode(), &v2.encode()),
        signature,
    )
}

/// `SHA-256(tuple("klav/v2/link/pk", pk_N(1216)))`: what a mode-A `KD2-`
/// offer carries in place of the new device's X-Wing key (ADR 0057 §4.1).
pub fn link_pk_commitment_v2(pk_n: &[u8; XWING_PUBLIC_KEY_LEN]) -> [u8; 32] {
    let mut tuple = Tuple::new(LABEL_LINK_PK_V2);
    tuple.push(pk_n);
    Sha256::digest(tuple.as_bytes()).into()
}

/// A mode-A device-link offer in v2 (ADR 0057 §4.1):
/// `0x02 ‖ 0x08 ‖ 'A' ‖ link_id(16) ‖ commitment(32) ‖ server_hash(8)`,
/// 59 bytes like v1's. `link_id` and `server_hash` are those of spec §16.1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceLinkOfferAV2 {
    /// Slot ID derived from the new device's fetch key (spec §16.1).
    pub link_id: LinkId,
    /// [`link_pk_commitment_v2`] of the new device's X-Wing key.
    pub commitment: [u8; 32],
    /// First 8 bytes of the canonical server digest (spec §16.1).
    pub server_hash: [u8; SERVER_HASH_LEN],
}

impl DeviceLinkOfferAV2 {
    /// The offer of the new device's key `pk_n` for a server URL.
    pub fn for_server(
        link_id: LinkId,
        pk_n: &[u8; XWING_PUBLIC_KEY_LEN],
        server_url: &str,
    ) -> Result<Self, CryptoError> {
        Ok(Self {
            link_id,
            commitment: link_pk_commitment_v2(pk_n),
            server_hash: device::server_hash(server_url)?,
        })
    }

    /// The 59 binary bytes.
    pub fn encode(&self) -> [u8; LINK_OFFER_A_V2_LEN] {
        let mut out = [0u8; LINK_OFFER_A_V2_LEN];
        out[..2].copy_from_slice(&Kind::LinkOffer.header_for(FORMAT_VERSION_V2));
        out[2] = MODE_A_BYTE;
        out[3..3 + LINK_ID_LEN].copy_from_slice(self.link_id.as_bytes());
        out[3 + LINK_ID_LEN..51].copy_from_slice(&self.commitment);
        out[51..].copy_from_slice(&self.server_hash);
        out
    }

    /// Strictly decodes the binary offer: the header first (a v1 offer is
    /// `UnsupportedVersion(1)` here), then mode `A` and the exact length.
    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        let body = strip_header_for(bytes, Kind::LinkOffer, FORMAT_VERSION_V2)?;
        let (&mode, rest) = body
            .split_first()
            .ok_or(CryptoError::Malformed("device link offer missing mode"))?;
        if mode != MODE_A_BYTE {
            return Err(CryptoError::Malformed("device link offer v2 mode"));
        }
        if bytes.len() != LINK_OFFER_A_V2_LEN {
            return Err(CryptoError::Malformed("device link offer A v2 length"));
        }
        let (link_id, rest) = rest.split_at(LINK_ID_LEN);
        let (commitment, server_hash) = rest.split_at(32);
        Ok(Self {
            link_id: LinkId::from_bytes(link_id.try_into().expect("16 bytes")),
            commitment: commitment.try_into().expect("32 bytes"),
            server_hash: server_hash.try_into().expect("8 bytes"),
        })
    }

    /// `SHA-256` of the 59 binary bytes, bound into the v2 package's `info`
    /// (spec §17.10).
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.encode()).into()
    }

    /// Text for the QR itself: `KD2-` and unbroken uppercase BASE32.
    pub fn to_qr_text(&self) -> String {
        device::offer_qr_text(OFFER_V2_TEXT_PREFIX, &self.encode())
    }

    /// Copied text form: the BASE32 body in groups of four.
    pub fn to_text(&self) -> String {
        device::offer_text(OFFER_V2_TEXT_PREFIX, &self.encode())
    }

    /// Parses a `KD2-…` offer with the rules of spec §16.1 (case, hyphens
    /// and whitespace ignored, canonical BASE32). A `KD1-…` offer is
    /// `UnsupportedVersion(1)` here.
    pub fn parse(text: &str) -> Result<Self, CryptoError> {
        Self::decode(&device::parse_offer_text(text, FORMAT_VERSION_V2)?)
    }

    /// Whether the X-Wing key `pk_n` the new device uploaded is the one
    /// this offer committed to, in constant time. Otherwise
    /// [`CryptoError::DeviceLinkMismatch`]: the signed-in device refuses the
    /// offer (ADR 0057 §4.1).
    pub fn check_pk_n(&self, pk_n: &[u8; XWING_PUBLIC_KEY_LEN]) -> Result<(), CryptoError> {
        if bool::from(link_pk_commitment_v2(pk_n).ct_eq(&self.commitment)) {
            Ok(())
        } else {
            Err(CryptoError::DeviceLinkMismatch("pk_N commitment"))
        }
    }
}

/// A device-link offer in v2 (`KD2-`, ADR 0057 §4.1): mode A, shown by the
/// new device with a commitment to its X-Wing key, or mode B, shown by the
/// signed-in device with the same fields as v1's (spec §16.1):
/// `0x02 ‖ 0x08 ‖ 'B' ‖ link_id(16) ‖ qr_nonce(16) ‖ lp(server_url)`. In
/// mode B the new device posts its 1216-byte `pk_N` to the server, and the
/// six words over it are the barrier, as in v1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceLinkOfferV2 {
    /// Mode A: `0x02 ‖ 0x08 ‖ 'A' ‖ link_id ‖ commitment ‖ server_hash`.
    A(DeviceLinkOfferAV2),
    /// Mode B: `0x02 ‖ 0x08 ‖ 'B' ‖ link_id ‖ qr_nonce ‖ lp(server_url)`.
    B(DeviceLinkOfferB),
}

impl From<DeviceLinkOfferAV2> for DeviceLinkOfferV2 {
    fn from(offer: DeviceLinkOfferAV2) -> Self {
        Self::A(offer)
    }
}

impl DeviceLinkOfferV2 {
    /// The mode byte.
    pub fn mode(&self) -> DeviceLinkMode {
        match self {
            Self::A(_) => DeviceLinkMode::A,
            Self::B(_) => DeviceLinkMode::B,
        }
    }

    /// The slot ID.
    pub fn link_id(&self) -> LinkId {
        match self {
            Self::A(offer) => offer.link_id,
            Self::B(offer) => offer.link_id,
        }
    }

    /// The exact versioned binary offer.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::A(offer) => offer.encode().to_vec(),
            Self::B(offer) => device::encode_offer_b(FORMAT_VERSION_V2, offer),
        }
    }

    /// Strictly decodes a v2 binary offer: the header first (a v1 offer is
    /// `UnsupportedVersion(1)` here), then the mode and the exact length.
    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        let body = strip_header_for(bytes, Kind::LinkOffer, FORMAT_VERSION_V2)?;
        let (&mode, rest) = body
            .split_first()
            .ok_or(CryptoError::Malformed("device link offer missing mode"))?;
        match mode {
            MODE_A_BYTE => DeviceLinkOfferAV2::decode(bytes).map(Self::A),
            MODE_B_BYTE => device::decode_offer_b(rest).map(Self::B),
            _ => Err(CryptoError::Malformed("unknown device link offer mode")),
        }
    }

    /// `SHA-256` of the binary offer, bound into the words and the v2
    /// package's `info`.
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.encode()).into()
    }

    /// Whether this offer points at `server_url` (canonicalized here): mode
    /// A compares its 8-byte digest, mode B the whole canonical URL.
    pub fn matches_server(&self, server_url: &str) -> Result<bool, CryptoError> {
        match self {
            Self::A(offer) => Ok(offer.server_hash == device::server_hash(server_url)?),
            Self::B(offer) => Ok(offer.server_url == device::canonical_server_url(server_url)?),
        }
    }

    /// Text for the QR itself: `KD2-` and unbroken uppercase BASE32.
    pub fn to_qr_text(&self) -> String {
        device::offer_qr_text(OFFER_V2_TEXT_PREFIX, &self.encode())
    }

    /// Copied text form: the BASE32 body in groups of four.
    pub fn to_text(&self) -> String {
        device::offer_text(OFFER_V2_TEXT_PREFIX, &self.encode())
    }

    /// Parses a `KD2-…` offer of either mode with the rules of spec §16.1.
    /// A `KD1-…` offer is `UnsupportedVersion(1)` here.
    pub fn parse(text: &str) -> Result<Self, CryptoError> {
        Self::decode(&device::parse_offer_text(text, FORMAT_VERSION_V2)?)
    }

    /// Whether `pk_n` may receive this offer's package: in mode A it must
    /// be the key the offer committed to, in constant time
    /// ([`CryptoError::DeviceLinkMismatch`]); in mode B any key, which the
    /// six words then bind.
    pub fn check_pk_n(&self, pk_n: &[u8; XWING_PUBLIC_KEY_LEN]) -> Result<(), CryptoError> {
        match self {
            Self::A(offer) => offer.check_pk_n(pk_n),
            Self::B(_) => Ok(()),
        }
    }
}

/// Digest from which the six words of a v2 link are read:
/// `SHA-256(tuple("klav/v2/link/words", offer_v2, pk_N(1216)))`, over the
/// exact binary offer.
pub fn link_words_digest_v2(
    offer: &DeviceLinkOfferV2,
    pk_n: &[u8; XWING_PUBLIC_KEY_LEN],
) -> [u8; 32] {
    let mut tuple = Tuple::new(LABEL_LINK_WORDS_V2);
    tuple.push(&offer.encode()).push(pk_n);
    Sha256::digest(tuple.as_bytes()).into()
}

/// The six words of a v2 link (the EFF list and mapping of spec §13.1).
pub fn link_verification_words_v2(
    offer: &DeviceLinkOfferV2,
    pk_n: &[u8; XWING_PUBLIC_KEY_LEN],
) -> [&'static str; PAIRING_WORDS] {
    agent::words_from_digest(&link_words_digest_v2(offer, pk_n))
}

/// The six words of a v2 link joined by spaces.
pub fn link_verification_code_v2(
    offer: &DeviceLinkOfferV2,
    pk_n: &[u8; XWING_PUBLIC_KEY_LEN],
) -> String {
    link_verification_words_v2(offer, pk_n).join(" ")
}

/// Whether `typed` is this v2 link's code, ignoring case and spaces,
/// hyphens and commas as separators.
pub fn link_verification_code_matches_v2(
    offer: &DeviceLinkOfferV2,
    pk_n: &[u8; XWING_PUBLIC_KEY_LEN],
    typed: &str,
) -> bool {
    agent::words_match(&link_verification_words_v2(offer, pk_n), typed)
}

/// The signed message of a v2 device-link approval:
/// `tuple("klav/v2/sig/device-link", account_id(16), link_id(16),
/// pk_N(1216), approved_by_device_id(16), server, u64_be(issued_at_ms))`.
pub fn device_link_signature_message_v2(
    account_id: AccountId,
    link_id: LinkId,
    pk_n: &[u8; XWING_PUBLIC_KEY_LEN],
    approved_by_device_id: DeviceId,
    server: &str,
    issued_at_ms: u64,
) -> Result<Vec<u8>, CryptoError> {
    let server = device::canonical_server_url(server)?;
    let issued = issued_at_ms.to_be_bytes();
    sign::signed_message(
        LABEL_DEVICE_LINK_SIGNATURE_V2,
        &device::signature_fields(
            &account_id,
            &link_id,
            pk_n,
            &approved_by_device_id,
            &server,
            &issued,
        ),
    )
}

/// The account's identity signs a v2 device link (spec §16.4 with v2's
/// label and 1216-byte `pk_N`), the signature the v2 package carries.
pub fn sign_device_link_v2(
    account: &IdentityKeyPair,
    account_id: AccountId,
    link_id: LinkId,
    pk_n: &[u8; XWING_PUBLIC_KEY_LEN],
    approved_by_device_id: DeviceId,
    server: &str,
    issued_at_ms: u64,
) -> Result<Signature, CryptoError> {
    let server = device::canonical_server_url(server)?;
    let issued = issued_at_ms.to_be_bytes();
    sign::sign(
        account,
        LABEL_DEVICE_LINK_SIGNATURE_V2,
        &device::signature_fields(
            &account_id,
            &link_id,
            pk_n,
            &approved_by_device_id,
            &server,
            &issued,
        ),
    )
}

/// Verifies [`sign_device_link_v2`].
#[allow(clippy::too_many_arguments)]
pub fn verify_device_link_v2(
    account: &PublicIdentity,
    account_id: AccountId,
    link_id: LinkId,
    pk_n: &[u8; XWING_PUBLIC_KEY_LEN],
    approved_by_device_id: DeviceId,
    server: &str,
    issued_at_ms: u64,
    signature: &Signature,
) -> Result<(), CryptoError> {
    let server = device::canonical_server_url(server)?;
    let issued = issued_at_ms.to_be_bytes();
    sign::verify(
        account,
        LABEL_DEVICE_LINK_SIGNATURE_V2,
        &device::signature_fields(
            &account_id,
            &link_id,
            pk_n,
            &approved_by_device_id,
            &server,
            &issued,
        ),
        signature,
    )
}

/// Verifies the account signature inside an opened v2 package against the
/// public identity the new device checked at login and its own X-Wing key.
pub fn verify_device_link_payload_v2(
    payload: &DeviceLinkPayload,
    account: &PublicIdentity,
    pk_n: &[u8; XWING_PUBLIC_KEY_LEN],
) -> Result<(), CryptoError> {
    verify_device_link_v2(
        account,
        payload.account_id(),
        payload.link_id(),
        pk_n,
        payload.approved_by().device_id(),
        payload.server(),
        payload.issued_at_ms(),
        &payload.signature(),
    )
}

/// What a joining enclave attests in the NSM's `public_key` instead of its
/// 1216-byte X-Wing hand-off key (ADR 0057 §4.2):
/// `0x02 ‖ 0x28 ‖ SHA-256(tuple("klav/v2/proxy/handoff-key", xwing_ek))`.
pub fn handoff_key_commitment_v2(
    xwing_ek: &[u8; XWING_PUBLIC_KEY_LEN],
) -> [u8; HANDOFF_COMMITMENT_V2_LEN] {
    let mut tuple = Tuple::new(LABEL_HANDOFF_KEY_V2);
    tuple.push(xwing_ek);
    let mut out = [0u8; HANDOFF_COMMITMENT_V2_LEN];
    out[..2].copy_from_slice(&Kind::EnclaveHandoff.header_for(FORMAT_VERSION_V2));
    out[2..].copy_from_slice(&Sha256::digest(tuple.as_bytes()));
    out
}

/// The holder's check of an attested `public_key` against the full key
/// the joiner sent beside the document: the header (`0x02 ‖ 0x28`), the
/// length (34 bytes; a 32-byte X25519 key is refused), and the digest in
/// constant time ([`CryptoError::KeyMismatch`]). Only then may the holder
/// seal the seed to `xwing_ek`.
pub fn check_handoff_key_commitment_v2(
    attested: &[u8],
    xwing_ek: &[u8; XWING_PUBLIC_KEY_LEN],
) -> Result<(), CryptoError> {
    strip_header_for(attested, Kind::EnclaveHandoff, FORMAT_VERSION_V2)?;
    if attested.len() != HANDOFF_COMMITMENT_V2_LEN {
        return Err(CryptoError::Malformed("hand-off key commitment length"));
    }
    if bool::from(handoff_key_commitment_v2(xwing_ek).ct_eq(attested)) {
        Ok(())
    } else {
        Err(CryptoError::KeyMismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::AccountId;

    static_assertions::assert_not_impl_any!(IdentityKeyPairV2: std::fmt::Debug, std::fmt::Display, Clone);

    fn xwing(byte: u8) -> Box<[u8; XWING_PUBLIC_KEY_LEN]> {
        Box::new([byte; XWING_PUBLIC_KEY_LEN])
    }

    #[test]
    fn the_sizes_are_the_adrs() {
        assert_eq!(PUBLIC_IDENTITY_V2_LEN, 1250);
        assert_eq!(SHARED_KEY_V2_LEN, 1170);
        assert_eq!(LINK_PAYLOAD_V2_OVERHEAD, 1138);
        assert_eq!(MAX_LINK_PAYLOAD_V2_BLOB_LEN, 5234);
        assert_eq!(MAX_SECRET_REQUEST_V2_BLOB_LEN, 9280);
        assert_eq!(PG_STATEMENT_V2_OVERHEAD, 1138);
        assert_eq!(HANDOFF_V2_OVERHEAD, 1170);
        assert_eq!(LINK_OFFER_A_V2_LEN, 59);
        assert_eq!(HANDOFF_COMMITMENT_V2_LEN, 34);
    }

    #[test]
    fn no_v2_label_can_pass_for_another_construction() {
        for label in [
            LABEL_KEM_SEED,
            LABEL_FINGERPRINT_V2,
            LABEL_LINK_PK_V2,
            LABEL_HANDOFF_KEY_V2,
            LABEL_PROJECT_KEY_V2,
            LABEL_ITEM_KEY_V2,
            LABEL_LINK_PAYLOAD_V2,
            LABEL_SECRET_REQUEST_V2,
            LABEL_ENCLAVE_HANDOFF_V2,
            LABEL_PG_STATEMENT_SEAL_V2,
        ] {
            assert!(label.starts_with("klav/v2/"), "{label}");
            assert!(sign::signed_message(label, &[]).is_err(), "{label}");
        }
        assert!(sign::signed_message(LABEL_IDENTITY_CROSS_SIG, &[]).is_ok());
    }

    #[test]
    fn the_kem_seed_is_deterministic_and_per_identity() {
        use secrecy::ExposeSecret;
        let a = IdentityKeyPair::from_secret_bytes(&[1; 32], &[2; 32]);
        let again = IdentityKeyPair::from_secret_bytes(&[1; 32], &[2; 32]);
        let other = IdentityKeyPair::from_secret_bytes(&[1; 32], &[3; 32]);
        assert_eq!(
            derive_kem_seed(&a).expose_secret(),
            derive_kem_seed(&again).expose_secret()
        );
        assert_ne!(
            derive_kem_seed(&a).expose_secret(),
            derive_kem_seed(&other).expose_secret()
        );
    }

    #[test]
    fn the_v2_identity_is_derived_from_the_kem_seed_and_signs_across() {
        let keys = IdentityKeyPair::from_secret_bytes(&[1; 32], &[2; 32]);
        let v2 = keys.v2();
        let again = IdentityKeyPair::from_secret_bytes(&[1; 32], &[2; 32]).v2();
        assert_eq!(v2.public(), again.public());
        assert_eq!(v2.public().ed25519(), keys.public().ed25519());
        let from_seed = XWingKeyPair::from_seed(derive_kem_seed(&keys).expose_secret());
        assert_eq!(v2.public().xwing_public_key(), from_seed.public_key());
        assert_ne!(
            v2.public(),
            IdentityKeyPair::from_secret_bytes(&[1; 32], &[3; 32])
                .v2()
                .public()
        );
        // The derived identity decodes, and the cross-signature verifies
        // against the pinned v1 identity.
        assert_eq!(
            PublicIdentityV2::decode(&v2.public().encode()).as_ref(),
            Ok(v2.public())
        );
        let subject = *AccountId::generate().as_bytes();
        let sig = sign_identity_v2(&keys, &subject, v2.public()).expect("sign");
        assert_eq!(
            verify_identity_v2(keys.public(), &subject, v2.public(), &sig),
            Ok(())
        );
    }

    #[test]
    fn a_published_identitys_xwing_key_is_checked() {
        let keys = IdentityKeyPair::generate();
        assert_eq!(keys.v2().public().check_xwing_key(), Ok(()));
        // Filler of the right length whose 12-bit coefficients pass 3329.
        let filler = PublicIdentityV2::new(xwing(0xff), *keys.public().ed25519()).expect("v2");
        assert_eq!(filler.check_xwing_key(), Err(CryptoError::InvalidPublicKey));
    }

    #[test]
    fn a_v2_identity_round_trips_and_checks_its_header_before_its_length() {
        let keys = IdentityKeyPair::generate();
        let v2 = PublicIdentityV2::new(xwing(7), *keys.public().ed25519()).expect("v2");
        let bytes = v2.encode();
        assert_eq!(bytes.len(), PUBLIC_IDENTITY_V2_LEN);
        assert_eq!(PublicIdentityV2::decode(&bytes), Ok(v2.clone()));
        assert_eq!(
            PublicIdentityV2::decode(&keys.public().encode()),
            Err(CryptoError::UnsupportedVersion(1))
        );
        assert_eq!(
            PublicIdentity::decode(&bytes),
            Err(CryptoError::UnsupportedVersion(2))
        );
        assert!(matches!(
            PublicIdentityV2::decode(&bytes[..PUBLIC_IDENTITY_V2_LEN - 1]),
            Err(CryptoError::Malformed(_))
        ));
        let mut weak = bytes.clone();
        weak[2 + XWING_PUBLIC_KEY_LEN..].fill(0);
        assert_eq!(
            PublicIdentityV2::decode(&weak),
            Err(CryptoError::InvalidPublicKey)
        );
        assert!(format!("{v2:?}").len() < 100, "Debug stays short");
    }

    #[test]
    fn the_cross_signature_binds_subject_both_identities_and_the_key() {
        let keys = IdentityKeyPair::generate();
        let subject = *AccountId::generate().as_bytes();
        let v2 = PublicIdentityV2::new(xwing(9), *keys.public().ed25519()).expect("v2");
        let sig = sign_identity_v2(&keys, &subject, &v2).expect("sign");
        assert_eq!(
            verify_identity_v2(keys.public(), &subject, &v2, &sig),
            Ok(())
        );
        let other = *AccountId::generate().as_bytes();
        assert_eq!(
            verify_identity_v2(keys.public(), &other, &v2, &sig),
            Err(CryptoError::Signature)
        );
        let stranger = IdentityKeyPair::generate();
        assert_eq!(
            verify_identity_v2(stranger.public(), &subject, &v2, &sig),
            Err(CryptoError::KeyMismatch)
        );
        let foreign = PublicIdentityV2::new(xwing(9), *stranger.public().ed25519()).expect("v2");
        assert_eq!(
            sign_identity_v2(&keys, &subject, &foreign),
            Err(CryptoError::KeyMismatch)
        );
        let swapped = PublicIdentityV2::new(xwing(10), *keys.public().ed25519()).expect("v2");
        assert_eq!(
            verify_identity_v2(keys.public(), &subject, &swapped, &sig),
            Err(CryptoError::Signature)
        );
    }

    #[test]
    fn a_kd2_offer_round_trips_and_checks_its_commitment() {
        let pk_n = xwing(3);
        let offer = DeviceLinkOfferAV2::for_server(
            LinkId::from_bytes([4; 16]),
            &pk_n,
            "https://api.klav.dev",
        )
        .expect("offer");
        assert_eq!(
            DeviceLinkOfferAV2::parse(&offer.to_text()),
            Ok(offer.clone())
        );
        assert_eq!(
            DeviceLinkOfferAV2::parse(&offer.to_qr_text()),
            Ok(offer.clone())
        );
        assert!(offer.to_qr_text().starts_with("KD2-"));
        assert_eq!(offer.check_pk_n(&pk_n), Ok(()));
        assert_eq!(
            offer.check_pk_n(&xwing(5)),
            Err(CryptoError::DeviceLinkMismatch("pk_N commitment"))
        );
        assert_eq!(
            device::DeviceLinkOffer::parse(&offer.to_text()),
            Err(CryptoError::UnsupportedVersion(2))
        );
        assert_eq!(
            device::DeviceLinkOffer::decode(&offer.encode()),
            Err(CryptoError::UnsupportedVersion(2))
        );
    }

    #[test]
    fn a_handoff_commitment_is_never_32_bytes_and_binds_the_key() {
        let ek = xwing(11);
        let commitment = handoff_key_commitment_v2(&ek);
        assert_eq!(&commitment[..2], &[0x02, 0x28]);
        assert_eq!(check_handoff_key_commitment_v2(&commitment, &ek), Ok(()));
        assert_eq!(
            check_handoff_key_commitment_v2(&commitment, &xwing(12)),
            Err(CryptoError::KeyMismatch)
        );
        assert!(check_handoff_key_commitment_v2(&commitment[..32], &ek).is_err());
        assert!(check_handoff_key_commitment_v2(&commitment[2..], &ek).is_err());
    }
}
