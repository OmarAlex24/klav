//! The version-2 HPKE suite (ADR 0057 §3.2, spec §17.9): X-Wing
//! (ML-KEM-768 + X25519) rejecting non-contributory X25519 shares,
//! HKDF-SHA256, ChaCha20-Poly1305, mode `base`.
//!
//! Everything here is `hpke`'s: this module only fixes the suite, the key
//! types and the `header ‖ enc ‖ ct` framing every v2 HPKE blob shares.

use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::{X25519HkdfSha256, XWingRejectNonContrib};
use hpke::rand_core::CryptoRng;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use zeroize::Zeroizing;

use super::{XWING_ENC_LEN, XWING_PUBLIC_KEY_LEN, XWING_SEED_LEN};
use crate::crypto::CryptoError;
use crate::crypto::encoding::{FORMAT_VERSION_V2, Kind, strip_header_for};
use crate::crypto::random;

/// The KEM of the v2 suite.
pub(crate) type XWingKem = XWingRejectNonContrib;
pub(crate) type XWingPrivateKey = <XWingKem as Kem>::PrivateKey;
type XWingPublicKey = <XWingKem as Kem>::PublicKey;
pub(crate) type XWingEncappedKey = <XWingKem as Kem>::EncappedKey;

/// RFC 9180 identifier of X-Wing (`XWingRejectNonContrib` has X-Wing's).
pub const KEM_ID_V2: u16 = 0x647a;
/// RFC 9180 identifier of HKDF-SHA256.
pub const KDF_ID_V2: u16 = 0x0001;
/// RFC 9180 identifier of ChaCha20-Poly1305.
pub const AEAD_ID_V2: u16 = 0x0003;
/// Offset of the X25519 half in an X-Wing public key (`pk_M(1184) ‖ pk_X(32)`).
const XWING_X25519_OFFSET: usize = XWING_PUBLIC_KEY_LEN - 32;

const _: () = assert!(<XWingKem as Kem>::KEM_ID == KEM_ID_V2);

/// An X-Wing key pair: an identity's (derived from its private halves,
/// spec §17.3) or an ephemeral one (a new device's link key, a joining
/// enclave's hand-off key). Not `Debug`, `Display` or `Clone`; the private
/// seed is zeroized on drop.
pub struct XWingKeyPair {
    private: XWingPrivateKey,
    public: Box<[u8; XWING_PUBLIC_KEY_LEN]>,
}

impl XWingKeyPair {
    /// A fresh key pair from the OS CSPRNG.
    pub fn generate() -> Self {
        let seed = Zeroizing::new(random::array::<XWING_SEED_LEN>());
        Self::from_seed(&seed)
    }

    /// The key pair of a 32-byte seed, through `PrivateKey::from_bytes`
    /// and never `Kem::derive_keypair` (ADR 0057 §3.3): the seed already is
    /// high-entropy keying material.
    pub(crate) fn from_seed(seed: &[u8; XWING_SEED_LEN]) -> Self {
        let private =
            XWingPrivateKey::from_bytes(seed).expect("a 32-byte X-Wing seed always deserializes");
        let mut public = Box::new([0u8; XWING_PUBLIC_KEY_LEN]);
        public.copy_from_slice(&XWingKem::sk_to_pk(&private).to_bytes());
        Self { private, public }
    }

    /// The 1216-byte encapsulation key.
    pub fn public_key(&self) -> &[u8; XWING_PUBLIC_KEY_LEN] {
        &self.public
    }

    pub(crate) fn private_key(&self) -> &XWingPrivateKey {
        &self.private
    }
}

/// Parses a recipient's X-Wing key before encapsulating to it: the ML-KEM
/// half must pass FIPS 203's modulus check, and the X25519 half must not
/// be a low-order point, whose shared secret would be all zeros and would
/// silently drop the classical half of the hybrid. Either is
/// [`CryptoError::InvalidPublicKey`]. Whose key it is, is the job of the
/// `klav/v2/sig/identity` cross-signature (§17.5).
pub(crate) fn recipient_key(
    public: &[u8; XWING_PUBLIC_KEY_LEN],
) -> Result<XWingPublicKey, CryptoError> {
    let key = XWingPublicKey::from_bytes(public).map_err(|_| CryptoError::InvalidPublicKey)?;
    check_x25519_contributes(&public[XWING_X25519_OFFSET..])?;
    Ok(key)
}

/// Whether X25519 with `point` can contribute: `hpke`'s DHKEM refuses a
/// Diffie–Hellman result of all zeros, and with a clamped scalar (a
/// multiple of 8, below the group order) that happens exactly for the
/// low-order points. The probe's scalar is fixed and public; only the
/// zero check matters.
fn check_x25519_contributes(point: &[u8]) -> Result<(), CryptoError> {
    type Dh = X25519HkdfSha256;
    let probe = <Dh as Kem>::PrivateKey::from_bytes(&[0x5a; 32])
        .expect("32-byte X25519 keys always deserialize");
    let point =
        <Dh as Kem>::EncappedKey::from_bytes(point).map_err(|_| CryptoError::InvalidPublicKey)?;
    Dh::decap(&probe, None, &point)
        .map(drop)
        .map_err(|_| CryptoError::InvalidPublicKey)
}

/// Single-shot `SealBase` with the v2 suite: `(enc(1120), ct ‖ tag)`.
pub(crate) fn hpke_seal_v2(
    recipient: &[u8; XWING_PUBLIC_KEY_LEN],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    let pk = recipient_key(recipient)?;
    let (enc, ciphertext) =
        hpke::single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, XWingKem>(
            &OpModeS::Base,
            &pk,
            info,
            plaintext,
            aad,
            rng,
        )
        .map_err(|_| CryptoError::Encapsulation)?;
    Ok((enc.to_bytes().to_vec(), ciphertext))
}

/// Single-shot `OpenBase` with the v2 suite. A non-contributory X25519
/// share in `enc` fails at decapsulation, and like every other failure it
/// is the same opaque [`CryptoError::Decryption`].
pub(crate) fn hpke_open_v2(
    recipient: &XWingKeyPair,
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let enc = XWingEncappedKey::from_bytes(enc)
        .map_err(|_| CryptoError::Malformed("encapsulated key"))?;
    hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, XWingKem>(
        &OpModeR::Base,
        recipient.private_key(),
        &enc,
        info,
        ciphertext,
        aad,
    )
    .map(Zeroizing::new)
    .map_err(|_| CryptoError::Decryption)
}

/// Seals `plaintext` as a v2 blob of `kind`:
/// `0x02 ‖ kind ‖ enc(1120) ‖ ct ‖ tag(16)`, with `aad = header`.
pub(crate) fn seal_blob_v2(
    recipient: &[u8; XWING_PUBLIC_KEY_LEN],
    kind: Kind,
    info: &[u8],
    plaintext: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<Vec<u8>, CryptoError> {
    let header = kind.header_for(FORMAT_VERSION_V2);
    let (enc, ciphertext) = hpke_seal_v2(recipient, info, &header, plaintext, rng)?;
    let mut out = Vec::with_capacity(header.len() + enc.len() + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&enc);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Opens what [`seal_blob_v2`] sealed: the header first (a v1 blob is
/// `UnsupportedVersion(1)`, another kind `UnexpectedKind`), then the total
/// length against `min_len..=max_len`, then HPKE.
pub(crate) fn open_blob_v2(
    recipient: &XWingKeyPair,
    kind: Kind,
    info: &[u8],
    blob: &[u8],
    min_len: usize,
    max_len: usize,
    what: &'static str,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let body = strip_header_for(blob, kind, FORMAT_VERSION_V2)?;
    if blob.len() < min_len || blob.len() > max_len {
        return Err(CryptoError::Malformed(what));
    }
    let (enc, ciphertext) = body.split_at(XWING_ENC_LEN);
    hpke_open_v2(
        recipient,
        enc,
        info,
        &kind.header_for(FORMAT_VERSION_V2),
        ciphertext,
    )
}

/// The OS CSPRNG, as `hpke` takes it.
pub(crate) fn system_rng() -> impl CryptoRng {
    hpke::rand_core::UnwrapErr(getrandom::SysRng)
}

#[cfg(test)]
mod tests {
    use super::*;

    static_assertions::assert_not_impl_any!(XWingKeyPair: std::fmt::Debug, std::fmt::Display, Clone);

    #[test]
    fn a_seed_gives_one_key_pair() {
        let a = XWingKeyPair::from_seed(&[7; 32]);
        let b = XWingKeyPair::from_seed(&[7; 32]);
        let c = XWingKeyPair::from_seed(&[8; 32]);
        assert_eq!(a.public_key(), b.public_key());
        assert_ne!(a.public_key(), c.public_key());
        assert_eq!(a.private_key().to_bytes().as_slice(), &[7; 32]);
    }

    #[test]
    fn recipient_keys_are_validated() {
        let good = *XWingKeyPair::generate().public_key();
        assert!(recipient_key(&good).is_ok());
        // The ML-KEM half fails the modulus check.
        let mut bad_mlkem = good;
        bad_mlkem[..2].copy_from_slice(&[0xff, 0xff]);
        assert!(matches!(
            recipient_key(&bad_mlkem),
            Err(CryptoError::InvalidPublicKey)
        ));
        // Low-order X25519 halves: 0, 1, an order-8 point and p (= 0).
        for point in [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ] {
            let mut weak = good;
            weak[XWING_X25519_OFFSET..].copy_from_slice(&hex::decode(point).expect("hex"));
            assert!(
                matches!(recipient_key(&weak), Err(CryptoError::InvalidPublicKey)),
                "{point}"
            );
        }
    }

    #[test]
    fn a_blob_opens_only_with_its_key_info_and_header() {
        let recipient = XWingKeyPair::generate();
        let blob = seal_blob_v2(
            recipient.public_key(),
            Kind::SharedProjectKey,
            b"info",
            &[9; 32],
            &mut system_rng(),
        )
        .expect("seals");
        assert_eq!(blob.len(), 2 + XWING_ENC_LEN + 32 + 16);
        assert_eq!(&blob[..2], &[0x02, 0x21]);
        let open = |key: &XWingKeyPair, kind: Kind, info: &[u8], blob: &[u8]| {
            open_blob_v2(key, kind, info, blob, 1170, 1170, "length")
        };
        assert_eq!(
            open(&recipient, Kind::SharedProjectKey, b"info", &blob)
                .expect("opens")
                .as_slice(),
            &[9; 32]
        );
        assert_eq!(
            open(&recipient, Kind::SharedProjectKey, b"other", &blob).err(),
            Some(CryptoError::Decryption)
        );
        assert_eq!(
            open(
                &XWingKeyPair::generate(),
                Kind::SharedProjectKey,
                b"info",
                &blob
            )
            .err(),
            Some(CryptoError::Decryption)
        );
        assert!(matches!(
            open(&recipient, Kind::SharedItemKey, b"info", &blob),
            Err(CryptoError::UnexpectedKind {
                expected: 0x23,
                found: 0x21
            })
        ));
        let mut v1 = blob.clone();
        v1[0] = 0x01;
        assert_eq!(
            open(&recipient, Kind::SharedProjectKey, b"info", &v1).err(),
            Some(CryptoError::UnsupportedVersion(1))
        );
        assert!(matches!(
            open(&recipient, Kind::SharedProjectKey, b"info", &blob[..1169]),
            Err(CryptoError::Malformed("length"))
        ));
    }
}
