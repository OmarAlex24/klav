//! The release authority's signature over a release's `SHA256SUMS` (spec
//! §13.20, ADR 0058 §5.2): what lets a clean sandbox check a downloaded
//! `klav-forward` or `klav-bridge` before it runs it.
//!
//! ```text
//! message = tuple("klav/v1/sig/release-checksums", release_tag, SHA-256(sha256sums))
//! ```
//!
//! Signed offline with the release authority's Ed25519 key, the same keys
//! as the enclave manifest's ([`RELEASE_AUTHORITY_KEYS`], ADR 0051
//! §11.5), so [`verify_release_checksums`] takes the raw 32-byte public keys
//! in that form. The tag is inside the message, so a signature for one
//! release never vouches for another release's files; refusing a tag older
//! than the one a caller asked for (`--min-version`) is the caller's check.

use data_encoding::HEXLOWER;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use super::CryptoError;
use super::sign::signed_message;

/// Signature label of a release's checksums (spec §2.3).
pub const LABEL_RELEASE_CHECKSUMS: &str = "klav/v1/sig/release-checksums";
/// Longest release tag.
pub const MAX_RELEASE_TAG: usize = 64;
/// Largest `SHA256SUMS` signed or verified: a few dozen lines in practice.
pub const MAX_CHECKSUMS_LEN: usize = 1024 * 1024;

/// The release authority's Ed25519 public keys (ADR 0051 §11.5, ADR 0058
/// §5.2), in `[active, backup]` order: the active key, kept in Omar's Klav
/// vault, and the backup, kept offline. They are here, not behind the
/// `nitro-attestation` feature, because verifying a downloaded release must
/// not pull X.509 into the CLI or WASM. `deploy/nitro/Dockerfile.enclave`'s
/// `KLAV_ENCLAVE_RELEASE_KEYS` lists the same two, in the same order.
pub const RELEASE_AUTHORITY_KEYS: &[[u8; 32]] = &[
    // Active: a8aa68a51a5d6cee7b2c2789cea049ac1c6a2f80d98d1416ddc49fcf074abc45
    [
        0xa8, 0xaa, 0x68, 0xa5, 0x1a, 0x5d, 0x6c, 0xee, 0x7b, 0x2c, 0x27, 0x89, 0xce, 0xa0, 0x49,
        0xac, 0x1c, 0x6a, 0x2f, 0x80, 0xd9, 0x8d, 0x14, 0x16, 0xdd, 0xc4, 0x9f, 0xcf, 0x07, 0x4a,
        0xbc, 0x45,
    ],
    // Backup: b25c2385c2179b8fd404e12b513ab512aa2048ec14b4b03bfb62d08c0e189e88
    [
        0xb2, 0x5c, 0x23, 0x85, 0xc2, 0x17, 0x9b, 0x8f, 0xd4, 0x04, 0xe1, 0x2b, 0x51, 0x3a, 0xb5,
        0x12, 0xaa, 0x20, 0x48, 0xec, 0x14, 0xb4, 0xb0, 0x3b, 0xfb, 0x62, 0xd0, 0x8c, 0x0e, 0x18,
        0x9e, 0x88,
    ],
];

/// Whether `tag` is a release tag: strict semver with a leading `v`, at most
/// [`MAX_RELEASE_TAG`] bytes. Numeric fields and numeric prerelease
/// identifiers have no leading zeroes; prerelease identifiers are ASCII
/// letters or digits, separated by dots and never empty (`v0.17.0`,
/// `v0.17.0-beta.1`). The grammar of `scripts/release/kit.mjs`.
pub fn release_tag_ok(tag: &str) -> bool {
    if tag.len() > MAX_RELEASE_TAG {
        return false;
    }
    let Some(rest) = tag.strip_prefix('v') else {
        return false;
    };
    let (version, suffix) = match rest.split_once('-') {
        Some((version, suffix)) => (version, Some(suffix)),
        None => (rest, None),
    };
    let numbers: Vec<&str> = version.split('.').collect();
    let number = |n: &str| {
        !n.is_empty()
            && n.bytes().all(|b| b.is_ascii_digit())
            && (n.len() == 1 || !n.starts_with('0'))
    };
    numbers.len() == 3
        && numbers.iter().all(|n| number(n))
        && suffix.is_none_or(|s| {
            !s.is_empty()
                && !s.contains('-')
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.')
                && s.split('.').all(|id| {
                    !id.is_empty()
                        && id.bytes().all(|b| b.is_ascii_alphanumeric())
                        && (!id.bytes().all(|b| b.is_ascii_digit()) || number(id))
                })
        })
}

/// The signed message: `tuple("klav/v1/sig/release-checksums", tag,
/// SHA-256(sha256sums))`. Refuses a tag [`release_tag_ok`] refuses and a
/// file larger than [`MAX_CHECKSUMS_LEN`].
pub fn release_checksums_message(tag: &str, sha256sums: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if !release_tag_ok(tag) {
        return Err(CryptoError::Malformed(
            "a release tag looks like v0.17.0 or v0.17.0-beta.1",
        ));
    }
    if sha256sums.len() > MAX_CHECKSUMS_LEN {
        return Err(CryptoError::Malformed("SHA256SUMS is too large"));
    }
    let digest = Sha256::digest(sha256sums);
    signed_message(
        LABEL_RELEASE_CHECKSUMS,
        &[tag.as_bytes(), digest.as_slice()],
    )
}

/// Lowercase hex SHA-256 of a downloaded release file. Hashing lives here
/// because every Klav cryptographic primitive lives in `klav-core`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    HEXLOWER.encode(Sha256::digest(bytes).as_slice())
}

/// A release-authority signing key, for the offline signer. Not `Debug`,
/// not `Clone`; the key is wiped when dropped.
pub struct ReleaseSigningKey(SigningKey);

impl ReleaseSigningKey {
    /// The key whose RFC 8032 seed is `seed`.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(SigningKey::from_bytes(seed))
    }

    /// Its public half, in the form of [`RELEASE_AUTHORITY_KEYS`].
    pub fn public(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    /// Signs the checksums of release `tag` (`SHA256SUMS.sig`).
    pub fn sign_checksums(&self, tag: &str, sha256sums: &[u8]) -> Result<[u8; 64], CryptoError> {
        let message = release_checksums_message(tag, sha256sums)?;
        Ok(self.0.sign(&message).to_bytes())
    }
}

/// Verifies `signature` over the checksums of release `tag` under any of
/// `keys` (raw Ed25519 public keys, [`RELEASE_AUTHORITY_KEYS`] in
/// production). Strict verification: no malleable signature, no
/// small-order key. No key, a tag or file the message refuses, and a
/// signature none of the keys made all fail.
pub fn verify_release_checksums(
    keys: &[[u8; 32]],
    tag: &str,
    sha256sums: &[u8],
    signature: &[u8; 64],
) -> Result<(), CryptoError> {
    let message = release_checksums_message(tag, sha256sums)?;
    let signature = ed25519_dalek::Signature::from_bytes(signature);
    let signed = keys.iter().any(|key| {
        VerifyingKey::from_bytes(key)
            .is_ok_and(|key| !key.is_weak() && key.verify_strict(&message, &signature).is_ok())
    });
    if signed {
        Ok(())
    } else {
        Err(CryptoError::Signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SUMS: &[u8] = b"0f343b0931126a20f133d67c2b018a3b5e4b9d1c0e0c3c9c3f0a8e3c1f2b3c4d  klav-bridge-linux-x86_64.tar.gz\n";

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn authority_keys_are_the_pinned_pair() {
        assert_eq!(
            hex(&RELEASE_AUTHORITY_KEYS[0]),
            "a8aa68a51a5d6cee7b2c2789cea049ac1c6a2f80d98d1416ddc49fcf074abc45"
        );
        assert_eq!(
            hex(&RELEASE_AUTHORITY_KEYS[1]),
            "b25c2385c2179b8fd404e12b513ab512aa2048ec14b4b03bfb62d08c0e189e88"
        );
        assert_eq!(RELEASE_AUTHORITY_KEYS.len(), 2);
    }

    #[test]
    fn tags_follow_the_release_kit() {
        for ok in ["v0.17.0", "v1.2.3-beta.1", "v10.0.0-rc1", "v0.0.0"] {
            assert!(release_tag_ok(ok), "{ok}");
        }
        for bad in [
            "",
            "0.17.0",
            "v0.17",
            "v0.17.0.1",
            "v0.17.0-",
            "v0.17.0-beta_1",
            "v0.17.0-beta/1",
            "v0.17.0-beta.",
            "v0.17.0-beta..1",
            "v0.17.0-01",
            "v01.17.0",
            "v0.17.00",
            "V0.17.0",
            "v0..0",
            "v0.17.0 ",
            "v0.17.0\n",
            "v-1.0.0",
            &format!("v0.17.0-{}", "a".repeat(60)),
        ] {
            assert!(!release_tag_ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_signature_binds_the_tag_and_the_file() {
        let key = ReleaseSigningKey::from_seed(&[7; 32]);
        let backup = ReleaseSigningKey::from_seed(&[8; 32]);
        let signature = key.sign_checksums("v0.17.0", SUMS).unwrap();
        let keys = [backup.public(), key.public()];
        assert!(verify_release_checksums(&keys, "v0.17.0", SUMS, &signature).is_ok());
        assert!(verify_release_checksums(&keys, "v0.16.0", SUMS, &signature).is_err());
        let mut other = SUMS.to_vec();
        other[0] ^= 1;
        assert!(verify_release_checksums(&keys, "v0.17.0", &other, &signature).is_err());
        assert!(verify_release_checksums(&[backup.public()], "v0.17.0", SUMS, &signature).is_err());
        assert!(verify_release_checksums(&[], "v0.17.0", SUMS, &signature).is_err());
        let mut flipped = signature;
        flipped[3] ^= 1;
        assert!(verify_release_checksums(&keys, "v0.17.0", SUMS, &flipped).is_err());
        assert!(key.sign_checksums("latest", SUMS).is_err());
        assert!(
            key.sign_checksums("v0.17.0", &vec![b'a'; MAX_CHECKSUMS_LEN + 1])
                .is_err()
        );
    }
}
