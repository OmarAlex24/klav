//! The release authority's signature over a release's `SHA256SUMS` (spec
//! §13.20, ADR 0058 §5.2): what lets a clean sandbox check a downloaded
//! `klav-forward` or `klav-bridge` before it runs it.
//!
//! ```text
//! message = tuple("klav/v1/sig/release-checksums", release_tag, SHA-256(sha256sums))
//! ```
//!
//! Signed offline with the release authority's Ed25519 key, the same keys
//! as the enclave manifest's (`nitro::RELEASE_AUTHORITY_KEYS`, ADR 0051
//! §11.5), so [`verify_release_checksums`] takes the raw 32-byte public keys
//! in that form. The tag is inside the message, so a signature for one
//! release never vouches for another release's files; refusing a tag older
//! than the one a caller asked for (`--min-version`) is the caller's check.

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

/// Whether `tag` is a release tag: `vMAJOR.MINOR.PATCH`, each a decimal
/// number, optionally followed by `-` and a suffix of ASCII letters, digits
/// and dots (`v0.17.0`, `v0.17.0-beta.1`), at most [`MAX_RELEASE_TAG`]
/// bytes. The grammar of `scripts/release/kit.mjs`.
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
    numbers.len() == 3
        && numbers
            .iter()
            .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        && suffix.is_none_or(|s| {
            !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.')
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

/// A release-authority signing key, for the offline signer. Not `Debug`,
/// not `Clone`; the key is wiped when dropped.
pub struct ReleaseSigningKey(SigningKey);

impl ReleaseSigningKey {
    /// The key whose RFC 8032 seed is `seed`.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(SigningKey::from_bytes(seed))
    }

    /// Its public half, in the form of `nitro::RELEASE_AUTHORITY_KEYS`.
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
/// `keys` (raw Ed25519 public keys, `nitro::RELEASE_AUTHORITY_KEYS` in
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
