//! Symmetric key wrapping down the hierarchy (spec §5.2):
//! vault key → project key → item key → attachment key.
//!
//! Each wrapped key is an XChaCha20-Poly1305 envelope whose AAD binds the full
//! location of the wrapped key, so the server cannot move it elsewhere.
//!
//! Above them, the owner's own vault key wrapped under the account wrap key
//! (`kind = 0x09`, spec §5.3, ADR 0057 §2), with the owner's signature at
//! its generation (spec §8.3): no public-key cryptography to open it.

use secrecy::SecretBox;

use super::context::{AttachmentContext, ItemContext, ProjectContext, VaultContext};
use super::encoding::{Kind, Tuple, strip_header};
use super::identity::{IdentityKeyPair, PublicIdentity};
use super::keys::{
    AccountWrapKey, AttachmentKey, ItemKey, KEY_LEN, ProjectKey, SymmetricKey, VaultKey,
    sealed::Sealed,
};
use super::sign::{self, Signature};
use super::{CryptoError, aead};

/// Label of a project key wrapped under a vault key.
pub const LABEL_PROJECT_KEY: &str = "klav/v1/wrap/project-key";
/// Label of an item key wrapped under a project key.
pub const LABEL_ITEM_KEY: &str = "klav/v1/wrap/item-key";
/// Label of an attachment key wrapped under an item key.
pub const LABEL_ATTACHMENT_KEY: &str = "klav/v1/wrap/attachment-key";
/// Length of every wrapped key blob: header(2) ‖ nonce(24) ‖ key(32) ‖ tag(16).
pub const WRAPPED_KEY_LEN: usize = aead::OVERHEAD + KEY_LEN;
/// Label of the owner's vault key wrapped under the account wrap key.
pub const LABEL_VAULT_KEY: &str = "klav/v1/wrap/vault-key";
/// Label of the owner's signature over a `0x09` wrap at its generation.
pub const LABEL_SIG_VAULT_KEY_V2: &str = "klav/v2/sig/vault-key";
/// Length of a `0x09` blob: `0x01 ‖ 0x09 ‖ nonce(24) ‖ ct(32) ‖ tag(16)`.
pub const VAULT_KEY_WRAP_LEN: usize = WRAPPED_KEY_LEN;

/// `tuple("klav/v1/wrap/vault-key", account_id, vault_id,
/// u32_be(generation))`.
pub(crate) fn vault_key_tuple(ctx: &VaultContext, generation: u32) -> Tuple {
    let mut t = Tuple::new(LABEL_VAULT_KEY);
    t.push(ctx.account.as_bytes())
        .push(ctx.vault.as_bytes())
        .push(&generation.to_be_bytes());
    t
}

pub(crate) fn project_tuple(ctx: &ProjectContext) -> Tuple {
    let mut t = Tuple::new(LABEL_PROJECT_KEY);
    t.push(ctx.account.as_bytes())
        .push(ctx.vault.as_bytes())
        .push(ctx.project.as_bytes());
    t
}

pub(crate) fn item_tuple(ctx: &ItemContext) -> Tuple {
    let mut t = Tuple::new(LABEL_ITEM_KEY);
    t.push(ctx.account.as_bytes())
        .push(ctx.vault.as_bytes())
        .push(ctx.project.as_bytes())
        .push(ctx.item.as_bytes());
    t
}

pub(crate) fn attachment_tuple(ctx: &AttachmentContext) -> Tuple {
    let mut t = Tuple::new(LABEL_ATTACHMENT_KEY);
    t.push(ctx.account.as_bytes())
        .push(ctx.vault.as_bytes())
        .push(ctx.project.as_bytes())
        .push(ctx.item.as_bytes())
        .push(ctx.attachment.as_bytes());
    t
}

fn unwrap_key<K: SymmetricKey>(
    wrapping: &[u8; KEY_LEN],
    kind: Kind,
    tuple: &Tuple,
    blob: &[u8],
) -> Result<K, CryptoError> {
    strip_header(blob, kind)?;
    if blob.len() != WRAPPED_KEY_LEN {
        return Err(CryptoError::Malformed("wrapped key length"));
    }
    let plaintext = aead::open(wrapping, kind, tuple, blob)?;
    let bytes: [u8; KEY_LEN] = plaintext
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::Malformed("wrapped key length"))?;
    Ok(K::from_secret(SecretBox::new(Box::new(bytes))))
}

/// Wraps a project key under its vault key (kind `0x02`).
pub fn wrap_project_key(vault_key: &VaultKey, ctx: &ProjectContext, key: &ProjectKey) -> Vec<u8> {
    aead::seal(
        vault_key.secret_bytes(),
        Kind::ProjectKeyWrap,
        &project_tuple(ctx),
        key.secret_bytes(),
    )
}

/// Unwraps a project key.
pub fn unwrap_project_key(
    vault_key: &VaultKey,
    ctx: &ProjectContext,
    blob: &[u8],
) -> Result<ProjectKey, CryptoError> {
    unwrap_key(
        vault_key.secret_bytes(),
        Kind::ProjectKeyWrap,
        &project_tuple(ctx),
        blob,
    )
}

/// Wraps an item key under its project key (kind `0x03`).
pub fn wrap_item_key(project_key: &ProjectKey, ctx: &ItemContext, key: &ItemKey) -> Vec<u8> {
    aead::seal(
        project_key.secret_bytes(),
        Kind::ItemKeyWrap,
        &item_tuple(ctx),
        key.secret_bytes(),
    )
}

/// Unwraps an item key.
pub fn unwrap_item_key(
    project_key: &ProjectKey,
    ctx: &ItemContext,
    blob: &[u8],
) -> Result<ItemKey, CryptoError> {
    unwrap_key(
        project_key.secret_bytes(),
        Kind::ItemKeyWrap,
        &item_tuple(ctx),
        blob,
    )
}

/// Wraps an attachment key under its item key (kind `0x04`).
pub fn wrap_attachment_key(
    item_key: &ItemKey,
    ctx: &AttachmentContext,
    key: &AttachmentKey,
) -> Vec<u8> {
    aead::seal(
        item_key.secret_bytes(),
        Kind::AttachmentKeyWrap,
        &attachment_tuple(ctx),
        key.secret_bytes(),
    )
}

/// Unwraps an attachment key.
pub fn unwrap_attachment_key(
    item_key: &ItemKey,
    ctx: &AttachmentContext,
    blob: &[u8],
) -> Result<AttachmentKey, CryptoError> {
    unwrap_key(
        item_key.secret_bytes(),
        Kind::AttachmentKeyWrap,
        &attachment_tuple(ctx),
        blob,
    )
}

/// Wraps the owner's vault key under its account wrap key (kind `0x09`,
/// spec §5.3), for `ctx`'s account and vault at `generation`. The account
/// of `ctx` is the one the wrap key was derived for.
pub fn wrap_owner_vault_key(
    wrap_key: &AccountWrapKey,
    ctx: &VaultContext,
    generation: u32,
    key: &VaultKey,
) -> Vec<u8> {
    aead::seal(
        wrap_key.secret_bytes(),
        Kind::VaultKeyWrap,
        &vault_key_tuple(ctx, generation),
        key.secret_bytes(),
    )
}

/// [`wrap_owner_vault_key`] with a fixed nonce, for the vectors.
#[cfg(test)]
pub(crate) fn wrap_owner_vault_key_with_nonce(
    wrap_key: &AccountWrapKey,
    ctx: &VaultContext,
    generation: u32,
    key: &VaultKey,
    nonce: &[u8; aead::NONCE_LEN],
) -> Vec<u8> {
    aead::seal_with_nonce(
        wrap_key.secret_bytes(),
        Kind::VaultKeyWrap,
        &vault_key_tuple(ctx, generation),
        nonce,
        key.secret_bytes(),
    )
}

/// Opens a `0x09` wrap. Another account, vault or generation, or any byte
/// changed, is the opaque [`CryptoError::Decryption`]; another version is
/// [`CryptoError::UnsupportedVersion`], before the length.
pub fn open_owner_vault_key(
    wrap_key: &AccountWrapKey,
    ctx: &VaultContext,
    generation: u32,
    blob: &[u8],
) -> Result<VaultKey, CryptoError> {
    unwrap_key(
        wrap_key.secret_bytes(),
        Kind::VaultKeyWrap,
        &vault_key_tuple(ctx, generation),
        blob,
    )
}

/// The shape of a `0x09` blob without opening it: a v1 header of kind
/// `0x09` (version first), then exactly 74 bytes.
pub fn check_vault_key_wrap(blob: &[u8]) -> Result<(), CryptoError> {
    strip_header(blob, Kind::VaultKeyWrap)?;
    if blob.len() != VAULT_KEY_WRAP_LEN {
        return Err(CryptoError::Malformed("vault key wrap length"));
    }
    Ok(())
}

/// Length of [`owner_wrap_digest`].
pub const OWNER_WRAP_DIGEST_LEN: usize = 32;

/// SHA-256 of the exact bytes of a `0x09` wrap. `vault-keys.bin` pins it
/// beside the newest generation a device trusted for a vault (spec §12.2,
/// ADR 0057 layer 11), so another wrap at a generation already trusted
/// (two rotations that raced, or a server that swaps the wrap without
/// raising the generation) is refused instead of read. Local only: it
/// never goes on the wire, and the blob's own signature still decides
/// whether it is trusted.
pub fn owner_wrap_digest(wrapped: &[u8]) -> [u8; OWNER_WRAP_DIGEST_LEN] {
    use sha2::{Digest, Sha256};
    Sha256::digest(wrapped).into()
}

/// The fields of the owner's signature: `account_id(16)`, `vault_id(16)`,
/// `u32_be(generation)` and the exact `wrapped_key(74)`.
fn owner_signature_fields<'a>(
    ctx: &'a VaultContext,
    generation: &'a [u8; 4],
    wrapped: &'a [u8],
) -> [&'a [u8]; 4] {
    [
        ctx.account.as_bytes(),
        ctx.vault.as_bytes(),
        generation,
        wrapped,
    ]
}

/// The owner account signs its `0x09` wrap at `generation` (spec §8.3):
/// `tuple("klav/v2/sig/vault-key", account_id, vault_id, u32_be(generation),
/// wrapped_key(74))`. The generation is in the message, so an older wrap
/// keeps its own signature and a device that already trusts a later one
/// refuses it as a rollback. Refuses to sign anything but a 74-byte v1
/// `0x09`.
pub fn sign_owner_vault_key(
    account: &IdentityKeyPair,
    ctx: &VaultContext,
    generation: u32,
    wrapped: &[u8],
) -> Result<Signature, CryptoError> {
    check_vault_key_wrap(wrapped)?;
    sign::sign(
        account,
        LABEL_SIG_VAULT_KEY_V2,
        &owner_signature_fields(ctx, &generation.to_be_bytes(), wrapped),
    )
}

/// Verifies [`sign_owner_vault_key`] strictly, with the account's own
/// identity (the one sealed under its KEK), never one the server sends.
/// The blob's shape is checked first ([`check_vault_key_wrap`]).
pub fn verify_owner_vault_key(
    account: &PublicIdentity,
    ctx: &VaultContext,
    generation: u32,
    wrapped: &[u8],
    signature: &Signature,
) -> Result<(), CryptoError> {
    check_vault_key_wrap(wrapped)?;
    sign::verify(
        account,
        LABEL_SIG_VAULT_KEY_V2,
        &owner_signature_fields(ctx, &generation.to_be_bytes(), wrapped),
        signature,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::{AccountId, AttachmentId, ItemId, ProjectId, VaultId};

    fn owner() -> (IdentityKeyPair, VaultContext, AccountWrapKey) {
        let keys = IdentityKeyPair::generate();
        let ctx = VaultContext {
            account: AccountId::generate(),
            vault: VaultId::generate(),
        };
        let wrap_key = AccountWrapKey::derive(&keys, ctx.account);
        (keys, ctx, wrap_key)
    }

    #[test]
    fn an_owner_wrap_opens_only_at_its_account_vault_and_generation() {
        let (keys, ctx, wrap_key) = owner();
        let key = VaultKey::generate();
        let blob = wrap_owner_vault_key(&wrap_key, &ctx, 1, &key);
        assert_eq!(blob.len(), VAULT_KEY_WRAP_LEN);
        assert_eq!(&blob[..2], &[0x01, 0x09]);
        let opened = open_owner_vault_key(&wrap_key, &ctx, 1, &blob).expect("opens");
        assert_eq!(opened.secret_bytes(), key.secret_bytes());
        let elsewhere = [
            (ctx, 0),
            (ctx, 2),
            (
                VaultContext {
                    vault: VaultId::generate(),
                    ..ctx
                },
                1,
            ),
        ];
        for (other, generation) in elsewhere {
            assert_eq!(
                open_owner_vault_key(&wrap_key, &other, generation, &blob).err(),
                Some(CryptoError::Decryption)
            );
        }
        // Another account: another wrap key and another AAD.
        let other_account = VaultContext {
            account: AccountId::generate(),
            ..ctx
        };
        let other_key = AccountWrapKey::derive(&keys, other_account.account);
        assert_eq!(
            open_owner_vault_key(&other_key, &other_account, 1, &blob).err(),
            Some(CryptoError::Decryption)
        );
        let mut v2 = blob.clone();
        v2[0] = 0x02;
        assert_eq!(
            open_owner_vault_key(&wrap_key, &ctx, 1, &v2[..10]).err(),
            Some(CryptoError::UnsupportedVersion(2))
        );
        assert!(matches!(
            open_owner_vault_key(&wrap_key, &ctx, 1, &blob[..73]),
            Err(CryptoError::Malformed(_))
        ));
    }

    #[test]
    fn the_owner_signature_binds_the_generation() {
        let (keys, ctx, wrap_key) = owner();
        let blob = wrap_owner_vault_key(&wrap_key, &ctx, 3, &VaultKey::generate());
        let sig = sign_owner_vault_key(&keys, &ctx, 3, &blob).expect("signs");
        assert_eq!(
            verify_owner_vault_key(keys.public(), &ctx, 3, &blob, &sig),
            Ok(())
        );
        assert_eq!(
            verify_owner_vault_key(keys.public(), &ctx, 2, &blob, &sig),
            Err(CryptoError::Signature)
        );
        let stranger = IdentityKeyPair::generate();
        assert_eq!(
            verify_owner_vault_key(stranger.public(), &ctx, 3, &blob, &sig),
            Err(CryptoError::Signature)
        );
        // Only a 74-byte v1 `0x09`.
        let mut shared = blob.clone();
        shared[1] = Kind::SharedVaultKey as u8;
        assert!(matches!(
            sign_owner_vault_key(&keys, &ctx, 3, &shared),
            Err(CryptoError::UnexpectedKind { .. })
        ));
        assert!(matches!(
            verify_owner_vault_key(keys.public(), &ctx, 3, &blob[..73], &sig),
            Err(CryptoError::Malformed(_))
        ));
    }

    fn item_ctx() -> ItemContext {
        ItemContext {
            account: AccountId::generate(),
            vault: VaultId::generate(),
            project: ProjectId::generate(),
            item: ItemId::generate(),
        }
    }

    /// The digest `vault-keys.bin` pins: SHA-256 of the exact bytes, so
    /// two wraps of the same key at the same generation (fresh nonces)
    /// still differ.
    #[test]
    fn the_owner_wrap_digest_is_sha256_of_the_exact_bytes() {
        use sha2::{Digest, Sha256};
        let (_, ctx, wrap_key) = owner();
        let key = VaultKey::generate();
        let a = wrap_owner_vault_key(&wrap_key, &ctx, 2, &key);
        let b = wrap_owner_vault_key(&wrap_key, &ctx, 2, &key);
        let digest: [u8; OWNER_WRAP_DIGEST_LEN] = Sha256::digest(&a).into();
        assert_eq!(owner_wrap_digest(&a), digest);
        assert_ne!(owner_wrap_digest(&a), owner_wrap_digest(&b));
        assert_eq!(
            data_encoding::HEXLOWER.encode(&owner_wrap_digest(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn full_hierarchy_roundtrip() {
        let ctx = item_ctx();
        let attachment_ctx = ctx.attachment(AttachmentId::generate());
        let vault_key = VaultKey::generate();
        let project_key = ProjectKey::generate();
        let item_key = ItemKey::generate();
        let attachment_key = AttachmentKey::generate();

        let wp = wrap_project_key(&vault_key, &ctx.project_context(), &project_key);
        let wi = wrap_item_key(&project_key, &ctx, &item_key);
        let wa = wrap_attachment_key(&item_key, &attachment_ctx, &attachment_key);
        assert_eq!(wp.len(), WRAPPED_KEY_LEN);

        let p = unwrap_project_key(&vault_key, &ctx.project_context(), &wp).unwrap();
        let i = unwrap_item_key(&p, &ctx, &wi).unwrap();
        let a = unwrap_attachment_key(&i, &attachment_ctx, &wa).unwrap();
        assert_eq!(p.secret_bytes(), project_key.secret_bytes());
        assert_eq!(i.secret_bytes(), item_key.secret_bytes());
        assert_eq!(a.secret_bytes(), attachment_key.secret_bytes());
    }

    #[test]
    fn moving_a_wrapped_key_is_detected() {
        let ctx = item_ctx();
        let project_key = ProjectKey::generate();
        let wi = wrap_item_key(&project_key, &ctx, &ItemKey::generate());
        let moved = [
            ItemContext {
                item: ItemId::generate(),
                ..ctx
            },
            ItemContext {
                project: ProjectId::generate(),
                ..ctx
            },
            ItemContext {
                vault: VaultId::generate(),
                ..ctx
            },
            ItemContext {
                account: AccountId::generate(),
                ..ctx
            },
        ];
        for other in moved {
            assert_eq!(
                unwrap_item_key(&project_key, &other, &wi).err(),
                Some(CryptoError::Decryption)
            );
        }
    }

    #[test]
    fn kind_confusion_is_rejected() {
        let ctx = item_ctx();
        let vault_key = VaultKey::generate();
        let wp = wrap_project_key(&vault_key, &ctx.project_context(), &ProjectKey::generate());
        // Same 32-byte key material used as a project key to open an item-key blob.
        let as_project = ProjectKey::from_bytes(*vault_key.secret_bytes());
        assert!(matches!(
            unwrap_item_key(&as_project, &ctx, &wp),
            Err(CryptoError::UnexpectedKind { .. })
        ));
    }
}
