//! Stage A of ADR 0057 §5 for project and item keys shared with an agent
//! (`0x21`, `0x23`; spec §17.10): reading both versions side by side, and
//! choosing which one a recipient gets.
//!
//! - [`SharedKeyOpener`] reads a shared key in either version: the header
//!   picks the reader (spec §17.2), so a v1 blob opens with the v1
//!   identity, a v2 blob with the identity's X-Wing key, and any other
//!   version is the v1 reader's answer (`UnsupportedVersion(n)`: "update
//!   Klav" above 2, damage for 0).
//! - [`ShareRecipient`] is the identity a key is sealed to: the v1 identity
//!   the caller pinned and, once it verified the `klav/v2/sig/identity`
//!   cross-signature with that v1 key, its v2 identity. A recipient with a
//!   verified v2 identity gets v2 (1170 bytes); one that never published a
//!   v2 identity gets v1 (82 bytes), which every runtime reads. A v2
//!   identity that does not verify is an error, never a quiet v1.

use std::cell::OnceCell;

use super::{
    IdentityKeyPairV2, PublicIdentityV2, open_shared_item_key_v2, open_shared_project_key_v2,
    share_item_key_v2, share_project_key_v2, verify_identity_v2,
};
use crate::crypto::CryptoError;
use crate::crypto::context::{ItemContext, ProjectContext};
use crate::crypto::encoding::{FORMAT_VERSION_V2, peek_header};
use crate::crypto::identity::{IdentityKeyPair, PublicIdentity};
use crate::crypto::keys::{ItemKey, ProjectKey};
use crate::crypto::share;
use crate::crypto::sign::{SIGNATURE_LEN, Signature};

/// Opens `0x21` and `0x23` blobs of either version with one identity. The
/// X-Wing key is derived the first time a v2 blob needs it, and only then.
pub struct SharedKeyOpener<'a> {
    identity: &'a IdentityKeyPair,
    v2: OnceCell<IdentityKeyPairV2>,
}

impl<'a> SharedKeyOpener<'a> {
    /// An opener for keys shared with `identity`.
    pub fn new(identity: &'a IdentityKeyPair) -> Self {
        Self {
            identity,
            v2: OnceCell::new(),
        }
    }

    fn v2(&self) -> &IdentityKeyPairV2 {
        self.v2.get_or_init(|| self.identity.v2())
    }

    /// A project key shared in v1 (82 bytes) or v2 (1170 bytes).
    pub fn project_key(
        &self,
        ctx: &ProjectContext,
        blob: &[u8],
    ) -> Result<ProjectKey, CryptoError> {
        if peek_header(blob)?.0 == FORMAT_VERSION_V2 {
            open_shared_project_key_v2(self.v2(), ctx, blob)
        } else {
            share::open_shared_project_key(self.identity, ctx, blob)
        }
    }

    /// An item key shared in v1 (82 bytes) or v2 (1170 bytes).
    pub fn item_key(&self, ctx: &ItemContext, blob: &[u8]) -> Result<ItemKey, CryptoError> {
        if peek_header(blob)?.0 == FORMAT_VERSION_V2 {
            open_shared_item_key_v2(self.v2(), ctx, blob)
        } else {
            share::open_shared_item_key(self.identity, ctx, blob)
        }
    }
}

/// The format version of a shared key blob (its first byte), or `None`
/// for an empty one.
pub fn shared_key_version(blob: &[u8]) -> Option<u8> {
    blob.first().copied()
}

/// Who a project or item key is sealed to, and so in which version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareRecipient {
    v1: PublicIdentity,
    v2: Option<PublicIdentityV2>,
}

impl ShareRecipient {
    /// A recipient without a v2 identity: every key goes in v1.
    pub fn v1_only(v1: PublicIdentity) -> Self {
        Self { v1, v2: None }
    }

    /// The recipient whose v1 identity the caller pinned (the pairing
    /// words the person compared, or the identity a grant it verified was
    /// signed for), with the v2 identity and cross-signature a server lists
    /// for it, if any. `subject_id` is its agent ID (spec §17.5).
    ///
    /// Nothing listed: v1 only. Both listed: the v2 identity must decode,
    /// carry a usable X-Wing key (spec §17.9), carry `v1`'s Ed25519 key
    /// ([`CryptoError::KeyMismatch`]) and verify strictly with it
    /// ([`CryptoError::Signature`]). Only one of the two listed is
    /// [`CryptoError::Malformed`]. Every failure is an error: a server that
    /// swaps or forges the v2 identity gets no key sealed, not a v1 one.
    pub fn pinned(
        v1: PublicIdentity,
        subject_id: &[u8; 16],
        listed: Option<&[u8]>,
        signature: Option<&[u8]>,
    ) -> Result<Self, CryptoError> {
        let (identity, signature) = match (listed, signature) {
            (None, None) => return Ok(Self::v1_only(v1)),
            (Some(identity), Some(signature)) => (identity, signature),
            _ => {
                return Err(CryptoError::Malformed(
                    "v2 identity without its cross-signature",
                ));
            }
        };
        let identity = PublicIdentityV2::decode(identity)?;
        let signature: [u8; SIGNATURE_LEN] = signature
            .try_into()
            .map_err(|_| CryptoError::Malformed("cross-signature length"))?;
        verify_identity_v2(
            &v1,
            subject_id,
            &identity,
            &Signature::from_bytes(signature),
        )?;
        identity.check_xwing_key()?;
        Ok(Self {
            v1,
            v2: Some(identity),
        })
    }

    /// The v1 identity: the one grants are signed for and the pairing words
    /// come from.
    pub fn v1(&self) -> &PublicIdentity {
        &self.v1
    }

    /// The verified v2 identity, if the recipient published one.
    pub fn v2(&self) -> Option<&PublicIdentityV2> {
        self.v2.as_ref()
    }

    /// The format version its keys are sealed in: 2 with a verified v2
    /// identity, 1 without.
    pub fn version(&self) -> u8 {
        if self.v2.is_some() {
            FORMAT_VERSION_V2
        } else {
            crate::crypto::encoding::FORMAT_VERSION_V1
        }
    }

    /// Shares a project key (`0x21`): v2 to a verified v2 identity, v1
    /// otherwise.
    pub fn share_project_key(
        &self,
        ctx: &ProjectContext,
        key: &ProjectKey,
    ) -> Result<Vec<u8>, CryptoError> {
        match &self.v2 {
            Some(v2) => share_project_key_v2(v2, ctx, key),
            None => share::share_project_key(&self.v1, ctx, key),
        }
    }

    /// Shares an item key (`0x23`): v2 to a verified v2 identity, v1
    /// otherwise.
    pub fn share_item_key(&self, ctx: &ItemContext, key: &ItemKey) -> Result<Vec<u8>, CryptoError> {
        match &self.v2 {
            Some(v2) => share_item_key_v2(v2, ctx, key),
            None => share::share_item_key(&self.v1, ctx, key),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::sealed::Sealed;
    use crate::crypto::v2::{SHARED_KEY_V2_LEN, XWING_PUBLIC_KEY_LEN, sign_identity_v2};
    use crate::ids::{AccountId, AgentId, ItemId, ProjectId, VaultId};

    fn project_ctx() -> ProjectContext {
        ProjectContext {
            account: AccountId::generate(),
            vault: VaultId::generate(),
            project: ProjectId::generate(),
        }
    }

    fn item_ctx() -> ItemContext {
        ItemContext {
            account: AccountId::generate(),
            vault: VaultId::generate(),
            project: ProjectId::generate(),
            item: ItemId::generate(),
        }
    }

    /// An agent's keys, ID, v2 identity and cross-signature, as it
    /// publishes them.
    fn published(keys: &IdentityKeyPair) -> (AgentId, Vec<u8>, Vec<u8>) {
        let id = AgentId::generate();
        let v2 = keys.v2();
        let sig = sign_identity_v2(keys, id.as_bytes(), v2.public()).expect("signs");
        (id, v2.public().encode(), sig.to_bytes().to_vec())
    }

    #[test]
    fn a_recipient_without_a_v2_identity_gets_v1_and_every_reader_opens_it() {
        let agent = IdentityKeyPair::generate();
        let id = AgentId::generate();
        let recipient =
            ShareRecipient::pinned(agent.public().clone(), id.as_bytes(), None, None).expect("v1");
        assert_eq!(recipient.version(), 1);
        let ctx = project_ctx();
        let key = ProjectKey::generate();
        let blob = recipient.share_project_key(&ctx, &key).expect("seals");
        assert_eq!(blob.len(), share::SHARED_KEY_LEN);
        assert_eq!(&blob[..2], &[0x01, 0x21]);
        // The v1 reader and the dual reader both open it.
        let v1 = share::open_shared_project_key(&agent, &ctx, &blob).expect("v1 opens");
        let dual = SharedKeyOpener::new(&agent)
            .project_key(&ctx, &blob)
            .expect("dual opens");
        assert_eq!(v1.secret_bytes(), key.secret_bytes());
        assert_eq!(dual.secret_bytes(), key.secret_bytes());
    }

    #[test]
    fn a_verified_v2_recipient_gets_v2_that_only_the_dual_reader_opens() {
        let agent = IdentityKeyPair::generate();
        let (id, v2, sig) = published(&agent);
        let recipient =
            ShareRecipient::pinned(agent.public().clone(), id.as_bytes(), Some(&v2), Some(&sig))
                .expect("verifies");
        assert_eq!(recipient.version(), 2);
        let ctx = item_ctx();
        let key = ItemKey::generate();
        let blob = recipient.share_item_key(&ctx, &key).expect("seals");
        assert_eq!(blob.len(), SHARED_KEY_V2_LEN);
        assert_eq!(&blob[..2], &[0x02, 0x23]);
        let opened = SharedKeyOpener::new(&agent)
            .item_key(&ctx, &blob)
            .expect("opens");
        assert_eq!(opened.secret_bytes(), key.secret_bytes());
        // An older runtime says "update Klav", never "corrupt".
        assert!(matches!(
            share::open_shared_item_key(&agent, &ctx, &blob),
            Err(CryptoError::UnsupportedVersion(2))
        ));
        // Another context, another recipient or a changed byte fail closed.
        let other = ItemContext {
            item: ItemId::generate(),
            ..ctx
        };
        assert!(matches!(
            SharedKeyOpener::new(&agent).item_key(&other, &blob),
            Err(CryptoError::Decryption)
        ));
        let stranger = IdentityKeyPair::generate();
        assert!(matches!(
            SharedKeyOpener::new(&stranger).item_key(&ctx, &blob),
            Err(CryptoError::Decryption)
        ));
        let mut tampered = blob.clone();
        tampered[SHARED_KEY_V2_LEN - 1] ^= 1;
        assert!(matches!(
            SharedKeyOpener::new(&agent).item_key(&ctx, &tampered),
            Err(CryptoError::Decryption)
        ));
        // A project key never passes for an item key.
        let project = recipient
            .share_project_key(&project_ctx(), &ProjectKey::generate())
            .expect("seals");
        assert!(matches!(
            SharedKeyOpener::new(&agent).item_key(&ctx, &project),
            Err(CryptoError::UnexpectedKind { .. })
        ));
    }

    #[test]
    fn the_dual_reader_answers_other_versions_like_the_v1_reader() {
        let agent = IdentityKeyPair::generate();
        let ctx = project_ctx();
        let blob =
            share::share_project_key(agent.public(), &ctx, &ProjectKey::generate()).expect("seals");
        let opener = SharedKeyOpener::new(&agent);
        for (version, expected) in [
            (0u8, CryptoError::UnsupportedVersion(0)),
            (3, CryptoError::UnsupportedVersion(3)),
        ] {
            let mut other = blob.clone();
            other[0] = version;
            assert_eq!(
                opener.project_key(&ctx, &other).err(),
                Some(expected.clone())
            );
        }
        assert_eq!(
            CryptoError::UnsupportedVersion(3).newer_format(),
            Some(3),
            "version 3 is an update notice"
        );
        assert_eq!(
            CryptoError::UnsupportedVersion(0).newer_format(),
            None,
            "version 0 is damage"
        );
        assert!(matches!(
            opener.project_key(&ctx, &[0x02]),
            Err(CryptoError::Malformed(_))
        ));
        // A v2 header on a v1-length blob is refused by length, not opened.
        let mut short = blob;
        short[0] = 0x02;
        assert!(matches!(
            opener.project_key(&ctx, &short),
            Err(CryptoError::Malformed(_))
        ));
    }

    #[test]
    fn a_forged_swapped_or_half_listed_v2_identity_never_falls_back_to_v1() {
        let agent = IdentityKeyPair::generate();
        let (id, v2, sig) = published(&agent);
        let pinned = agent.public().clone();
        let check = |listed: Option<&[u8]>,
                     signature: Option<&[u8]>|
         -> Result<ShareRecipient, CryptoError> {
            ShareRecipient::pinned(pinned.clone(), id.as_bytes(), listed, signature)
        };
        // Only one half listed.
        assert!(matches!(
            check(Some(&v2), None),
            Err(CryptoError::Malformed(_))
        ));
        assert!(matches!(
            check(None, Some(&sig)),
            Err(CryptoError::Malformed(_))
        ));
        // A signature by another agent's key, or for another agent.
        let server = IdentityKeyPair::generate();
        let (_, server_v2, server_sig) = published(&server);
        assert_eq!(
            check(Some(&server_v2), Some(&server_sig)).err(),
            Some(CryptoError::KeyMismatch)
        );
        let other_id = AgentId::generate();
        assert_eq!(
            ShareRecipient::pinned(pinned.clone(), other_id.as_bytes(), Some(&v2), Some(&sig))
                .err(),
            Some(CryptoError::Signature)
        );
        // The server's own X-Wing key beside the agent's Ed25519 key.
        let mut swapped = v2.clone();
        swapped[2..2 + XWING_PUBLIC_KEY_LEN]
            .copy_from_slice(server.v2().public().xwing_public_key());
        assert_eq!(
            check(Some(&swapped), Some(&sig)).err(),
            Some(CryptoError::Signature)
        );
        // A changed signature byte, a short one, a v1 identity in its place.
        let mut bad_sig = sig.clone();
        bad_sig[0] ^= 1;
        assert_eq!(
            check(Some(&v2), Some(&bad_sig)).err(),
            Some(CryptoError::Signature)
        );
        assert!(matches!(
            check(Some(&v2), Some(&sig[..63])),
            Err(CryptoError::Malformed(_))
        ));
        assert_eq!(
            check(Some(&pinned.encode()), Some(&sig)).err(),
            Some(CryptoError::UnsupportedVersion(1))
        );
        // And the honest pair verifies.
        assert_eq!(check(Some(&v2), Some(&sig)).map(|r| r.version()), Ok(2));
    }
}
