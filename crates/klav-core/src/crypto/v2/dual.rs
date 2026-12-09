//! Stage A of ADR 0057 §5 for what is sealed with HPKE to an agent or to
//! the account (spec §17.10): reading both versions side by side, and
//! choosing which one a recipient gets. Project and item keys shared with
//! an agent (`0x21`, `0x23`, layer 07); secret-request proposals and
//! sealed Postgres statements sealed to the account (`0x25`, `0x29`, layer
//! 08).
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
//! - The account is a [`ShareRecipient`] too, with the account ID as the
//!   subject. A proposal or a statement goes to the person's devices, every
//!   one of which must open it, so it is sealed in v2 only when the account
//!   has a verified v2 identity **and** every active device reads v2
//!   ([`ShareRecipient::seal_secret_request`],
//!   [`ShareRecipient::seal_pg_statement`]); [`open_secret_request_any`] and
//!   [`open_pg_statement_any`] read either version by header.
//! - Device linking (layer 09): [`AnyDeviceLinkOffer`] reads a `KD1-` or a
//!   `KD2-` offer, [`DeviceLinkPublicKey`] is the new device's key of
//!   either version (32 or 1216 bytes), and [`verify_device_link_any`] and
//!   [`device_link_signature_message_any`] pick the signature's label by
//!   that key, for the server and the new device.

use std::cell::OnceCell;

use zeroize::Zeroizing;

use super::{
    DeviceLinkOfferV2, IdentityKeyPairV2, PublicIdentityV2, XWING_PUBLIC_KEY_LEN,
    device_link_signature_message_v2, open_pg_statement_v2, open_secret_request_v2,
    open_shared_item_key_v2, open_shared_project_key_v2, seal_pg_statement_v2,
    seal_secret_request_v2, share_item_key_v2, share_project_key_v2, verify_device_link_v2,
    verify_identity_v2,
};
use crate::crypto::CryptoError;
use crate::crypto::context::{ItemContext, ProjectContext};
use crate::crypto::device::{
    self, DeviceLinkMode, DeviceLinkOffer, EPHEMERAL_PUBLIC_KEY_LEN, LABEL_DEVICE_LINK_SIGNATURE,
    LinkId,
};
use crate::crypto::encoding::{FORMAT_VERSION_V1, FORMAT_VERSION_V2, peek_header};
use crate::crypto::identity::{IdentityKeyPair, PublicIdentity};
use crate::crypto::keys::{ItemKey, ProjectKey};
use crate::crypto::pg::{self, OpenedPgStatement, PgStatement};
use crate::crypto::sign::{SIGNATURE_LEN, Signature};
use crate::crypto::{agent, share};
use crate::ids::{AccountId, AgentId, DeviceId, ItemId, SecretRequestId};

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

/// A secret-request proposal (`0x25`) sealed to the account in v1
/// (`50 + n`, at most 8192 bytes) or v2 (`1138 + n`, at most 9280 bytes),
/// opened with the account's identity as its header says. Any other
/// version is the v1 reader's answer: `UnsupportedVersion(n)`, "update
/// Klav" above 2 and damage for 0.
pub fn open_secret_request_any(
    account: &IdentityKeyPair,
    account_id: AccountId,
    agent: AgentId,
    request: SecretRequestId,
    blob: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if peek_header(blob)?.0 == FORMAT_VERSION_V2 {
        open_secret_request_v2(&account.v2(), account_id, agent, request, blob)
    } else {
        agent::open_secret_request(account, account_id, agent, request, blob)
    }
}

/// A Postgres statement (`0x29`) sealed to the account in v1 (`50 + n`) or
/// v2 (`1138 + n`), opened and parsed as its header says, with the same
/// answer as [`open_secret_request_any`] for any other version.
pub fn open_pg_statement_any(
    account: &IdentityKeyPair,
    account_id: AccountId,
    agent: AgentId,
    item: ItemId,
    blob: &[u8],
) -> Result<OpenedPgStatement, CryptoError> {
    if peek_header(blob)?.0 == FORMAT_VERSION_V2 {
        open_pg_statement_v2(&account.v2(), account_id, agent, item, blob)
    } else {
        pg::open_pg_statement(account, account_id, agent, item, blob)
    }
}

/// Who a project or item key, a proposal or a statement is sealed to, and
/// so in which version: an agent (its keys) or the account (what an agent
/// seals for the person's devices).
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
    /// for it, if any. `subject_id` is its agent ID, or the account ID for
    /// the account (spec §17.5).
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

    /// The v2 identity to seal to for every device of the account, or
    /// `None` for v1: v2 needs the verified v2 identity **and**
    /// `devices_read_v2`, that every active device reported a format
    /// version of 2 or more (ADR 0057 §5). While one device still reads
    /// only v1, it could not review what is sealed.
    fn for_every_device(&self, devices_read_v2: bool) -> Option<&PublicIdentityV2> {
        self.v2.as_ref().filter(|_| devices_read_v2)
    }

    /// The format version a proposal or a statement sealed to the account
    /// is in: 2 only with a verified v2 identity and `devices_read_v2`.
    pub fn version_for_every_device(&self, devices_read_v2: bool) -> u8 {
        if self.for_every_device(devices_read_v2).is_some() {
            FORMAT_VERSION_V2
        } else {
            crate::crypto::encoding::FORMAT_VERSION_V1
        }
    }

    /// Seals a secret-request proposal (`0x25`) to the account: v2 (at most
    /// 9280 bytes) with a verified v2 identity when `devices_read_v2`, v1
    /// (at most 8192 bytes) otherwise. Both keep the 8142-byte plaintext
    /// budget.
    pub fn seal_secret_request(
        &self,
        devices_read_v2: bool,
        account_id: AccountId,
        agent: AgentId,
        request: SecretRequestId,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        match self.for_every_device(devices_read_v2) {
            Some(v2) => seal_secret_request_v2(v2, account_id, agent, request, plaintext),
            None => agent::seal_secret_request(&self.v1, account_id, agent, request, plaintext),
        }
    }

    /// Seals a Postgres statement (`0x29`) to the account, with the rule of
    /// [`Self::seal_secret_request`]; both versions refuse a statement past
    /// 64 KiB.
    pub fn seal_pg_statement(
        &self,
        devices_read_v2: bool,
        account_id: AccountId,
        agent: AgentId,
        item: ItemId,
        statement: &PgStatement<'_>,
    ) -> Result<Vec<u8>, CryptoError> {
        match self.for_every_device(devices_read_v2) {
            Some(v2) => seal_pg_statement_v2(v2, account_id, agent, item, statement),
            None => pg::seal_pg_statement(&self.v1, account_id, agent, item, statement),
        }
    }
}

// ------------------------------------------------------- device linking --

/// A device-link offer of either version, as a `KD1-…` or `KD2-…` text
/// gives it (ADR 0057 §4.1, stage A). An updated device reads both; it
/// shows `KD2-` itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnyDeviceLinkOffer {
    /// `KD1-…` (spec §16.1).
    V1(DeviceLinkOffer),
    /// `KD2-…` (spec §17.6).
    V2(DeviceLinkOfferV2),
}

impl AnyDeviceLinkOffer {
    /// Parses a `KD1-…` or `KD2-…` text with the rules of spec §16.1. Any
    /// other version digit is that reader's `UnsupportedVersion(n)`: "update
    /// Klav" above 2, damage for 0.
    pub fn parse(text: &str) -> Result<Self, CryptoError> {
        match device::offer_text_version(text)? {
            FORMAT_VERSION_V2 => DeviceLinkOfferV2::parse(text).map(Self::V2),
            // Version 1, and any other digit as the v1 reader answers it.
            _ => DeviceLinkOffer::parse(text).map(Self::V1),
        }
    }

    /// The offer's format version (1 or 2).
    pub fn version(&self) -> u8 {
        match self {
            Self::V1(_) => FORMAT_VERSION_V1,
            Self::V2(_) => FORMAT_VERSION_V2,
        }
    }

    /// The mode byte.
    pub fn mode(&self) -> DeviceLinkMode {
        match self {
            Self::V1(offer) => offer.mode(),
            Self::V2(offer) => offer.mode(),
        }
    }

    /// The slot ID.
    pub fn link_id(&self) -> LinkId {
        match self {
            Self::V1(offer) => offer.link_id(),
            Self::V2(offer) => offer.link_id(),
        }
    }

    /// Whether the offer points at `server_url`.
    pub fn matches_server(&self, server_url: &str) -> Result<bool, CryptoError> {
        match self {
            Self::V1(offer) => offer.matches_server(server_url),
            Self::V2(offer) => offer.matches_server(server_url),
        }
    }

    /// Text for the QR itself.
    pub fn to_qr_text(&self) -> String {
        match self {
            Self::V1(offer) => offer.to_qr_text(),
            Self::V2(offer) => offer.to_qr_text(),
        }
    }

    /// Copied text form.
    pub fn to_text(&self) -> String {
        match self {
            Self::V1(offer) => offer.to_text(),
            Self::V2(offer) => offer.to_text(),
        }
    }
}

/// The new device's ephemeral public key in a device link: X25519 (32
/// bytes) in v1, X-Wing (1216 bytes) in v2. The length decides the
/// version, never a field a peer sends beside it.
#[derive(Clone, PartialEq, Eq)]
pub enum DeviceLinkPublicKey {
    /// A v1 link's X25519 key.
    V1([u8; EPHEMERAL_PUBLIC_KEY_LEN]),
    /// A v2 link's X-Wing key.
    V2(Box<[u8; XWING_PUBLIC_KEY_LEN]>),
}

impl std::fmt::Debug for DeviceLinkPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DeviceLinkPublicKey::V{}", self.version())
    }
}

impl DeviceLinkPublicKey {
    /// A key of exactly 32 (v1) or 1216 (v2) bytes; any other length is
    /// [`CryptoError::Malformed`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        match bytes.len() {
            EPHEMERAL_PUBLIC_KEY_LEN => Ok(Self::V1(bytes.try_into().expect("32 bytes"))),
            XWING_PUBLIC_KEY_LEN => Ok(Self::V2(Box::new(bytes.try_into().expect("1216 bytes")))),
            _ => Err(CryptoError::Malformed("device link public key length")),
        }
    }

    /// The raw key.
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::V1(key) => key,
            Self::V2(key) => key.as_slice(),
        }
    }

    /// The format version of the link the key belongs to.
    pub fn version(&self) -> u8 {
        match self {
            Self::V1(_) => FORMAT_VERSION_V1,
            Self::V2(_) => FORMAT_VERSION_V2,
        }
    }
}

/// The signed message of a device-link approval of either version: the
/// `klav/v1/sig/device-link` tuple over a 32-byte key, or the
/// `klav/v2/sig/device-link` tuple over a 1216-byte key (spec §16.4).
pub fn device_link_signature_message_any(
    account_id: AccountId,
    link_id: LinkId,
    pk_n: &DeviceLinkPublicKey,
    approved_by_device_id: DeviceId,
    server: &str,
    issued_at_ms: u64,
) -> Result<Vec<u8>, CryptoError> {
    match pk_n {
        DeviceLinkPublicKey::V1(key) => {
            let server = device::canonical_server_url(server)?;
            let issued = issued_at_ms.to_be_bytes();
            crate::crypto::sign::signed_message(
                LABEL_DEVICE_LINK_SIGNATURE,
                &device::signature_fields(
                    &account_id,
                    &link_id,
                    key,
                    &approved_by_device_id,
                    &server,
                    &issued,
                ),
            )
        }
        DeviceLinkPublicKey::V2(key) => device_link_signature_message_v2(
            account_id,
            link_id,
            key,
            approved_by_device_id,
            server,
            issued_at_ms,
        ),
    }
}

/// Verifies a device-link approval of either version, the version given
/// by the key: [`device::verify_device_link`] or [`verify_device_link_v2`].
#[allow(clippy::too_many_arguments)]
pub fn verify_device_link_any(
    account: &PublicIdentity,
    account_id: AccountId,
    link_id: LinkId,
    pk_n: &DeviceLinkPublicKey,
    approved_by_device_id: DeviceId,
    server: &str,
    issued_at_ms: u64,
    signature: &Signature,
) -> Result<(), CryptoError> {
    match pk_n {
        DeviceLinkPublicKey::V1(key) => device::verify_device_link(
            account,
            account_id,
            link_id,
            key,
            approved_by_device_id,
            server,
            issued_at_ms,
            signature,
        ),
        DeviceLinkPublicKey::V2(key) => verify_device_link_v2(
            account,
            account_id,
            link_id,
            key,
            approved_by_device_id,
            server,
            issued_at_ms,
            signature,
        ),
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

    /// The account as an agent pins it, and its v2 identity as a device
    /// published it.
    fn account() -> (IdentityKeyPair, AccountId, Vec<u8>, Vec<u8>) {
        let keys = IdentityKeyPair::generate();
        let id = AccountId::generate();
        let v2 = keys.v2();
        let sig = sign_identity_v2(&keys, id.as_bytes(), v2.public()).expect("signs");
        (keys, id, v2.public().encode(), sig.to_bytes().to_vec())
    }

    #[test]
    fn a_proposal_is_v2_only_with_a_verified_identity_and_every_device_on_v2() {
        let (keys, account_id, v2, sig) = account();
        let (agent_id, request) = (AgentId::generate(), SecretRequestId::generate());
        let proposal = b"{\"v\":1,\"mode\":\"create\"}";
        let verified = ShareRecipient::pinned(
            keys.public().clone(),
            account_id.as_bytes(),
            Some(&v2),
            Some(&sig),
        )
        .expect("verifies");
        let unpublished =
            ShareRecipient::pinned(keys.public().clone(), account_id.as_bytes(), None, None)
                .expect("v1");
        let v1_only_reader = IdentityKeyPair::generate();
        for (recipient, devices_v2, version) in [
            (&verified, false, 1u8),
            (&unpublished, false, 1),
            (&unpublished, true, 1),
            (&verified, true, 2),
        ] {
            assert_eq!(recipient.version_for_every_device(devices_v2), version);
            let blob = recipient
                .seal_secret_request(devices_v2, account_id, agent_id, request, proposal)
                .expect("seals");
            assert_eq!(blob[0], version);
            assert_eq!(blob[1], 0x25);
            let overhead = if version == 2 { 1138 } else { 50 };
            assert_eq!(blob.len(), overhead + proposal.len());
            // Every updated reader opens it.
            let opened = open_secret_request_any(&keys, account_id, agent_id, request, &blob)
                .expect("opens");
            assert_eq!(opened.as_slice(), proposal);
            // A reader of v1 only is told to update, before any key is used.
            if version == 2 {
                assert_eq!(
                    agent::open_secret_request(
                        &v1_only_reader,
                        account_id,
                        agent_id,
                        request,
                        &blob
                    )
                    .err(),
                    Some(CryptoError::UnsupportedVersion(2))
                );
            }
        }
        // The budgets: 8142 bytes of plaintext in both, and not one more.
        let budget = agent::MAX_SECRET_REQUEST_BLOB_LEN - agent::SECRET_REQUEST_BLOB_OVERHEAD;
        let largest = verified
            .seal_secret_request(true, account_id, agent_id, request, &vec![b'x'; budget])
            .expect("seals");
        assert_eq!(largest.len(), 9280);
        let largest_v1 = verified
            .seal_secret_request(false, account_id, agent_id, request, &vec![b'x'; budget])
            .expect("seals");
        assert_eq!(largest_v1.len(), 8192);
        for devices_v2 in [false, true] {
            assert!(
                verified
                    .seal_secret_request(
                        devices_v2,
                        account_id,
                        agent_id,
                        request,
                        &vec![b'x'; budget + 1]
                    )
                    .is_err()
            );
        }
    }

    #[test]
    fn a_tampered_or_rebound_v2_proposal_or_statement_fails_closed() {
        let (keys, account_id, v2, sig) = account();
        let recipient = ShareRecipient::pinned(
            keys.public().clone(),
            account_id.as_bytes(),
            Some(&v2),
            Some(&sig),
        )
        .expect("verifies");
        let (agent_id, request) = (AgentId::generate(), SecretRequestId::generate());
        let blob = recipient
            .seal_secret_request(true, account_id, agent_id, request, b"{}")
            .expect("seals");
        let mut changed = blob.clone();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        let mut enc = blob.clone();
        enc[10] ^= 1;
        for (what, bytes, agent_id, request) in [
            ("a changed tag", changed.as_slice(), agent_id, request),
            ("a changed encapsulation", enc.as_slice(), agent_id, request),
            (
                "another agent",
                blob.as_slice(),
                AgentId::generate(),
                request,
            ),
            (
                "another request",
                blob.as_slice(),
                agent_id,
                SecretRequestId::generate(),
            ),
        ] {
            assert_eq!(
                open_secret_request_any(&keys, account_id, agent_id, request, bytes).err(),
                Some(CryptoError::Decryption),
                "{what}"
            );
        }
        assert_eq!(
            open_secret_request_any(
                &IdentityKeyPair::generate(),
                account_id,
                agent_id,
                request,
                &blob
            )
            .err(),
            Some(CryptoError::Decryption)
        );
        for (version, expected) in [
            (0u8, CryptoError::UnsupportedVersion(0)),
            (3, CryptoError::UnsupportedVersion(3)),
        ] {
            let mut other = blob.clone();
            other[0] = version;
            assert_eq!(
                open_secret_request_any(&keys, account_id, agent_id, request, &other).err(),
                Some(expected)
            );
        }

        let item = ItemId::generate();
        let statement = PgStatement {
            database: "app",
            statement: b"DELETE FROM users WHERE id = $1",
            param_formats: &[0],
            params: &[Some(b"7")],
        };
        let sealed = recipient
            .seal_pg_statement(true, account_id, agent_id, item, &statement)
            .expect("seals");
        assert_eq!(&sealed[..2], &[0x02, 0x29]);
        assert_eq!(sealed.len(), 1138 + statement.sealed_len());
        let opened =
            open_pg_statement_any(&keys, account_id, agent_id, item, &sealed).expect("opens");
        assert_eq!(opened.statement(), statement.statement);
        let v1 = recipient
            .seal_pg_statement(false, account_id, agent_id, item, &statement)
            .expect("seals");
        assert_eq!(&v1[..2], &[0x01, 0x29]);
        assert_eq!(
            open_pg_statement_any(&keys, account_id, agent_id, item, &v1)
                .expect("opens")
                .statement(),
            statement.statement
        );
        assert_eq!(
            pg::open_pg_statement(
                &IdentityKeyPair::generate(),
                account_id,
                agent_id,
                item,
                &sealed
            )
            .err(),
            Some(CryptoError::UnsupportedVersion(2))
        );
        let mut changed = sealed.clone();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert_eq!(
            open_pg_statement_any(&keys, account_id, agent_id, item, &changed).err(),
            Some(CryptoError::Decryption)
        );
        assert_eq!(
            open_pg_statement_any(&keys, account_id, agent_id, ItemId::generate(), &sealed).err(),
            Some(CryptoError::Decryption)
        );
        let mut v3 = sealed.clone();
        v3[0] = 3;
        assert_eq!(
            open_pg_statement_any(&keys, account_id, agent_id, item, &v3).err(),
            Some(CryptoError::UnsupportedVersion(3))
        );
        // 64 KiB of plaintext at most, in both versions.
        let big = vec![b'x'; pg::MAX_SEALED_PG_STATEMENT];
        let too_big = PgStatement {
            database: "app",
            statement: &big,
            param_formats: &[],
            params: &[],
        };
        for devices_v2 in [false, true] {
            assert!(
                recipient
                    .seal_pg_statement(devices_v2, account_id, agent_id, item, &too_big)
                    .is_err()
            );
        }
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

    #[test]
    fn any_device_link_offer_reads_both_versions_by_their_digit() {
        use crate::crypto::device::{DeviceLinkOfferA, DeviceLinkOfferB};
        use crate::crypto::v2::{DeviceLinkOfferAV2, XWingKeyPair};
        let link_id = LinkId::from_bytes([3; 16]);
        let v1 = DeviceLinkOffer::A(
            DeviceLinkOfferA::for_server(link_id, [4; 32], "https://api.klav.dev").unwrap(),
        );
        let any = AnyDeviceLinkOffer::parse(&v1.to_text()).unwrap();
        assert_eq!((any.version(), any.mode()), (1, DeviceLinkMode::A));
        let key = XWingKeyPair::generate();
        let v2a = DeviceLinkOfferV2::A(
            DeviceLinkOfferAV2::for_server(link_id, key.public_key(), "https://api.klav.dev")
                .unwrap(),
        );
        let any = AnyDeviceLinkOffer::parse(&v2a.to_qr_text()).unwrap();
        assert_eq!((any.version(), any.mode()), (2, DeviceLinkMode::A));
        assert_eq!(any.to_qr_text(), v2a.to_qr_text());
        let v2b = DeviceLinkOfferV2::B(
            DeviceLinkOfferB::new(link_id, [5; 16], "https://klav.example.com").unwrap(),
        );
        let any = AnyDeviceLinkOffer::parse(&v2b.to_text()).unwrap();
        assert_eq!((any.version(), any.mode()), (2, DeviceLinkMode::B));
        assert!(any.matches_server("https://klav.example.com/").unwrap());
        // A future version is "update Klav"; version 0 is damage.
        let mut future = v2b.to_qr_text();
        future.replace_range(..3, "KD3");
        assert_eq!(
            AnyDeviceLinkOffer::parse(&future),
            Err(CryptoError::UnsupportedVersion(3))
        );
        future.replace_range(..3, "KD0");
        assert_eq!(
            AnyDeviceLinkOffer::parse(&future),
            Err(CryptoError::UnsupportedVersion(0))
        );
        // A KD1- text whose bytes are a v2 offer is refused by the v1
        // reader, never read as v2.
        let mismatched = format!("KD1-{}", &v2a.to_qr_text()[4..]);
        assert_eq!(
            AnyDeviceLinkOffer::parse(&mismatched),
            Err(CryptoError::UnsupportedVersion(2))
        );
    }

    #[test]
    fn device_link_keys_pick_the_signature_label() {
        use crate::crypto::v2::{XWingKeyPair, sign_device_link_v2};
        assert!(DeviceLinkPublicKey::from_bytes(&[1; 33]).is_err());
        assert_eq!(
            DeviceLinkPublicKey::from_bytes(&[1; 32]).unwrap().version(),
            1
        );
        let account = IdentityKeyPair::generate();
        let (account_id, link_id, device) = (
            AccountId::from_bytes([1; 16]),
            LinkId::from_bytes([2; 16]),
            DeviceId::from_bytes([3; 16]),
        );
        let key = XWingKeyPair::generate();
        let v2_key = DeviceLinkPublicKey::from_bytes(key.public_key()).unwrap();
        assert_eq!(v2_key.version(), 2);
        let server = "https://api.klav.dev";
        let signature = sign_device_link_v2(
            &account,
            account_id,
            link_id,
            key.public_key(),
            device,
            server,
            7,
        )
        .unwrap();
        let verify = |pk: &DeviceLinkPublicKey, signature: &Signature| {
            verify_device_link_any(
                account.public(),
                account_id,
                link_id,
                pk,
                device,
                server,
                7,
                signature,
            )
        };
        assert_eq!(verify(&v2_key, &signature), Ok(()));
        // The v1 label over the same 1216 bytes is another message.
        let v1_label = crate::crypto::sign::sign(
            &account,
            LABEL_DEVICE_LINK_SIGNATURE,
            &device::signature_fields(
                &account_id,
                &link_id,
                key.public_key(),
                &device,
                server,
                &7u64.to_be_bytes(),
            ),
        )
        .unwrap();
        assert_eq!(verify(&v2_key, &v1_label), Err(CryptoError::Signature));
        let v1_key = DeviceLinkPublicKey::V1([9; 32]);
        let v1_signature =
            device::sign_device_link(&account, account_id, link_id, &[9; 32], device, server, 7)
                .unwrap();
        assert_eq!(verify(&v1_key, &v1_signature), Ok(()));
        assert_eq!(verify(&v1_key, &signature), Err(CryptoError::Signature));
        assert_eq!(
            device_link_signature_message_any(account_id, link_id, &v2_key, device, server, 7)
                .unwrap()[4..27],
            *b"klav/v2/sig/device-link"
        );
    }
}
