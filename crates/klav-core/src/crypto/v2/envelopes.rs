//! The version-2 HPKE envelopes of ADR 0057 §3.4 (spec §17.10): the same
//! constructions as v1, with the v2 suite, `0x02` headers, `klav/v2/…`
//! labels and the recipient's v2 fingerprint.
//!
//! Sharing with agents (layer 07) writes `0x21` and `0x23`, and secret
//! requests and Postgres statements (layer 08) write `0x25` and `0x29`,
//! through [`super::ShareRecipient`]; device linking (09) calls the rest.
//! The enclave hand-off (`0x28`) lives with the rest of the
//! hosted proxy, in `nitro::hosted`, behind `nitro-attestation`.

use hpke::rand_core::CryptoRng;
use secrecy::SecretBox;
use zeroize::Zeroizing;

use super::suite::{XWingKeyPair, open_blob_v2, seal_blob_v2, system_rng};
use super::{
    DeviceLinkOfferV2, HPKE_V2_OVERHEAD, IdentityKeyPairV2, LABEL_ITEM_KEY_V2,
    LABEL_LINK_PAYLOAD_V2, LABEL_PG_STATEMENT_SEAL_V2, LABEL_PROJECT_KEY_V2,
    LABEL_SECRET_REQUEST_V2, MAX_LINK_PAYLOAD_V2_BLOB_LEN, MAX_SECRET_REQUEST_V2_BLOB_LEN,
    PG_STATEMENT_V2_OVERHEAD, PublicIdentityV2, SHARED_KEY_V2_LEN, XWING_PUBLIC_KEY_LEN,
};
use crate::crypto::CryptoError;
use crate::crypto::context::{ItemContext, ProjectContext};
use crate::crypto::device::{self, DeviceLinkPayload, MAX_PAYLOAD_PLAINTEXT_LEN};
use crate::crypto::encoding::{Kind, Tuple};
use crate::crypto::keys::{ItemKey, KEY_LEN, ProjectKey, SymmetricKey, sealed::Sealed};
use crate::crypto::pg::{MAX_SEALED_PG_STATEMENT, OpenedPgStatement, PgStatement};
use crate::ids::{AccountId, AgentId, ItemId, SecretRequestId};

// ------------------------------------------------- 0x21 / 0x23: shared keys --

/// `tuple("klav/v2/share/project-key", account_id, vault_id, project_id,
/// fingerprint_v2)`.
pub(crate) fn project_info_v2(ctx: &ProjectContext, recipient: &PublicIdentityV2) -> Tuple {
    let mut t = Tuple::new(LABEL_PROJECT_KEY_V2);
    t.push(ctx.account.as_bytes())
        .push(ctx.vault.as_bytes())
        .push(ctx.project.as_bytes())
        .push(&recipient.fingerprint());
    t
}

/// `tuple("klav/v2/share/item-key", account_id, vault_id, project_id,
/// item_id, fingerprint_v2)`.
pub(crate) fn item_info_v2(ctx: &ItemContext, recipient: &PublicIdentityV2) -> Tuple {
    let mut t = Tuple::new(LABEL_ITEM_KEY_V2);
    t.push(ctx.account.as_bytes())
        .push(ctx.vault.as_bytes())
        .push(ctx.project.as_bytes())
        .push(ctx.item.as_bytes())
        .push(&recipient.fingerprint());
    t
}

pub(crate) fn seal_key_v2(
    recipient: &PublicIdentityV2,
    kind: Kind,
    info: &Tuple,
    key: &[u8; KEY_LEN],
    rng: &mut impl CryptoRng,
) -> Result<Vec<u8>, CryptoError> {
    let blob = seal_blob_v2(
        recipient.xwing_public_key(),
        kind,
        info.as_bytes(),
        key,
        rng,
    )?;
    debug_assert_eq!(blob.len(), SHARED_KEY_V2_LEN);
    Ok(blob)
}

fn open_key_v2<K: SymmetricKey>(
    recipient: &IdentityKeyPairV2,
    kind: Kind,
    info: &Tuple,
    blob: &[u8],
) -> Result<K, CryptoError> {
    let plaintext = open_blob_v2(
        recipient.xwing(),
        kind,
        info.as_bytes(),
        blob,
        SHARED_KEY_V2_LEN,
        SHARED_KEY_V2_LEN,
        "shared key v2 length",
    )?;
    let bytes: [u8; KEY_LEN] = plaintext
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::Malformed("shared key v2 length"))?;
    Ok(K::from_secret(SecretBox::new(Box::new(bytes))))
}

/// Shares a project key with `recipient` in v2 (kind `0x21`, 1170 bytes):
/// `0x02 ‖ 0x21 ‖ enc(1120) ‖ ct(32 + 16)`, `aad = header`. The caller has
/// verified `recipient`'s cross-signature against the v1 identity it
/// pinned ([`super::verify_identity_v2`]).
pub fn share_project_key_v2(
    recipient: &PublicIdentityV2,
    ctx: &ProjectContext,
    key: &ProjectKey,
) -> Result<Vec<u8>, CryptoError> {
    seal_key_v2(
        recipient,
        Kind::SharedProjectKey,
        &project_info_v2(ctx, recipient),
        key.secret_bytes(),
        &mut system_rng(),
    )
}

/// Opens a v2 project key shared with `recipient`.
pub fn open_shared_project_key_v2(
    recipient: &IdentityKeyPairV2,
    ctx: &ProjectContext,
    blob: &[u8],
) -> Result<ProjectKey, CryptoError> {
    open_key_v2(
        recipient,
        Kind::SharedProjectKey,
        &project_info_v2(ctx, recipient.public()),
        blob,
    )
}

/// Shares one item key with `recipient` in v2 (kind `0x23`, 1170 bytes).
pub fn share_item_key_v2(
    recipient: &PublicIdentityV2,
    ctx: &ItemContext,
    key: &ItemKey,
) -> Result<Vec<u8>, CryptoError> {
    seal_key_v2(
        recipient,
        Kind::SharedItemKey,
        &item_info_v2(ctx, recipient),
        key.secret_bytes(),
        &mut system_rng(),
    )
}

/// Opens a v2 item key shared with `recipient`.
pub fn open_shared_item_key_v2(
    recipient: &IdentityKeyPairV2,
    ctx: &ItemContext,
    blob: &[u8],
) -> Result<ItemKey, CryptoError> {
    open_key_v2(
        recipient,
        Kind::SharedItemKey,
        &item_info_v2(ctx, recipient.public()),
        blob,
    )
}

// -------------------------------------------------- 0x22: device-link payload --

/// `tuple("klav/v2/link/payload", link_id, SHA-256(offer), pk_N(1216))`.
pub(crate) fn link_payload_info_v2(
    offer: &DeviceLinkOfferV2,
    pk_n: &[u8; XWING_PUBLIC_KEY_LEN],
) -> Tuple {
    let mut t = Tuple::new(LABEL_LINK_PAYLOAD_V2);
    t.push(offer.link_id().as_bytes())
        .push(&offer.digest())
        .push(pk_n);
    t
}

pub(crate) fn seal_device_link_payload_v2_with_rng(
    payload: &DeviceLinkPayload,
    pk_n: &[u8; XWING_PUBLIC_KEY_LEN],
    offer: &DeviceLinkOfferV2,
    rng: &mut impl CryptoRng,
) -> Result<Vec<u8>, CryptoError> {
    if payload.link_id() != offer.link_id() {
        return Err(CryptoError::DeviceLinkMismatch("link_id"));
    }
    offer.check_pk_n(pk_n)?;
    let plaintext = payload.plaintext()?;
    if plaintext.is_empty() || plaintext.len() > MAX_PAYLOAD_PLAINTEXT_LEN {
        return Err(CryptoError::Malformed("device link payload length"));
    }
    seal_blob_v2(
        pk_n,
        Kind::LinkPayload,
        link_payload_info_v2(offer, pk_n).as_bytes(),
        &plaintext,
        rng,
    )
}

/// Seals a device-link package (kind `0x22`) in v2 to the new device's
/// X-Wing key `pk_N`: in mode A the key the `KD2-` offer committed to, in
/// mode B the key whose six words the person compared.
/// `0x02 ‖ 0x22 ‖ enc(1120) ‖ ct(n + 16)`, at most 5234 bytes. The package
/// carries [`super::sign_device_link_v2`]'s signature.
pub fn seal_device_link_payload_v2(
    payload: &DeviceLinkPayload,
    pk_n: &[u8; XWING_PUBLIC_KEY_LEN],
    offer: &DeviceLinkOfferV2,
) -> Result<Vec<u8>, CryptoError> {
    seal_device_link_payload_v2_with_rng(payload, pk_n, offer, &mut system_rng())
}

/// Opens a v2 device-link package with the new device's ephemeral X-Wing
/// key, then applies the v1 binding checks (spec §16.3): same `link_id`,
/// same canonical server, not expired at `now_ms`.
pub fn open_device_link_payload_v2(
    recipient: &XWingKeyPair,
    offer: &DeviceLinkOfferV2,
    blob: &[u8],
    expected_server: &str,
    now_ms: u64,
) -> Result<DeviceLinkPayload, CryptoError> {
    offer.check_pk_n(recipient.public_key())?;
    let plaintext = open_blob_v2(
        recipient,
        Kind::LinkPayload,
        link_payload_info_v2(offer, recipient.public_key()).as_bytes(),
        blob,
        HPKE_V2_OVERHEAD + 1,
        MAX_LINK_PAYLOAD_V2_BLOB_LEN,
        "device link payload v2 blob length",
    )?;
    let payload = DeviceLinkPayload::from_plaintext(&plaintext)?;
    device::check_opened_payload(&payload, offer.link_id(), expected_server, now_ms)?;
    Ok(payload)
}

// -------------------------------------------- 0x25: secret-request proposal --

/// `tuple("klav/v2/agent/secret-request", account_id, agent_id,
/// request_id, account_fingerprint_v2)`.
pub(crate) fn secret_request_info_v2(
    account_id: AccountId,
    agent: AgentId,
    request: SecretRequestId,
    account: &PublicIdentityV2,
) -> Tuple {
    let mut t = Tuple::new(LABEL_SECRET_REQUEST_V2);
    t.push(account_id.as_bytes())
        .push(agent.as_bytes())
        .push(request.as_bytes())
        .push(&account.fingerprint());
    t
}

pub(crate) fn seal_secret_request_v2_with_rng(
    account: &PublicIdentityV2,
    account_id: AccountId,
    agent: AgentId,
    request: SecretRequestId,
    plaintext: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<Vec<u8>, CryptoError> {
    if plaintext.is_empty() || plaintext.len() > MAX_SECRET_REQUEST_V2_BLOB_LEN - HPKE_V2_OVERHEAD {
        return Err(CryptoError::Malformed("secret request proposal length"));
    }
    seal_blob_v2(
        account.xwing_public_key(),
        Kind::SecretRequestProposal,
        secret_request_info_v2(account_id, agent, request, account).as_bytes(),
        plaintext,
        rng,
    )
}

/// Seals a secret-request proposal (kind `0x25`) in v2 to the account's
/// v2 identity: `0x02 ‖ 0x25 ‖ enc(1120) ‖ ct(n + 16)`, at most 9280 bytes
/// (the v1 plaintext budget of 8142 bytes).
pub fn seal_secret_request_v2(
    account: &PublicIdentityV2,
    account_id: AccountId,
    agent: AgentId,
    request: SecretRequestId,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    seal_secret_request_v2_with_rng(
        account,
        account_id,
        agent,
        request,
        plaintext,
        &mut system_rng(),
    )
}

/// Opens a v2 secret-request proposal with the account's v2 identity.
pub fn open_secret_request_v2(
    account: &IdentityKeyPairV2,
    account_id: AccountId,
    agent: AgentId,
    request: SecretRequestId,
    blob: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    open_blob_v2(
        account.xwing(),
        Kind::SecretRequestProposal,
        secret_request_info_v2(account_id, agent, request, account.public()).as_bytes(),
        blob,
        HPKE_V2_OVERHEAD + 1,
        MAX_SECRET_REQUEST_V2_BLOB_LEN,
        "secret request proposal length",
    )
}

// ------------------------------------------------------ 0x29: pg statement --

/// `tuple("klav/v2/proxy/pg-statement-seal", account_id, agent_id,
/// item_id, account_fingerprint_v2)`.
pub(crate) fn pg_statement_info_v2(
    account_id: AccountId,
    agent: AgentId,
    item: ItemId,
    account: &PublicIdentityV2,
) -> Tuple {
    let mut t = Tuple::new(LABEL_PG_STATEMENT_SEAL_V2);
    t.push(account_id.as_bytes())
        .push(agent.as_bytes())
        .push(item.as_bytes())
        .push(&account.fingerprint());
    t
}

pub(crate) fn seal_pg_statement_v2_with_rng(
    account: &PublicIdentityV2,
    account_id: AccountId,
    agent: AgentId,
    item: ItemId,
    statement: &PgStatement<'_>,
    rng: &mut impl CryptoRng,
) -> Result<Vec<u8>, CryptoError> {
    let plaintext = statement.plaintext()?;
    seal_blob_v2(
        account.xwing_public_key(),
        Kind::PgStatement,
        pg_statement_info_v2(account_id, agent, item, account).as_bytes(),
        &plaintext,
        rng,
    )
}

/// Seals a Postgres statement for an approval (kind `0x29`) in v2 to the
/// account's v2 identity: `0x02 ‖ 0x29 ‖ enc(1120) ‖ ct(n + 16)`, with the
/// v1 plaintext rules (refused past 64 KiB).
pub fn seal_pg_statement_v2(
    account: &PublicIdentityV2,
    account_id: AccountId,
    agent: AgentId,
    item: ItemId,
    statement: &PgStatement<'_>,
) -> Result<Vec<u8>, CryptoError> {
    seal_pg_statement_v2_with_rng(
        account,
        account_id,
        agent,
        item,
        statement,
        &mut system_rng(),
    )
}

/// Opens a v2 sealed statement and parses it as strictly as v1.
pub fn open_pg_statement_v2(
    account: &IdentityKeyPairV2,
    account_id: AccountId,
    agent: AgentId,
    item: ItemId,
    blob: &[u8],
) -> Result<OpenedPgStatement, CryptoError> {
    let plaintext = open_blob_v2(
        account.xwing(),
        Kind::PgStatement,
        pg_statement_info_v2(account_id, agent, item, account.public()).as_bytes(),
        blob,
        PG_STATEMENT_V2_OVERHEAD,
        PG_STATEMENT_V2_OVERHEAD + MAX_SEALED_PG_STATEMENT,
        "sealed pg statement v2 length",
    )?;
    OpenedPgStatement::parse(&plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::identity::IdentityKeyPair;
    use crate::crypto::{agent, pg, share};
    use crate::ids::{ProjectId, VaultId};

    fn project_ctx() -> ProjectContext {
        ProjectContext {
            account: AccountId::generate(),
            vault: VaultId::generate(),
            project: ProjectId::generate(),
        }
    }

    #[test]
    fn a_v2_project_key_opens_only_for_its_recipient_and_context() {
        let agent = IdentityKeyPair::generate();
        let agent_v2 = agent.v2();
        let ctx = project_ctx();
        let key = ProjectKey::generate();
        let blob = share_project_key_v2(agent_v2.public(), &ctx, &key).expect("seals");
        assert_eq!(blob.len(), SHARED_KEY_V2_LEN);
        assert_eq!(&blob[..2], &[0x02, 0x21]);
        let opened = open_shared_project_key_v2(&agent_v2, &ctx, &blob).expect("opens");
        assert_eq!(opened.secret_bytes(), key.secret_bytes());
        let other = ProjectContext {
            project: ProjectId::generate(),
            ..ctx
        };
        assert!(matches!(
            open_shared_project_key_v2(&agent_v2, &other, &blob),
            Err(CryptoError::Decryption)
        ));
        assert!(matches!(
            open_shared_project_key_v2(&IdentityKeyPair::generate().v2(), &ctx, &blob),
            Err(CryptoError::Decryption)
        ));
        // A v1 reader says "update Klav", not "corrupt".
        assert!(matches!(
            share::open_shared_project_key(&agent, &ctx, &blob),
            Err(CryptoError::UnsupportedVersion(2))
        ));
    }

    #[test]
    fn a_v2_secret_request_and_pg_statement_round_trip() {
        let account = IdentityKeyPair::generate();
        let account_v2 = account.v2();
        let (account_id, agent_id) = (AccountId::generate(), AgentId::generate());
        let request = SecretRequestId::generate();
        let blob = seal_secret_request_v2(
            account_v2.public(),
            account_id,
            agent_id,
            request,
            b"{\"v\":1}",
        )
        .expect("seals");
        assert_eq!(blob.len(), HPKE_V2_OVERHEAD + 7);
        assert_eq!(
            open_secret_request_v2(&account_v2, account_id, agent_id, request, &blob)
                .expect("opens")
                .as_slice(),
            b"{\"v\":1}"
        );
        let budget = agent::MAX_SECRET_REQUEST_BLOB_LEN - agent::SECRET_REQUEST_BLOB_OVERHEAD;
        let largest = seal_secret_request_v2(
            account_v2.public(),
            account_id,
            agent_id,
            request,
            &vec![b'x'; budget],
        )
        .expect("seals the v1 budget");
        assert_eq!(largest.len(), MAX_SECRET_REQUEST_V2_BLOB_LEN);
        assert!(
            seal_secret_request_v2(
                account_v2.public(),
                account_id,
                agent_id,
                request,
                &vec![b'x'; budget + 1],
            )
            .is_err()
        );

        let item = ItemId::generate();
        let statement = pg::PgStatement {
            database: "app",
            statement: b"SELECT $1",
            param_formats: &[0],
            params: &[Some(b"1")],
        };
        let sealed =
            seal_pg_statement_v2(account_v2.public(), account_id, agent_id, item, &statement)
                .expect("seals");
        assert_eq!(
            sealed.len(),
            PG_STATEMENT_V2_OVERHEAD + statement.sealed_len()
        );
        let opened =
            open_pg_statement_v2(&account_v2, account_id, agent_id, item, &sealed).expect("opens");
        assert_eq!(opened.statement(), b"SELECT $1");
        assert!(matches!(
            pg::open_pg_statement(&account, account_id, agent_id, item, &sealed),
            Err(CryptoError::UnsupportedVersion(2))
        ));
    }
}
