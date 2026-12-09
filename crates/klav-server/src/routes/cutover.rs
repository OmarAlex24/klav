//! ADR 0057 stage B on the server (layer 11): the person's cutover.
//!
//! Two routes, both only for a device of the person, and nothing here
//! starts the cutover by itself:
//!
//! * `POST /v1/vaults/{vault_id}/rotate-key` replaces a vault's key with a
//!   fresh one whose only key is the owner's wrap (`0x09`), and in the same
//!   transaction stores what the client re-sealed with it: the vault's
//!   metadata (`0x12`), every live project's key (`0x02`) and the items
//!   whose details hold a `0x15` or a `0x16`. The `0x20` and the stage A
//!   wrap beside it are deleted. It is a compare-and-swap on the vault-key
//!   generation and on the vault's revision: of two devices that race, one
//!   wins and the other gets `409`.
//! * `PUT /v1/account/format-floor` raises the account's format version
//!   floor to `2` once every active device reads version 2, every vault the
//!   account owns is `0x09` only and every active grant holds version-2
//!   keys. Never lowered.
//!
//! From floor `2` on, [`crate::session::Auth`] refuses devices that report
//! less (`426 update_required`), `POST /v1/vaults` takes only `0x09`, and
//! grants refuse version-1 keys.

use std::collections::{BTreeMap, BTreeSet};

use axum::extract::{DefaultBodyLimit, Path, State};
use axum::routing::{post, put};
use axum::{Json, Router};
use klav_core::crypto::context::VaultContext;
use klav_core::crypto::encoding::{FORMAT_VERSION_V1, FORMAT_VERSION_V2, Kind};
use klav_core::crypto::sign::{SIGNATURE_LEN, Signature};
use klav_core::crypto::{aead, wrap};
use klav_core::ids::{AccountId, ItemId, ProjectId, VaultId};
use klav_proto::agent::GrantPayload;
use klav_proto::audit::{ActorKind, AuditEvent};
use klav_proto::auth::{
    DEVICE_FORMAT_V1, DEVICE_FORMAT_V2, FormatFloor, FormatFloorState, MAX_FORMAT_VERSION_FLOOR,
};
use klav_proto::vault::{RotateVaultKey, Vault};
use sqlx::Row;

use crate::audit;
use crate::db::now_ms;
use crate::error::{ApiError, ApiJson, ApiResult};
use crate::routes::agents::account_identity;
use crate::routes::vaults::{check_meta, check_project_key, fetch_vault};
use crate::session::{Auth, parse_id};
use crate::state::AppState;
use crate::validate;
use crate::vaultdb::{MEMBER_ACCOUNT, path_id, require_owner, to_i64};

/// A rotation carries every project key of the vault and the items it
/// sealed again: up to a full item's details each.
const MAX_ROTATION_BODY: usize = 64 * 1024 * 1024;

/// How many bytes an item may grow when `rotate-key` seals it again
/// before the growth counts against the vault-data quota (B2 of the
/// layer's review). Sealing a `0x15` and a `0x16` again keeps their size;
/// the slack covers a client that writes the item's JSON a little
/// differently than the one that stored it.
const RESEAL_SLACK: i64 = 256;

pub(super) fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/vaults/{vault_id}/rotate-key",
            post(rotate_key).layer(DefaultBodyLimit::max(MAX_ROTATION_BODY)),
        )
        .route("/v1/account/format-floor", put(raise_floor))
}

/// The account's format version floor and when it went to `2`.
pub(crate) async fn format_floor<'e, E>(
    exec: E,
    account: AccountId,
) -> ApiResult<(u32, Option<i64>)>
where
    E: sqlx::Executor<'e, Database = sqlx::Any>,
{
    let row =
        sqlx::query("SELECT format_version_floor, pqc_cutover_at FROM accounts WHERE id = $1")
            .bind(account.to_string())
            .fetch_one(exec)
            .await?;
    let floor: i64 = row.try_get("format_version_floor")?;
    Ok((
        u32::try_from(floor).unwrap_or(DEVICE_FORMAT_V1),
        row.try_get("pqc_cutover_at")?,
    ))
}

/// How many active devices of `account` report less than version 2.
async fn devices_behind(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    account: AccountId,
) -> ApiResult<i64> {
    Ok(sqlx::query_scalar(
        "SELECT COUNT(*) FROM devices WHERE account_id = $1 AND revoked_at IS NULL \
         AND format_version < $2",
    )
    .bind(account.to_string())
    .bind(i64::from(DEVICE_FORMAT_V2))
    .fetch_one(&mut **tx)
    .await?)
}

fn behind_message(behind: i64) -> ApiError {
    ApiError::conflict(format!(
        "{behind} active device(s) still read only format version 1: update Klav on them (or remove them) before the cutover"
    ))
}

/// Whether a stored `shared_key` is an owner wrap (`0x01 ‖ 0x09`).
fn is_owner_wrap(blob: &[u8]) -> bool {
    blob.get(..2) == Some(&[FORMAT_VERSION_V1, Kind::VaultKeyWrap as u8][..])
}

/// The generation of `vault_id`'s key, from its owner's row, and whether
/// that owner wrap is the vault's only key: `(Some(g), true)` once its key
/// is a `0x09` alone (stage B), `(Some(1), false)` for stage A's wrap
/// beside the `0x20`, `(None, false)` for a `0x20` alone. Read inside a
/// write that holds the vault's lock, the one `rotate-key` takes.
async fn key_generation(
    conn: &mut sqlx::AnyConnection,
    vault_id: VaultId,
) -> ApiResult<(Option<u32>, bool)> {
    let member = sqlx::query(
        "SELECT shared_key, shared_key_generation, owner_wrap_generation FROM vault_members \
         WHERE vault_id = $1 AND member_type = $2 AND role = 'owner' AND revoked_at IS NULL",
    )
    .bind(vault_id.to_string())
    .bind(MEMBER_ACCOUNT)
    .fetch_optional(&mut *conn)
    .await?
    .ok_or(ApiError::NotFound)?;
    let shared: Vec<u8> = member.try_get("shared_key")?;
    let generation_of = |column: &str| -> ApiResult<Option<u32>> {
        member
            .try_get::<Option<i64>, _>(column)?
            .map(|g| {
                u32::try_from(g)
                    .map_err(|_| ApiError::Internal("vault key generation out of range".into()))
            })
            .transpose()
    };
    if is_owner_wrap(&shared) {
        let generation = generation_of("shared_key_generation")?
            .ok_or_else(|| ApiError::Internal("owner wrap stored without its generation".into()))?;
        return Ok((Some(generation), true));
    }
    Ok((generation_of("owner_wrap_generation")?, false))
}

/// Refuses (`409 stale_vault_key`) a write that carries something sealed
/// with the vault key (`0x02`, `0x12`, or an item's `0x15`/`0x16`) when that
/// key is not the vault's any more (ADR 0057 stage B): `sent` is the
/// generation the writer sealed with ([`klav_proto::vault::UpdateVault`]).
/// Inside the write's transaction, under the vault's lock that
/// `rotate-key` takes too, so no write sealed before a rotation lands after
/// it.
///
/// * Once the vault's key is an owner wrap alone, `sent` must be its
///   generation: a writer that does not say which key it sealed with (an
///   older build) cannot be told apart from one that sealed with the
///   `0x20` the rotation deleted. `required` is `false` only for an
///   agent's item write: an agent never holds the vault key, and the item's
///   version already refuses one built on what a rotation sealed again.
/// * While the vault still holds its `0x20`, its key never rotated: the
///   `0x20` (`0`) and stage A's wrap beside it (its generation) hold the
///   same key, and a writer that sends nothing (older builds) wrote with it.
pub(crate) async fn check_vault_key(
    conn: &mut sqlx::AnyConnection,
    vault_id: VaultId,
    sent: Option<u32>,
    required: bool,
) -> ApiResult<()> {
    let (current, wrap_only) = key_generation(conn, vault_id).await?;
    let fresh = match (wrap_only, sent) {
        (true, Some(g)) => current == Some(g),
        (true, None) => !required,
        (false, Some(g)) => g == 0 || current == Some(g),
        (false, None) => true,
    };
    if fresh {
        return Ok(());
    }
    Err(ApiError::stale_vault_key(format!(
        "this write was sealed with a vault key the vault no longer has (vault_key_generation {}): sync, seal it again with the vault's key and retry",
        sent.map_or_else(|| "missing".to_owned(), |g| g.to_string()),
    )))
}

/// `POST /v1/vaults/{vault_id}/rotate-key` ([`RotateVaultKey`]).
#[allow(clippy::too_many_lines)]
async fn rotate_key(
    State(state): State<AppState>,
    auth: Auth,
    Path(vault_id): Path<String>,
    ApiJson(req): ApiJson<RotateVaultKey>,
) -> ApiResult<Json<Vault>> {
    let vault_id: VaultId = path_id(&vault_id)?;
    // The owner only: the key every member and agent uses is the owner's
    // call (as a project key's rotation).
    require_owner(&state, vault_id, auth.account_id).await?;
    validate::exact(
        &req.shared_key,
        Kind::VaultKeyWrap,
        wrap::VAULT_KEY_WRAP_LEN,
        "shared_key",
    )?;
    let next = match req.expected_generation {
        None => 1,
        Some(g) => g
            .checked_add(1)
            .ok_or_else(|| ApiError::bad_request("expected_generation: no generation after it"))?,
    };
    if req.generation != next {
        return Err(ApiError::bad_request(format!(
            "generation: must be {next}, one more than expected_generation (1 without one)"
        )));
    }
    let signature: [u8; SIGNATURE_LEN] = req
        .signature
        .as_bytes()
        .try_into()
        .map_err(|_| ApiError::bad_request("signature: expected 64 bytes"))?;
    wrap::verify_owner_vault_key(
        &account_identity(&state, auth.account_id).await?,
        &VaultContext {
            account: auth.account_id,
            vault: vault_id,
        },
        req.generation,
        req.shared_key.as_bytes(),
        &Signature::from_bytes(signature),
    )
    .map_err(|_| ApiError::bad_request("signature does not verify"))?;
    check_meta(&state, &req.meta)?;
    let mut projects: BTreeMap<ProjectId, (u64, Vec<u8>)> = BTreeMap::new();
    for p in &req.projects {
        check_project_key(&p.wrapped_key)?;
        if projects
            .insert(p.project_id, (p.version, p.wrapped_key.as_bytes().to_vec()))
            .is_some()
        {
            return Err(ApiError::bad_request("a project is listed twice"));
        }
    }
    let limits = &state.config().limits;
    let mut items: BTreeSet<ItemId> = BTreeSet::new();
    for item in &req.items {
        validate::sized(
            &item.overview,
            Kind::ItemOverview,
            aead::OVERHEAD,
            limits.max_overview_bytes,
            "items.overview",
        )?;
        validate::sized(
            &item.details,
            Kind::ItemDetails,
            aead::OVERHEAD,
            limits.max_details_bytes,
            "items.details",
        )?;
        if !items.insert(item.item_id) {
            return Err(ApiError::bad_request("an item is listed twice"));
        }
    }
    let new_version = to_i64(req.version)?;
    let expected_revision = to_i64(req.expected_revision)?;

    let mut tx = state.db().pool.begin().await?;
    // The account's lock first, as every write that logs in its own
    // transaction takes it; then the vault's (a deleted vault too: its
    // `0x20` goes as well).
    crate::deletion::lock_account(&mut tx, auth.account_id).await?;
    let behind = devices_behind(&mut tx, auth.account_id).await?;
    if behind > 0 {
        return Err(behind_message(behind));
    }
    let row = sqlx::query(
        "UPDATE vaults SET revision = revision + 1 WHERE id = $1 RETURNING revision, version",
    )
    .bind(vault_id.to_string())
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::NotFound)?;
    let revision: i64 = row.try_get("revision")?;
    let version: i64 = row.try_get("version")?;
    if revision - 1 != expected_revision {
        return Err(ApiError::conflict(
            "the vault changed while its key was being rotated: sync and try again",
        ));
    }
    if new_version != version + 1 {
        return Err(ApiError::stale(version));
    }
    // The compare-and-swap of the generation, under the vault's lock.
    let (current, _) = key_generation(&mut tx, vault_id).await?;
    if current != req.expected_generation {
        return Err(ApiError::conflict(format!(
            "the vault key is at generation {}, not {}: another device rotated it; sync and try again",
            current.map_or_else(|| "none".to_owned(), |g| g.to_string()),
            req.expected_generation
                .map_or_else(|| "none".to_owned(), |g| g.to_string()),
        )));
    }

    // Every live project, at its version: none stays wrapped with the old
    // key.
    let rows =
        sqlx::query("SELECT id, version FROM projects WHERE vault_id = $1 AND deleted_at IS NULL")
            .bind(vault_id.to_string())
            .fetch_all(&mut *tx)
            .await?;
    let mut live: BTreeMap<ProjectId, i64> = BTreeMap::new();
    for row in &rows {
        live.insert(
            parse_id(&row.try_get::<String, _>("id")?)?,
            row.try_get("version")?,
        );
    }
    if !live.keys().eq(projects.keys()) {
        let missing = live.keys().filter(|p| !projects.contains_key(p)).count();
        let unknown = projects.keys().filter(|p| !live.contains_key(p)).count();
        return Err(ApiError::conflict(format!(
            "a vault key rotation carries every live project of the vault: {missing} missing and {unknown} not live; sync and try again"
        )));
    }
    for (project, (sent, _)) in &projects {
        if Some(to_i64(*sent)?) != live.get(project).copied() {
            return Err(ApiError::conflict(format!(
                "project {project} changed while the vault key was being rotated: sync and try again"
            )));
        }
    }
    let now = now_ms();
    for (project, (_, wrapped)) in projects {
        sqlx::query(
            "UPDATE projects SET wrapped_key = $1, revision = $2, updated_at = $3 \
             WHERE id = $4 AND vault_id = $5",
        )
        .bind(wrapped)
        .bind(revision)
        .bind(now)
        .bind(project.to_string())
        .bind(vault_id.to_string())
        .execute(&mut *tx)
        .await?;
    }

    // The items sealed again, each as its next version under the same
    // item key; the old version moves to the history, as any write. What
    // it seals again of what the account already stores is never refused
    // for the vault-data quota (ADR 0048 §3.2): an account at its quota
    // must still be able to leave the classical key behind. Only what an
    // item grows past a re-seal's slack ([`RESEAL_SLACK`]) counts, so a
    // rotation cannot carry anything bigger in on the way.
    let keep = i64::from(limits.max_item_versions);
    let mut grown = 0i64;
    for item in &req.items {
        let row = sqlx::query(
            "SELECT version, CAST(COALESCE(LENGTH(overview), 0) + COALESCE(LENGTH(details), 0) \
             AS BIGINT) AS stored FROM items WHERE id = $1 AND vault_id = $2 AND purged_at IS NULL",
        )
        .bind(item.item_id.to_string())
        .bind(vault_id.to_string())
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Err(ApiError::conflict(format!(
                "item {} is not in this vault any more: sync and try again",
                item.item_id
            )));
        };
        let current: i64 = row.try_get("version")?;
        if to_i64(item.version)? != current + 1 {
            return Err(ApiError::conflict(format!(
                "item {} changed while the vault key was being rotated: sync and try again",
                item.item_id
            )));
        }
        let sent = crate::quota::len(item.overview.as_bytes())
            + crate::quota::len(item.details.as_bytes());
        let stored: i64 = row.try_get("stored")?;
        grown = grown.saturating_add((sent - stored - RESEAL_SLACK).max(0));
    }
    crate::quota::check(
        &mut tx,
        limits,
        &auth.account_id.to_string(),
        crate::quota::Delta {
            vault_bytes: grown,
            ..crate::quota::Delta::default()
        },
    )
    .await?;
    for item in &req.items {
        let id = item.item_id.to_string();
        let next = to_i64(item.version)?;
        sqlx::query(
            "INSERT INTO item_versions (item_id, version, project_id, wrapped_key, overview, \
             details, created_at, author_agent_id) SELECT id, version, project_id, wrapped_key, \
             overview, details, updated_at, author_agent_id FROM items WHERE id = $1",
        )
        .bind(&id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE items SET version = $1, overview = $2, details = $3, revision = $4, \
             updated_at = $5, author_agent_id = NULL WHERE id = $6",
        )
        .bind(next)
        .bind(item.overview.as_bytes().to_vec())
        .bind(item.details.as_bytes().to_vec())
        .bind(revision)
        .bind(now)
        .bind(&id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "DELETE FROM item_versions WHERE item_id = $1 AND version < $2 \
             AND version <> COALESCE((SELECT MAX(version) FROM item_versions \
             WHERE item_id = $1 AND author_agent_id IS NULL), 0)",
        )
        .bind(&id)
        .bind(next - keep)
        .execute(&mut *tx)
        .await?;
    }
    // The vault's metadata and its key: the `0x20` and the stage A wrap
    // beside it are gone from here on.
    sqlx::query(
        "UPDATE vaults SET version = $1, meta = $2, meta_revision = $3, updated_at = $4 WHERE id = $5",
    )
    .bind(new_version)
    .bind(req.meta.as_bytes().to_vec())
    .bind(revision)
    .bind(now)
    .bind(vault_id.to_string())
    .execute(&mut *tx)
    .await?;
    let updated = sqlx::query(
        "UPDATE vault_members SET shared_key = $1, shared_key_signature = $2, \
         shared_key_generation = $3, owner_wrap = NULL, owner_wrap_generation = NULL, \
         owner_wrap_signature = NULL, revision = $4, updated_at = $5 \
         WHERE vault_id = $6 AND member_type = $7 AND member_id = $8 AND revoked_at IS NULL",
    )
    .bind(req.shared_key.as_bytes().to_vec())
    .bind(req.signature.as_bytes().to_vec())
    .bind(i64::from(req.generation))
    .bind(revision)
    .bind(now)
    .bind(vault_id.to_string())
    .bind(MEMBER_ACCOUNT)
    .bind(auth.account_id.to_string())
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() != 1 {
        return Err(ApiError::Internal("owner row not updated".into()));
    }
    // Logged in the rotation's own transaction: the new key is never
    // stored without its event.
    let mut event = AuditEvent::new(ActorKind::Person, "vault.key_rotated");
    event.device_id = Some(auth.device_id);
    event.vault_id = Some(vault_id);
    event.outcome = Some(format!(
        "generation {}, {} projects, {} items",
        req.generation,
        live.len(),
        req.items.len()
    ));
    audit::append_in(&mut tx, auth.account_id, &mut event, now_ms()).await?;
    tx.commit().await?;
    state.notify(vault_id, crate::vaultdb::to_u64(revision));
    tracing::info!(
        account = %auth.account_id,
        vault = %vault_id,
        generation = req.generation,
        "vault key rotated to an owner wrap"
    );
    fetch_vault(&state, &auth, vault_id).await.map(Json)
}

/// The version of the first byte of every key a grant carries (`0x21`,
/// `0x23`).
fn key_versions(payload: &GrantPayload) -> impl Iterator<Item = u8> + '_ {
    payload
        .projects
        .iter()
        .map(|p| p.shared_key.as_bytes())
        .chain(payload.items.iter().map(|i| i.shared_key.as_bytes()))
        .map(|k| k.first().copied().unwrap_or_default())
}

/// Refuses (`400`) a blob sealed in format version 1 once `account`'s floor
/// is 2 (ADR 0057 stage B): after the cutover nothing new is sealed with a
/// classical key, whatever carries it (a device-link package `0x22`, a
/// secret request's proposal `0x25`, a sealed Postgres statement `0x29`).
/// `version` is the blob's first byte. Under the account's lock where the
/// route takes it, as `PUT /v1/account/format-floor` raises the floor.
pub(crate) async fn refuse_v1_after_floor<'e, E>(
    exec: E,
    account: AccountId,
    version: u8,
    field: &str,
) -> ApiResult<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Any>,
{
    if version != FORMAT_VERSION_V1 {
        return Ok(());
    }
    if format_floor(exec, account).await?.0 >= DEVICE_FORMAT_V2 {
        return Err(ApiError::bad_request(format!(
            "{field}: format version 1 after the account's post-quantum cutover (sealed in version 2 only)"
        )));
    }
    Ok(())
}

/// Whether a grant carries a key in a version other than 2 (`0x21`,
/// `0x23` in version 1): refused once the account's floor is 2.
pub(crate) fn grant_has_v1_keys(payload: &GrantPayload) -> bool {
    key_versions(payload).any(|v| v != FORMAT_VERSION_V2)
}

/// `PUT /v1/account/format-floor` ([`FormatFloor`]).
async fn raise_floor(
    State(state): State<AppState>,
    auth: Auth,
    ApiJson(req): ApiJson<FormatFloor>,
) -> ApiResult<Json<FormatFloorState>> {
    if !(DEVICE_FORMAT_V1..=MAX_FORMAT_VERSION_FLOOR).contains(&req.format_version_floor) {
        return Err(ApiError::bad_request(format!(
            "format_version_floor must be between {DEVICE_FORMAT_V1} and {MAX_FORMAT_VERSION_FLOOR}"
        )));
    }
    let mut tx = state.db().pool.begin().await?;
    crate::deletion::lock_account(&mut tx, auth.account_id).await?;
    let (floor, cutover_at) = format_floor(&mut *tx, auth.account_id).await?;
    if req.format_version_floor < floor {
        return Err(ApiError::conflict(format!(
            "the account's format version floor is {floor} and it is never lowered"
        )));
    }
    if req.format_version_floor == floor {
        return Ok(Json(FormatFloorState {
            format_version_floor: floor,
            cutover_at,
        }));
    }
    // 1. Every active device reads version 2.
    let behind = devices_behind(&mut tx, auth.account_id).await?;
    if behind > 0 {
        return Err(behind_message(behind));
    }
    // 2. Every vault the account owns (a deleted one waiting for its purge
    //    too) has its owner wrap as its only key.
    let rows = sqlx::query(
        "SELECT shared_key, owner_wrap FROM vault_members WHERE member_type = $1 \
         AND member_id = $2 AND role = 'owner' AND revoked_at IS NULL",
    )
    .bind(MEMBER_ACCOUNT)
    .bind(auth.account_id.to_string())
    .fetch_all(&mut *tx)
    .await?;
    let mut shared = 0;
    for row in &rows {
        let key: Vec<u8> = row.try_get("shared_key")?;
        let beside: Option<Vec<u8>> = row.try_get("owner_wrap")?;
        if !is_owner_wrap(&key) || beside.is_some() {
            shared += 1;
        }
    }
    if shared > 0 {
        return Err(ApiError::conflict(format!(
            "{shared} vault(s) of this account still hold an HPKE key (0x20): rotate their keys first"
        )));
    }
    // 3. Every active agent's grant holds version-2 keys only.
    let rows = sqlx::query(
        "SELECT grant_payload FROM agents WHERE account_id = $1 AND status = 'active' \
         AND grant_payload IS NOT NULL",
    )
    .bind(auth.account_id.to_string())
    .fetch_all(&mut *tx)
    .await?;
    let mut classical = 0;
    for row in &rows {
        let bytes: Vec<u8> = row.try_get("grant_payload")?;
        let payload: GrantPayload = serde_json::from_slice(&bytes)
            .map_err(|_| ApiError::Internal("corrupt grant payload".into()))?;
        if grant_has_v1_keys(&payload) {
            classical += 1;
        }
    }
    if classical > 0 {
        return Err(ApiError::conflict(format!(
            "{classical} active agent(s) still hold version-1 keys: grant them again in version 2 (or revoke them) first"
        )));
    }
    let now = now_ms();
    sqlx::query(
        "UPDATE accounts SET format_version_floor = $1, \
         pqc_cutover_at = COALESCE(pqc_cutover_at, $2) WHERE id = $3",
    )
    .bind(i64::from(req.format_version_floor))
    .bind(now)
    .bind(auth.account_id.to_string())
    .execute(&mut *tx)
    .await?;
    let mut event = AuditEvent::new(ActorKind::Person, "account.format_floor_raised");
    event.device_id = Some(auth.device_id);
    event.outcome = Some(format!("format version {}", req.format_version_floor));
    audit::append_in(&mut tx, auth.account_id, &mut event, now).await?;
    tx.commit().await?;
    tracing::info!(
        account = %auth.account_id,
        floor = req.format_version_floor,
        "account format version floor raised"
    );
    Ok(Json(FormatFloorState {
        format_version_floor: req.format_version_floor,
        cutover_at: cutover_at.or(Some(now)),
    }))
}
