//! OAuth token-state leases (ADR 0059 §3.3, layer 2).
//!
//! The server stores only the sealed companion blob (`0x17`) and coordinates
//! which replica may rotate it. It never sees a refresh token and the state
//! machine never writes `items`, `item_versions`, `overview` or `details`.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use klav_core::crypto::aead;
use klav_core::crypto::encoding::{FORMAT_VERSION_V1, Kind};
use klav_core::crypto::oauth::{MAX_TOKEN_STATE, TOKEN_STATE_BLOB_OVERHEAD};
use klav_core::ids::{AccountId, AgentId, ItemId, OAuthLeaseId, ProjectId, VaultId};
use klav_proto::agent::{
    OAuthCommitRequest, OAuthLeaseRequest, OAuthLeaseResponse, OAuthLeaseState,
    OAuthReauthRequiredRequest, OAuthReleaseRequest, OAuthStateBlob,
};
use klav_proto::audit::{ActorKind, AuditEvent};
use sqlx::Row;

use crate::agentauth::AgentAuth;
use crate::audit;
use crate::db::now_ms;
use crate::error::{ApiError, ApiJson, ApiResult};
use crate::session::{Auth, parse_id};
use crate::state::AppState;
use crate::vaultdb::{path_id, to_i64, to_u64};

pub(super) fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/agent/proxy/oauth-state/{item_id}/lease",
            post(proxy_lease),
        )
        .route(
            "/v1/agent/proxy/oauth-state/{item_id}/commit",
            post(proxy_commit),
        )
        .route(
            "/v1/agent/proxy/oauth-state/{item_id}/release",
            post(proxy_release),
        )
        .route(
            "/v1/agent/proxy/oauth-state/{item_id}/reauth-required",
            post(proxy_reauth_required),
        )
        .route(
            "/v1/account/items/{item_id}/oauth-lease",
            post(device_lease),
        )
        .route(
            "/v1/account/items/{item_id}/oauth-lease/release",
            post(device_release),
        )
}

const DEFAULT_LEASE_TTL_SECS: u32 = 30;
const MAX_LEASE_TTL_SECS: u32 = 120;
const INDETERMINATE_GRACE_MS: i64 = 60_000;
const MAX_ACCESS_TOKEN_TTL_MS: i64 = 86_400_000;

#[derive(Debug)]
struct StateRow {
    oauth_epoch: String,
    seq: i64,
    ciphertext: Option<Vec<u8>>,
    lease_state: OAuthLeaseState,
    lease_id: Option<String>,
    lease_holder_agent_id: Option<String>,
    lease_expires_at: Option<i64>,
    indeterminate_since: Option<i64>,
    last_access_expires_at: Option<i64>,
    recovery_used: i64,
    reauth_required_at: Option<i64>,
}

impl StateRow {
    fn absent(epoch: &str) -> Self {
        Self {
            oauth_epoch: epoch.to_owned(),
            seq: 0,
            ciphertext: None,
            lease_state: OAuthLeaseState::Idle,
            lease_id: None,
            lease_holder_agent_id: None,
            lease_expires_at: None,
            indeterminate_since: None,
            last_access_expires_at: None,
            recovery_used: 0,
            reauth_required_at: None,
        }
    }

    fn current(&self) -> Option<OAuthStateBlob> {
        let blob = self.ciphertext.clone()?;
        klav_proto::agent::OAuthEpoch::parse(&self.oauth_epoch).map(|oauth_epoch| OAuthStateBlob {
            oauth_epoch,
            seq: to_u64(self.seq),
            blob: klav_proto::Blob::new(blob),
        })
    }
}

fn state_response(status: StatusCode, body: OAuthLeaseResponse) -> Response {
    (status, Json(body)).into_response()
}

fn lease_body(
    state: OAuthLeaseState,
    lease_id: Option<OAuthLeaseId>,
    recovery: bool,
    current: Option<OAuthStateBlob>,
    retry_after_secs: Option<u64>,
) -> OAuthLeaseResponse {
    OAuthLeaseResponse {
        state,
        lease_id,
        recovery,
        current,
        retry_after_secs,
    }
}

fn check_state_blob(blob: &[u8]) -> ApiResult<()> {
    if blob.len() <= TOKEN_STATE_BLOB_OVERHEAD
        || blob.len() > TOKEN_STATE_BLOB_OVERHEAD + MAX_TOKEN_STATE
        || blob[0] != FORMAT_VERSION_V1
        || blob[1] != Kind::OAuthTokenState as u8
    {
        return Err(ApiError::bad_request(
            "blob must be a version-1 kind-0x17 OAuth token-state envelope of at most 16 KiB plaintext",
        ));
    }
    if blob.len() < 2 + aead::NONCE_LEN + aead::TAG_LEN + 1 {
        return Err(ApiError::bad_request("blob: truncated OAuth token state"));
    }
    Ok(())
}

async fn read_state(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    item_id: ItemId,
) -> ApiResult<Option<StateRow>> {
    let row = sqlx::query(
        "SELECT oauth_epoch, seq, ciphertext, lease_state, lease_id, lease_holder_agent_id, \
         lease_expires_at, indeterminate_since, last_access_expires_at, recovery_used, \
         reauth_required_at FROM item_oauth_state WHERE item_id = $1",
    )
    .bind(item_id.to_string())
    .fetch_optional(&mut **tx)
    .await?;
    let Some(row) = row else { return Ok(None) };
    let lease_state = OAuthLeaseState::parse(&row.try_get::<String, _>("lease_state")?)
        .ok_or_else(|| ApiError::Internal("corrupt OAuth lease state".into()))?;
    Ok(Some(StateRow {
        oauth_epoch: row.try_get("oauth_epoch")?,
        seq: row.try_get("seq")?,
        ciphertext: row.try_get("ciphertext")?,
        lease_state,
        lease_id: row.try_get("lease_id")?,
        lease_holder_agent_id: row.try_get("lease_holder_agent_id")?,
        lease_expires_at: row.try_get("lease_expires_at")?,
        indeterminate_since: row.try_get("indeterminate_since")?,
        last_access_expires_at: row.try_get("last_access_expires_at")?,
        recovery_used: row.try_get("recovery_used")?,
        reauth_required_at: row.try_get("reauth_required_at")?,
    }))
}

async fn write_state(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    item_id: ItemId,
    account: AccountId,
    row: &StateRow,
    now: i64,
) -> ApiResult<()> {
    sqlx::query(
        "INSERT INTO item_oauth_state (item_id, account_id, oauth_epoch, seq, ciphertext, \
         updated_at, updated_by_agent_id, lease_state, lease_id, lease_holder_agent_id, \
         lease_expires_at, indeterminate_since, last_access_expires_at, recovery_used, \
         reauth_required_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
    )
    .bind(item_id.to_string())
    .bind(account.to_string())
    .bind(&row.oauth_epoch)
    .bind(row.seq)
    .bind(row.ciphertext.clone())
    .bind(now)
    .bind::<Option<String>>(None)
    .bind(row.lease_state.as_str())
    .bind(&row.lease_id)
    .bind(&row.lease_holder_agent_id)
    .bind(row.lease_expires_at)
    .bind(row.indeterminate_since)
    .bind(row.last_access_expires_at)
    .bind(row.recovery_used)
    .bind(row.reauth_required_at)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn update_lease(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    item_id: ItemId,
    state: OAuthLeaseState,
    lease_id: Option<&str>,
    holder: Option<&str>,
    expires_at: Option<i64>,
    indeterminate_since: Option<i64>,
    last_access_expires_at: Option<i64>,
) -> ApiResult<()> {
    sqlx::query(
        "UPDATE item_oauth_state SET lease_state = $1, lease_id = $2, lease_holder_agent_id = $3, \
         lease_expires_at = $4, indeterminate_since = $5, last_access_expires_at = $6 \
         WHERE item_id = $7",
    )
    .bind(state.as_str())
    .bind(lease_id)
    .bind(holder)
    .bind(expires_at)
    .bind(indeterminate_since)
    .bind(last_access_expires_at)
    .bind(item_id.to_string())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[derive(Clone)]
struct ItemPlace {
    vault_id: VaultId,
    project_id: ProjectId,
    /// The OAuth epoch pinned on the item, independent of the companion
    /// state row that trash hard-deletes.
    oauth_epoch: Option<String>,
}

async fn live_item(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    account: AccountId,
    item_id: ItemId,
    now: i64,
) -> ApiResult<ItemPlace> {
    let row = sqlx::query(
        "SELECT i.vault_id, i.project_id, i.oauth_epoch FROM items i JOIN vaults v ON v.id = i.vault_id \
         WHERE i.id = $1 AND v.owner_account_id = $2 AND i.purged_at IS NULL \
         AND i.trashed_at IS NULL AND v.deleted_at IS NULL \
         AND (i.expires_at IS NULL OR i.expires_at > $3)",
    )
    .bind(item_id.to_string())
    .bind(account.to_string())
    .bind(now)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(ApiError::NotFound)?;
    Ok(ItemPlace {
        vault_id: parse_id(&row.try_get::<String, _>("vault_id")?)?,
        project_id: parse_id(&row.try_get::<String, _>("project_id")?)?,
        oauth_epoch: row.try_get("oauth_epoch")?,
    })
}

fn clamp_access_expiry(at: i64, now: i64) -> i64 {
    at.clamp(now, now.saturating_add(MAX_ACCESS_TOKEN_TTL_MS))
}

fn ttl_secs(requested: u32) -> ApiResult<u32> {
    if requested > MAX_LEASE_TTL_SECS {
        return Err(ApiError::bad_request(format!(
            "ttl_secs must be at most {MAX_LEASE_TTL_SECS}"
        )));
    }
    Ok(if requested == 0 {
        DEFAULT_LEASE_TTL_SECS
    } else {
        requested
    })
}

/// Runs the three-state lease machine inside a transaction that already
/// holds the account lock. `holder == None` is the person's device lease.
async fn take_lease(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    account: AccountId,
    item_id: ItemId,
    holder: Option<AgentId>,
    req: &OAuthLeaseRequest,
    now: i64,
) -> ApiResult<Response> {
    let stored = read_state(tx, item_id).await?;
    let exists = stored.is_some();
    let mut row = stored.unwrap_or_else(|| StateRow::absent(req.oauth_epoch.as_str()));
    if row.oauth_epoch != req.oauth_epoch.as_str() {
        // This is not a sequence conflict and must never be mistaken for
        // one: with a just-reconnected row there is no ciphertext whose
        // epoch could disambiguate the bare lease body. A coded conflict
        // tells the proxy to drop the stale epoch, reload the item and retry.
        return Err(ApiError::Coded(
            StatusCode::CONFLICT,
            klav_proto::ErrorCode::Conflict,
            "the OAuth epoch no longer matches the item's current connection".into(),
        ));
    }
    let expected = to_i64(req.expected_seq)?;
    if row.seq > expected {
        return Ok(state_response(
            StatusCode::CONFLICT,
            lease_body(row.lease_state, None, false, row.current(), None),
        ));
    }
    if row.lease_state == OAuthLeaseState::Leased
        && row.lease_expires_at.is_some_and(|expires| expires <= now)
    {
        row.lease_state = OAuthLeaseState::Indeterminate;
        row.indeterminate_since = Some(now);
        update_lease(
            tx,
            item_id,
            row.lease_state,
            row.lease_id.as_deref(),
            row.lease_holder_agent_id.as_deref(),
            row.lease_expires_at,
            row.indeterminate_since,
            row.last_access_expires_at,
        )
        .await?;
    }
    match row.lease_state {
        OAuthLeaseState::Leased => Ok(state_response(
            StatusCode::LOCKED,
            lease_body(row.lease_state, None, false, row.current(), Some(2)),
        )),
        OAuthLeaseState::Indeterminate => {
            let since = row.indeterminate_since.unwrap_or(now);
            let deadline = since
                .saturating_add(INDETERMINATE_GRACE_MS)
                .max(row.last_access_expires_at.unwrap_or(0));
            if now < deadline {
                let wait = u64::try_from(deadline.saturating_sub(now).saturating_add(999) / 1000)
                    .unwrap_or(u64::MAX);
                return Ok(state_response(
                    StatusCode::LOCKED,
                    lease_body(
                        row.lease_state,
                        None,
                        false,
                        row.current(),
                        Some(wait.max(2)),
                    ),
                ));
            }
            if row.recovery_used != 0 {
                return Err(ApiError::Coded(
                    StatusCode::CONFLICT,
                    klav_proto::ErrorCode::OAuthReauthRequired,
                    "the one-shot OAuth recovery lease was already used: reconnect the item".into(),
                ));
            }
            lease_now(tx, account, item_id, holder, req, now, row, true, exists).await
        }
        OAuthLeaseState::Idle => {
            lease_now(tx, account, item_id, holder, req, now, row, false, exists).await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn lease_now(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    account: AccountId,
    item_id: ItemId,
    holder: Option<AgentId>,
    req: &OAuthLeaseRequest,
    now: i64,
    mut row: StateRow,
    recovery: bool,
    exists: bool,
) -> ApiResult<Response> {
    let ttl = ttl_secs(req.ttl_secs)?;
    let lease_id = OAuthLeaseId::generate();
    let expires = now.saturating_add(i64::from(ttl) * 1000);
    let last_access = row
        .last_access_expires_at
        .into_iter()
        .chain(
            req.current_access_expires_at
                .map(|at| clamp_access_expiry(at, now)),
        )
        .max();
    row.lease_state = OAuthLeaseState::Leased;
    row.lease_id = Some(lease_id.to_string());
    let holder_text = holder.map(|a| a.to_string());
    row.lease_holder_agent_id = holder_text.clone();
    row.lease_expires_at = Some(expires);
    row.indeterminate_since = None;
    row.last_access_expires_at = last_access;
    if recovery {
        sqlx::query("UPDATE item_oauth_state SET recovery_used = 1 WHERE item_id = $1")
            .bind(item_id.to_string())
            .execute(&mut **tx)
            .await?;
    }
    if exists {
        update_lease(
            tx,
            item_id,
            row.lease_state,
            row.lease_id.as_deref(),
            holder_text.as_deref(),
            row.lease_expires_at,
            row.indeterminate_since,
            row.last_access_expires_at,
        )
        .await?;
    } else {
        write_state(tx, item_id, account, &row, now).await?;
        // The pin survives the state row's hard deletion on trash, so a
        // stale replica cannot re-pin an old epoch after a restore.
        sqlx::query("UPDATE items SET oauth_epoch = $1 WHERE id = $2")
            .bind(&row.oauth_epoch)
            .bind(item_id.to_string())
            .execute(&mut **tx)
            .await?;
    }
    Ok(state_response(
        StatusCode::OK,
        lease_body(
            row.lease_state,
            Some(lease_id),
            recovery,
            row.current(),
            None,
        ),
    ))
}

fn proxy_oauth_profile(
    grant: &crate::routes::agent_access::Grant,
    item_id: ItemId,
    rotating: bool,
) -> bool {
    grant.profiles.iter().any(|p| {
        p.item_id == Some(item_id)
            && p.oauth
                .as_ref()
                .is_some_and(|o| !rotating || o.rotating_refresh)
    })
}

fn check_proxy_grant(
    grant: &crate::routes::agent_access::Grant,
    item_id: ItemId,
    rotating: bool,
    now: i64,
) -> ApiResult<()> {
    if !proxy_oauth_profile(grant, item_id, rotating) {
        return Err(ApiError::Forbidden);
    }
    crate::routes::agent_access::refuse_if_policy_expired(&grant.policy, now)
}

/// The grant in force under the account lock that serializes grant
/// replacement and the OAuth state write/audit row.
async fn revalidate_proxy_grant(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    agent: AgentId,
    item_id: ItemId,
    rotating: bool,
    now: i64,
) -> ApiResult<()> {
    let current = crate::routes::agent_access::grant_of_in(tx, agent).await?;
    check_proxy_grant(&current, item_id, rotating, now)
}

fn refuse_stale_pinned_epoch(place: &ItemPlace, requested: &str) -> ApiResult<()> {
    if place
        .oauth_epoch
        .as_deref()
        .is_some_and(|pinned| pinned != requested)
    {
        return Err(ApiError::conflict(
            "oauth_epoch does not match the item's pinned OAuth epoch",
        ));
    }
    Ok(())
}

async fn proxy_lease(
    State(state): State<AppState>,
    Path(item_id): Path<String>,
    auth: AgentAuth,
) -> ApiResult<Response> {
    let item_id: ItemId = path_id(&item_id)?;
    let req: OAuthLeaseRequest = auth.logged_json()?;
    crate::routes::account::require_oauth_profiles(&state.db().pool, auth.account_id).await?;
    let grant = crate::routes::agent_access::load_grant(&state, &auth).await?;
    let now = now_ms();
    check_proxy_grant(&grant, item_id, true, now)?;
    let mut tx = state.db().pool.begin().await?;
    if !crate::deletion::lock_account(&mut tx, auth.account_id).await? {
        return Err(ApiError::Unauthorized);
    }
    crate::agentauth::still_active(&mut *tx, auth.agent_id, auth.account_id, now).await?;
    crate::deletion::refuse_if_deleting(&mut *tx, auth.account_id).await?;
    crate::pause::refuse_if_paused(&mut *tx, auth.account_id, auth.agent_id, now).await?;
    revalidate_proxy_grant(&mut tx, auth.agent_id, item_id, true, now).await?;
    let place = live_item(&mut tx, auth.account_id, item_id, now).await?;
    refuse_stale_pinned_epoch(&place, req.oauth_epoch.as_str())?;
    let response = take_lease(
        &mut tx,
        auth.account_id,
        item_id,
        Some(auth.agent_id),
        &req,
        now,
    )
    .await?;
    tx.commit().await?;
    Ok(response)
}

fn event(
    auth: &AgentAuth,
    action: &str,
    place: ItemPlace,
    item_id: ItemId,
    outcome: Option<&str>,
) -> AuditEvent {
    let mut event = AuditEvent::new(ActorKind::Agent, action);
    event.agent_id = Some(auth.agent_id);
    event.vault_id = Some(place.vault_id);
    event.project_id = Some(place.project_id);
    event.item_id = Some(item_id);
    event.outcome = outcome.map(str::to_owned);
    event.agent_proof = Some(auth.proof.clone());
    event
}

async fn proxy_commit(
    State(state): State<AppState>,
    Path(item_id): Path<String>,
    auth: AgentAuth,
) -> ApiResult<StatusCode> {
    let item_id: ItemId = path_id(&item_id)?;
    let req: OAuthCommitRequest = auth.json()?;
    crate::routes::account::require_oauth_profiles(&state.db().pool, auth.account_id).await?;
    check_state_blob(req.blob.as_bytes())?;
    let grant = crate::routes::agent_access::load_grant(&state, &auth).await?;
    let now = now_ms();
    check_proxy_grant(&grant, item_id, true, now)?;
    let mut tx = state.db().pool.begin().await?;
    if !crate::deletion::lock_account(&mut tx, auth.account_id).await? {
        return Err(ApiError::Unauthorized);
    }
    crate::agentauth::still_active(&mut *tx, auth.agent_id, auth.account_id, now).await?;
    crate::deletion::refuse_if_deleting(&mut *tx, auth.account_id).await?;
    crate::pause::refuse_if_paused(&mut *tx, auth.account_id, auth.agent_id, now).await?;
    revalidate_proxy_grant(&mut tx, auth.agent_id, item_id, true, now).await?;
    let place = live_item(&mut tx, auth.account_id, item_id, now).await?;
    let row = read_state(&mut tx, item_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let holder = row
        .lease_holder_agent_id
        .as_deref()
        .and_then(|id| id.parse::<AgentId>().ok());
    let valid = matches!(
        row.lease_state,
        OAuthLeaseState::Leased | OAuthLeaseState::Indeterminate
    ) && holder == Some(auth.agent_id)
        && row.lease_id.as_deref() == Some(req.lease_id.to_string().as_str())
        && row.oauth_epoch == req.oauth_epoch.as_str()
        && row.seq.checked_add(1) == Some(to_i64(req.seq)?);
    if !valid {
        return Err(ApiError::conflict(
            "the OAuth lease, epoch or sequence does not match the stored state",
        ));
    }
    sqlx::query(
        "UPDATE item_oauth_state SET seq = $1, ciphertext = $2, updated_at = $3, \
         updated_by_agent_id = $4, lease_state = 'idle', lease_id = NULL, \
         lease_holder_agent_id = NULL, lease_expires_at = NULL, indeterminate_since = NULL, \
         last_access_expires_at = $5, recovery_used = 0, reauth_required_at = NULL WHERE item_id = $6",
    )
    .bind(to_i64(req.seq)?)
    .bind(req.blob.as_bytes().to_vec())
    .bind(now)
    .bind(auth.agent_id.to_string())
    .bind(clamp_access_expiry(req.access_expires_at, now))
    .bind(item_id.to_string())
    .execute(&mut *tx)
    .await?;
    let mut event = event(&auth, "oauth.committed", place, item_id, None);
    audit::append_in(&mut tx, auth.account_id, &mut event, now).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn proxy_release(
    State(state): State<AppState>,
    Path(item_id): Path<String>,
    auth: AgentAuth,
) -> ApiResult<StatusCode> {
    let item_id: ItemId = path_id(&item_id)?;
    let req: OAuthReleaseRequest = auth.logged_json()?;
    crate::routes::account::require_oauth_profiles(&state.db().pool, auth.account_id).await?;
    let grant = crate::routes::agent_access::load_grant(&state, &auth).await?;
    let now = now_ms();
    check_proxy_grant(&grant, item_id, true, now)?;
    let mut tx = state.db().pool.begin().await?;
    if !crate::deletion::lock_account(&mut tx, auth.account_id).await? {
        return Err(ApiError::Unauthorized);
    }
    crate::agentauth::still_active(&mut *tx, auth.agent_id, auth.account_id, now).await?;
    crate::deletion::refuse_if_deleting(&mut *tx, auth.account_id).await?;
    crate::pause::refuse_if_paused(&mut *tx, auth.account_id, auth.agent_id, now).await?;
    revalidate_proxy_grant(&mut tx, auth.agent_id, item_id, true, now).await?;
    live_item(&mut tx, auth.account_id, item_id, now).await?;
    let row = read_state(&mut tx, item_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let holder = row
        .lease_holder_agent_id
        .as_deref()
        .and_then(|id| id.parse::<AgentId>().ok());
    let valid = matches!(
        row.lease_state,
        OAuthLeaseState::Leased | OAuthLeaseState::Indeterminate
    ) && holder == Some(auth.agent_id)
        && row.lease_id.as_deref() == Some(req.lease_id.to_string().as_str())
        && row.oauth_epoch == req.oauth_epoch.as_str();
    if !valid {
        return Err(ApiError::conflict(
            "the OAuth lease or epoch does not match the stored state",
        ));
    }
    sqlx::query(
        "UPDATE item_oauth_state SET lease_state = 'idle', lease_id = NULL, \
         lease_holder_agent_id = NULL, lease_expires_at = NULL, indeterminate_since = NULL \
         WHERE item_id = $1",
    )
    .bind(item_id.to_string())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn proxy_reauth_required(
    State(state): State<AppState>,
    Path(item_id): Path<String>,
    auth: AgentAuth,
) -> ApiResult<StatusCode> {
    let item_id: ItemId = path_id(&item_id)?;
    let req: OAuthReauthRequiredRequest = auth.logged_json()?;
    crate::routes::account::require_oauth_profiles(&state.db().pool, auth.account_id).await?;
    let grant = crate::routes::agent_access::load_grant(&state, &auth).await?;
    let now = now_ms();
    check_proxy_grant(&grant, item_id, false, now)?;
    let mut tx = state.db().pool.begin().await?;
    if !crate::deletion::lock_account(&mut tx, auth.account_id).await? {
        return Err(ApiError::Unauthorized);
    }
    crate::agentauth::still_active(&mut *tx, auth.agent_id, auth.account_id, now).await?;
    crate::deletion::refuse_if_deleting(&mut *tx, auth.account_id).await?;
    crate::pause::refuse_if_paused(&mut *tx, auth.account_id, auth.agent_id, now).await?;
    revalidate_proxy_grant(&mut tx, auth.agent_id, item_id, false, now).await?;
    let place = live_item(&mut tx, auth.account_id, item_id, now).await?;
    refuse_stale_pinned_epoch(&place, req.oauth_epoch.as_str())?;
    let row = read_state(&mut tx, item_id).await?;
    if let Some(row) = &row {
        if row.oauth_epoch != req.oauth_epoch.as_str() {
            return Err(ApiError::conflict(
                "oauth_epoch does not match the stored OAuth state",
            ));
        }
        if row.reauth_required_at.is_some() {
            tx.commit().await?;
            return Ok(StatusCode::NO_CONTENT);
        }
        sqlx::query("UPDATE item_oauth_state SET reauth_required_at = $1 WHERE item_id = $2")
            .bind(now)
            .bind(item_id.to_string())
            .execute(&mut *tx)
            .await?;
    } else {
        let mut row = StateRow::absent(req.oauth_epoch.as_str());
        row.reauth_required_at = Some(now);
        write_state(&mut tx, item_id, auth.account_id, &row, now).await?;
        sqlx::query("UPDATE items SET oauth_epoch = $1 WHERE id = $2")
            .bind(&row.oauth_epoch)
            .bind(item_id.to_string())
            .execute(&mut *tx)
            .await?;
    }
    let mut event = event(&auth, "oauth.reauth_required", place, item_id, None);
    audit::append_in(&mut tx, auth.account_id, &mut event, now).await?;
    tx.commit().await?;
    state.push(
        auth.account_id,
        crate::push::PushKind::OAuthReauth,
        item_id.to_string(),
    );
    Ok(StatusCode::NO_CONTENT)
}

async fn device_lease(
    State(state): State<AppState>,
    auth: Auth,
    Path(item_id): Path<String>,
    ApiJson(req): ApiJson<OAuthLeaseRequest>,
) -> ApiResult<Response> {
    let item_id: ItemId = path_id(&item_id)?;
    crate::routes::account::require_oauth_profiles(&state.db().pool, auth.account_id).await?;
    let now = now_ms();
    let mut tx = state.db().pool.begin().await?;
    if !crate::deletion::lock_account(&mut tx, auth.account_id).await? {
        return Err(ApiError::Unauthorized);
    }
    crate::deletion::refuse_if_deleting(&mut *tx, auth.account_id).await?;
    let place = live_item(&mut tx, auth.account_id, item_id, now).await?;
    refuse_stale_pinned_epoch(&place, req.oauth_epoch.as_str())?;
    let response = take_lease(&mut tx, auth.account_id, item_id, None, &req, now).await?;
    tx.commit().await?;
    Ok(response)
}

async fn device_release(
    State(state): State<AppState>,
    auth: Auth,
    Path(item_id): Path<String>,
    ApiJson(req): ApiJson<OAuthReleaseRequest>,
) -> ApiResult<StatusCode> {
    let item_id: ItemId = path_id(&item_id)?;
    crate::routes::account::require_oauth_profiles(&state.db().pool, auth.account_id).await?;
    let now = now_ms();
    let mut tx = state.db().pool.begin().await?;
    if !crate::deletion::lock_account(&mut tx, auth.account_id).await? {
        return Err(ApiError::Unauthorized);
    }
    crate::deletion::refuse_if_deleting(&mut *tx, auth.account_id).await?;
    live_item(&mut tx, auth.account_id, item_id, now).await?;
    let row = read_state(&mut tx, item_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let valid = matches!(
        row.lease_state,
        OAuthLeaseState::Leased | OAuthLeaseState::Indeterminate
    ) && row.lease_holder_agent_id.is_none()
        && row.lease_id.as_deref() == Some(req.lease_id.to_string().as_str())
        && row.oauth_epoch == req.oauth_epoch.as_str();
    if !valid {
        return Err(ApiError::conflict(
            "the OAuth lease or epoch does not match the stored state",
        ));
    }
    sqlx::query(
        "UPDATE item_oauth_state SET lease_state = 'idle', lease_id = NULL, \
         lease_holder_agent_id = NULL, lease_expires_at = NULL, indeterminate_since = NULL \
         WHERE item_id = $1",
    )
    .bind(item_id.to_string())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Whether `lease_id` names the person's device lease on `item_id` inside
/// `tx`, and the lease's epoch and sequence. Used by `UpdateItem`'s atomic
/// re-seal; the update itself commits under the same vault/account locks.
pub(crate) async fn device_lease_valid(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    item_id: ItemId,
    lease_id: OAuthLeaseId,
    oauth_epoch: &str,
    now: i64,
) -> ApiResult<bool> {
    let Some(row) = read_state(tx, item_id).await? else {
        return Ok(false);
    };
    Ok(row.lease_state == OAuthLeaseState::Leased
        && row.lease_expires_at.is_some_and(|expires| expires > now)
        && row.lease_holder_agent_id.is_none()
        && row.lease_id.as_deref() == Some(lease_id.to_string().as_str())
        && row.oauth_epoch == oauth_epoch)
}

/// Atomically stores a device-resealed state inside an `UpdateItem` write.
pub(crate) async fn commit_reseal(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    item_id: ItemId,
    reseal: &klav_proto::agent::OAuthStateReseal,
    now: i64,
) -> ApiResult<()> {
    check_state_blob(reseal.blob.as_bytes())?;
    if Some(reseal.seq) != reseal.expected_seq.checked_add(1) {
        return Err(ApiError::bad_request(
            "oauth_state.seq must be exactly expected_seq + 1",
        ));
    }
    if !device_lease_valid(
        tx,
        item_id,
        reseal.lease_id,
        reseal.oauth_epoch.as_str(),
        now,
    )
    .await?
    {
        return Err(ApiError::conflict(
            "oauth_state does not match the device OAuth lease",
        ));
    }
    let row = read_state(tx, item_id).await?.ok_or(ApiError::NotFound)?;
    if row.ciphertext.is_none() {
        return Err(ApiError::conflict(
            "the item has no OAuth token state to re-seal",
        ));
    }
    if row.seq != to_i64(reseal.expected_seq)? {
        return Err(ApiError::conflict(
            "oauth_state.expected_seq is not the stored sequence",
        ));
    }
    sqlx::query(
        "UPDATE item_oauth_state SET seq = $1, ciphertext = $2, updated_at = $3, \
         updated_by_agent_id = NULL, lease_state = 'idle', lease_id = NULL, \
         lease_holder_agent_id = NULL, lease_expires_at = NULL, indeterminate_since = NULL \
         WHERE item_id = $4",
    )
    .bind(to_i64(reseal.seq)?)
    .bind(reseal.blob.as_bytes().to_vec())
    .bind(now)
    .bind(item_id.to_string())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Deletes the OAuth companion state of an item inside an existing write.
pub(crate) async fn delete_state(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    item_id: ItemId,
) -> ApiResult<()> {
    sqlx::query("DELETE FROM item_oauth_state WHERE item_id = $1")
        .bind(item_id.to_string())
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Atomically replaces the companion state on a reconnect: the new epoch
/// starts empty at sequence zero, with no lease, recovery or re-authentication
/// latch. A replica presenting the old epoch now conflicts and can never pin
/// it back.
pub(crate) async fn reset_state(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    item_id: ItemId,
    new_epoch: &str,
    now: i64,
) -> ApiResult<()> {
    if !klav_core::crypto::oauth::oauth_epoch_ok(new_epoch) {
        return Err(ApiError::bad_request(
            "reset_oauth_epoch must be 32 lowercase hexadecimal characters",
        ));
    }
    if let Some(row) = read_state(tx, item_id).await?
        && row.oauth_epoch == new_epoch
    {
        return Err(ApiError::conflict(
            "reset_oauth_epoch must differ from the stored OAuth epoch",
        ));
    }
    let owner: String = sqlx::query_scalar(
        "SELECT v.owner_account_id FROM items i JOIN vaults v ON v.id = i.vault_id \
         WHERE i.id = $1",
    )
    .bind(item_id.to_string())
    .fetch_one(&mut **tx)
    .await?;
    let account: AccountId = parse_id(&owner)?;
    sqlx::query("DELETE FROM item_oauth_state WHERE item_id = $1")
        .bind(item_id.to_string())
        .execute(&mut **tx)
        .await?;
    let mut row = StateRow::absent(new_epoch);
    row.lease_state = OAuthLeaseState::Idle;
    write_state(tx, item_id, account, &row, now).await?;
    sqlx::query("UPDATE items SET oauth_epoch = $1 WHERE id = $2")
        .bind(new_epoch)
        .bind(item_id.to_string())
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Whether the companion state still exists as ciphertext, for an item-key
/// rotation. A rotation that carries one must either reset the state or bring
/// its re-seal under the person's device lease; a live proxy lease conflicts
/// before the item write starts.
pub(crate) async fn check_key_rotation(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    item_id: ItemId,
    reset: bool,
    reseal: Option<&klav_proto::agent::OAuthStateReseal>,
    now: i64,
) -> ApiResult<()> {
    let Some(row) = read_state(tx, item_id).await? else {
        return Ok(());
    };
    let proxy_holds = row.lease_holder_agent_id.is_some()
        && matches!(
            row.lease_state,
            OAuthLeaseState::Leased | OAuthLeaseState::Indeterminate
        );
    if proxy_holds && !reset {
        return Err(ApiError::conflict(
            "an OAuth proxy lease is active: rotate the item key after it commits or releases",
        ));
    }
    if row.ciphertext.is_none() || reset {
        return Ok(());
    }
    let Some(reseal) = reseal else {
        return Err(ApiError::conflict(
            "the item has OAuth token state: rotate its key with oauth_state or reset_oauth_state",
        ));
    };
    if !device_lease_valid(
        tx,
        item_id,
        reseal.lease_id,
        reseal.oauth_epoch.as_str(),
        now,
    )
    .await?
    {
        return Err(ApiError::conflict(
            "oauth_state does not match the device OAuth lease",
        ));
    }
    Ok(())
}

/// Current token state for an OAuth proxy access answer, if one is stored.
pub(crate) async fn current_state(
    state: &AppState,
    item_id: ItemId,
) -> ApiResult<Option<OAuthStateBlob>> {
    let row =
        sqlx::query("SELECT oauth_epoch, seq, ciphertext FROM item_oauth_state WHERE item_id = $1")
            .bind(item_id.to_string())
            .fetch_optional(&state.db().pool)
            .await?;
    let Some(row) = row else { return Ok(None) };
    let ciphertext: Option<Vec<u8>> = row.try_get("ciphertext")?;
    let Some(ciphertext) = ciphertext else {
        return Ok(None);
    };
    let epoch: String = row.try_get("oauth_epoch")?;
    let Some(oauth_epoch) = klav_proto::agent::OAuthEpoch::parse(&epoch) else {
        return Err(ApiError::Internal("corrupt OAuth epoch".into()));
    };
    Ok(Some(OAuthStateBlob {
        oauth_epoch,
        seq: to_u64(row.try_get("seq")?),
        blob: klav_proto::Blob::new(ciphertext),
    }))
}
