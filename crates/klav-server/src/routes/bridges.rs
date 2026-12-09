//! A private bridge's attaches and conflicts, as the credential proxy
//! reports them (ADR 0058 §2.3, §7). Two routes, each signed by the proxy
//! (spec §13.3) and logged with its body:
//!
//! * `POST /v1/agent/bridge/attached` → `bridge.connected`. The proxy
//!   verified the bridge's signed attach on its channel and forwards it
//!   whole, so the person's log checks both signatures (audit B3). The proxy
//!   answers the bridge's upgrade only after this.
//! * `POST /v1/agent/bridge/conflict` → `bridge.conflict`, and a push to
//!   the person's phones: two live instances of one bridge attached, and the
//!   proxy closed both.
//!
//! What the server checks, all under the account's lock (the one every log
//! append, pause, grant and revocation takes):
//!
//! * the account's `private_bridges` switch is on (`400
//!   private_bridges_off`, before anything else);
//! * the proxy is still an active agent, the account is not being deleted
//!   and the proxy is not paused (an attach only). A conflict is logged
//!   whatever the bridge's state while the proxy is active and unpaused;
//!   while the proxy or the account is paused, `AgentAuth` refuses it with
//!   `403 agents_paused` before it gets here;
//! * the bridge is in the proxy's own grant (`bridges`, signed by the
//!   account), `403` otherwise;
//! * for an attach: the bridge is an active agent of the account (`403
//!   bridge_revoked`, after which the proxy tells the bridge to stop
//!   retrying), not paused, alone or with every agent (`403
//!   agents_paused`), with the identity the grant names; the attach is in
//!   its format, signed by that identity for this account and proxy, for
//!   at least one target the grant lists (the proxy serves only those),
//!   within ±5 minutes of the server's clock, and
//!   its nonce was never reported before (`409`), so not even a proxy can
//!   log one attach twice.
//!
//! The server never sees a target's address: the grant and the attach name
//! targets only by their logical names.

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use klav_core::crypto::identity::PublicIdentity;
use klav_core::ids::{AccountId, AgentId};
use klav_proto::ErrorCode;
use klav_proto::agent::{AgentStatus, BridgeGrant, GrantPayload};
use klav_proto::audit::{ActorKind, AuditEvent};
use klav_proto::bridge::{
    ATTACH_CLOCK_SKEW_MS, BridgeAttachedRequest, BridgeConflictRequest, PATH_ATTACHED,
    PATH_CONFLICT,
};
use klav_proto::sandbox::is_json_object;
use sqlx::Row;

use crate::agentauth::{AgentAuth, effective_status};
use crate::audit;
use crate::db::now_ms;
use crate::error::{ApiError, ApiResult};
use crate::push::PushKind;
use crate::routes::sandboxes::{Tx, lock_account};
use crate::state::AppState;

/// An attach's nonce is kept past its clock window on both sides, plus a
/// margin for the clock reads and the purge in between: an older attach is
/// refused by its time anyway.
const ATTACH_NONCE_TTL_MS: i64 = 2 * (ATTACH_CLOCK_SKEW_MS as i64) + 1000;

pub(super) fn router() -> Router<AppState> {
    Router::new()
        .route(PATH_ATTACHED, post(attached))
        .route(PATH_CONFLICT, post(conflict))
}

/// `403 forbidden` with a reason the proxy may see.
fn not_in_grant(bridge: AgentId) -> ApiError {
    ApiError::Coded(
        StatusCode::FORBIDDEN,
        ErrorCode::Forbidden,
        format!("bridge {bridge} is not a bridge of this proxy's grant"),
    )
}

/// Whether the private bridge `bridge` still works (ADR 0058 §2.3): an
/// active agent of `account` (`403 bridge_revoked` if it is revoked,
/// denied, lapsed or not an agent of the account), and not paused, alone
/// or with every agent (`403 agents_paused`). Run under the account's lock
/// when it guards a write or an allowed action, so a revocation or a pause
/// committed before it is seen.
pub(crate) async fn bridge_works(
    conn: &mut sqlx::AnyConnection,
    account: AccountId,
    bridge: AgentId,
    now: i64,
) -> ApiResult<()> {
    let row =
        sqlx::query("SELECT status, expires_at FROM agents WHERE id = $1 AND account_id = $2")
            .bind(bridge.to_string())
            .bind(account.to_string())
            .fetch_optional(&mut *conn)
            .await?;
    let active = match row {
        Some(row) => {
            effective_status(
                &row.try_get::<String, _>("status")?,
                row.try_get("expires_at")?,
                now,
            )? == AgentStatus::Active
        }
        None => false,
    };
    if !active {
        return Err(ApiError::bridge_revoked());
    }
    crate::pause::refuse_if_paused(&mut *conn, account, bridge, now).await
}

/// The bridge `bridge` as the proxy's current grant lists it (`403`
/// otherwise). Read under the account's lock, so a grant written before it
/// is the one the event is checked against in the log.
async fn listed_bridge(
    tx: &mut Tx<'_>,
    auth: &AgentAuth,
    bridge: AgentId,
) -> ApiResult<BridgeGrant> {
    let payload: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT grant_payload FROM agents WHERE id = $1")
            .bind(auth.agent_id.to_string())
            .fetch_optional(&mut **tx)
            .await?
            .flatten();
    let Some(payload) = payload else {
        return Err(not_in_grant(bridge));
    };
    let grant: GrantPayload = serde_json::from_slice(&payload)
        .map_err(|_| ApiError::Internal("corrupt grant payload".into()))?;
    grant
        .bridges
        .into_iter()
        .find(|b| b.agent_id == bridge)
        .ok_or_else(|| not_in_grant(bridge))
}

/// The proxy's event, with its signed request (and body), about `bridge`.
fn event(auth: &AgentAuth, action: &str, bridge: AgentId) -> AuditEvent {
    let mut event = AuditEvent::new(ActorKind::Agent, action);
    event.agent_id = Some(auth.agent_id);
    event.bridge_id = Some(bridge);
    event.agent_proof = Some(auth.proof.clone());
    event
}

/// `POST /v1/agent/bridge/attached`: `bridge.connected`.
async fn attached(State(state): State<AppState>, auth: AgentAuth) -> ApiResult<StatusCode> {
    crate::routes::account::require_private_bridges(&state.db().pool, auth.account_id).await?;
    let req: BridgeAttachedRequest = auth.logged_json()?;
    // One shape: serde also reads the struct from an array, which the log
    // verifier refuses.
    if !is_json_object(&auth.body) {
        return Err(ApiError::bad_request("an attach report is a JSON object"));
    }
    req.check_format().map_err(ApiError::bad_request)?;
    let attach = &req.attach;
    let bridge = attach.bridge_agent_id;
    let now = now_ms();
    if !attach.fresh_at(u64::try_from(now).unwrap_or(0)) {
        return Err(ApiError::bad_request(
            "the attach's at_ms is more than 5 minutes from the server's clock: check the bridge's clock",
        ));
    }
    let mut tx = state.db().pool.begin().await?;
    lock_account(&mut tx, auth.account_id).await?;
    crate::routes::sandboxes::proxy_may_act(&mut tx, &auth, now).await?;
    let listed = listed_bridge(&mut tx, &auth, bridge).await?;
    bridge_works(&mut tx, auth.account_id, bridge, now).await?;
    // The grant's identity is the one the proxy checked, and the one the
    // log checks; the server checked it was the registered one when it
    // took the grant (`check_bridge`), and an agent's key never changes.
    let stored: Vec<u8> = sqlx::query_scalar("SELECT public_identity FROM agents WHERE id = $1")
        .bind(bridge.to_string())
        .fetch_one(&mut *tx)
        .await?;
    if stored != listed.public_identity.as_bytes() {
        return Err(ApiError::Coded(
            StatusCode::FORBIDDEN,
            ErrorCode::Forbidden,
            "the bridge's identity in this proxy's grant is not the one it registered".into(),
        ));
    }
    let identity = PublicIdentity::decode(listed.public_identity.as_bytes())
        .map_err(|_| ApiError::Internal("corrupt bridge identity in a grant".into()))?;
    req.verify(&identity, auth.account_id, auth.agent_id)
        .map_err(|e| ApiError::Coded(StatusCode::FORBIDDEN, ErrorCode::Forbidden, e))?;
    // At least one target the grant lists: the proxy serves only those
    // (`attached ∩ granted`), so a target the person took off the grant
    // never keeps the bridge's others from attaching.
    if !listed.serves_any(&attach.targets) {
        return Err(ApiError::Coded(
            StatusCode::FORBIDDEN,
            ErrorCode::Forbidden,
            "the bridge serves no target this proxy's grant lists for it".into(),
        ));
    }
    // Single use: the bridge's nonce, kept past the attach's window.
    sqlx::query("DELETE FROM bridge_attach_nonces WHERE bridge_agent_id = $1 AND expires_at <= $2")
        .bind(bridge.to_string())
        .bind(now)
        .execute(&mut *tx)
        .await?;
    let stored = sqlx::query(
        "INSERT INTO bridge_attach_nonces (bridge_agent_id, nonce, expires_at) \
         VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
    )
    .bind(bridge.to_string())
    .bind(attach.nonce.to_text())
    .bind(now.saturating_add(ATTACH_NONCE_TTL_MS))
    .execute(&mut *tx)
    .await?;
    if stored.rows_affected() == 0 {
        tracing::warn!(proxy = %auth.agent_id, bridge = %bridge, "replayed bridge attach rejected");
        return Err(ApiError::conflict(
            "this attach was already reported: a bridge signs a new nonce for each connection",
        ));
    }
    let mut event = event(&auth, "bridge.connected", bridge);
    audit::append_in(&mut tx, auth.account_id, &mut event, now).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/agent/bridge/conflict`: `bridge.conflict`, and a push to the
/// person's phones with the bridge's ID only.
async fn conflict(State(state): State<AppState>, auth: AgentAuth) -> ApiResult<StatusCode> {
    crate::routes::account::require_private_bridges(&state.db().pool, auth.account_id).await?;
    let req: BridgeConflictRequest = auth.logged_json()?;
    if !is_json_object(&auth.body) {
        return Err(ApiError::bad_request("a conflict report is a JSON object"));
    }
    req.check_format().map_err(ApiError::bad_request)?;
    let bridge = req.bridge_agent_id;
    let now = now_ms();
    let mut tx = state.db().pool.begin().await?;
    lock_account(&mut tx, auth.account_id).await?;
    // Only the proxy's status: a conflict is a warning to the person, logged
    // whatever the bridge's state, even during a pause the extractor let
    // through.
    crate::agentauth::still_active(&mut *tx, auth.agent_id, auth.account_id, now).await?;
    listed_bridge(&mut tx, &auth, bridge).await?;
    let ours: Option<String> =
        sqlx::query_scalar("SELECT id FROM agents WHERE id = $1 AND account_id = $2")
            .bind(bridge.to_string())
            .bind(auth.account_id.to_string())
            .fetch_optional(&mut *tx)
            .await?;
    if ours.is_none() {
        return Err(not_in_grant(bridge));
    }
    let mut event = event(&auth, "bridge.conflict", bridge);
    audit::append_in(&mut tx, auth.account_id, &mut event, now).await?;
    tx.commit().await?;
    state.push(
        auth.account_id,
        PushKind::BridgeConflict,
        bridge.to_string(),
    );
    Ok(StatusCode::NO_CONTENT)
}

/// Forgets attach nonces past their window.
pub(crate) async fn purge_attach_nonces(state: &AppState, now: i64) -> ApiResult<u64> {
    let done = sqlx::query("DELETE FROM bridge_attach_nonces WHERE expires_at <= $1")
        .bind(now)
        .execute(&state.db().pool)
        .await?;
    Ok(done.rows_affected())
}

#[cfg(test)]
mod tests {
    use klav_proto::Blob;

    use super::*;

    /// An attach is kept past both sides of its window.
    #[test]
    fn attach_nonces_outlive_the_attach_window() {
        assert!(ATTACH_NONCE_TTL_MS > 2 * i64::try_from(ATTACH_CLOCK_SKEW_MS).unwrap());
        // The nonce is stored in its one text form.
        let nonce = Blob::new(vec![6; 16]);
        assert_eq!(Blob::from_text(&nonce.to_text()), Some(nonce));
    }
}
