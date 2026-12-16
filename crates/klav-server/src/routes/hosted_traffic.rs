//! Klav Cloud Sentinel's daily traffic, as its enclave reports it (ADR
//! 0063 §4).
//!
//! * `PUT /v1/agent/hosted-proxy/traffic`: the last report of one hosted
//!   agent, signed by it. Its `account_id` and `proxy_id` must be the ones
//!   the signature authenticated; only an active hosted agent of an
//!   entitled account writes, under the account's lock. No audit event, no
//!   log line with a value.
//! * [`usages`]: what `GET /v1/account/hosted-proxy` lists for the
//!   session's account.
//!
//! Advisory only: nothing here allows or refuses anything else, and the
//! enclave never reads a report back.

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::put;
use klav_core::ids::AccountId;
use klav_proto::agent::AgentStatus;
use klav_proto::hosted_traffic::{
    HostedTrafficReport, HostedTrafficUsage, MAX_TRAFFIC_REPORTS, PATH_HOSTED_TRAFFIC,
};
use klav_proto::sandbox::is_json_object;
use sqlx::Row;

use super::sandboxes::{lock_account, proxy_may_act};
use crate::agentauth::AgentAuth;
use crate::db::now_ms;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

pub(super) fn router() -> Router<AppState> {
    Router::new().route(PATH_HOSTED_TRAFFIC, put(report))
}

/// `PUT /v1/agent/hosted-proxy/traffic`: keeps the enclave's last report of
/// the account's usage, one row per hosted agent.
async fn report(State(state): State<AppState>, auth: AgentAuth) -> ApiResult<StatusCode> {
    // One shape: serde also reads the struct from an array.
    if !is_json_object(&auth.body) {
        return Err(ApiError::bad_request("a traffic report is a JSON object"));
    }
    if auth.proof.path != PATH_HOSTED_TRAFFIC {
        return Err(ApiError::bad_request(format!(
            "sign this request for {PATH_HOSTED_TRAFFIC} exactly, with no query"
        )));
    }
    let req: HostedTrafficReport = auth.json()?;
    let limit = req.check_format().map_err(ApiError::bad_request)?;
    // The report binds the account and the agent it is about to the ones
    // that signed it: no agent reports for another, or for another account.
    if req.account_id != auth.account_id || req.proxy_id != auth.agent_id {
        return Err(ApiError::Forbidden);
    }
    let now = now_ms();
    let resets_at = now.saturating_add(i64::try_from(req.resets_in_ms).unwrap_or(i64::MAX));
    let used = i64::try_from(req.used_bytes)
        .map_err(|_| ApiError::bad_request("used_bytes is too large"))?;
    let limit_bytes = limit
        .limit_bytes()
        .map(i64::try_from)
        .transpose()
        .map_err(|_| ApiError::bad_request("limit_bytes is too large"))?;
    let mut tx = state.db().pool.begin().await?;
    lock_account(&mut tx, auth.account_id).await?;
    // Active, not paused, its account not being deleted.
    proxy_may_act(&mut tx, &auth, now).await?;
    // Only an agent the enclave registered, of an account still entitled.
    let hosted: Option<i64> =
        sqlx::query_scalar("SELECT hosted FROM agents WHERE id = $1 AND account_id = $2")
            .bind(auth.agent_id.to_string())
            .bind(auth.account_id.to_string())
            .fetch_optional(&mut *tx)
            .await?;
    if hosted.unwrap_or(0) == 0
        || !super::account::hosted_proxy_entitled(&mut *tx, auth.account_id).await?
    {
        return Err(ApiError::Forbidden);
    }
    sqlx::query(
        "INSERT INTO hosted_traffic_reports \
         (proxy_id, account_id, used_bytes, limit_bytes, unlimited, resets_at, reported_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) \
         ON CONFLICT (proxy_id) DO UPDATE SET account_id = excluded.account_id, \
         used_bytes = excluded.used_bytes, limit_bytes = excluded.limit_bytes, \
         unlimited = excluded.unlimited, resets_at = excluded.resets_at, \
         reported_at = excluded.reported_at",
    )
    .bind(auth.agent_id.to_string())
    .bind(auth.account_id.to_string())
    .bind(used)
    .bind(limit_bytes)
    .bind(i64::from(limit.is_unlimited()))
    .bind(resets_at)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The last report of each active hosted agent of `account`, newest first
/// (at most [`MAX_TRAFFIC_REPORTS`]). A revoked or replaced agent's report
/// is not handed out again; its row stays until the agent or the account
/// goes.
pub(crate) async fn usages<'e, E>(db: E, account: AccountId) -> ApiResult<Vec<HostedTrafficUsage>>
where
    E: sqlx::Executor<'e, Database = sqlx::Any>,
{
    // `a.account_id = $1` is redundant (a report's row carries its agent's
    // account) and stays as a guard, as for the heartbeats.
    let rows = sqlx::query(
        "SELECT r.proxy_id, r.used_bytes, r.limit_bytes, r.unlimited, r.resets_at, \
         r.reported_at FROM hosted_traffic_reports r JOIN agents a ON a.id = r.proxy_id \
         WHERE r.account_id = $1 AND a.account_id = $1 AND a.hosted <> 0 AND a.status = $2 \
         ORDER BY r.reported_at DESC, r.proxy_id LIMIT $3",
    )
    .bind(account.to_string())
    .bind(AgentStatus::Active.as_str())
    .bind(i64::try_from(MAX_TRAFFIC_REPORTS).unwrap_or(i64::MAX))
    .fetch_all(db)
    .await?;
    rows.iter()
        .map(|row| {
            let corrupt = |_| ApiError::Internal("corrupt traffic report".into());
            let limit_bytes: Option<i64> = row.try_get("limit_bytes")?;
            Ok(HostedTrafficUsage {
                account_id: account,
                proxy_id: crate::session::parse_id(&row.try_get::<String, _>("proxy_id")?)?,
                used_bytes: u64::try_from(row.try_get::<i64, _>("used_bytes")?).map_err(corrupt)?,
                limit_bytes: limit_bytes
                    .map(u64::try_from)
                    .transpose()
                    .map_err(corrupt)?,
                unlimited: row.try_get::<i64, _>("unlimited")? != 0,
                resets_at_ms: row.try_get("resets_at")?,
                reported_at_ms: row.try_get("reported_at")?,
            })
        })
        .collect()
}
