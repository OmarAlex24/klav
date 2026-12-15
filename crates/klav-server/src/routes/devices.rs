//! Devices of the account: list, revoke, the push token of the current
//! device (ADR 0018 §5), and the coarse format version each device reports
//! (ADR 0057 §5).

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, put};
use axum::{Json, Router};
use klav_core::ids::{AccountId, DeviceId};
use klav_proto::auth::{
    DEVICE_FORMAT_V1, DEVICE_FORMAT_V2, Device, DeviceFormat, DeviceKind, DeviceList,
    MAX_DEVICE_FORMAT_VERSION, PushRegistration,
};
use klav_proto::sync::AccountFormats;
use sqlx::Row;

use crate::db::now_ms;
use crate::error::{ApiError, ApiJson, ApiResult};
use crate::session::{Auth, parse_id};
use crate::state::AppState;

pub(super) fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/devices", get(list))
        .route("/v1/devices/{device_id}", delete(revoke))
        .route(
            "/v1/devices/current/push",
            put(register_push).delete(unregister_push),
        )
        .route("/v1/devices/current/format", put(report_format))
}

/// `PUT /v1/devices/current/format`: the coarse format version the calling
/// device reads (ADR 0057 §5). Only the device itself reports it, and a
/// device that never does stays at 1. It may go down as well as up (an
/// older build reinstalled reports less). Informational: stage B reads it,
/// nothing here starts stage B.
///
/// Below the account's format version floor (stage B's cutover is done)
/// the version is stored all the same, so the account sees the device is
/// behind, and the answer is `426 update_required`: every other route
/// refuses that device until it reports the floor again
/// ([`crate::session::Auth`]).
async fn report_format(
    State(state): State<AppState>,
    auth: Auth,
    ApiJson(req): ApiJson<DeviceFormat>,
) -> ApiResult<StatusCode> {
    if !(DEVICE_FORMAT_V1..=MAX_DEVICE_FORMAT_VERSION).contains(&req.format_version) {
        return Err(ApiError::BadRequest(format!(
            "format_version must be between {DEVICE_FORMAT_V1} and {MAX_DEVICE_FORMAT_VERSION}"
        )));
    }
    sqlx::query("UPDATE devices SET format_version = $1 WHERE id = $2 AND account_id = $3")
        .bind(i64::from(req.format_version))
        .bind(auth.device_id.to_string())
        .bind(auth.account_id.to_string())
        .execute(&state.db().pool)
        .await?;
    let (floor, _) = super::cutover::format_floor(&state.db().pool, auth.account_id).await?;
    if req.format_version < floor {
        return Err(ApiError::update_required(floor));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// A stored format version as the wire carries it.
fn format_version(stored: i64) -> u32 {
    u32::try_from(stored).unwrap_or(DEVICE_FORMAT_V1)
}

/// The lowest format version among the account's active devices, `1` when
/// it has none (ADR 0057 §5): what an agent reads in `/v1/agent/me` before
/// it seals anything for the person's devices in v2 (layer 08).
pub(crate) async fn oldest_format_version(state: &AppState, account: AccountId) -> ApiResult<u32> {
    let oldest: Option<i64> = sqlx::query_scalar(
        "SELECT MIN(format_version) FROM devices WHERE account_id = $1 AND revoked_at IS NULL",
    )
    .bind(account.to_string())
    .fetch_one(&state.db().pool)
    .await?;
    Ok(oldest.map_or(DEVICE_FORMAT_V1, format_version))
}

/// Where the account stands on ADR 0057's formats (§5), for `GET /v1/sync`:
/// the calling device's version, the oldest among the active devices, how
/// many active devices are below 2, and the v2 identity once published.
pub(crate) async fn account_formats(state: &AppState, auth: &Auth) -> ApiResult<AccountFormats> {
    let pool = &state.db().pool;
    let rows = sqlx::query(
        "SELECT id, format_version FROM devices WHERE account_id = $1 AND revoked_at IS NULL",
    )
    .bind(auth.account_id.to_string())
    .fetch_all(pool)
    .await?;
    let mut device_format_version = DEVICE_FORMAT_V1;
    let mut oldest: Option<u32> = None;
    let mut devices_to_update = 0u32;
    for row in &rows {
        let version = format_version(row.try_get("format_version")?);
        if row.try_get::<String, _>("id")? == auth.device_id.to_string() {
            device_format_version = version;
        }
        oldest = Some(oldest.map_or(version, |o| o.min(version)));
        if version < DEVICE_FORMAT_V2 {
            devices_to_update = devices_to_update.saturating_add(1);
        }
    }
    let identity = crate::routes::account::identity_v2(state, auth.account_id).await?;
    let (format_version_floor, cutover_at) =
        super::cutover::format_floor(pool, auth.account_id).await?;
    Ok(AccountFormats {
        format_version_floor,
        cutover_at,
        device_format_version,
        oldest_device_format_version: oldest.unwrap_or(device_format_version),
        devices_to_update,
        public_identity_v2: identity.as_ref().map(|(v2, _)| v2.clone()),
        public_identity_v2_signature: identity.map(|(_, sig)| sig),
    })
}

/// `PUT /v1/devices/current/push`: where to send this device's approval
/// pushes. A token another device of the same account had is moved here (a
/// reinstalled app), and so is one left on a revoked device. A token that
/// an active device of **another** account still holds is `409`: otherwise
/// whoever learnt a phone's token could take its pushes away from their
/// owner. That account signs out there (which forgets the token) or
/// revokes the device first.
async fn register_push(
    State(state): State<AppState>,
    auth: Auth,
    Json(req): Json<PushRegistration>,
) -> ApiResult<StatusCode> {
    let token = req.token.trim().to_ascii_lowercase();
    if !crate::push::valid_token(&token) {
        return Err(ApiError::BadRequest("invalid push token".into()));
    }
    let mut tx = state.db().pool.begin().await?;
    // Take the write lock before reading ownership so SQLite can wait for a concurrent writer.
    if !crate::deletion::lock_account(&mut tx, auth.account_id).await? {
        return Err(ApiError::Unauthorized);
    }
    let taken: Option<String> = sqlx::query_scalar(
        "SELECT p.device_id FROM push_tokens p JOIN devices d ON d.id = p.device_id \
         WHERE p.token = $1 AND p.account_id <> $2 AND d.revoked_at IS NULL",
    )
    .bind(&token)
    .bind(auth.account_id.to_string())
    .fetch_optional(&mut *tx)
    .await?;
    if taken.is_some() {
        return Err(ApiError::conflict(
            "this push token belongs to an active device of another account: sign out there first",
        ));
    }
    sqlx::query("DELETE FROM push_tokens WHERE token = $1 AND device_id <> $2")
        .bind(&token)
        .bind(auth.device_id.to_string())
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO push_tokens (device_id, account_id, token, environment, updated_at) \
         VALUES ($1, $2, $3, $4, $5) ON CONFLICT (device_id) DO UPDATE SET \
         account_id = excluded.account_id, token = excluded.token, \
         environment = excluded.environment, updated_at = excluded.updated_at",
    )
    .bind(auth.device_id.to_string())
    .bind(auth.account_id.to_string())
    .bind(&token)
    .bind(req.environment.as_str())
    .bind(now_ms())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    // Never the token itself.
    tracing::info!(account = %auth.account_id, device = %auth.device_id, "push token registered");
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /v1/devices/current/push`: no more pushes to this device.
async fn unregister_push(State(state): State<AppState>, auth: Auth) -> ApiResult<StatusCode> {
    forget_push(&state, &auth.device_id.to_string()).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Removes a device's push token (also on revocation and logout).
pub(crate) async fn forget_push(state: &AppState, device_id: &str) -> ApiResult<()> {
    sqlx::query("DELETE FROM push_tokens WHERE device_id = $1")
        .bind(device_id)
        .execute(&state.db().pool)
        .await?;
    Ok(())
}

async fn list(State(state): State<AppState>, auth: Auth) -> ApiResult<Json<DeviceList>> {
    let rows = sqlx::query(
        "SELECT id, name, kind, created_at, last_seen_at, revoked_at, added_from_device_id, \
         added_from_device_name, format_version FROM devices \
         WHERE account_id = $1 ORDER BY created_at DESC, id",
    )
    .bind(auth.account_id.to_string())
    .fetch_all(&state.db().pool)
    .await?;
    let devices = rows
        .iter()
        .map(|row| {
            let id: DeviceId = parse_id(&row.try_get::<String, _>("id")?)?;
            Ok(Device {
                id,
                name: row.try_get("name")?,
                kind: DeviceKind::parse(&row.try_get::<String, _>("kind")?)
                    .unwrap_or(DeviceKind::Other),
                created_at: row.try_get("created_at")?,
                last_seen_at: row.try_get("last_seen_at")?,
                revoked_at: row.try_get("revoked_at")?,
                current: id == auth.device_id,
                added_from_device_id: row
                    .try_get::<Option<String>, _>("added_from_device_id")?
                    .map(|text| parse_id(&text))
                    .transpose()?,
                added_from_device_name: row.try_get("added_from_device_name")?,
                format_version: format_version(row.try_get("format_version")?),
            })
        })
        .collect::<ApiResult<Vec<_>>>()?;
    let oldest_format_version = devices
        .iter()
        .filter(|d| d.revoked_at.is_none())
        .map(|d| d.format_version)
        .min();
    Ok(Json(DeviceList {
        devices,
        oldest_format_version,
    }))
}

/// Revokes a device and all its sessions at once. Revoking the current
/// device logs it out.
async fn revoke(
    State(state): State<AppState>,
    auth: Auth,
    Path(device_id): Path<String>,
) -> ApiResult<StatusCode> {
    let device_id: DeviceId = device_id.parse().map_err(|_| ApiError::NotFound)?;
    let now = now_ms();
    let mut tx = state.db().pool.begin().await?;
    let revoked = sqlx::query(
        "UPDATE devices SET revoked_at = $1 \
         WHERE id = $2 AND account_id = $3 AND revoked_at IS NULL",
    )
    .bind(now)
    .bind(device_id.to_string())
    .bind(auth.account_id.to_string())
    .execute(&mut *tx)
    .await?;
    if revoked.rows_affected() == 0 {
        // Unknown, already revoked or from another account: same answer.
        return Err(ApiError::NotFound);
    }
    sqlx::query("UPDATE sessions SET revoked_at = $1 WHERE device_id = $2 AND revoked_at IS NULL")
        .bind(now)
        .bind(device_id.to_string())
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM push_tokens WHERE device_id = $1")
        .bind(device_id.to_string())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    tracing::info!(account = %auth.account_id, device = %device_id, "device revoked");
    Ok(StatusCode::NO_CONTENT)
}
