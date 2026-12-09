//! Blind relay slots for adding a device with a QR code (ADR 0029).
//!
//! The server stores a sealed `0x22` package for five minutes at most, hands
//! it over exactly once against the one-time fetch key, and keeps only the
//! metadata needed for the network hint, the audit event and provenance.
//!
//! Version 2 (ADR 0057 §4.1, layer 09): the new device's key is 32 bytes
//! (X25519, v1) or 1216 (X-Wing, v2), and the package and the signature
//! follow its version. A mode-A `KD2-` code carries only a commitment to the
//! key, so the new device uploads it in its claim (`offer_pk_n`), where the
//! fetch key authenticates it: whoever photographed the code knows the
//! `link_id`, not the fetch key, and cannot preempt the slot. The first key
//! stays; another one is `409`.

use std::net::IpAddr;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use klav_core::crypto::device::{
    self, EPHEMERAL_PUBLIC_KEY_LEN, FetchKey, LINK_ID_LEN, LinkId, MAX_PAYLOAD_BLOB_LEN,
    PAYLOAD_BLOB_OVERHEAD,
};
use klav_core::crypto::encoding::{FORMAT_VERSION_V2, Kind};
use klav_core::crypto::sign::{SIGNATURE_LEN, Signature};
use klav_core::crypto::v2::{
    self, DeviceLinkPublicKey, LINK_PAYLOAD_V2_OVERHEAD, MAX_LINK_PAYLOAD_V2_BLOB_LEN,
    XWING_PUBLIC_KEY_LEN,
};
use klav_proto::auth::DeviceKind;
use klav_proto::link::{
    DeviceLinkMode, LinkClaimRequest, LinkClaimResponse, LinkOffer, LinkOfferRequest,
    LinkPayloadRequest, LinkState, OpenLinkRequest,
};
use sqlx::Row;

use crate::db::now_ms;
use crate::error::{ApiError, ApiJson, ApiResult};
use crate::ratelimit::ClientIp;
use crate::session::{Auth, parse_id};
use crate::state::AppState;
use crate::validate;
use crate::vaultdb::path_id;

/// Slots live five minutes from their creation (ADR 0029 §3).
pub(crate) const LINK_TTL_MS: i64 = 5 * 60 * 1000;
/// Wrong fetch keys that close a slot.
const MAX_FAILED_CLAIMS: i64 = 5;
/// Open slots per account.
const MAX_OPEN_PER_ACCOUNT: i64 = 3;
/// How long after collection `login/finish` may attach the provenance.
const LINK_LOGIN_GRACE_MS: i64 = 15 * 60 * 1000;
/// Long-poll ceiling.
const MAX_WAIT_SECS: u64 = 60;

pub(super) fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/links", post(open))
        .route("/v1/links/{link_id}", get(state))
        .route("/v1/links/{link_id}/offer", post(offer))
        .route("/v1/links/{link_id}/payload", put(payload))
        .route("/v1/links/claim", post(claim))
}

#[derive(Debug)]
struct Slot {
    link_id: LinkId,
    mode: DeviceLinkMode,
    account_id: Option<String>,
    expires_at: i64,
    waiting_ip: Option<String>,
    offer_pk_n: Option<Vec<u8>>,
    offer_claim_hash: Option<Vec<u8>>,
    offer_device_name: Option<String>,
    offer_device_kind: Option<String>,
    offer_created_at: Option<i64>,
    payload_ready: bool,
    consumed_at: Option<i64>,
}

fn slot_from_row(row: &sqlx::any::AnyRow) -> ApiResult<Slot> {
    let link_text: String = row.try_get("link_id")?;
    let mode = match row.try_get::<String, _>("mode")?.as_str() {
        "a" => DeviceLinkMode::A,
        "b" => DeviceLinkMode::B,
        _ => return Err(ApiError::Internal("corrupt device link mode".into())),
    };
    Ok(Slot {
        link_id: path_id(&link_text)?,
        mode,
        account_id: row.try_get("account_id")?,
        expires_at: row.try_get("expires_at")?,
        waiting_ip: row.try_get("waiting_ip")?,
        offer_pk_n: row.try_get("offer_pk_n")?,
        offer_claim_hash: row.try_get("offer_claim_hash")?,
        offer_device_name: row.try_get("offer_device_name")?,
        offer_device_kind: row.try_get("offer_device_kind")?,
        offer_created_at: row.try_get("offer_created_at")?,
        payload_ready: row.try_get::<Option<Vec<u8>>, _>("payload_blob")?.is_some(),
        consumed_at: row.try_get("consumed_at")?,
    })
}

async fn fetch_slot(state: &AppState, link_id: LinkId) -> ApiResult<Option<Slot>> {
    sqlx::query(
        "SELECT link_id, mode, account_id, expires_at, failed_claims,          waiting_ip, offer_pk_n, offer_claim_hash, offer_device_name, offer_device_kind,          offer_created_at, payload_blob, consumed_at FROM device_links WHERE link_id = $1",
    )
    .bind(link_id.to_string())
    .fetch_optional(&state.db().pool)
    .await?
    .map(|row| slot_from_row(&row))
    .transpose()
}

fn active(slot: &Slot, now: i64) -> bool {
    slot.expires_at > now && slot.consumed_at.is_none()
}

fn ip_text(ip: ClientIp) -> Option<String> {
    ip.0.map(|ip| ip.to_canonical().to_string())
}

fn same_network(current: ClientIp, other: Option<&str>) -> Option<bool> {
    let current = current.0?.to_canonical();
    let other: IpAddr = other?.parse().ok()?;
    let other = other.to_canonical();
    Some(match (current, other) {
        (IpAddr::V4(a), IpAddr::V4(b)) => a == b,
        (IpAddr::V6(a), IpAddr::V6(b)) => a.segments()[..4] == b.segments()[..4],
        _ => false,
    })
}

fn link_state(state: &AppState, slot: &Slot, ip: ClientIp) -> LinkState {
    let waiting = state.link_is_waiting(&slot.link_id.to_string());
    let offer = match (
        &slot.offer_pk_n,
        &slot.offer_device_name,
        &slot.offer_device_kind,
        slot.offer_created_at,
    ) {
        (Some(pk), Some(name), Some(kind), Some(at)) => Some(LinkOffer {
            pk_n: pk.as_slice().into(),
            device_name: name.clone(),
            device_kind: match kind.as_str() {
                "cli" => DeviceKind::Cli,
                "daemon" => DeviceKind::Daemon,
                "browser" => DeviceKind::Browser,
                "ios" => DeviceKind::Ios,
                "macos" => DeviceKind::Macos,
                "android" => DeviceKind::Android,
                _ => DeviceKind::Other,
            },
            created_at: at,
        }),
        _ => None,
    };
    // Mode A keeps the key N uploaded with its fetch key in `offer_pk_n`.
    let pk_n = match slot.mode {
        DeviceLinkMode::A => slot.offer_pk_n.as_deref().map(Into::into),
        DeviceLinkMode::B => None,
    };
    LinkState {
        link_id: slot.link_id,
        mode: slot.mode,
        expires_at: slot.expires_at,
        waiting,
        same_network: same_network(ip, slot.waiting_ip.as_deref()),
        offer,
        pk_n,
        payload_ready: slot.payload_ready,
    }
}

/// Reads a slot for the approving device. A mode-B slot is visible only to
/// its account; an unattached mode-A slot is visible to any signed-in account
/// (the person scanning N's QR has not attached it yet).
async fn state(
    State(state): State<AppState>,
    auth: Auth,
    Path(link_text): Path<String>,
    Extension(ip): Extension<ClientIp>,
) -> ApiResult<Json<LinkState>> {
    let link_id: LinkId = path_id(&link_text)?;
    let now = now_ms();
    let Some(slot) = fetch_slot(&state, link_id).await? else {
        return Err(ApiError::NotFound);
    };
    if !active(&slot, now) {
        return Err(ApiError::NotFound);
    }
    let account = auth.account_id.to_string();
    match slot.mode {
        DeviceLinkMode::B if slot.account_id.as_deref() != Some(&account) => {
            return Err(ApiError::NotFound);
        }
        DeviceLinkMode::A
            if slot.account_id.is_some() && slot.account_id.as_deref() != Some(&account) =>
        {
            return Err(ApiError::NotFound);
        }
        _ => {}
    }
    Ok(Json(link_state(&state, &slot, ip)))
}

/// Opens a mode-B slot (the existing device shows the QR).
async fn open(
    State(state): State<AppState>,
    auth: Auth,
    Extension(ip): Extension<ClientIp>,
    ApiJson(req): ApiJson<OpenLinkRequest>,
) -> ApiResult<(StatusCode, Json<LinkState>)> {
    let now = now_ms();
    let account = auth.account_id.to_string();
    let mut tx = state.db().pool.begin().await?;
    // The account lock serializes the open-slot count with other opens and
    // with mode-A attachments.
    sqlx::query("UPDATE accounts SET updated_at = updated_at WHERE id = $1")
        .bind(&account)
        .execute(&mut *tx)
        .await?;
    let open: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM device_links \
         WHERE account_id = $1 AND consumed_at IS NULL AND expires_at > $2",
    )
    .bind(&account)
    .bind(now)
    .fetch_one(&mut *tx)
    .await?;
    if open >= MAX_OPEN_PER_ACCOUNT {
        return Err(ApiError::conflict(
            "the account already has 3 open device-link slots",
        ));
    }
    let inserted = sqlx::query(
        "INSERT INTO device_links (link_id, mode, account_id, creator_device_id, creator_ip, \
         created_at, expires_at, failed_claims) VALUES ($1, 'b', $2, $3, $4, $5, $6, 0) \
         ON CONFLICT (link_id) DO NOTHING",
    )
    .bind(req.link_id.to_string())
    .bind(&account)
    .bind(auth.device_id.to_string())
    .bind(ip_text(ip))
    .bind(now)
    .bind(now + LINK_TTL_MS)
    .execute(&mut *tx)
    .await?;
    if inserted.rows_affected() != 1 {
        return Err(ApiError::conflict("this device-link slot already exists"));
    }
    tx.commit().await?;
    let slot = fetch_slot(&state, req.link_id)
        .await?
        .ok_or(ApiError::Internal("device link vanished".into()))?;
    Ok((StatusCode::CREATED, Json(link_state(&state, &slot, ip))))
}

/// N's key of either version: 32 bytes (v1) or 1216 (v2).
fn link_key(bytes: &[u8]) -> ApiResult<DeviceLinkPublicKey> {
    DeviceLinkPublicKey::from_bytes(bytes).map_err(|_| {
        ApiError::bad_request(format!(
            "pk_n: expected {EPHEMERAL_PUBLIC_KEY_LEN} bytes (v1) or {XWING_PUBLIC_KEY_LEN} bytes (v2)"
        ))
    })
}

fn exact_len(bytes: &[u8], len: usize, field: &str) -> ApiResult<()> {
    if bytes.len() != len {
        return Err(ApiError::bad_request(format!(
            "{field}: expected {len} bytes"
        )));
    }
    Ok(())
}

/// Stores the new device's unauthenticated mode-B offer, exactly once.
async fn offer(
    State(state): State<AppState>,
    Path(link_text): Path<String>,
    Extension(ip): Extension<ClientIp>,
    ApiJson(req): ApiJson<LinkOfferRequest>,
) -> ApiResult<StatusCode> {
    super::auth::limit_ip(&state, ip)?;
    let link_id: LinkId = path_id(&link_text)?;
    link_key(req.pk_n.as_bytes())?;
    exact_len(req.claim_hash.as_bytes(), LINK_ID_LEN, "claim_hash")?;
    let name = validate::display_name(&req.device_name)?;
    let now = now_ms();
    let updated = sqlx::query(
        "UPDATE device_links SET offer_pk_n = $1, offer_claim_hash = $2, offer_device_name = $3, \
         offer_device_kind = $4, offer_created_at = $5, waiting_since = $5, waiting_ip = $6 \
         WHERE link_id = $7 AND mode = 'b' AND expires_at > $5 AND consumed_at IS NULL \
           AND payload_blob IS NULL AND offer_pk_n IS NULL",
    )
    .bind(req.pk_n.as_bytes().to_vec())
    .bind(req.claim_hash.as_bytes().to_vec())
    .bind(name)
    .bind(req.device_kind.as_str())
    .bind(now)
    .bind(ip_text(ip))
    .bind(link_id.to_string())
    .execute(&state.db().pool)
    .await?;
    if updated.rows_affected() == 1 {
        return Ok(StatusCode::CREATED);
    }
    let Some(slot) = fetch_slot(&state, link_id).await? else {
        return Err(ApiError::NotFound);
    };
    if !active(&slot, now) || slot.mode != DeviceLinkMode::B {
        return Err(ApiError::NotFound);
    }
    Err(ApiError::conflict(
        "this device-link slot already has an offer",
    ))
}

/// Stores the sealed package after verifying the account signature of ADR
/// 0029 §5.3. In mode A this also attaches the account to N's waiting slot.
async fn payload(
    State(state): State<AppState>,
    auth: Auth,
    Path(link_text): Path<String>,
    Extension(ip): Extension<ClientIp>,
    ApiJson(req): ApiJson<LinkPayloadRequest>,
) -> ApiResult<StatusCode> {
    let link_id: LinkId = path_id(&link_text)?;
    let version = validate::sized_v1_or_v2(
        &req.blob,
        Kind::LinkPayload,
        (PAYLOAD_BLOB_OVERHEAD + 1, MAX_PAYLOAD_BLOB_LEN),
        (LINK_PAYLOAD_V2_OVERHEAD + 1, MAX_LINK_PAYLOAD_V2_BLOB_LEN),
        "blob",
    )?;
    exact_len(req.signature.as_bytes(), SIGNATURE_LEN, "signature")?;
    // The key's version is the package's: a v1 key with a v2 package, or
    // the other way round, is refused before anything is read.
    let pk_n = link_key(req.pk_n.as_bytes())?;
    if pk_n.version() != version {
        return Err(ApiError::bad_request(format!(
            "pk_n: a format version {version} package needs a {} byte key",
            if version == FORMAT_VERSION_V2 {
                XWING_PUBLIC_KEY_LEN
            } else {
                EPHEMERAL_PUBLIC_KEY_LEN
            }
        )));
    }
    if req.approved_by_device_id != auth.device_id {
        return Err(ApiError::bad_request(
            "approved_by_device_id must be the session device",
        ));
    }
    let server = device::canonical_server_url(&req.server)
        .map_err(|e| ApiError::bad_request(format!("server: {e}")))?;
    let mut signature = [0u8; SIGNATURE_LEN];
    signature.copy_from_slice(req.signature.as_bytes());
    let now = now_ms();
    let account = auth.account_id.to_string();
    let Some(slot) = fetch_slot(&state, link_id).await? else {
        return Err(ApiError::NotFound);
    };
    if !active(&slot, now) {
        return Err(ApiError::NotFound);
    }
    if let Some(owner) = &slot.account_id
        && owner != &account
    {
        return Err(ApiError::NotFound);
    }
    if slot.payload_ready {
        return Err(ApiError::conflict(
            "this device-link slot already has a payload",
        ));
    }
    match (slot.mode, &slot.offer_pk_n) {
        (DeviceLinkMode::B, None) => {
            return Err(ApiError::conflict(
                "the new device has not offered a key yet",
            ));
        }
        (DeviceLinkMode::B, Some(offered)) if offered != req.pk_n.as_bytes() => {
            return Err(ApiError::bad_request("pk_n does not match the offer"));
        }
        // Mode A v2: the key N uploaded with its fetch key, and no other.
        (DeviceLinkMode::A, Some(uploaded)) if uploaded != req.pk_n.as_bytes() => {
            return Err(ApiError::bad_request(
                "pk_n does not match the key the new device uploaded",
            ));
        }
        // Mode A v1 carries `pk_N` in the QR code; a v2 package needs the
        // key the `KD2-` code committed to, uploaded first.
        (DeviceLinkMode::A, None) if version == FORMAT_VERSION_V2 => {
            return Err(ApiError::bad_request(
                "the new device has not uploaded a version 2 key",
            ));
        }
        _ => {}
    }

    let identity = super::agents::account_identity(&state, auth.account_id).await?;
    v2::verify_device_link_any(
        &identity,
        auth.account_id,
        link_id,
        &pk_n,
        auth.device_id,
        &server,
        req.issued_at_ms,
        &Signature::from_bytes(signature),
    )
    .map_err(|_| ApiError::bad_request("invalid device-link signature"))?;

    // Attaching a mode-A slot spends one of the account's three open slots.
    // The account row lock serializes this check with other attachments.
    let mut tx = state.db().pool.begin().await?;
    sqlx::query("UPDATE accounts SET updated_at = updated_at WHERE id = $1")
        .bind(&account)
        .execute(&mut *tx)
        .await?;
    // After the cutover a new device gets the account's keys in version 2
    // only (ADR 0057 stage B).
    super::cutover::refuse_v1_after_floor(&mut *tx, auth.account_id, version, "blob").await?;
    if slot.account_id.is_none() {
        let open: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM device_links \
             WHERE account_id = $1 AND consumed_at IS NULL AND expires_at > $2",
        )
        .bind(&account)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;
        if open >= MAX_OPEN_PER_ACCOUNT {
            return Err(ApiError::conflict(
                "the account already has 3 open device-link slots",
            ));
        }
    }
    let updated = sqlx::query(
        "UPDATE device_links SET account_id = COALESCE(account_id, $1), \
         creator_device_id = COALESCE(creator_device_id, $2), \
         creator_ip = COALESCE(creator_ip, $3), payload_blob = $4, payload_signature = $5, \
         payload_pk_n = $6, payload_issued_at_ms = $7, payload_approved_by_device_id = $8, \
         payload_server = $9, payload_created_at = $10 \
         WHERE link_id = $11 AND expires_at > $10 AND consumed_at IS NULL AND payload_blob IS NULL \
           AND (account_id IS NULL OR account_id = $1) \
           AND (mode = 'b' OR ($12 = 1 AND offer_pk_n IS NULL) OR ($12 = 2 AND offer_pk_n = $6))",
    )
    .bind(&account)
    .bind(auth.device_id.to_string())
    .bind(ip_text(ip))
    .bind(req.blob.as_bytes().to_vec())
    .bind(req.signature.as_bytes().to_vec())
    .bind(req.pk_n.as_bytes().to_vec())
    .bind(i64::try_from(req.issued_at_ms).unwrap_or(i64::MAX))
    .bind(auth.device_id.to_string())
    .bind(&server)
    .bind(now)
    .bind(link_id.to_string())
    // Mode A, again in the write: a v1 package only while no v2 key was
    // uploaded, a v2 package only for the uploaded key.
    .bind(i64::from(version))
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() != 1 {
        return Err(ApiError::conflict(
            "this device-link slot already has a payload or another key",
        ));
    }
    tx.commit().await?;
    state.link_payload_ready(&link_id.to_string());
    Ok(StatusCode::CREATED)
}

async fn register_wrong_claim(state: &AppState, slot: &Slot) -> ApiResult<()> {
    // Count in one transaction so concurrent wrong keys cannot both read the
    // same total and leave the slot open after the fifth attempt.
    let mut tx = state.db().pool.begin().await?;
    sqlx::query("UPDATE device_links SET failed_claims = failed_claims + 1 WHERE link_id = $1")
        .bind(slot.link_id.to_string())
        .execute(&mut *tx)
        .await?;
    let failures: Option<i64> =
        sqlx::query_scalar("SELECT failed_claims FROM device_links WHERE link_id = $1")
            .bind(slot.link_id.to_string())
            .fetch_optional(&mut *tx)
            .await?;
    if failures.unwrap_or(0) >= MAX_FAILED_CLAIMS {
        sqlx::query("DELETE FROM device_links WHERE link_id = $1")
            .bind(slot.link_id.to_string())
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

async fn claim_slot(
    state: &AppState,
    req: &LinkClaimRequest,
    ip: ClientIp,
) -> ApiResult<Option<Slot>> {
    let fetch_bytes: [u8; 32] = req
        .fetch_key
        .as_bytes()
        .try_into()
        .map_err(|_| ApiError::bad_request("fetch_key: expected 32 bytes"))?;
    // Only a mode-A `KD2-` link uploads its key here: a `KD1-` QR code
    // already carries the 32-byte one.
    let upload = match &req.pk_n {
        Some(pk) if pk.len() == XWING_PUBLIC_KEY_LEN => Some(pk.as_bytes().to_vec()),
        Some(_) => {
            return Err(ApiError::bad_request(format!(
                "pk_n: expected {XWING_PUBLIC_KEY_LEN} bytes (a version 2 mode-A link)"
            )));
        }
        None => None,
    };
    let fetch_key = FetchKey::from_bytes(fetch_bytes);
    let now = now_ms();
    let mut slot = fetch_slot(state, req.link_id).await?;
    if slot.is_none() && device::fetch_key_matches_link_id(&fetch_key, &req.link_id) {
        // Mode A: N's first wait opens its slot, with its v2 key if it has
        // one. A racing claim keeps one row.
        sqlx::query(
            "INSERT INTO device_links (link_id, mode, created_at, expires_at, failed_claims, \
             waiting_since, waiting_ip, offer_pk_n) VALUES ($1, 'a', $2, $3, 0, $2, $4, $5) \
             ON CONFLICT (link_id) DO NOTHING",
        )
        .bind(req.link_id.to_string())
        .bind(now)
        .bind(now + LINK_TTL_MS)
        .bind(ip_text(ip))
        .bind(upload.clone())
        .execute(&state.db().pool)
        .await?;
        slot = fetch_slot(state, req.link_id).await?;
    }
    let Some(slot) = slot else {
        return Err(ApiError::NotFound);
    };
    if !active(&slot, now) {
        return Err(ApiError::NotFound);
    }
    let correct = match slot.mode {
        DeviceLinkMode::A => device::fetch_key_matches_link_id(&fetch_key, &req.link_id),
        DeviceLinkMode::B => match &slot.offer_claim_hash {
            Some(hash) if hash.len() == LINK_ID_LEN => {
                let mut bytes = [0u8; LINK_ID_LEN];
                bytes.copy_from_slice(hash);
                device::fetch_key_matches_claim_hash(&fetch_key, &bytes)
            }
            _ => false,
        },
    };
    if !correct {
        register_wrong_claim(state, &slot).await?;
        return Err(ApiError::NotFound);
    }
    if let Some(upload) = &upload {
        upload_mode_a_key(state, &slot, upload).await?;
    }
    sqlx::query("UPDATE device_links SET waiting_since = $1, waiting_ip = $2 WHERE link_id = $3")
        .bind(now)
        .bind(ip_text(ip))
        .bind(slot.link_id.to_string())
        .execute(&state.db().pool)
        .await?;
    fetch_slot(state, req.link_id).await
}

/// Stores N's v2 key in its mode-A slot, once. Called only after the fetch
/// key matched the `link_id`, so only N can write it. The same key again
/// (every claim carries it) is fine; another key is `409`, and so is a key
/// for a slot whose package already arrived: the first upload stays.
async fn upload_mode_a_key(state: &AppState, slot: &Slot, upload: &[u8]) -> ApiResult<()> {
    if slot.mode != DeviceLinkMode::A {
        return Err(ApiError::bad_request(
            "pk_n: in mode B the key goes with the offer",
        ));
    }
    if slot.offer_pk_n.is_none() {
        sqlx::query(
            "UPDATE device_links SET offer_pk_n = $1 WHERE link_id = $2 AND mode = 'a' \
             AND offer_pk_n IS NULL AND payload_blob IS NULL AND consumed_at IS NULL",
        )
        .bind(upload.to_vec())
        .bind(slot.link_id.to_string())
        .execute(&state.db().pool)
        .await?;
    }
    let stored = fetch_slot(state, slot.link_id)
        .await?
        .and_then(|current| current.offer_pk_n);
    if stored.as_deref() != Some(upload) {
        return Err(ApiError::conflict(
            "this device-link slot already has another key",
        ));
    }
    Ok(())
}

async fn collect(state: &AppState, link_id: LinkId) -> ApiResult<Option<Vec<u8>>> {
    let now = now_ms();
    let mut tx = state.db().pool.begin().await?;
    let row = sqlx::query(
        "SELECT payload_blob FROM device_links WHERE link_id = $1 AND expires_at > $2 \
         AND consumed_at IS NULL AND payload_blob IS NOT NULL",
    )
    .bind(link_id.to_string())
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let blob: Option<Vec<u8>> = row.try_get("payload_blob")?;
    let Some(blob) = blob else {
        return Ok(None);
    };
    let updated = sqlx::query(
        "UPDATE device_links SET payload_blob = NULL, consumed_at = $1 \
         WHERE link_id = $2 AND expires_at > $1 AND consumed_at IS NULL AND payload_blob IS NOT NULL",
    )
    .bind(now)
    .bind(link_id.to_string())
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() != 1 {
        tx.rollback().await?;
        return Ok(None);
    }
    tx.commit().await?;
    Ok(Some(blob))
}

/// N's claim. A correct key that finds no package yet waits up to 60 seconds;
/// a package handover is atomic and a second collection sees the slot as gone.
async fn claim(
    State(state): State<AppState>,
    Extension(ip): Extension<ClientIp>,
    ApiJson(req): ApiJson<LinkClaimRequest>,
) -> ApiResult<Response> {
    super::auth::limit_ip(&state, ip)?;
    let Some(slot) = claim_slot(&state, &req, ip).await? else {
        return Err(ApiError::NotFound);
    };
    if slot.consumed_at.is_some() {
        return Err(ApiError::NotFound);
    }
    // Subscribe before the first read: a package committed in between is
    // still waiting in the receiver when the poll starts.
    let mut wake = state.subscribe_link_payloads();
    if let Some(blob) = collect(&state, req.link_id).await? {
        return Ok((
            StatusCode::OK,
            Json(LinkClaimResponse { blob: blob.into() }),
        )
            .into_response());
    }

    let wait = req.wait_secs.unwrap_or(MAX_WAIT_SECS).min(MAX_WAIT_SECS);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(wait);
    let link_text = req.link_id.to_string();
    let _waiting = state.link_waiting(&link_text);
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Ok(StatusCode::NO_CONTENT.into_response());
        }
        let step = tokio::time::sleep(Duration::from_secs(1).min(deadline - now));
        tokio::pin!(step);
        tokio::select! {
            _ = &mut step => {}
            _ = wake.recv() => {}
        }
        let Some(current) = fetch_slot(&state, req.link_id).await? else {
            return Err(ApiError::NotFound);
        };
        if current.expires_at <= now_ms() || current.consumed_at.is_some() {
            return Err(ApiError::NotFound);
        }
        if let Some(blob) = collect(&state, req.link_id).await? {
            return Ok((
                StatusCode::OK,
                Json(LinkClaimResponse { blob: blob.into() }),
            )
                .into_response());
        }
    }
}

/// Data a completed link still carries after its package blob was deleted.
pub(crate) struct CompletedLink {
    pub(crate) account_id: String,
    pub(crate) approved_by_device_id: String,
    pub(crate) signature: Vec<u8>,
    pub(crate) pk_n: Vec<u8>,
    pub(crate) server: String,
    pub(crate) issued_at_ms: i64,
}

/// Reads a consumed link whose provenance `login/finish` may still claim.
pub(crate) async fn completed_link(
    state: &AppState,
    link_id: LinkId,
) -> ApiResult<Option<CompletedLink>> {
    let row = sqlx::query(
        "SELECT account_id, payload_approved_by_device_id, payload_signature, payload_pk_n, \
         payload_server, payload_issued_at_ms FROM device_links \
         WHERE link_id = $1 AND consumed_at IS NOT NULL AND linked_device_id IS NULL \
           AND consumed_at + $2 > $3",
    )
    .bind(link_id.to_string())
    .bind(LINK_LOGIN_GRACE_MS)
    .bind(now_ms())
    .fetch_optional(&state.db().pool)
    .await?;
    let Some(row) = row else { return Ok(None) };
    Ok(Some(CompletedLink {
        account_id: row.try_get("account_id")?,
        approved_by_device_id: row.try_get("payload_approved_by_device_id")?,
        signature: row.try_get("payload_signature")?,
        pk_n: row.try_get("payload_pk_n")?,
        server: row.try_get("payload_server")?,
        issued_at_ms: row.try_get("payload_issued_at_ms")?,
    }))
}

/// Marks the completed link as used by exactly one new device login.
pub(crate) async fn consume_completed_link(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    link_id: LinkId,
    device_id: &str,
    now: i64,
) -> ApiResult<bool> {
    let updated = sqlx::query(
        "UPDATE device_links SET linked_device_id = $1, linked_at = $2 \
         WHERE link_id = $3 AND consumed_at IS NOT NULL AND linked_device_id IS NULL",
    )
    .bind(device_id)
    .bind(now)
    .bind(link_id.to_string())
    .execute(&mut **tx)
    .await?;
    Ok(updated.rows_affected() == 1)
}

/// Sweeps expired slots. A consumed row is kept for the short login grace,
/// then its relay metadata goes too.
pub(crate) async fn sweep(state: &AppState, now: i64) -> ApiResult<u64> {
    let done = sqlx::query(
        "DELETE FROM device_links WHERE expires_at <= $1 \
         AND (consumed_at IS NULL OR consumed_at + $2 <= $1)",
    )
    .bind(now)
    .bind(LINK_LOGIN_GRACE_MS)
    .execute(&state.db().pool)
    .await?;
    Ok(done.rows_affected())
}

/// Parses a stored provenance device ID.
pub(crate) fn device_id(text: &str) -> ApiResult<klav_core::ids::DeviceId> {
    parse_id(text)
}
