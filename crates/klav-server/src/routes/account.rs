//! The account: `GET /v1/account`, its v2 identity (ADR 0057 stage A),
//! and deleting it (ADR 0037).
//!
//! Deleting takes the master password again, through a full OPAQUE
//! exchange inside the person's session: `start` answers KE2 for the
//! session's account (never an e-mail the client sends), and `finish`
//! checks KE3 and, if it verifies, schedules the deletion in the same
//! request. The proof is spent in the act: there is no "freshly checked"
//! session that could delete for a few minutes. A wrong password answers
//! `403 reauth_failed`, never `401`, because clients take every `401` for
//! the end of the session.
//!
//! The account goes 7 days later (`crate::deletion`). Until then any of
//! the person's devices can cancel it.

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use klav_core::crypto::sign::{SIGNATURE_LEN, Signature};
use klav_core::crypto::{opaque, v2};
use klav_core::ids::AccountId;
use klav_proto::Blob;
use klav_proto::agent::{
    HostedProxyStatus, McpGatewaySwitch, OAuthProfilesSwitch, PgGuardSwitch, PrivateBridgesSwitch,
    ProxyCallersSwitch, ProxyTunnelsSwitch, SandboxSecretRequestsSwitch,
};
use klav_proto::auth::{
    AccountDeleteFinishRequest, AccountDeleteStartRequest, AccountDeleteStartResponse,
    AccountDeletion, AccountInfo, PublishIdentityV2,
};
use sqlx::Row;

use super::auth::{keyset, limit_email, limit_ip};
use crate::db::now_ms;
use crate::deletion::{self, DELETION_DELAY_MS, lock_account};
use crate::error::{ApiError, ApiJson, ApiResult};
use crate::logins::Purpose;
use crate::push::PushKind;
use crate::ratelimit::ClientIp;
use crate::session::Auth;
use crate::state::AppState;

pub(super) fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/account", get(account))
        .route("/v1/account/identity-v2", put(publish_identity_v2))
        .route("/v1/account/delete/start", post(delete_start))
        .route("/v1/account/delete/finish", post(delete_finish))
        .route("/v1/account/delete/cancel", post(delete_cancel))
        .route(
            "/v1/account/mcp-gateway",
            get(mcp_gateway).post(mcp_gateway_on),
        )
        .route(
            "/v1/account/proxy-tunnels",
            get(proxy_tunnels).post(proxy_tunnels_on),
        )
        .route("/v1/account/pg-guard", get(pg_guard).post(pg_guard_on))
        .route(
            "/v1/account/sandbox-secret-requests",
            get(sandbox_secret_requests).post(sandbox_secret_requests_on),
        )
        .route(
            "/v1/account/private-bridges",
            get(private_bridges).post(private_bridges_on),
        )
        .route(
            "/v1/account/oauth-profiles",
            get(oauth_profiles).post(oauth_profiles_on),
        )
        .route(
            "/v1/account/proxy-callers",
            get(proxy_callers).post(proxy_callers_on),
        )
        .route("/v1/account/hosted-proxy", get(hosted_proxy))
}

/// Whether the account is entitled to Klav Cloud's hosted proxy (ADR 0051
/// §3.5). Only `klav-server hosted-proxy enable|disable` changes it.
pub(crate) async fn hosted_proxy_entitled<'e, E>(db: E, account: AccountId) -> ApiResult<bool>
where
    E: sqlx::Executor<'e, Database = sqlx::Any>,
{
    let on: Option<i64> = sqlx::query_scalar("SELECT hosted_proxy FROM accounts WHERE id = $1")
        .bind(account.to_string())
        .fetch_optional(db)
        .await?;
    Ok(on.is_some_and(|on| on != 0))
}

/// `GET /v1/account/hosted-proxy`: whether the person's account can use
/// Klav Cloud's hosted proxy, for the sheet that turns it on (ADR 0051
/// §6.1). Read-only: the operator sets it. An older server answers `404`.
///
/// While the account is entitled, `traffic` lists the last usage report of
/// each of its active hosted agents (ADR 0063 §4), for the apps to show;
/// advisory only. The policy itself (`daily_traffic`) goes only to the
/// hosted agent, in `GET /v1/agent/me`.
async fn hosted_proxy(
    State(state): State<AppState>,
    auth: Auth,
) -> ApiResult<Json<HostedProxyStatus>> {
    let entitled = hosted_proxy_entitled(&state.db().pool, auth.account_id).await?;
    let traffic = if entitled {
        super::hosted_traffic::usages(&state.db().pool, auth.account_id).await?
    } else {
        Vec::new()
    };
    Ok(Json(HostedProxyStatus {
        entitled,
        daily_traffic: None,
        traffic,
    }))
}

/// When the account's `mcp_gateway` switch was turned on (Unix ms), or
/// `None` while it is off (ADR 0049 §9).
pub(crate) async fn mcp_gateway_since<'e, E>(db: E, account: AccountId) -> ApiResult<Option<i64>>
where
    E: sqlx::Executor<'e, Database = sqlx::Any>,
{
    let since: Option<Option<i64>> =
        sqlx::query_scalar("SELECT mcp_gateway_at FROM accounts WHERE id = $1")
            .bind(account.to_string())
            .fetch_optional(db)
            .await?;
    Ok(since.flatten())
}

/// `GET /v1/account/mcp-gateway`: the switch, for the person's sheet. An
/// older server answers `404`, and the sheet says it can't do this yet.
async fn mcp_gateway(
    State(state): State<AppState>,
    auth: Auth,
) -> ApiResult<Json<McpGatewaySwitch>> {
    let since = mcp_gateway_since(&state.db().pool, auth.account_id).await?;
    Ok(Json(McpGatewaySwitch {
        mcp_gateway: since.is_some(),
        since,
    }))
}

/// `POST /v1/account/mcp-gateway`: turns the switch on (ADR 0049 §9), only
/// in the person's session, after the sheet's "update every device first".
/// Nothing turns it off: the grants and approvals signed with it stay as
/// signed. Turning it on again keeps its first time.
async fn mcp_gateway_on(
    State(state): State<AppState>,
    auth: Auth,
) -> ApiResult<Json<McpGatewaySwitch>> {
    let pool = &state.db().pool;
    sqlx::query("UPDATE accounts SET mcp_gateway_at = $1 WHERE id = $2 AND mcp_gateway_at IS NULL")
        .bind(now_ms())
        .bind(auth.account_id.to_string())
        .execute(pool)
        .await?;
    let since = mcp_gateway_since(pool, auth.account_id).await?;
    Ok(Json(McpGatewaySwitch {
        mcp_gateway: since.is_some(),
        since,
    }))
}

/// When the account's `proxy_tunnels` switch was turned on (Unix ms), or
/// `None` while it is off (ADR 0052 §10).
pub(crate) async fn proxy_tunnels_since<'e, E>(db: E, account: AccountId) -> ApiResult<Option<i64>>
where
    E: sqlx::Executor<'e, Database = sqlx::Any>,
{
    let since: Option<Option<i64>> =
        sqlx::query_scalar("SELECT proxy_tunnels_at FROM accounts WHERE id = $1")
            .bind(account.to_string())
            .fetch_optional(db)
            .await?;
    Ok(since.flatten())
}

/// `GET /v1/account/proxy-tunnels`: the switch, for the person's sheet. An
/// older server answers `404`, and the sheet says it can't do this yet.
async fn proxy_tunnels(
    State(state): State<AppState>,
    auth: Auth,
) -> ApiResult<Json<ProxyTunnelsSwitch>> {
    let since = proxy_tunnels_since(&state.db().pool, auth.account_id).await?;
    Ok(Json(ProxyTunnelsSwitch {
        proxy_tunnels: since.is_some(),
        since,
    }))
}

/// `POST /v1/account/proxy-tunnels`: turns the switch on (ADR 0052 §10),
/// only in the person's session, after the sheet's "update every device
/// first", as `mcp_gateway` (ADR 0049 §9). Nothing turns it off: the grants
/// and approvals signed with it stay as signed. Turning it on again keeps
/// its first time. It writes no audit event.
async fn proxy_tunnels_on(
    State(state): State<AppState>,
    auth: Auth,
) -> ApiResult<Json<ProxyTunnelsSwitch>> {
    let pool = &state.db().pool;
    sqlx::query(
        "UPDATE accounts SET proxy_tunnels_at = $1 WHERE id = $2 AND proxy_tunnels_at IS NULL",
    )
    .bind(now_ms())
    .bind(auth.account_id.to_string())
    .execute(pool)
    .await?;
    let since = proxy_tunnels_since(pool, auth.account_id).await?;
    Ok(Json(ProxyTunnelsSwitch {
        proxy_tunnels: since.is_some(),
        since,
    }))
}

/// When the account's `pg_guard` switch was turned on (Unix ms), or `None`
/// while it is off (ADR 0052 §10).
pub(crate) async fn pg_guard_since<'e, E>(db: E, account: AccountId) -> ApiResult<Option<i64>>
where
    E: sqlx::Executor<'e, Database = sqlx::Any>,
{
    let since: Option<Option<i64>> =
        sqlx::query_scalar("SELECT pg_guard_at FROM accounts WHERE id = $1")
            .bind(account.to_string())
            .fetch_optional(db)
            .await?;
    Ok(since.flatten())
}

/// `GET /v1/account/pg-guard`: the switch, for the person's sheet. An older
/// server answers `404`, and the sheet says it can't do this yet.
async fn pg_guard(State(state): State<AppState>, auth: Auth) -> ApiResult<Json<PgGuardSwitch>> {
    let since = pg_guard_since(&state.db().pool, auth.account_id).await?;
    Ok(Json(PgGuardSwitch {
        pg_guard: since.is_some(),
        since,
    }))
}

/// `POST /v1/account/pg-guard`: turns the switch on (ADR 0052 §10), only in
/// the person's session, after the sheet's "update every device first", as
/// `proxy_tunnels` and `mcp_gateway`. Nothing turns it off: the grants and
/// approvals signed with it stay as signed. Turning it on again keeps its
/// first time. It writes no audit event.
async fn pg_guard_on(State(state): State<AppState>, auth: Auth) -> ApiResult<Json<PgGuardSwitch>> {
    let pool = &state.db().pool;
    sqlx::query("UPDATE accounts SET pg_guard_at = $1 WHERE id = $2 AND pg_guard_at IS NULL")
        .bind(now_ms())
        .bind(auth.account_id.to_string())
        .execute(pool)
        .await?;
    let since = pg_guard_since(pool, auth.account_id).await?;
    Ok(Json(PgGuardSwitch {
        pg_guard: since.is_some(),
        since,
    }))
}

/// When the account's `sandbox_secret_requests` switch was turned on (Unix
/// ms), or `None` while it is off (ADR 0053 §9).
pub(crate) async fn sandbox_secret_requests_since<'e, E>(
    db: E,
    account: AccountId,
) -> ApiResult<Option<i64>>
where
    E: sqlx::Executor<'e, Database = sqlx::Any>,
{
    let since: Option<Option<i64>> =
        sqlx::query_scalar("SELECT sandbox_secret_requests_at FROM accounts WHERE id = $1")
            .bind(account.to_string())
            .fetch_optional(db)
            .await?;
    Ok(since.flatten())
}

/// `GET /v1/account/sandbox-secret-requests`: the switch, for the person's
/// sheet. An older server answers `404`, and the sheet says it can't do
/// this yet.
async fn sandbox_secret_requests(
    State(state): State<AppState>,
    auth: Auth,
) -> ApiResult<Json<SandboxSecretRequestsSwitch>> {
    let since = sandbox_secret_requests_since(&state.db().pool, auth.account_id).await?;
    Ok(Json(SandboxSecretRequestsSwitch {
        sandbox_secret_requests: since.is_some(),
        since,
    }))
}

/// `POST /v1/account/sandbox-secret-requests`: turns the switch on (ADR 0053
/// §9), only in the person's session, after the sheet's "update every
/// device first", as `pg_guard` and `mcp_gateway`. Nothing turns it off: the
/// grants, requests and decisions made with it stay as they were. Turning it
/// on again keeps its first time. It writes no audit event.
async fn sandbox_secret_requests_on(
    State(state): State<AppState>,
    auth: Auth,
) -> ApiResult<Json<SandboxSecretRequestsSwitch>> {
    let pool = &state.db().pool;
    sqlx::query(
        "UPDATE accounts SET sandbox_secret_requests_at = $1 \
         WHERE id = $2 AND sandbox_secret_requests_at IS NULL",
    )
    .bind(now_ms())
    .bind(auth.account_id.to_string())
    .execute(pool)
    .await?;
    let since = sandbox_secret_requests_since(pool, auth.account_id).await?;
    Ok(Json(SandboxSecretRequestsSwitch {
        sandbox_secret_requests: since.is_some(),
        since,
    }))
}

/// When the account's `private_bridges` switch was turned on (Unix ms), or
/// `None` while it is off (ADR 0058 §7).
pub(crate) async fn private_bridges_since<'e, E>(
    db: E,
    account: AccountId,
) -> ApiResult<Option<i64>>
where
    E: sqlx::Executor<'e, Database = sqlx::Any>,
{
    let since: Option<Option<i64>> =
        sqlx::query_scalar("SELECT private_bridges_at FROM accounts WHERE id = $1")
            .bind(account.to_string())
            .fetch_optional(db)
            .await?;
    Ok(since.flatten())
}

/// `400 private_bridges_off` unless the account's `private_bridges` switch
/// is on (ADR 0058 §7).
pub(crate) async fn require_private_bridges<'e, E>(db: E, account: AccountId) -> ApiResult<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Any>,
{
    match private_bridges_since(db, account).await? {
        Some(_) => Ok(()),
        None => Err(ApiError::private_bridges_off()),
    }
}

/// `GET /v1/account/private-bridges`: the switch, for the person's sheet.
/// An older server answers `404`, and the sheet says it can't do this yet.
async fn private_bridges(
    State(state): State<AppState>,
    auth: Auth,
) -> ApiResult<Json<PrivateBridgesSwitch>> {
    let since = private_bridges_since(&state.db().pool, auth.account_id).await?;
    Ok(Json(PrivateBridgesSwitch {
        private_bridges: since.is_some(),
        since,
    }))
}

/// `POST /v1/account/private-bridges`: turns the switch on (ADR 0058 §7),
/// only in the person's session, after the sheet's "update every device
/// first" (`--every-device-is-updated`), as `sandbox_secret_requests` and
/// `pg_guard`. Nothing turns it off: the grants signed and the events
/// logged with it stay as they were. Turning it on again keeps its first
/// time. It writes no audit event.
async fn private_bridges_on(
    State(state): State<AppState>,
    auth: Auth,
) -> ApiResult<Json<PrivateBridgesSwitch>> {
    let pool = &state.db().pool;
    sqlx::query(
        "UPDATE accounts SET private_bridges_at = $1 WHERE id = $2 AND private_bridges_at IS NULL",
    )
    .bind(now_ms())
    .bind(auth.account_id.to_string())
    .execute(pool)
    .await?;
    let since = private_bridges_since(pool, auth.account_id).await?;
    Ok(Json(PrivateBridgesSwitch {
        private_bridges: since.is_some(),
        since,
    }))
}

/// When the account's `oauth_profiles` switch was turned on (Unix ms), or
/// `None` while it is off (ADR 0059 §7).
pub(crate) async fn oauth_profiles_since<'e, E>(db: E, account: AccountId) -> ApiResult<Option<i64>>
where
    E: sqlx::Executor<'e, Database = sqlx::Any>,
{
    let since: Option<Option<i64>> =
        sqlx::query_scalar("SELECT oauth_profiles_at FROM accounts WHERE id = $1")
            .bind(account.to_string())
            .fetch_optional(db)
            .await?;
    Ok(since.flatten())
}

/// `400 oauth_profiles_off` unless the account's `oauth_profiles` switch is on.
pub(crate) async fn require_oauth_profiles<'e, E>(db: E, account: AccountId) -> ApiResult<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Any>,
{
    match oauth_profiles_since(db, account).await? {
        Some(_) => Ok(()),
        None => Err(ApiError::oauth_profiles_off()),
    }
}

async fn oauth_profiles(
    State(state): State<AppState>,
    auth: Auth,
) -> ApiResult<Json<OAuthProfilesSwitch>> {
    let since = oauth_profiles_since(&state.db().pool, auth.account_id).await?;
    Ok(Json(OAuthProfilesSwitch {
        oauth_profiles: since.is_some(),
        since,
    }))
}

/// Turns `oauth_profiles` on, person-only and one-way like `private_bridges`.
async fn oauth_profiles_on(
    State(state): State<AppState>,
    auth: Auth,
) -> ApiResult<Json<OAuthProfilesSwitch>> {
    let pool = &state.db().pool;
    sqlx::query(
        "UPDATE accounts SET oauth_profiles_at = $1 WHERE id = $2 AND oauth_profiles_at IS NULL",
    )
    .bind(now_ms())
    .bind(auth.account_id.to_string())
    .execute(pool)
    .await?;
    let since = oauth_profiles_since(pool, auth.account_id).await?;
    Ok(Json(OAuthProfilesSwitch {
        oauth_profiles: since.is_some(),
        since,
    }))
}

/// When the account's `proxy_callers` switch was turned on (Unix ms), or
/// `None` while it is off (ADR 0059 §7).
pub(crate) async fn proxy_callers_since<'e, E>(db: E, account: AccountId) -> ApiResult<Option<i64>>
where
    E: sqlx::Executor<'e, Database = sqlx::Any>,
{
    let since: Option<Option<i64>> =
        sqlx::query_scalar("SELECT proxy_callers_at FROM accounts WHERE id = $1")
            .bind(account.to_string())
            .fetch_optional(db)
            .await?;
    Ok(since.flatten())
}

/// `400 proxy_callers_off` unless the account's `proxy_callers` switch is on.
pub(crate) async fn require_proxy_callers<'e, E>(db: E, account: AccountId) -> ApiResult<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Any>,
{
    match proxy_callers_since(db, account).await? {
        Some(_) => Ok(()),
        None => Err(ApiError::proxy_callers_off()),
    }
}

async fn proxy_callers(
    State(state): State<AppState>,
    auth: Auth,
) -> ApiResult<Json<ProxyCallersSwitch>> {
    let since = proxy_callers_since(&state.db().pool, auth.account_id).await?;
    Ok(Json(ProxyCallersSwitch {
        proxy_callers: since.is_some(),
        since,
    }))
}

/// Turns `proxy_callers` on, person-only and one-way like `private_bridges`.
async fn proxy_callers_on(
    State(state): State<AppState>,
    auth: Auth,
) -> ApiResult<Json<ProxyCallersSwitch>> {
    let pool = &state.db().pool;
    sqlx::query(
        "UPDATE accounts SET proxy_callers_at = $1 WHERE id = $2 AND proxy_callers_at IS NULL",
    )
    .bind(now_ms())
    .bind(auth.account_id.to_string())
    .execute(pool)
    .await?;
    let since = proxy_callers_since(pool, auth.account_id).await?;
    Ok(Json(ProxyCallersSwitch {
        proxy_callers: since.is_some(),
        since,
    }))
}

/// The keyset, and the deletion the person asked for, if any.
async fn account(State(state): State<AppState>, auth: Auth) -> ApiResult<Json<AccountInfo>> {
    let pool = &state.db().pool;
    let row = sqlx::query(
        "SELECT id, email, kdf_params, public_identity, sealed_identity FROM accounts WHERE id = $1",
    )
    .bind(auth.account_id.to_string())
    .fetch_one(pool)
    .await?;
    let identity = identity_v2(&state, auth.account_id).await?;
    Ok(Json(AccountInfo {
        keyset: keyset(&row)?,
        deletion: deletion::pending(pool, auth.account_id).await?,
        public_identity_v2: identity.as_ref().map(|(v2, _)| v2.clone()),
        public_identity_v2_signature: identity.map(|(_, sig)| sig),
    }))
}

/// The account's published v2 identity and its cross-signature, if any.
pub(crate) async fn identity_v2(
    state: &AppState,
    account: AccountId,
) -> ApiResult<Option<(Blob, Blob)>> {
    let row = sqlx::query(
        "SELECT public_identity_v2, public_identity_v2_signature FROM accounts WHERE id = $1",
    )
    .bind(account.to_string())
    .fetch_one(&state.db().pool)
    .await?;
    let identity: Option<Vec<u8>> = row.try_get("public_identity_v2")?;
    let signature: Option<Vec<u8>> = row.try_get("public_identity_v2_signature")?;
    Ok(identity
        .zip(signature)
        .map(|(v2, sig)| (Blob::new(v2), Blob::new(sig))))
}

/// `PUT /v1/account/identity-v2` (ADR 0057 §3.3–§3.4, stage A): a device
/// publishes the account's v2 identity, checked by [`check_identity_v2`]
/// with the stored v1 identity and the account ID as the subject. Every
/// device derives the same identity, so publishing it again is a no-op,
/// and a different one, with one already stored, is `409`: the account
/// identity never changes. Clients still verify what they read against
/// the v1 identity they hold.
async fn publish_identity_v2(
    State(state): State<AppState>,
    auth: Auth,
    ApiJson(req): ApiJson<PublishIdentityV2>,
) -> ApiResult<StatusCode> {
    let v1 = super::agents::account_identity(&state, auth.account_id).await?;
    check_identity_v2(
        &v1,
        auth.account_id.as_bytes(),
        &req,
        "the account identity",
    )?;
    let same = |stored: &Option<(Blob, Blob)>| same_identity_v2(stored, &req);
    let stored = identity_v2(&state, auth.account_id).await?;
    if same(&stored) {
        return Ok(StatusCode::NO_CONTENT);
    }
    if stored.is_some() {
        return Err(ApiError::conflict(
            "the account already has another v2 identity",
        ));
    }
    let updated = sqlx::query(
        "UPDATE accounts SET public_identity_v2 = $1, public_identity_v2_signature = $2, \
         updated_at = $3 WHERE id = $4 AND public_identity_v2 IS NULL",
    )
    .bind(req.public_identity_v2.as_bytes().to_vec())
    .bind(req.signature.as_bytes().to_vec())
    .bind(now_ms())
    .bind(auth.account_id.to_string())
    .execute(&state.db().pool)
    .await?;
    if updated.rows_affected() != 1 && !same(&identity_v2(&state, auth.account_id).await?) {
        // Another device published meanwhile: the same bytes are fine.
        return Err(ApiError::conflict(
            "the account already has another v2 identity",
        ));
    }
    tracing::info!(account = %auth.account_id, "v2 identity published");
    Ok(StatusCode::NO_CONTENT)
}

/// Checks a published v2 identity (ADR 0057 §3.4, spec §17.5) for the
/// account's or an agent's route: it must decode (1250 bytes, `0x02 ‖ 0x05`,
/// the identity's own Ed25519 key), carry a usable X-Wing key, and its
/// cross-signature must verify with `v1`, the stored v1 identity, and
/// `subject`, the account's or the agent's ID; otherwise `400`.
pub(crate) fn check_identity_v2(
    v1: &klav_core::crypto::identity::PublicIdentity,
    subject: &[u8; 16],
    req: &PublishIdentityV2,
    whose: &str,
) -> ApiResult<()> {
    let identity = v2::PublicIdentityV2::decode(req.public_identity_v2.as_bytes())
        .map_err(|e| ApiError::bad_request(format!("public_identity_v2: {e}")))?;
    identity
        .check_xwing_key()
        .map_err(|_| ApiError::bad_request("public_identity_v2: unusable X-Wing key"))?;
    let signature: [u8; SIGNATURE_LEN] = req
        .signature
        .as_bytes()
        .try_into()
        .map_err(|_| ApiError::bad_request("signature: expected 64 bytes"))?;
    v2::verify_identity_v2(v1, subject, &identity, &Signature::from_bytes(signature))
        .map_err(|_| ApiError::bad_request(format!("signature does not verify with {whose}")))
}

/// Whether `stored` is exactly the identity and signature of `req`: a
/// retry of the same publication.
pub(crate) fn same_identity_v2(stored: &Option<(Blob, Blob)>, req: &PublishIdentityV2) -> bool {
    stored.as_ref().is_some_and(|(v2, sig)| {
        v2.as_bytes() == req.public_identity_v2.as_bytes()
            && sig.as_bytes() == req.signature.as_bytes()
    })
}

/// The first half of the reauthentication: KE2 for the session's account.
///
/// Counts in the authentication limits by IP and by e-mail and IP, with the
/// account's e-mail, and in its own budget of 5 per account and hour. A
/// deletion already asked for answers `409`, and one asked 3 times in 7
/// days `429`, before any OPAQUE work here. The client already ran its
/// Argon2id (KE1 comes out of it): to spare it, clients read `deletion`
/// in `GET /v1/account` or `/v1/sync` first.
async fn delete_start(
    State(state): State<AppState>,
    Extension(ip): Extension<ClientIp>,
    auth: Auth,
    ApiJson(req): ApiJson<AccountDeleteStartRequest>,
) -> ApiResult<Json<AccountDeleteStartResponse>> {
    limit_ip(&state, ip)?;
    let pool = &state.db().pool;
    let row = sqlx::query("SELECT email, opaque_record FROM accounts WHERE id = $1")
        .bind(auth.account_id.to_string())
        .fetch_one(pool)
        .await?;
    let email: String = row.try_get("email")?;
    limit_email(&state, &email, ip)?;
    if deletion::delete_at(pool, auth.account_id).await?.is_some() {
        return Err(ApiError::conflict(
            "the deletion of this account is already scheduled",
        ));
    }
    let now = now_ms();
    state.deletion_limits().may_request(auth.account_id, now)?;
    state.deletion_limits().start(auth.account_id, now)?;
    let record: Vec<u8> = row.try_get("opaque_record")?;
    let (login, response) = opaque::server_start_login(
        &state.keys().opaque,
        Some(&record),
        req.credential_request.as_bytes(),
        email.as_bytes(),
    )
    .map_err(|_| ApiError::bad_request("invalid credential_request"))?;
    let handle = state
        .logins()
        .insert(
            login,
            Some(auth.account_id),
            Purpose::DeleteAccount {
                session_id: auth.session_id.clone(),
            },
        )
        .ok_or(ApiError::Unavailable)?;
    Ok(Json(AccountDeleteStartResponse {
        handle,
        credential_response: Blob::new(response),
    }))
}

/// The second half: if KE3 verifies, the deletion is scheduled for 7 days
/// later, in this same request.
async fn delete_finish(
    State(state): State<AppState>,
    Extension(ip): Extension<ClientIp>,
    auth: Auth,
    ApiJson(req): ApiJson<AccountDeleteFinishRequest>,
) -> ApiResult<(StatusCode, Json<AccountDeletion>)> {
    limit_ip(&state, ip)?;
    // The handle is spent here whatever happens next. One from a login,
    // from another session, expired or used answers like a wrong password.
    let pending = state
        .logins()
        .take(
            &req.handle,
            &Purpose::DeleteAccount {
                session_id: auth.session_id.clone(),
            },
        )
        .ok_or(ApiError::ReauthFailed)?;
    if pending.account_id != Some(auth.account_id)
        || pending
            .login
            .finish(req.credential_finalization.as_bytes())
            .is_err()
    {
        tracing::info!(account = %auth.account_id, "account deletion: reauthentication failed");
        return Err(ApiError::ReauthFailed);
    }

    let now = now_ms();
    let delete_at = now.saturating_add(DELETION_DELAY_MS);
    let mut tx = state.db().pool.begin().await?;
    // The lock that canceling and the purge take, and that an agent's
    // allowed action takes to be logged: once this commits, no agent
    // action is allowed.
    if !lock_account(&mut tx, auth.account_id).await? {
        return Err(ApiError::Unauthorized);
    }
    let inserted = sqlx::query(
        "INSERT INTO account_deletions (account_id, device_id, requested_at, delete_at) \
         VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
    )
    .bind(auth.account_id.to_string())
    .bind(auth.device_id.to_string())
    .bind(now)
    .bind(delete_at)
    .execute(&mut *tx)
    .await?;
    if inserted.rows_affected() == 0 {
        return Err(ApiError::conflict(
            "the deletion of this account is already scheduled",
        ));
    }
    // Counted only when it is scheduled; over the limit, nothing is.
    state.deletion_limits().request(auth.account_id, now)?;
    let scheduled = deletion::pending(&mut *tx, auth.account_id)
        .await?
        .ok_or_else(|| ApiError::Internal("deletion row vanished".into()))?;
    tx.commit().await?;
    tracing::info!(
        account = %auth.account_id,
        device = %auth.device_id,
        delete_at,
        "account deletion requested"
    );
    state.push(auth.account_id, PushKind::AccountDeletion, String::new());
    Ok((StatusCode::ACCEPTED, Json(scheduled)))
}

/// Cancels the deletion, from any device with a session (ADR 0037 P8):
/// undoing must not cost anything, and one cancel too many only delays the
/// deletion, with a notice to the phones.
async fn delete_cancel(State(state): State<AppState>, auth: Auth) -> ApiResult<StatusCode> {
    let mut tx = state.db().pool.begin().await?;
    if !lock_account(&mut tx, auth.account_id).await? {
        return Err(ApiError::Unauthorized);
    }
    let removed = sqlx::query("DELETE FROM account_deletions WHERE account_id = $1")
        .bind(auth.account_id.to_string())
        .execute(&mut *tx)
        .await?;
    if removed.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    tx.commit().await?;
    tracing::info!(
        account = %auth.account_id,
        device = %auth.device_id,
        "account deletion canceled"
    );
    state.push(auth.account_id, PushKind::AccountCanceled, String::new());
    Ok(StatusCode::NO_CONTENT)
}
