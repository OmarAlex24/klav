//! Agents (design §5.1): registration, the person's approval with a signed
//! grant, and the agent's view of itself.
//!
//! * `POST /v1/agents/register`: the agent registers (no authentication).
//!   The answer is the same for every e-mail, so it does not reveal which
//!   accounts exist; requests for unknown e-mails are simply not stored.
//!   Klav Cloud's hosted proxy adds `hosted`, its service key's signature
//!   (ADR 0051 §8): the server marks that agent `hosted`, or refuses with
//!   one `403` for every reason.
//! * `GET /v1/agents`, `GET /v1/agents/{id}`, `POST /v1/agents/{id}/grant`,
//!   `POST /v1/agents/{id}/deny`, `POST /v1/agents/{id}/revoke`: the person
//!   (bearer session).
//! * `POST /v1/agents/pause`, `POST /v1/agents/{id}/pause`: the person
//!   pauses or resumes every agent, or one, with a decision signed by the
//!   account (ADR 0033 §7, spec §13.9).
//! * `GET /v1/agent/me`: the agent (signed request), in any state.
//! * `PUT /v1/agent/identity-v2`: the agent (signed request), pending or
//!   active, publishes its v2 identity (ADR 0057 layer 07).

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use klav_core::crypto::agent::{self as agent_crypto, GrantToSign, PauseScope, PauseToSign};
use klav_core::crypto::encoding::{FORMAT_VERSION_V2, Kind};
use klav_core::crypto::hosted::HostedRegistration;
use klav_core::crypto::identity::PublicIdentity;
use klav_core::crypto::share::SHARED_KEY_LEN;
use klav_core::crypto::sign::{SIGNATURE_LEN, Signature};
use klav_core::crypto::v2::SHARED_KEY_V2_LEN;
use klav_core::ids::{AccountId, AgentId};
use klav_proto::agent::{
    AGENT_IDENTITY_V2_PATH, AgentFormats, AgentInfo, AgentList, AgentMe, AgentPauses, AgentStatus,
    BridgeGrant, GrantPayload, HostedProxyStatus, PauseAgents, PauseState, ProxyCaller,
    RegisterAgentResponse, RegisterHostedAgent, RevokeAgent, SignedGrant,
};
use klav_proto::audit::{ActorKind, AuditEvent};
use klav_proto::auth::PublishIdentityV2;
use klav_proto::{Blob, ErrorCode};
use sqlx::Row;
use sqlx::any::AnyRow;

use crate::agentauth::{AgentAuth, effective_status};
use crate::audit;
use crate::db::now_ms;
use crate::error::{ApiError, ApiJson, ApiResult};
use crate::push::PushKind;
use crate::ratelimit::{ClientIp, Quota};
use crate::session::{Auth, parse_id};
use crate::state::AppState;
use crate::validate;
use crate::vaultdb::{path_id, require_member, to_i64, to_u64};

/// How long a registration waits for the person.
pub(crate) const PENDING_TTL_MS: i64 = 60 * 60 * 1000;
/// Pending registrations kept per account; more are silently dropped.
const MAX_PENDING: i64 = 20;
/// Longest note an agent can attach to its registration.
const MAX_NOTE: usize = 500;

pub(super) fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/agents/register", post(register))
        .route("/v1/agents", get(list))
        .route("/v1/agents/{agent_id}", get(get_one))
        .route("/v1/agents/{agent_id}/grant", post(grant))
        .route("/v1/agents/{agent_id}/deny", post(deny))
        .route("/v1/agents/{agent_id}/revoke", post(revoke))
        .route("/v1/agents/pause", post(pause_all))
        .route("/v1/agents/{agent_id}/pause", post(pause_one))
        .route("/v1/agent/me", get(me))
        .route(AGENT_IDENTITY_V2_PATH, put(publish_identity_v2))
}

const AGENT_COLUMNS: &str = "id, name, note, public_identity, status, created_at, expires_at, \
     approved_at, revoked_at, last_seen_at, grant_payload, grant_signature, public_identity_v2, \
     public_identity_v2_signature";

pub(crate) fn agent_from_row(row: &AnyRow, now: i64) -> ApiResult<AgentInfo> {
    let grant = match (
        row.try_get::<Option<Vec<u8>>, _>("grant_payload")?,
        row.try_get::<Option<Vec<u8>>, _>("grant_signature")?,
    ) {
        (Some(payload), Some(signature)) => Some(SignedGrant {
            payload: Blob::new(payload),
            signature: Blob::new(signature),
        }),
        _ => None,
    };
    let expires_at: i64 = row.try_get("expires_at")?;
    Ok(AgentInfo {
        id: parse_id(&row.try_get::<String, _>("id")?)?,
        name: row.try_get("name")?,
        note: row.try_get("note")?,
        public_identity: Blob::new(row.try_get("public_identity")?),
        status: effective_status(&row.try_get::<String, _>("status")?, expires_at, now)?,
        created_at: row.try_get("created_at")?,
        expires_at,
        approved_at: row.try_get("approved_at")?,
        revoked_at: row.try_get("revoked_at")?,
        last_seen_at: row.try_get("last_seen_at")?,
        grant,
        paused: None,
        // Both or neither (`publish_identity_v2` writes them together).
        public_identity_v2: row
            .try_get::<Option<Vec<u8>>, _>("public_identity_v2")?
            .map(Blob::new),
        public_identity_v2_signature: row
            .try_get::<Option<Vec<u8>>, _>("public_identity_v2_signature")?
            .map(Blob::new),
    })
}

/// Fills [`AgentInfo::paused`] for the agents a pause can hold: active
/// ones and pending ones (a pause on them holds once they are approved).
fn with_pause(mut info: AgentInfo, pauses: &[klav_proto::agent::AgentPause]) -> AgentInfo {
    if matches!(info.status, AgentStatus::Active | AgentStatus::Pending) {
        info.paused = crate::pause::for_agent(pauses, info.id);
    }
    info
}

/// The agent `agent_id` of the caller's account (404 otherwise).
pub(crate) async fn fetch_agent(
    state: &AppState,
    account: AccountId,
    agent_id: AgentId,
) -> ApiResult<AgentInfo> {
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {AGENT_COLUMNS} FROM agents WHERE id = $1 AND account_id = $2"
    )))
    .bind(agent_id.to_string())
    .bind(account.to_string())
    .fetch_optional(&state.db().pool)
    .await?
    .ok_or(ApiError::NotFound)?;
    let now = now_ms();
    let pauses = crate::pause::in_effect(&state.db().pool, account, now).await?;
    Ok(with_pause(agent_from_row(&row, now)?, &pauses))
}

async fn register(
    State(state): State<AppState>,
    Extension(ip): Extension<ClientIp>,
    ApiJson(req): ApiJson<RegisterHostedAgent>,
) -> ApiResult<(StatusCode, Json<RegisterAgentResponse>)> {
    let rl = &state.config().rate_limit;
    state.limiter().enforce(
        &format!("auth-ip:{}", ip.key()),
        Quota {
            per_minute: rl.auth_ip_per_minute,
            burst: rl.auth_ip_burst,
        },
    )?;
    let email = validate::email(&req.email)?;
    let name = validate::agent_name(&req.name)?;
    let note = req
        .note
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .map(str::to_owned);
    if note
        .as_deref()
        .is_some_and(|n| n.chars().count() > MAX_NOTE || n.chars().any(klav_core::text::is_hidden))
    {
        return Err(ApiError::bad_request(
            "note must have at most 500 characters and no control, format or separator characters",
        ));
    }
    validate::exact(
        &req.public_identity,
        Kind::PublicIdentity,
        klav_core::crypto::identity::PUBLIC_IDENTITY_LEN,
        "public_identity",
    )?;
    let public = PublicIdentity::decode(req.public_identity.as_bytes())
        .map_err(|_| ApiError::bad_request("public_identity: invalid public keys"))?;
    // A hosted registration is checked before anything is read, so a
    // request without the service key's signature learns nothing.
    let hosted = match &req.hosted {
        None => None,
        Some(proof) => {
            let key = state
                .config()
                .hosted_proxy
                .key()
                .ok_or_else(ApiError::hosted_registration_refused)?;
            let signature: [u8; SIGNATURE_LEN] = proof
                .signature
                .as_bytes()
                .try_into()
                .map_err(|_| ApiError::hosted_registration_refused())?;
            key.verify_registration(
                &HostedRegistration {
                    account: proof.account_id,
                    agent: req.id,
                    agent_keys: &public,
                    generation: proof.generation,
                },
                &Signature::from_bytes(signature),
            )
            .map_err(|_| ApiError::hosted_registration_refused())?;
            Some((proof.account_id, proof.generation))
        }
    };

    let now = now_ms();
    let response = RegisterAgentResponse {
        id: req.id,
        status: AgentStatus::Pending,
        expires_at: now + PENDING_TTL_MS,
    };
    let pool = &state.db().pool;
    // Checked before the e-mail, so a reused ID answers the same for
    // every address.
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM agents WHERE id = $1")
        .bind(req.id.to_string())
        .fetch_optional(pool)
        .await?;
    if exists.is_some() {
        return Err(ApiError::conflict("agent ID already exists"));
    }
    let account: Option<String> = sqlx::query_scalar("SELECT id FROM accounts WHERE email = $1")
        .bind(&email)
        .fetch_optional(pool)
        .await?;
    let Some(account) = account else {
        if hosted.is_some() {
            return Err(ApiError::hosted_registration_refused());
        }
        // Unknown e-mail: same answer, nothing stored.
        return Ok((StatusCode::ACCEPTED, Json(response)));
    };
    // The enclave derived the agent's keys for the account it signed; they
    // belong to no other.
    if let Some((signed_account, _)) = hosted
        && signed_account.to_string() != account
    {
        return Err(ApiError::hosted_registration_refused());
    }
    // Count and insert as one step, under the account row's lock (layer 07
    // of the 2026-11 round): concurrent registrations cannot all pass the
    // cap. The lock is an `UPDATE`, which also makes the SQLite
    // transaction a writer from the start.
    let mut tx = pool.begin().await?;
    sqlx::query("UPDATE accounts SET updated_at = updated_at WHERE id = $1")
        .bind(&account)
        .execute(&mut *tx)
        .await?;
    // An account whose deletion the person asked for takes no new agents
    // (ADR 0037 §2). The same answer as an unknown e-mail, and no push:
    // anyone who knows the address must not learn that it is going.
    if crate::deletion::delete_at(&mut *tx, parse_id(&account)?)
        .await?
        .is_some()
    {
        if hosted.is_some() {
            return Err(ApiError::hosted_registration_refused());
        }
        return Ok((StatusCode::ACCEPTED, Json(response)));
    }
    // Read under the account row's lock, so a `hosted-proxy disable` that
    // commits first is seen.
    if hosted.is_some()
        && !crate::routes::account::hosted_proxy_entitled(&mut *tx, parse_id(&account)?).await?
    {
        return Err(ApiError::hosted_registration_refused());
    }
    let pending: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agents WHERE account_id = $1 AND status = $2 AND expires_at > $3",
    )
    .bind(&account)
    .bind(AgentStatus::Pending.as_str())
    .bind(now)
    .fetch_one(&mut *tx)
    .await?;
    if pending >= MAX_PENDING {
        tracing::warn!("too many pending agent registrations; request dropped");
        if hosted.is_some() {
            return Err(ApiError::hosted_registration_refused());
        }
        return Ok((StatusCode::ACCEPTED, Json(response)));
    }
    let inserted = sqlx::query(
        "INSERT INTO agents (id, account_id, name, note, public_identity, status, created_at, \
         expires_at, grant_version, hosted, hosted_generation) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
         ON CONFLICT DO NOTHING",
    )
    .bind(req.id.to_string())
    .bind(&account)
    .bind(&name)
    .bind(note)
    .bind(req.public_identity.into_bytes())
    .bind(AgentStatus::Pending.as_str())
    .bind(now)
    .bind(response.expires_at)
    .bind(0_i64)
    .bind(i64::from(hosted.is_some()))
    .bind(hosted.map(|(_, generation)| i64::from(generation)))
    .execute(&mut *tx)
    .await?;
    if inserted.rows_affected() == 0 {
        // The same ID registered concurrently: the same answer as above.
        return Err(ApiError::conflict("agent ID already exists"));
    }
    // Logged in the registration's own transaction: the person never sees
    // an agent the chain has no `agent.registered` for, even if the handler
    // is dropped (its client went away).
    let mut event = AuditEvent::new(ActorKind::Agent, "agent.registered");
    event.agent_id = Some(req.id);
    let account = parse_id(&account)?;
    audit::append_in(&mut tx, account, &mut event, now_ms()).await?;
    tx.commit().await?;
    state.push(account, PushKind::Agent, req.id.to_string());
    Ok((StatusCode::ACCEPTED, Json(response)))
}

async fn list(State(state): State<AppState>, auth: Auth) -> ApiResult<Json<AgentList>> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {AGENT_COLUMNS} FROM agents WHERE account_id = $1 ORDER BY created_at DESC, id"
    )))
    .bind(auth.account_id.to_string())
    .fetch_all(&state.db().pool)
    .await?;
    let now = now_ms();
    let pauses = crate::pause::in_effect(&state.db().pool, auth.account_id, now).await?;
    let agents = rows
        .iter()
        .map(|row| agent_from_row(row, now).map(|a| with_pause(a, &pauses)))
        .collect::<ApiResult<Vec<_>>>()?;
    Ok(Json(AgentList { agents }))
}

async fn get_one(
    State(state): State<AppState>,
    auth: Auth,
    Path(agent_id): Path<String>,
) -> ApiResult<Json<AgentInfo>> {
    let agent_id: AgentId = path_id(&agent_id)?;
    Ok(Json(fetch_agent(&state, auth.account_id, agent_id).await?))
}

/// The account's public identity.
pub(crate) async fn account_identity(
    state: &AppState,
    account: AccountId,
) -> ApiResult<PublicIdentity> {
    let bytes: Vec<u8> = sqlx::query_scalar("SELECT public_identity FROM accounts WHERE id = $1")
        .bind(account.to_string())
        .fetch_one(&state.db().pool)
        .await?;
    PublicIdentity::decode(&bytes).map_err(|_| ApiError::Internal("corrupt account".into()))
}

/// Checks a grant: payload format, account and agent, next version, ID-only
/// scopes, projects the account can open, key blobs, and the account's
/// signature (defence in depth: the agent verifies it too).
async fn check_grant(
    state: &AppState,
    auth: &Auth,
    agent: &AgentInfo,
    current_version: i64,
    grant: &SignedGrant,
) -> ApiResult<GrantPayload> {
    let payload: GrantPayload = serde_json::from_slice(grant.payload.as_bytes())
        .map_err(|e| ApiError::bad_request(format!("grant payload: {e}")))?;
    // Version 1, or version 2 with its rules (ADR 0036 §2): items without
    // projects, profiles for granted items, `proxy` rules that name their
    // items and hosts, and `reveal`, `inject` and `fill` always denied.
    payload
        .check_format()
        .map_err(|e| ApiError::bad_request(format!("grant payload: {e}")))?;
    if payload.account_id != auth.account_id || payload.agent_id != agent.id {
        return Err(ApiError::bad_request(
            "grant payload: wrong account or agent",
        ));
    }
    // A grant that uses private bridges (`v: 7`, ADR 0058 §7) only while
    // the account's `private_bridges` switch is on: an older device can't
    // read it, and the person turns the switch on only after updating every
    // device.
    if payload.uses_bridges() {
        crate::routes::account::require_private_bridges(&state.db().pool, auth.account_id).await?;
    }
    // A grant that uses the Postgres proxy (`v: 5`, ADR 0052 §10) only
    // while the account's `pg_guard` switch is on, whatever `proxy_tunnels`
    // says: an older device can't read it, and the person turns the switch
    // on only after updating every device.
    if payload.uses_pg()
        && crate::routes::account::pg_guard_since(&state.db().pool, auth.account_id)
            .await?
            .is_none()
    {
        return Err(ApiError::pg_guard_off());
    }
    // A grant whose issuer lets its sandboxes request secrets (`v: 6`, ADR
    // 0053 §9) only while the account's `sandbox_secret_requests` switch is
    // on: an older device can't read it, and the person turns the switch on
    // only after updating every device.
    if payload.uses_sandbox_secret_requests()
        && crate::routes::account::sandbox_secret_requests_since(&state.db().pool, auth.account_id)
            .await?
            .is_none()
    {
        return Err(ApiError::sandbox_secret_requests_off());
    }
    // OAuth profiles and orchestrator callers are independent one-way
    // account switches (ADR 0059 §7). Off means fail closed: an older
    // device cannot read the new grant fields and would silently drop
    // their security meaning.
    if payload.profiles.iter().any(|p| p.oauth.is_some()) {
        crate::routes::account::require_oauth_profiles(&state.db().pool, auth.account_id).await?;
    }
    if !payload.callers.is_empty() || payload.profiles.iter().any(|p| p.caller_only) {
        crate::routes::account::require_proxy_callers(&state.db().pool, auth.account_id).await?;
    }
    // A grant that uses tunnels (`v: 5`, ADR 0052 §10) only while the
    // account's switch is on: an older device can't read it, and the person
    // turns the switch on only after updating every device.
    if payload.uses_tunnels()
        && crate::routes::account::proxy_tunnels_since(&state.db().pool, auth.account_id)
            .await?
            .is_none()
    {
        return Err(ApiError::proxy_tunnels_off());
    }
    if payload.version != to_u64(current_version) + 1 {
        return Err(ApiError::stale(current_version));
    }
    // `passkey` and `rotate` only exist inside a task (ADR 0021 §5).
    payload
        .policy
        .check_grantable()
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    if !payload.policy.rules.iter().all(|r| r.scope.uses_ids_only()) {
        return Err(ApiError::bad_request(
            "grant policy: name vaults and projects by ID (the server cannot read names)",
        ));
    }
    // A sandbox issuer (`v: 3`, ADR 0036 §4) holds no keys: its grant only
    // says which proxy it talks to. Nor does a private bridge (`v: 7`, ADR
    // 0058 §2.1), whose grant only marks it approved, or a proxy whose
    // bridges serve only credential-less (`auth_none`) profiles.
    if payload.projects.is_empty()
        && payload.items.is_empty()
        && payload.sandbox.is_none()
        && payload.bridge.is_none()
        && payload.bridges.is_empty()
    {
        return Err(ApiError::bad_request(
            "a grant needs at least one project or item",
        ));
    }
    // The agents a `v: 3` or a bridge's `v: 7` grant names are of this
    // account.
    let named = payload
        .issuers
        .iter()
        .map(|i| i.agent_id)
        .chain(
            payload
                .sandbox
                .as_ref()
                .and_then(|s| s.proxy.as_ref())
                .map(|p| p.agent_id),
        )
        .chain(payload.bridge.as_ref().and_then(|b| b.proxy));
    for other in named {
        let found: Option<String> =
            sqlx::query_scalar("SELECT id FROM agents WHERE id = $1 AND account_id = $2")
                .bind(other.to_string())
                .bind(auth.account_id.to_string())
                .fetch_optional(&state.db().pool)
                .await?;
        if found.is_none() {
            return Err(ApiError::bad_request(format!(
                "grant: agent {other} is not an agent of this account"
            )));
        }
    }
    // Shared keys in v1 (82 bytes) or v2 (1170 bytes, ADR 0057 layer 07);
    // only v2 once the person's cutover raised the account's floor (stage
    // B, checked in `grant` under the account's lock).
    let mut v2_keys = false;
    // The private bridges a `v: 7` grant names (ADR 0058 §2.1): active
    // agents of this account, each with the identity it registered, the one
    // the person approved. The proxy checks every attach with the grant's
    // copy, never the server's, so the two must be the same key.
    for bridge in &payload.bridges {
        check_bridge(state, auth.account_id, bridge).await?;
    }
    // Orchestrator callers of a `v: 8` grant (ADR 0059 §5.1): active agents
    // of this account, each with the identity it registered, the one the
    // person approved. The proxy checks every attach with the grant's copy.
    for caller in &payload.callers {
        check_caller(state, auth.account_id, caller).await?;
    }
    // An item in the trash may stay in a grant: a grant re-issued after a
    // new item key keeps every item it had (ADR 0036 §18), and a trashed
    // item is not reachable through `access` anyway. Purged items, and
    // deleted projects and vaults, are refused.
    for item in &payload.items {
        require_member(state, item.vault_id, auth.account_id).await?;
        let found: Option<String> = sqlx::query_scalar(
            "SELECT v.owner_account_id FROM items i JOIN vaults v ON v.id = i.vault_id \
             JOIN projects p ON p.id = i.project_id \
             WHERE i.id = $1 AND i.vault_id = $2 AND i.project_id = $3 AND i.purged_at IS NULL \
             AND p.deleted_at IS NULL AND v.deleted_at IS NULL",
        )
        .bind(item.item_id.to_string())
        .bind(item.vault_id.to_string())
        .bind(item.project_id.to_string())
        .fetch_optional(&state.db().pool)
        .await?;
        if found != Some(item.owner_account_id.to_string()) {
            return Err(ApiError::bad_request(format!(
                "grant: item {} not found in project {} of vault {}",
                item.item_id, item.project_id, item.vault_id
            )));
        }
        let version = validate::exact_v1_or_v2(
            &item.shared_key,
            Kind::SharedItemKey,
            SHARED_KEY_LEN,
            SHARED_KEY_V2_LEN,
            "shared_key",
        )?;
        v2_keys |= version == FORMAT_VERSION_V2;
    }
    for project in &payload.projects {
        require_member(state, project.vault_id, auth.account_id).await?;
        let owner: Option<String> = sqlx::query_scalar(
            "SELECT v.owner_account_id FROM projects p JOIN vaults v ON v.id = p.vault_id \
             WHERE p.id = $1 AND p.vault_id = $2 AND p.deleted_at IS NULL \
             AND v.deleted_at IS NULL",
        )
        .bind(project.project_id.to_string())
        .bind(project.vault_id.to_string())
        .fetch_optional(&state.db().pool)
        .await?;
        if owner != Some(project.owner_account_id.to_string()) {
            return Err(ApiError::bad_request(format!(
                "grant: project {} not found in vault {}",
                project.project_id, project.vault_id
            )));
        }
        let version = validate::exact_v1_or_v2(
            &project.shared_key,
            Kind::SharedProjectKey,
            SHARED_KEY_LEN,
            SHARED_KEY_V2_LEN,
            "shared_key",
        )?;
        v2_keys |= version == FORMAT_VERSION_V2;
        validate::sized(
            &project.labels,
            Kind::GrantLabels,
            klav_core::crypto::aead::OVERHEAD,
            klav_proto::agent::MAX_LABELS_BLOB,
            "labels",
        )?;
    }
    // A v2 key only for an agent that published a v2 identity: no other
    // runtime can open it (ADR 0057 stage A).
    if v2_keys && agent.public_identity_v2.is_none() {
        return Err(ApiError::bad_request(
            "shared_key: format version 2 for an agent without a v2 identity",
        ));
    }

    let signature: [u8; SIGNATURE_LEN] = grant
        .signature
        .as_bytes()
        .try_into()
        .map_err(|_| ApiError::bad_request("grant signature: expected 64 bytes"))?;
    let agent_public = PublicIdentity::decode(agent.public_identity.as_bytes())
        .map_err(|_| ApiError::Internal("corrupt agent identity".into()))?;
    agent_crypto::verify_grant(
        &account_identity(state, auth.account_id).await?,
        &GrantToSign {
            account: auth.account_id,
            agent: agent.id,
            agent_public: &agent_public,
            payload: grant.payload.as_bytes(),
        },
        &Signature::from_bytes(signature),
    )
    .map_err(|_| ApiError::bad_request("grant signature does not verify"))?;
    Ok(payload)
}

/// A private bridge of a grant `v: 7` (ADR 0058 §2.1): an active agent of
/// `account` whose registered identity is the grant's, byte for byte
/// (`400` otherwise). A revoked or denied bridge leaves the grant: the
/// person's client drops it before reissuing.
async fn check_bridge(state: &AppState, account: AccountId, bridge: &BridgeGrant) -> ApiResult<()> {
    let id = bridge.agent_id;
    let row = sqlx::query(
        "SELECT public_identity, status, expires_at FROM agents WHERE id = $1 AND account_id = $2",
    )
    .bind(id.to_string())
    .bind(account.to_string())
    .fetch_optional(&state.db().pool)
    .await?
    .ok_or_else(|| {
        ApiError::bad_request(format!(
            "grant: bridge {id} is not an agent of this account"
        ))
    })?;
    let status = effective_status(
        &row.try_get::<String, _>("status")?,
        row.try_get("expires_at")?,
        now_ms(),
    )?;
    if status != AgentStatus::Active {
        return Err(ApiError::bad_request(format!(
            "grant: bridge {id} is not an active agent of this account (approve it first, or leave it out)"
        )));
    }
    if row.try_get::<Vec<u8>, _>("public_identity")? != bridge.public_identity.as_bytes() {
        return Err(ApiError::bad_request(format!(
            "grant: bridge {id}'s public identity is not the one it registered"
        )));
    }
    Ok(())
}

/// An orchestrator caller of a grant `v: 8` (ADR 0059 §5.1): an active
/// agent of `account` whose registered identity is the grant's, byte for
/// byte (`400` otherwise), as [`check_bridge`].
async fn check_caller(state: &AppState, account: AccountId, caller: &ProxyCaller) -> ApiResult<()> {
    let id = caller.agent_id;
    let row = sqlx::query(
        "SELECT public_identity, status, expires_at FROM agents WHERE id = $1 AND account_id = $2",
    )
    .bind(id.to_string())
    .bind(account.to_string())
    .fetch_optional(&state.db().pool)
    .await?
    .ok_or_else(|| {
        ApiError::bad_request(format!(
            "grant: caller {id} is not an agent of this account"
        ))
    })?;
    let status = effective_status(
        &row.try_get::<String, _>("status")?,
        row.try_get("expires_at")?,
        now_ms(),
    )?;
    if status != AgentStatus::Active {
        return Err(ApiError::bad_request(format!(
            "grant: caller {id} is not an active agent of this account (approve it first, or leave it out)"
        )));
    }
    if row.try_get::<Vec<u8>, _>("public_identity")? != caller.public_identity.as_bytes() {
        return Err(ApiError::bad_request(format!(
            "grant: caller {id}'s public identity is not the one it registered"
        )));
    }
    Ok(())
}

/// Approves a pending agent, or replaces the grant of an active one.
async fn grant(
    State(state): State<AppState>,
    auth: Auth,
    Path(agent_id): Path<String>,
    ApiJson(grant): ApiJson<SignedGrant>,
) -> ApiResult<Json<AgentInfo>> {
    let agent_id: AgentId = path_id(&agent_id)?;
    let agent = fetch_agent(&state, auth.account_id, agent_id).await?;
    if !matches!(agent.status, AgentStatus::Pending | AgentStatus::Active) {
        return Err(ApiError::conflict(
            "the agent is denied or revoked: it must register again",
        ));
    }
    let row = sqlx::query("SELECT grant_version, grant_payload FROM agents WHERE id = $1")
        .bind(agent_id.to_string())
        .fetch_one(&state.db().pool)
        .await?;
    let current: i64 = row.try_get("grant_version")?;
    let previous: Option<Vec<u8>> = row.try_get("grant_payload")?;
    let payload = check_grant(&state, &auth, &agent, current, &grant).await?;
    // The protection only shrinks with proof (ADR 0032 §3.1): an inherited
    // (`origin: "protected"`) rule of the grant in force stays unless the
    // new grant names its item in `released`. A second barrier against a
    // device with an old cache; the update below only lands on `current`,
    // the version this was checked against.
    if let Some(previous) = previous {
        let previous: GrantPayload = serde_json::from_slice(&previous)
            .map_err(|_| ApiError::Internal("corrupt grant payload".into()))?;
        let lost = payload.lost_protection(&previous);
        if !lost.is_empty() {
            let items: Vec<String> = lost.iter().map(ToString::to_string).collect();
            return Err(ApiError::conflict(format!(
                "the new grant drops the inherited protection of item(s) {} without naming them in `released`: sync and reissue it",
                items.join(", ")
            )));
        }
    }

    let now = now_ms();
    let mut tx = state.db().pool.begin().await?;
    // The account's lock first, as every other write that logs in its own
    // transaction takes it (`audit::append_in` takes it again below).
    sqlx::query("UPDATE accounts SET updated_at = updated_at WHERE id = $1")
        .bind(auth.account_id.to_string())
        .execute(&mut *tx)
        .await?;
    // Under the lock the cutover raises the floor with (ADR 0057 stage B):
    // after it, no grant stores a classical key again.
    if super::cutover::grant_has_v1_keys(&payload)
        && super::cutover::format_floor(&mut *tx, auth.account_id)
            .await?
            .0
            >= klav_proto::auth::DEVICE_FORMAT_V2
    {
        return Err(ApiError::bad_request(
            "shared_key: format version 1 after the account's post-quantum cutover (keys are sealed in version 2 only)",
        ));
    }
    let updated = sqlx::query(
        "UPDATE agents SET status = $1, grant_version = $2, grant_payload = $3, \
         grant_signature = $4, granted_at = $5, approved_at = COALESCE(approved_at, $5) \
         WHERE id = $6 AND grant_version = $7 AND status IN ('pending', 'active')",
    )
    .bind(AgentStatus::Active.as_str())
    .bind(to_i64(payload.version)?)
    .bind(grant.payload.as_bytes().to_vec())
    .bind(grant.signature.as_bytes().to_vec())
    .bind(now)
    .bind(agent_id.to_string())
    .bind(current)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() != 1 {
        return Err(ApiError::stale(current));
    }
    sqlx::query("DELETE FROM agent_projects WHERE agent_id = $1")
        .bind(agent_id.to_string())
        .execute(&mut *tx)
        .await?;
    for project in &payload.projects {
        sqlx::query(
            "INSERT INTO agent_projects (agent_id, vault_id, project_id) VALUES ($1, $2, $3)",
        )
        .bind(agent_id.to_string())
        .bind(project.vault_id.to_string())
        .bind(project.project_id.to_string())
        .execute(&mut *tx)
        .await?;
    }
    // Requests asked under the old grant are void.
    sqlx::query(
        "UPDATE approvals SET status = 'expired', sealed_blob = NULL \
         WHERE agent_id = $1 AND status = 'pending'",
    )
    .bind(agent_id.to_string())
    .execute(&mut *tx)
    .await?;
    // Logged in the grant's own transaction: an agent is never active
    // without the `agent.granted` that vouches for its key in the person's
    // chain, even if the handler is dropped (its client went away).
    let mut event = AuditEvent::new(ActorKind::Person, "agent.granted");
    event.device_id = Some(auth.device_id);
    event.agent_id = Some(agent_id);
    event.signed = Some(grant.payload.clone());
    event.account_signature = Some(grant.signature.clone());
    audit::append_in(&mut tx, auth.account_id, &mut event, now).await?;
    tx.commit().await?;
    Ok(Json(fetch_agent(&state, auth.account_id, agent_id).await?))
}

/// Rejects a pending registration.
async fn deny(
    State(state): State<AppState>,
    auth: Auth,
    Path(agent_id): Path<String>,
) -> ApiResult<StatusCode> {
    let agent_id: AgentId = path_id(&agent_id)?;
    let agent = fetch_agent(&state, auth.account_id, agent_id).await?;
    if agent.status != AgentStatus::Pending {
        return Err(ApiError::conflict(
            "only pending registrations can be denied",
        ));
    }
    let mut tx = state.db().pool.begin().await?;
    // The account's lock first, as every write that logs in its own
    // transaction takes it before the agent's row (`audit::append_in`
    // takes it again below).
    crate::deletion::lock_account(&mut tx, auth.account_id).await?;
    let denied = sqlx::query("UPDATE agents SET status = $1 WHERE id = $2 AND status = $3")
        .bind(AgentStatus::Denied.as_str())
        .bind(agent_id.to_string())
        .bind(AgentStatus::Pending.as_str())
        .execute(&mut *tx)
        .await?;
    if denied.rows_affected() != 1 {
        // Denied (or approved) meanwhile: one `agent.denied` at most.
        return Err(ApiError::conflict(
            "only pending registrations can be denied",
        ));
    }
    // Logged in the same transaction: a denied agent always has its
    // `agent.denied` in the chain, even if the handler is dropped.
    let mut event = AuditEvent::new(ActorKind::Person, "agent.denied");
    event.device_id = Some(auth.device_id);
    event.agent_id = Some(agent_id);
    audit::append_in(&mut tx, auth.account_id, &mut event, now_ms()).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Revokes an agent: signed by the account (spec §13.6), effective on the
/// agent's next request; its pending approval requests are denied.
async fn revoke(
    State(state): State<AppState>,
    auth: Auth,
    Path(agent_id): Path<String>,
    ApiJson(req): ApiJson<RevokeAgent>,
) -> ApiResult<Json<AgentInfo>> {
    let agent_id: AgentId = path_id(&agent_id)?;
    let agent = fetch_agent(&state, auth.account_id, agent_id).await?;
    match agent.status {
        AgentStatus::Active => {}
        AgentStatus::Pending => {
            return Err(ApiError::conflict(
                "the agent was never approved: deny its registration instead",
            ));
        }
        other => {
            return Err(ApiError::conflict(format!(
                "the agent is already {}",
                other.as_str()
            )));
        }
    }
    let now = now_ms();
    if (req.revoked_at - now).abs() > crate::agentauth::CLOCK_SKEW_MS {
        return Err(ApiError::bad_request(
            "revoked_at is too far from the server's clock",
        ));
    }
    let signature: [u8; SIGNATURE_LEN] = req
        .signature
        .as_bytes()
        .try_into()
        .map_err(|_| ApiError::bad_request("signature: expected 64 bytes"))?;
    let account = account_identity(&state, auth.account_id).await?;
    agent_crypto::verify_revocation(
        &account,
        auth.account_id,
        agent_id,
        u64::try_from(req.revoked_at).map_err(|_| ApiError::bad_request("revoked_at"))?,
        &Signature::from_bytes(signature),
    )
    .map_err(|_| ApiError::bad_request("the revocation's signature does not verify"))?;
    let mut tx = state.db().pool.begin().await?;
    // The account's lock first, as every write that logs in its own
    // transaction takes it before the agent's row (`audit::append_in`
    // takes it again below).
    crate::deletion::lock_account(&mut tx, auth.account_id).await?;
    let updated =
        sqlx::query("UPDATE agents SET status = $1, revoked_at = $2 WHERE id = $3 AND status = $4")
            .bind(AgentStatus::Revoked.as_str())
            .bind(req.revoked_at)
            .bind(agent_id.to_string())
            .bind(AgentStatus::Active.as_str())
            .execute(&mut *tx)
            .await?;
    if updated.rows_affected() != 1 {
        return Err(ApiError::conflict("the agent changed meanwhile: try again"));
    }
    sqlx::query(
        "UPDATE approvals SET status = 'denied', decided_at = $1, sealed_blob = NULL \
         WHERE agent_id = $2 AND status = 'pending'",
    )
    .bind(now)
    .bind(agent_id.to_string())
    .execute(&mut *tx)
    .await?;
    // The agent's running tasks end with it (ADR 0021 §5).
    let ended = crate::routes::tasks::end_on_revocation(&mut tx, agent_id, now).await?;
    // Pending secret requests expire and lose their proposal blobs (ADR 0046).
    let expired_requests =
        crate::routes::secret_requests::expire_on_revocation(&mut tx, agent_id).await?;
    // Logged in the revocation's own transaction, `agent.revoked` and then
    // each `task.ended` it caused: none of them is lost if the handler is
    // dropped (its client went away), and none is logged for a revocation
    // that did not commit.
    let mut event = AuditEvent::new(ActorKind::Person, "agent.revoked");
    event.device_id = Some(auth.device_id);
    event.agent_id = Some(agent_id);
    event.decided_at = Some(req.revoked_at);
    event.account_signature = Some(Blob::new(signature.to_vec()));
    audit::append_in(&mut tx, auth.account_id, &mut event, now_ms()).await?;
    crate::routes::tasks::log_revocation_ends(&mut tx, &auth, agent_id, &ended, now).await?;
    tx.commit().await?;
    for task in &ended {
        state.task_changed(*task);
    }
    for req_id in expired_requests {
        state.secret_request_changed(
            auth.account_id,
            req_id,
            klav_proto::secret_request::SecretRequestState::Expired,
        );
    }
    fetch_agent(&state, auth.account_id, agent_id)
        .await
        .map(Json)
}

/// The agent's own state and grant, the pause that holds it and the
/// deletion of the account, if any: the one route a paused agent, or one
/// whose account is being deleted, can still call (ADR 0033 §7.4, ADR 0037
/// §3).
async fn me(State(state): State<AppState>, auth: AgentAuth) -> ApiResult<Json<AgentMe>> {
    let account_public = account_identity(&state, auth.account_id).await?;
    let (grant, paused, payload) = if auth.status == AgentStatus::Active {
        let info = fetch_agent(&state, auth.account_id, auth.agent_id).await?;
        let payload: Option<GrantPayload> = info
            .grant
            .as_ref()
            .and_then(|g| serde_json::from_slice(g.payload.as_bytes()).ok());
        (info.grant, info.paused, payload)
    } else {
        (None, None, None)
    };
    // A proxy ends the sandboxes of an issuer the person removed or
    // revoked (ADR 0036 E3.3, Q-C).
    let gone_issuers = crate::routes::sandboxes::gone_issuers(
        &state,
        auth.account_id,
        auth.agent_id,
        payload.as_ref(),
    )
    .await?;
    // A pending request that lapsed reads as denied (`effective_status`);
    // say so, so the agent can ask again instead of treating it as the
    // person's decision (ADR 0033 E2.2).
    let lapsed = if auth.status == AgentStatus::Denied {
        let row = sqlx::query("SELECT status FROM agents WHERE id = $1")
            .bind(auth.agent_id.to_string())
            .fetch_one(&state.db().pool)
            .await?;
        row.try_get::<String, _>("status")? == AgentStatus::Pending.as_str()
    } else {
        false
    };
    // Why everything else is refused while the deletion is asked for
    // (ADR 0037 §3).
    let account_delete_at = crate::deletion::delete_at(&state.db().pool, auth.account_id).await?;
    // The MCP gateway (ADR 0049 §9): said only while the switch is on, so
    // the answer stays byte for byte what it was while it is off.
    let mcp_gateway = crate::routes::account::mcp_gateway_since(&state.db().pool, auth.account_id)
        .await?
        .map(|_| true);
    // WebSocket tunnels (ADR 0052 §10): said only while the switch is on,
    // as `mcp_gateway`.
    let proxy_tunnels =
        crate::routes::account::proxy_tunnels_since(&state.db().pool, auth.account_id)
            .await?
            .map(|_| true);
    // The Postgres proxy (ADR 0052 §10): said only while the switch is on,
    // as `mcp_gateway`.
    let pg_guard = crate::routes::account::pg_guard_since(&state.db().pool, auth.account_id)
        .await?
        .map(|_| true);
    // Secret requests from sandboxes (ADR 0053 §9): said only while the
    // switch is on, as `mcp_gateway`.
    let sandbox_secret_requests =
        crate::routes::account::sandbox_secret_requests_since(&state.db().pool, auth.account_id)
            .await?
            .map(|_| true);
    // Private bridges (ADR 0058 §7): said only while the switch is on, as
    // `mcp_gateway`.
    let private_bridges =
        crate::routes::account::private_bridges_since(&state.db().pool, auth.account_id)
            .await?
            .map(|_| true);
    // The bridges of a proxy's grant that no longer work, so the proxy cuts
    // them within `GRANT_REFRESH` without waiting for a proxied call (ADR
    // 0058 §2.3). Only while the switch is on: every other answer stays
    // byte for byte.
    let (gone_bridges, paused_bridges) = match (&private_bridges, &payload) {
        (Some(true), Some(payload)) => {
            bridge_states(&state, auth.account_id, &payload.bridges).await?
        }
        _ => (Vec::new(), Vec::new()),
    };
    // Orchestrator callers (ADR 0059 §5.2): said only while the account's
    // `proxy_callers` switch is on, as `mcp_gateway`.
    let proxy_callers =
        crate::routes::account::proxy_callers_since(&state.db().pool, auth.account_id)
            .await?
            .map(|_| true);
    // The callers of a proxy's grant that no longer work, so the proxy
    // cuts them within `GRANT_REFRESH` without waiting for a proxied call,
    // as the bridges.
    let (gone_callers, paused_callers) = match (&proxy_callers, &payload) {
        (Some(true), Some(payload)) => {
            caller_states(&state, auth.account_id, &payload.callers).await?
        }
        _ => (Vec::new(), Vec::new()),
    };
    // Klav Cloud's hosted proxy (ADR 0051 §3.5): said only to the agents it
    // registered, so every other agent's answer stays byte for byte.
    let hosted: i64 = sqlx::query_scalar("SELECT hosted FROM agents WHERE id = $1")
        .bind(auth.agent_id.to_string())
        .fetch_one(&state.db().pool)
        .await?;
    let hosted_proxy = if hosted == 0 {
        None
    } else {
        let entitled =
            crate::routes::account::hosted_proxy_entitled(&state.db().pool, auth.account_id)
                .await?;
        Some(HostedProxyStatus {
            entitled,
            // ADR 0063 §2: the operator's daily limit for exactly the account
            // this request was signed for, while it is entitled. Absent, the
            // enclave enforces its default, and the answer stays byte for
            // byte what it was.
            daily_traffic: entitled
                .then(|| {
                    state
                        .config()
                        .hosted_proxy
                        .daily_traffic
                        .get(auth.account_id)
                })
                .flatten(),
            traffic: Vec::new(),
        })
    };
    // ADR 0057: whether this agent's v2 identity is stored (layer 07), and
    // the account's v2 identity and its devices' floor (layer 08), which
    // the agent checks before it seals a proposal or a statement in v2.
    // Only to an agent that can still use them: a denied or revoked one may
    // not publish its identity (`403`) nor seal anything for the account.
    let formats = if matches!(auth.status, AgentStatus::Pending | AgentStatus::Active) {
        let identity_v2: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT public_identity_v2 FROM agents WHERE id = $1")
                .bind(auth.agent_id.to_string())
                .fetch_one(&state.db().pool)
                .await?;
        let account_v2 = crate::routes::account::identity_v2(&state, auth.account_id).await?;
        Some(AgentFormats {
            identity_v2: identity_v2.is_some(),
            account_public_identity_v2: account_v2.as_ref().map(|(v2, _)| v2.clone()),
            account_public_identity_v2_signature: account_v2.map(|(_, sig)| sig),
            oldest_device_format_version: crate::routes::devices::oldest_format_version(
                &state,
                auth.account_id,
            )
            .await?,
        })
    } else {
        None
    };
    Ok(Json(AgentMe {
        id: auth.agent_id,
        name: auth.name,
        status: auth.status,
        lapsed,
        account_id: auth.account_id,
        account_public_identity: Blob::new(account_public.encode().to_vec()),
        grant,
        paused,
        account_delete_at,
        gone_issuers,
        gone_bridges,
        paused_bridges,
        gone_callers,
        paused_callers,
        mcp_gateway,
        proxy_tunnels,
        pg_guard,
        sandbox_secret_requests,
        private_bridges,
        hosted_proxy,
        formats,
    }))
}

/// `PUT /v1/agent/identity-v2` (ADR 0057 layer 07): the agent publishes
/// its own v2 identity, signed by its v1 key with the agent ID as the
/// subject ([`crate::routes::account::check_identity_v2`]). Open while the
/// agent is pending, so the person's first grant can already be in v2.
/// Publishing the same again is a no-op; a different one, with one already
/// stored, is `409`, and nothing removes it. Not logged: it changes no
/// access, and the person's device verifies the signature itself before
/// it seals anything to the identity.
async fn publish_identity_v2(
    State(state): State<AppState>,
    auth: AgentAuth,
) -> ApiResult<StatusCode> {
    let req: PublishIdentityV2 = auth.json()?;
    let pool = &state.db().pool;
    let v1: Vec<u8> =
        sqlx::query_scalar("SELECT public_identity FROM agents WHERE id = $1 AND account_id = $2")
            .bind(auth.agent_id.to_string())
            .bind(auth.account_id.to_string())
            .fetch_one(pool)
            .await?;
    let v1 = PublicIdentity::decode(&v1)
        .map_err(|_| ApiError::Internal("corrupt agent identity".into()))?;
    crate::routes::account::check_identity_v2(
        &v1,
        auth.agent_id.as_bytes(),
        &req,
        "the agent identity",
    )?;
    let stored = agent_identity_v2(&state, auth.agent_id).await?;
    let same =
        |stored: &Option<(Blob, Blob)>| crate::routes::account::same_identity_v2(stored, &req);
    if same(&stored) {
        return Ok(StatusCode::NO_CONTENT);
    }
    if stored.is_some() {
        return Err(ApiError::conflict(
            "the agent already has another v2 identity",
        ));
    }
    let updated = sqlx::query(
        "UPDATE agents SET public_identity_v2 = $1, public_identity_v2_signature = $2 \
         WHERE id = $3 AND public_identity_v2 IS NULL",
    )
    .bind(req.public_identity_v2.as_bytes().to_vec())
    .bind(req.signature.as_bytes().to_vec())
    .bind(auth.agent_id.to_string())
    .execute(pool)
    .await?;
    if updated.rows_affected() != 1 && !same(&agent_identity_v2(&state, auth.agent_id).await?) {
        // Published meanwhile by a concurrent request: the same bytes are
        // fine.
        return Err(ApiError::conflict(
            "the agent already has another v2 identity",
        ));
    }
    tracing::info!(agent = %auth.agent_id, "agent v2 identity published");
    Ok(StatusCode::NO_CONTENT)
}

/// An agent's published v2 identity and its cross-signature, if any.
async fn agent_identity_v2(state: &AppState, agent: AgentId) -> ApiResult<Option<(Blob, Blob)>> {
    let row = sqlx::query(
        "SELECT public_identity_v2, public_identity_v2_signature FROM agents WHERE id = $1",
    )
    .bind(agent.to_string())
    .fetch_one(&state.db().pool)
    .await?;
    let identity: Option<Vec<u8>> = row.try_get("public_identity_v2")?;
    let signature: Option<Vec<u8>> = row.try_get("public_identity_v2_signature")?;
    Ok(identity
        .zip(signature)
        .map(|(v2, sig)| (Blob::new(v2), Blob::new(sig))))
}

/// The bridges of `bridges` that are gone (revoked, denied, lapsed or not
/// agents of the account) and those that are paused, alone or with every
/// agent, as [`crate::routes::bridges::bridge_works`] judges them, each in
/// the grant's order (a grant names a bridge once).
async fn bridge_states(
    state: &AppState,
    account: AccountId,
    bridges: &[BridgeGrant],
) -> ApiResult<(Vec<AgentId>, Vec<AgentId>)> {
    let (mut gone, mut paused) = (Vec::new(), Vec::new());
    if bridges.is_empty() {
        return Ok((gone, paused));
    }
    let now = now_ms();
    let mut conn = state.db().pool.acquire().await?;
    for bridge in bridges {
        let id = bridge.agent_id;
        match crate::routes::bridges::bridge_works(&mut conn, account, id, now).await {
            Ok(()) => {}
            Err(ApiError::Paused(_)) => paused.push(id),
            Err(ApiError::Coded(_, ErrorCode::BridgeRevoked, _)) => gone.push(id),
            Err(e) => return Err(e),
        }
    }
    Ok((gone, paused))
}

/// The orchestrator callers of `callers` that are gone (revoked, denied,
/// lapsed or not agents of the account) and those that are paused, alone
/// or with every agent, as [`bridge_states`] judges the bridges, each in
/// the grant's order (ADR 0059 §5.2).
async fn caller_states(
    state: &AppState,
    account: AccountId,
    callers: &[ProxyCaller],
) -> ApiResult<(Vec<AgentId>, Vec<AgentId>)> {
    let (mut gone, mut paused) = (Vec::new(), Vec::new());
    if callers.is_empty() {
        return Ok((gone, paused));
    }
    let now = now_ms();
    let mut conn = state.db().pool.acquire().await?;
    for caller in callers {
        let id = caller.agent_id;
        match crate::routes::bridges::bridge_works(&mut conn, account, id, now).await {
            Ok(()) => {}
            Err(ApiError::Paused(_)) => paused.push(id),
            Err(ApiError::Coded(_, ErrorCode::BridgeRevoked, _)) => gone.push(id),
            Err(e) => return Err(e),
        }
    }
    Ok((gone, paused))
}

/// Pauses or resumes every agent of the account.
async fn pause_all(
    State(state): State<AppState>,
    auth: Auth,
    ApiJson(req): ApiJson<PauseAgents>,
) -> ApiResult<Json<AgentPauses>> {
    decide_pause(&state, &auth, PauseScope::All, req).await
}

/// Pauses or resumes one agent.
async fn pause_one(
    State(state): State<AppState>,
    auth: Auth,
    Path(agent_id): Path<String>,
    ApiJson(req): ApiJson<PauseAgents>,
) -> ApiResult<Json<AgentPauses>> {
    let agent_id: AgentId = path_id(&agent_id)?;
    let agent = fetch_agent(&state, auth.account_id, agent_id).await?;
    if matches!(agent.status, AgentStatus::Denied | AgentStatus::Revoked) {
        return Err(ApiError::conflict(format!(
            "the agent is {}: there is nothing to pause or resume",
            agent.status.as_str()
        )));
    }
    decide_pause(&state, &auth, PauseScope::Agent(agent_id), req).await
}

/// A pause or a resume (spec §13.9): signed by the account, within ±5 min
/// of the server's clock, and later than the last decision on the same
/// scope, so an old resume cannot be replayed. The decision and its audit
/// event are written in one transaction, under the account's lock: the
/// chain orders them exactly as the database does. A resume of a scope
/// that is not paused is accepted (it moves the scope's clock forward and
/// is logged); resuming every agent does not lift the pauses of single
/// agents.
async fn decide_pause(
    state: &AppState,
    auth: &Auth,
    scope: PauseScope,
    req: PauseAgents,
) -> ApiResult<Json<AgentPauses>> {
    let now = now_ms();
    // `abs_diff`: a made-up `at` near `i64::MIN` or `MAX` must not overflow.
    if req.at.abs_diff(now) > crate::agentauth::CLOCK_SKEW_MS.unsigned_abs() {
        return Err(ApiError::bad_request(
            "at is too far from the server's clock",
        ));
    }
    let pause = req.state == PauseState::Pause;
    if !pause && req.until != 0 {
        return Err(ApiError::bad_request("a resume has no until"));
    }
    if pause && req.until != 0 && req.until <= now.max(req.at) {
        return Err(ApiError::bad_request("until is already past"));
    }
    let signature: [u8; SIGNATURE_LEN] = req
        .signature
        .as_bytes()
        .try_into()
        .map_err(|_| ApiError::bad_request("signature: expected 64 bytes"))?;
    let account = account_identity(state, auth.account_id).await?;
    agent_crypto::verify_pause(
        &account,
        &PauseToSign {
            account: auth.account_id,
            scope,
            pause,
            at_ms: u64::try_from(req.at).map_err(|_| ApiError::bad_request("at"))?,
            until_ms: u64::try_from(req.until).map_err(|_| ApiError::bad_request("until"))?,
        },
        &Signature::from_bytes(signature),
    )
    .map_err(|_| ApiError::bad_request("the pause's signature does not verify"))?;
    let (scope_key, agent_id) = match scope {
        PauseScope::All => (crate::pause::SCOPE_ALL.to_owned(), None),
        PauseScope::Agent(agent) => (agent.to_string(), Some(agent)),
    };
    let state_text = if pause {
        crate::pause::STATE_PAUSE
    } else {
        crate::pause::STATE_RESUME
    };
    let mut tx = state.db().pool.begin().await?;
    // The account's lock first: decisions on a scope, and the agents'
    // allowed actions, are serialised behind it (ADR 0033 §7.6).
    sqlx::query("UPDATE accounts SET updated_at = updated_at WHERE id = $1")
        .bind(auth.account_id.to_string())
        .execute(&mut *tx)
        .await?;
    let last: Option<i64> =
        sqlx::query_scalar("SELECT at_ms FROM agent_pauses WHERE account_id = $1 AND scope = $2")
            .bind(auth.account_id.to_string())
            .bind(&scope_key)
            .fetch_optional(&mut *tx)
            .await?;
    match last {
        // `last_at` in the body: a device whose pause was decided before
        // this decision reached the server (Klav locked, ADR 0033 §7.5)
        // signs it again after it, rather than dropping it.
        Some(last) if req.at <= last => return Err(ApiError::LaterPause(last)),
        Some(_) => {
            sqlx::query(
                "UPDATE agent_pauses SET state = $1, at_ms = $2, until_ms = $3, \
                 signature = $4, device_id = $5 WHERE account_id = $6 AND scope = $7",
            )
            .bind(state_text)
            .bind(req.at)
            .bind(req.until)
            .bind(signature.to_vec())
            .bind(auth.device_id.to_string())
            .bind(auth.account_id.to_string())
            .bind(&scope_key)
            .execute(&mut *tx)
            .await?;
        }
        None => {
            sqlx::query(
                "INSERT INTO agent_pauses (account_id, scope, state, at_ms, until_ms, \
                 signature, device_id) VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(auth.account_id.to_string())
            .bind(&scope_key)
            .bind(state_text)
            .bind(req.at)
            .bind(req.until)
            .bind(signature.to_vec())
            .bind(auth.device_id.to_string())
            .execute(&mut *tx)
            .await?;
        }
    }
    let mut event = AuditEvent::new(
        ActorKind::Person,
        if pause {
            "agents.paused"
        } else {
            "agents.resumed"
        },
    );
    event.device_id = Some(auth.device_id);
    event.agent_id = agent_id;
    event.decided_at = Some(req.at);
    event.until = (req.until != 0).then_some(req.until);
    event.account_signature = Some(Blob::new(signature.to_vec()));
    audit::append_in(&mut tx, auth.account_id, &mut event, now).await?;
    tx.commit().await?;
    // The person's other devices learn it on their next sync (`GET
    // /v1/sync` lists the pauses in effect, ADR 0033 §7.2).
    let pauses = crate::pause::in_effect(&state.db().pool, auth.account_id, now).await?;
    Ok(Json(AgentPauses { pauses }))
}
