//! What an approved agent can do (design §5.2–§5.3, ADR 0014 §4–§5): list
//! the items of its granted projects, use one (details come only through
//! `access`), create, update and trash items, and follow its approvals.
//!
//! Every action is checked here against the signed grant, in addition to
//! the agent's own runtime: the agent can only decrypt what was shared with
//! it, and the server only hands out what the policy allows. The server
//! cannot read tags or URLs, so it evaluates the policy with the tags and
//! domain the agent claims (ADR 0014 §4).

use std::collections::HashMap;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use klav_core::bridge::BridgeTargetRef;
use klav_core::ids::{AgentId, ApprovalId, AttachmentId, ItemId, ProjectId, TaskId, VaultId};
use klav_core::policy::{self, Effect, Permission, Policy, Target};
use klav_proto::Blob;
use klav_proto::agent::{
    AccessGranted, AccessRequest, AgentAsk, AgentAsked, AgentAttachment, AgentCreateItem,
    AgentItems, AgentProjectItems, AgentTrashItem, AgentTrashed, AgentUpdateItem, AgentWritten,
    ApprovalCaller, ApprovalInfo, ApprovalRequest, ApprovalStatus, BridgeGrant, Claims,
    GrantPayload, LocalClient, MAX_AGENT_ATTACHMENTS_BYTES, MAX_APPROVAL_ITEMS,
    MAX_APPROVAL_WAIT_SECS, MAX_REASON, MAX_SEALED_BLOB, PasskeyAccess, PendingApproval,
    PersonVersion, ProxyProfile, SEALED_TOO_LARGE, sealed_blob_ok, sealed_kind_for,
};
use klav_proto::audit::{ActorKind, AuditEvent};
use klav_proto::task::TaskStatus;
use serde::Deserialize;
use sqlx::Row;
use tokio::sync::broadcast;

use crate::agentauth::AgentAuth;
use crate::audit;
use crate::db::now_ms;
use crate::error::{ApiError, ApiResult};
use crate::push::PushKind;
use crate::routes::approvals::{approval_from_row, effective_approval_status};
use crate::routes::attachments::{ATTACHMENT_COLUMNS, attachment_from_row};
use crate::routes::items::{
    AGENT_EXPIRY_REFUSED, ITEM_COLUMNS, Writer, insert_item, item_from_row, move_to_trash,
    write_version,
};
use crate::routes::tasks::{covering_task, lock_agent};
use crate::state::AppState;
use crate::vaultdb::{path_id, to_i64, to_u64};

/// How long a person has to answer an approval request.
pub(crate) const APPROVAL_TTL_MS: i64 = 10 * 60 * 1000;
/// Pending approval requests per agent.
const MAX_PENDING_APPROVALS: i64 = 10;
/// How long after the decision an approve-once approval can be spent
/// (ADR 0015 §2).
pub(crate) const ONCE_WINDOW_MS: i64 = 10 * 60 * 1000;
/// How often a long-poll on an approval re-reads the database (decisions
/// made on another server instance, revocations, new grants).
const WAIT_RECHECK: std::time::Duration = std::time::Duration::from_secs(2);

pub(super) fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/agent/items", get(list_items).post(create_item))
        .route("/v1/agent/items/{item_id}", put(update_item))
        .route("/v1/agent/items/{item_id}/trash", post(trash_item))
        .route("/v1/agent/access", post(access))
        .route("/v1/agent/approvals", post(ask_first))
        .route("/v1/agent/approvals/{approval_id}", get(approval_status))
        .route(
            "/v1/agent/approvals/{approval_id}/sealed",
            put(upload_sealed),
        )
}

/// The agent's current grant, as signed.
pub(crate) struct Grant {
    pub(crate) version: u64,
    pub(crate) policy: Policy,
    /// Granted projects and their vaults.
    pub(crate) projects: HashMap<ProjectId, VaultId>,
    /// Items granted one by one (ADR 0036 §2), with the vault and project
    /// they were in when the grant was signed. Only `proxy` reaches them.
    pub(crate) items: HashMap<ItemId, (VaultId, ProjectId)>,
    /// The credential proxy's profiles (ADR 0036 §2), MCP ones included.
    pub(crate) profiles: Vec<ProxyProfile>,
    /// The credential proxy's local clients (ADR 0049 §3.2).
    pub(crate) local_clients: Vec<LocalClient>,
    /// The credential proxy's private bridges (`v: 7`, ADR 0058 §2.1).
    pub(crate) bridges: Vec<BridgeGrant>,
    /// The credential proxy's orchestrator callers (`v: 8`, ADR 0059 §5.1).
    pub(crate) callers: Vec<klav_proto::agent::ProxyCaller>,
}

impl Grant {
    /// Whether the grant covers `action` where it is: a `proxy` action only
    /// through an item granted one by one, still in the vault and project
    /// the grant names; any other only through a granted project.
    fn covers(&self, action: &Action<'_>) -> bool {
        if action.permission == Permission::Proxy {
            action.item.and_then(|item| self.items.get(&item))
                == Some(&(action.vault, action.project))
        } else {
            self.projects.get(&action.project) == Some(&action.vault)
        }
    }
}

/// The orchestrator caller of `grant` that may use `item`'s profile, or a
/// `400` before anything is evaluated or logged (ADR 0059 §5.2).
fn caller_in_grant(
    grant: &Grant,
    item: ItemId,
    caller_id: AgentId,
) -> ApiResult<&klav_proto::agent::ProxyCaller> {
    let Some(caller) = grant.callers.iter().find(|c| c.agent_id == caller_id) else {
        return Err(ApiError::bad_request(
            "caller is not an orchestrator caller of this proxy's grant",
        ));
    };
    if !grant
        .profiles
        .iter()
        .filter(|p| p.item_id == Some(item))
        .any(|p| caller.profiles.contains(&p.name))
    {
        return Err(ApiError::bad_request(
            "caller may not use this item's proxy profile",
        ));
    }
    Ok(caller)
}

/// The caller agent itself: active, still the identity the account signed
/// into the proxy's grant, and not paused (alone or with every agent). A
/// pause of the caller is `423 agents_paused`; a pause of the proxy keeps
/// the proxy's ordinary `403` answer (ADR 0059 §5.2).
async fn check_caller_active<'e, E>(
    db: E,
    account: klav_core::ids::AccountId,
    caller: &klav_proto::agent::ProxyCaller,
    now: i64,
) -> ApiResult<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Any>,
{
    let caller_id = caller.agent_id;
    let row = sqlx::query(
        "SELECT public_identity, status, expires_at FROM agents WHERE id = $1 AND account_id = $2",
    )
    .bind(caller_id.to_string())
    .bind(account.to_string())
    .fetch_optional(db)
    .await?
    .ok_or(ApiError::Forbidden)?;
    let status = crate::agentauth::effective_status(
        &row.try_get::<String, _>("status")?,
        row.try_get("expires_at")?,
        now,
    )?;
    if status != klav_proto::agent::AgentStatus::Active
        || row.try_get::<Vec<u8>, _>("public_identity")? != caller.public_identity.as_bytes()
    {
        return Err(ApiError::Forbidden);
    }
    Ok(())
}

async fn check_caller_unpaused<'e, E>(
    db: E,
    account: klav_core::ids::AccountId,
    caller: &klav_proto::agent::ProxyCaller,
    now: i64,
) -> ApiResult<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Any>,
{
    // Read through the same connection/transaction: inside the audit write
    // this is the row lock that makes a just-committed pause visible.
    if let Some(paused) = crate::pause::on_agent(db, account, caller.agent_id, now).await? {
        return Err(ApiError::PausedCaller(paused));
    }
    Ok(())
}

async fn check_caller(
    db: &sqlx::AnyPool,
    account: klav_core::ids::AccountId,
    grant: &Grant,
    item: ItemId,
    caller_id: AgentId,
    now: i64,
) -> ApiResult<()> {
    let caller = caller_in_grant(grant, item, caller_id)?;
    check_caller_active(db, account, caller, now).await?;
    check_caller_unpaused(db, account, caller, now).await
}

pub(crate) async fn load_grant(state: &AppState, auth: &AgentAuth) -> ApiResult<Grant> {
    grant_of(state, auth.agent_id).await
}

/// The current grant of `agent`, as signed (`Forbidden` if it has none).
fn parse_grant(payload: &[u8]) -> ApiResult<Grant> {
    let payload: GrantPayload = serde_json::from_slice(payload)
        .map_err(|_| ApiError::Internal("corrupt grant payload".into()))?;
    Ok(Grant {
        version: payload.version,
        policy: payload.policy,
        projects: payload
            .projects
            .iter()
            .map(|p| (p.project_id, p.vault_id))
            .collect(),
        items: payload
            .items
            .iter()
            .map(|i| (i.item_id, (i.vault_id, i.project_id)))
            .collect(),
        profiles: payload.profiles,
        local_clients: payload.local_clients,
        bridges: payload.bridges,
        callers: payload.callers,
    })
}

/// The current grant of `agent`, read inside `tx` so a revocation or a new
/// grant that took the same account lock is already visible.
pub(crate) async fn grant_of_in(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    agent: AgentId,
) -> ApiResult<Grant> {
    let payload: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT grant_payload FROM agents WHERE id = $1")
            .bind(agent.to_string())
            .fetch_one(&mut **tx)
            .await?;
    parse_grant(&payload.ok_or(ApiError::Forbidden)?)
}

pub(crate) async fn grant_of(state: &AppState, agent: AgentId) -> ApiResult<Grant> {
    let payload: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT grant_payload FROM agents WHERE id = $1")
            .bind(agent.to_string())
            .fetch_one(&state.db().pool)
            .await?;
    parse_grant(&payload.ok_or(ApiError::Forbidden)?)
}

impl Grant {
    /// The profiles a call reaches (ADR 0058 §3.3): with an item, that
    /// item's (one profile per item); without one, the credential-less
    /// (`auth_none`) profile of `target`, the only one of its target.
    fn profiles_of<'a>(
        &'a self,
        item: Option<ItemId>,
        target: Option<&'a BridgeTargetRef>,
    ) -> impl Iterator<Item = &'a ProxyProfile> + 'a {
        self.profiles.iter().filter(move |p| match item {
            Some(item) => p.item_id == Some(item),
            None => {
                p.item_id.is_none()
                    && p.auth_none
                    && target.is_some_and(|t| p.bridge_target().as_ref() == Some(t))
            }
        })
    }

    /// The bridge target a `proxy` call on `item` goes through, if its
    /// profile goes through a private bridge (`v: 7`, ADR 0058 §2.4, §3.1):
    /// one profile per item, so one bridge, which the call itself never
    /// names (spec §13.4: a call with an item carries no bridge claims).
    /// A Postgres profile's `write_item_id` (ADR 0052 §8) goes through its
    /// profile's bridge too: a statement on the write credential reaches the
    /// same database.
    pub(crate) fn bridge_of_item(&self, item: ItemId) -> Option<BridgeTargetRef> {
        self.profiles
            .iter()
            .filter(|p| {
                p.item_id == Some(item)
                    || p.pg.as_ref().and_then(|pg| pg.write_item_id) == Some(item)
            })
            .find_map(ProxyProfile::bridge_target)
    }

    /// The bridge target `action` goes through (ADR 0058 §3): its claims'
    /// for a credential-less call, its item's profile's for a `proxy` call
    /// with an item, and none for anything else.
    fn bridge_of(&self, action: &Action<'_>) -> Option<BridgeTargetRef> {
        if action.permission != Permission::Proxy {
            return None;
        }
        match action.item {
            Some(item) => self.bridge_of_item(item),
            None => action.claims.bridge_target_ref(),
        }
    }

    /// The bridge of this grant `target` names, if it serves that target.
    pub(crate) fn bridge_for(&self, target: &BridgeTargetRef) -> Option<&BridgeGrant> {
        self.bridges
            .iter()
            .find(|b| b.agent_id == target.bridge() && b.serves(target.target()))
    }

    /// A proxied call against the tunnel profiles it reaches (ADR 0052 §3),
    /// checked before anything is evaluated or logged (`400`), as a local
    /// client is: a handshake (`upgrade`) goes only to a tunnel host of a
    /// profile of `item` (or of the credential-less profile of `target`,
    /// which never has one, ADR 0058 §3.3), under that tunnel's path
    /// prefix, and a tunnel host takes nothing but a handshake. The policy
    /// judges the rest; this keeps a wide host rule from letting a handshake
    /// reach a host the person never signed as a tunnel host. Grants without
    /// tunnels change nothing.
    fn check_tunnel_target(
        &self,
        item: Option<ItemId>,
        target: Option<&BridgeTargetRef>,
        claims: &Claims,
    ) -> ApiResult<()> {
        let domain = claims.domain.as_deref().unwrap_or_default();
        let tunnel = self
            .profiles_of(item, target)
            .filter_map(|p| p.tunnel.as_ref())
            .find(|t| t.host_for(domain).is_some());
        match (claims.upgrade, tunnel) {
            (None, None) => Ok(()),
            (None, Some(_)) => Err(ApiError::bad_request(
                "a tunnel host takes only a WebSocket handshake (claims.upgrade): it is not an API host",
            )),
            (Some(_), None) => Err(ApiError::bad_request(
                "claims.upgrade: the host is not a tunnel host of this item's profile",
            )),
            (Some(_), Some(t)) => {
                if claims
                    .path
                    .as_deref()
                    .is_some_and(|path| t.path_prefix.matches(path))
                {
                    Ok(())
                } else {
                    Err(ApiError::bad_request(
                        "claims.upgrade: the path is not under the tunnel's path prefix",
                    ))
                }
            }
        }
    }

    /// Whether the proxy's grant lets local client `name` use the MCP
    /// profile of `item` (ADR 0049 §3.2): what the server checks
    /// `AccessRequest::local_client` against. A credential-less profile
    /// (`target`, ADR 0058 §3.3) never has MCP, so never a local client.
    fn local_client_may_use(
        &self,
        name: &str,
        item: Option<ItemId>,
        target: Option<&BridgeTargetRef>,
    ) -> bool {
        self.profiles_of(item, target)
            .filter(|p| p.mcp.is_some())
            .any(|p| {
                self.local_clients
                    .iter()
                    .any(|c| c.name == name && c.profiles.contains(&p.name))
            })
    }
}

/// `reason` is mandatory for agents: non-empty, at most [`MAX_REASON`]
/// characters, and none of the characters that change how a text looks
/// (control, format/bidi, line and paragraph separators:
/// [`klav_core::text::is_hidden`]). The person reads it before deciding.
pub(crate) fn check_reason(reason: &str) -> ApiResult<String> {
    let reason = reason.trim();
    if reason.is_empty() {
        return Err(ApiError::bad_request(
            "reason is mandatory: say why the agent needs this",
        ));
    }
    if reason.chars().count() > MAX_REASON || reason.chars().any(klav_core::text::is_hidden) {
        return Err(ApiError::bad_request(
            "reason must have at most 500 characters and no control, format (bidi, zero-width) or separator characters",
        ));
    }
    Ok(reason.to_owned())
}

/// Tags an agent may claim for one action.
pub(crate) const MAX_CLAIMED_TAGS: usize = 64;
/// Longest claimed tag, in characters.
pub(crate) const MAX_CLAIMED_TAG: usize = 128;

/// `method` and `path` only for `proxy`, which needs both and a domain
/// (ADR 0036 §2): `400` otherwise. Part of [`check_claims`]; two routes
/// run this part first, before they look at the domain: a rotation's
/// start, which normalizes it and runs the rest after, and `passkey`,
/// which refuses one not in normal form.
pub(crate) fn check_http_claims(permission: Permission, claims: &Claims) -> ApiResult<()> {
    // A private bridge's credential-less call (ADR 0058 §3.3), in its
    // grammar: `proxy` only, both fields and a target name, the HTTP
    // request the proxy builds, and nothing of tags, MCP, upgrades or
    // Postgres. Refused (`400`) on every route before anything is evaluated
    // or logged; the account's switch is checked before this
    // ([`check_bridge_switch`]), and only `access` without an item takes
    // them (`AccessRequest::target_shape_ok`).
    if !claims.bridge_fields_ok(permission) {
        return Err(ApiError::bad_request(
            "claims.bridge_id and claims.bridge_target go together, only with proxy, a target name and the HTTP request the proxy builds, and never with tags, MCP, upgrade or Postgres claims",
        ));
    }
    check_pg_claims(permission, claims)?;
    check_upgrade_claims(permission, claims)?;
    let http = claims.method.is_some() || claims.path.is_some();
    // A Postgres access names a host and a database, never an HTTP request
    // (`check_pg_claims` already held it to its grammar).
    if permission == Permission::Proxy && claims.uses_pg() {
        return Ok(());
    }
    if permission == Permission::Proxy {
        if claims.domain.is_none() || claims.method.is_none() || claims.path.is_none() {
            return Err(ApiError::bad_request(
                "proxy needs claims.domain, claims.method and claims.path: the request the proxy builds",
            ));
        }
    } else if http {
        return Err(ApiError::bad_request(
            "claims.method and claims.path are only for proxy",
        ));
    }
    Ok(())
}

/// The Postgres proxy's claims (`pg_database`, `pg_class`, `pg_verbs`,
/// `pg_sql`, ADR 0052 §9.2, §9.6), in their grammar
/// ([`Claims::pg_fields_ok`]): only with `proxy`, a host and a database and
/// nothing of HTTP, MCP or upgrades; then a session's access (no class) or
/// one statement's (a class other than `read`, 1–8 verbs from the closed
/// vocabulary, and the `pg_sql` digest). Refused (`400`) before anything is
/// evaluated, stored or logged, on every route; the account's `pg_guard`
/// switch is checked before this, by [`access`] and by [`checked`]
/// ([`check_pg_switch`]). `klav log verify` holds the log to the same
/// grammar.
pub(crate) fn check_pg_claims(permission: Permission, claims: &Claims) -> ApiResult<()> {
    if !claims.pg_fields_ok(permission) {
        return Err(ApiError::bad_request(
            "claims.pg_* break their grammar: only with proxy, a host and a database (pg_database) and no method, path, upgrade or MCP claims; a statement adds pg_class (write, ddl, admin or unknown), 1–8 pg_verbs and its pg_sql digest",
        ));
    }
    Ok(())
}

/// `400 pg_guard_off` for any `pg_*` claim while the account's `pg_guard`
/// switch is off (ADR 0052 §10), whatever the permission. Without one,
/// nothing is read.
pub(crate) async fn check_pg_switch(
    state: &AppState,
    account: klav_core::ids::AccountId,
    claims: &Claims,
) -> ApiResult<()> {
    if claims.uses_pg()
        && crate::routes::account::pg_guard_since(&state.db().pool, account)
            .await?
            .is_none()
    {
        return Err(ApiError::pg_guard_off());
    }
    Ok(())
}

/// `400 private_bridges_off` for a `claims.bridge_*` claim while the
/// account's `private_bridges` switch is off (ADR 0058 §7), whatever the
/// permission and the route. Without one, nothing is read.
pub(crate) async fn check_bridge_switch(
    state: &AppState,
    account: klav_core::ids::AccountId,
    claims: &Claims,
) -> ApiResult<()> {
    if claims.uses_bridge() {
        crate::routes::account::require_private_bridges(&state.db().pool, account).await?;
    }
    Ok(())
}

/// `400 oauth_profiles_off` for `claims.oauth_refresh` while OAuth profiles
/// are off (ADR 0059 §7), whatever the permission and the route. The refusal
/// comes before target-shape validation, item lookup, evaluation or logging,
/// so no route can accept the flag and silently ignore its meaning.
pub(crate) async fn check_oauth_switch(
    state: &AppState,
    account: klav_core::ids::AccountId,
    claims: &Claims,
) -> ApiResult<()> {
    if claims.oauth_refresh {
        crate::routes::account::require_oauth_profiles(&state.db().pool, account).await?;
    }
    Ok(())
}

/// Whether a Postgres statement's class always asks (ADR 0052 §13 #11): no
/// lease ever serves `admin` or `unknown`, and the person approves each
/// once.
pub(crate) fn pg_always_once(claims: &Claims) -> bool {
    matches!(
        claims.pg_class,
        Some(policy::SqlClass::Admin | policy::SqlClass::Unknown)
    )
}

/// A WebSocket tunnel's handshake (ADR 0052 §3), in its grammar: `upgrade`
/// only with `proxy`, method `GET`, and never with the MCP gateway's tool
/// claims. Refused (`400`) before anything is evaluated, stored or logged,
/// on every route; the account's switch is checked apart, by [`access`] and
/// again by [`checked`], so no route lets a handshake through with it off.
/// `klav log verify` holds the log to the same grammar
/// (`klav_client::agents::upgrade_fields_ok`).
pub(crate) fn check_upgrade_claims(permission: Permission, claims: &Claims) -> ApiResult<()> {
    if claims.upgrade.is_none() {
        return Ok(());
    }
    if permission != Permission::Proxy {
        return Err(ApiError::bad_request("claims.upgrade is only for proxy"));
    }
    if claims.method.as_deref() != Some("GET") {
        return Err(ApiError::bad_request(
            "claims.upgrade: a WebSocket handshake is a GET",
        ));
    }
    if claims.mcp_tool.is_some() || claims.mcp_args.is_some() {
        return Err(ApiError::bad_request(
            "claims.upgrade: a WebSocket handshake is never an MCP tool call",
        ));
    }
    Ok(())
}

/// `400 proxy_tunnels_off` for a handshake while the account's
/// `proxy_tunnels` switch is off (ADR 0052 §10). Without `upgrade`,
/// nothing is read.
async fn check_tunnels_switch(
    state: &AppState,
    account: klav_core::ids::AccountId,
    claims: &Claims,
) -> ApiResult<()> {
    if claims.upgrade.is_some()
        && crate::routes::account::proxy_tunnels_since(&state.db().pool, account)
            .await?
            .is_none()
    {
        return Err(ApiError::proxy_tunnels_off());
    }
    Ok(())
}

/// What an agent claims about an item (ADR 0014 §4) goes into the policy
/// evaluation, the approval the person signs and the audit log, so it is
/// bounded and plain:
///
/// * `domain` must be a host name already in the form the policy matches
///   ([`klav_core::policy::normalize_host`]: lowercase, no trailing dot).
///   Rewriting it would make the approval differ from what the runtime
///   asked for; accepting `BANK.COM.` would let it slip past a rule for
///   `bank.com`.
/// * at most [`MAX_CLAIMED_TAGS`] tags of at most [`MAX_CLAIMED_TAG`]
///   characters, non-empty and without hidden characters.
/// * `method` and `path` only for `proxy` (ADR 0036 §2), which needs both
///   and a domain: on any other action they are refused (`400`) before
///   anything is evaluated, stored or logged. An older `klav log verify`
///   or approvals list cannot read them, and they would have no meaning
///   there.
/// * `path` is canonical ([`policy::is_canonical_path`]) and has no `"`.
///   The approval's [`target_key`] is JSON, where each `"` takes two
///   bytes, and Postgres refuses an index entry over 2704 bytes: a long
///   path full of `"` would overflow `approvals_pending_target` and
///   `approvals_agent_target` and answer `500`. The longest canonical path
///   without one fits. Only this route refuses it: `PathPrefix` and every
///   signed format still accept `"`, so nothing already signed changes.
pub(crate) fn check_claims(permission: Permission, claims: &Claims) -> ApiResult<()> {
    check_http_claims(permission, claims)?;
    check_mcp_claims(permission, claims, None, None)?;
    if let Some(domain) = &claims.domain {
        let canonical = if claims.oauth_refresh {
            // A direct refresh names the token endpoint's authority: the
            // bare canonical host for 443, or the exact canonical
            // `host:port` for a non-default port (ADR 0059 §4).
            klav_proto::agent::oauth_refresh_host_port(domain).is_some_and(|(host, port)| {
                *domain == host || (port != 443 && *domain == format!("{host}:{port}"))
            })
        } else {
            klav_core::policy::normalize_host(domain).as_deref() == Some(domain.as_str())
        };
        if !canonical {
            return Err(ApiError::bad_request(
                "claims.domain must be a host name in lowercase, without scheme, port or trailing dot (host:port only for oauth_refresh)",
            ));
        }
    }
    if let Some(method) = &claims.method
        && !policy::is_http_method(method)
    {
        return Err(ApiError::bad_request(
            "claims.method must be an HTTP method in upper case (GET, POST…)",
        ));
    }
    if let Some(path) = &claims.path
        && !policy::is_canonical_path(path)
    {
        return Err(ApiError::bad_request(
            "claims.path must be a canonical path: it starts with /, visible ASCII written as itself, only %20, %3F and %23 escaped (upper-case hex), no ;, \\, query, fragment, empty, . or .. segments",
        ));
    }
    if claims
        .path
        .as_deref()
        .is_some_and(|path| path.contains('"'))
    {
        return Err(ApiError::bad_request(
            "claims.path must not contain `\"`: Klav does not accept it in a proxied path",
        ));
    }
    if claims.tags.len() > MAX_CLAIMED_TAGS {
        return Err(ApiError::bad_request(format!(
            "claims.tags: at most {MAX_CLAIMED_TAGS} tags"
        )));
    }
    for tag in &claims.tags {
        if tag.trim().is_empty()
            || tag.chars().count() > MAX_CLAIMED_TAG
            || tag.chars().any(klav_core::text::is_hidden)
        {
            return Err(ApiError::bad_request(format!(
                "claims.tags: each tag non-empty, at most {MAX_CLAIMED_TAG} characters and without control, format or separator characters"
            )));
        }
    }
    Ok(())
}

/// Whether a request carries anything of the MCP gateway (ADR 0049 §9):
/// the two tool claims or a local client.
pub(crate) fn uses_mcp_gateway(claims: &Claims, local_client: Option<&str>) -> bool {
    claims.mcp_tool.is_some() || claims.mcp_args.is_some() || local_client.is_some()
}

/// The MCP gateway's fields (ADR 0049 §5.4, T260) are refused (`400`)
/// before anything is evaluated, stored or logged, unless:
///
/// * they come with `proxy` only, and `mcp_tool` and `mcp_args` together;
/// * `mcp_tool` is in the tool grammar ([`policy::tool_name_ok`]) and
///   `local_client` in the client grammar ([`policy::local_client_name_ok`]),
///   so no approval card or audit line ever holds anything else;
/// * `mcp_args` is the text form of a 32-byte digest, with one spelling;
/// * the path is at most [`klav_proto::agent::MAX_MCP_ENDPOINT`] bytes (an
///   MCP endpoint), which keeps the approval's keys within the index;
/// * a call is for a sandbox or a local client, never both.
///
/// The account's switch is checked before this, by the route.
pub(crate) fn check_mcp_claims(
    permission: Permission,
    claims: &Claims,
    local_client: Option<&str>,
    sandbox: Option<klav_core::ids::SandboxId>,
) -> ApiResult<()> {
    if !uses_mcp_gateway(claims, local_client) {
        return Ok(());
    }
    if permission != Permission::Proxy {
        return Err(ApiError::bad_request(
            "claims.mcp_tool, claims.mcp_args and local_client are only for proxy",
        ));
    }
    if claims.mcp_tool.is_some() != claims.mcp_args.is_some() {
        return Err(ApiError::bad_request(
            "claims.mcp_tool and claims.mcp_args go together",
        ));
    }
    if claims
        .mcp_tool
        .as_deref()
        .is_some_and(|tool| !policy::tool_name_ok(tool))
    {
        return Err(ApiError::bad_request(
            "claims.mcp_tool must be 1–128 of A-Z, a-z, 0-9, _, - and .",
        ));
    }
    if claims
        .mcp_args
        .as_deref()
        .is_some_and(|args| !klav_core::crypto::mcp::digest_text_ok(args))
    {
        return Err(ApiError::bad_request(
            "claims.mcp_args must be a 32-byte digest in base64url without padding",
        ));
    }
    if local_client.is_some_and(|name| !policy::local_client_name_ok(name)) {
        return Err(ApiError::bad_request(
            "local_client must be 1–32 of a-z, 0-9 and -",
        ));
    }
    if local_client.is_some() && sandbox.is_some() {
        return Err(ApiError::bad_request(
            "a proxied call is for a sandbox or a local client, not both",
        ));
    }
    if claims
        .path
        .as_deref()
        .is_some_and(|path| path.len() > klav_proto::agent::MAX_MCP_ENDPOINT)
    {
        return Err(ApiError::bad_request(
            "an MCP call's path is its profile's endpoint: at most 64 bytes",
        ));
    }
    Ok(())
}

fn now_secs(now_ms: i64) -> u64 {
    u64::try_from(now_ms / 1000).unwrap_or(0)
}

pub(crate) fn policy_expired_error() -> ApiError {
    ApiError::Denied("the agent's policy has expired: the person must grant it again".into())
}

/// `policy`'s account-wide expiry, checked on the server clock (spec §13.5).
pub(crate) fn policy_is_expired(policy: &Policy, now: i64) -> bool {
    policy.expires_at.is_some_and(|t| now_secs(now) >= t)
}

/// `403` when `policy` has expired.
pub(crate) fn refuse_if_policy_expired(policy: &Policy, now: i64) -> ApiResult<()> {
    if policy_is_expired(policy, now) {
        return Err(policy_expired_error());
    }
    Ok(())
}

/// An action to check.
pub(crate) struct Action<'a> {
    pub(crate) permission: Permission,
    pub(crate) vault: VaultId,
    pub(crate) project: ProjectId,
    pub(crate) item: Option<ItemId>,
    pub(crate) claims: &'a Claims,
    pub(crate) reason: &'a str,
    /// Attachments the action delivers if allowed (logged with it).
    pub(crate) attachments: &'a [AttachmentId],
    /// The sandbox a proxied call is for (ADR 0036 E3.3), if any.
    pub(crate) sandbox: Option<klav_core::ids::SandboxId>,
    /// The local client a proxied call is for (ADR 0049 §3.2), if any,
    /// already checked against the proxy's grant.
    pub(crate) local_client: Option<&'a str>,
    /// The orchestrator caller a proxied call is for (ADR 0059 §5.2), if
    /// any, already checked against the proxy's grant.
    pub(crate) caller: Option<AgentId>,
    /// With `inject` on an environment (ADR 0032 §3.1): the other items
    /// this call resolves, sorted, each already granted and not denied.
    /// One approval covers them all, one access each.
    pub(crate) items: &'a [ItemId],
}

/// Outcome of [`gate`].
pub(crate) enum Gate {
    /// Go ahead, with the approval or the task that let it through (if any).
    Allow {
        approval: Option<ApprovalId>,
        task: Option<TaskId>,
    },
    /// The person must decide first.
    Pending(PendingApproval),
}

impl Gate {
    fn pending_response(p: PendingApproval) -> Response {
        (StatusCode::ACCEPTED, Json(p)).into_response()
    }
}

fn policy_request(action: &Action<'_>, now: i64) -> policy::Request {
    policy::Request {
        permission: action.permission,
        // Grants name vaults and projects by ID only: names are not needed.
        vault: Target {
            id: action.vault,
            name: String::new(),
        },
        project: Target {
            id: action.project,
            name: String::new(),
        },
        tags: action.claims.tags.clone(),
        domain: action.claims.domain.clone(),
        item: action.item,
        method: action.claims.method.clone(),
        path: action.claims.path.clone(),
        mcp_tool: action.claims.mcp_tool.clone(),
        upgrade: action.claims.upgrade,
        // Only while the account's `pg_guard` switch is on, in its grammar
        // (`check_pg_claims`); a class the policy judges deny-only.
        sql_class: action.claims.sql_class(),
        // Only on a credential-less call, which never goes through here
        // (`bridge_access`): a call with an item carries no bridge claims
        // (`AccessRequest::target_shape_ok`) and is judged by its item. With
        // both, no rule would ever let it through.
        bridge_target: action.claims.bridge_target_ref(),
        now: now_secs(now),
    }
}

/// Whether the approval `request` is for a target that always asks (ADR
/// 0032 §4.2) under the agent's current grant, judged without trusting the
/// claims: then the person's decision carries no lease and does not go in
/// a task. A request with items (an environment and its protected items)
/// always is.
pub(crate) async fn approval_is_once(
    state: &AppState,
    request: &ApprovalRequest,
    now: i64,
) -> ApiResult<bool> {
    if !request.items.is_empty() || pg_always_once(&request.claims) {
        return Ok(true);
    }
    let grant = grant_of(state, request.agent_id).await?;
    let action = Action {
        permission: request.permission,
        vault: request.vault_id,
        project: request.project_id,
        item: request.item_id,
        claims: &request.claims,
        reason: "",
        attachments: &[],
        sandbox: None,
        local_client: None,
        caller: None,
        items: &[],
    };
    Ok(grant.policy.may_require_once(&policy_request(&action, now)))
}

/// What an approval is for (ADR 0015 §1): grant version, permission,
/// vault, project, item and claimed domain, and for `proxy` also the method
/// and path (ADR 0036 §9: an approval for `DELETE /a` is not one for
/// `DELETE /b`). The one function every lookup, insert and `approval_id`
/// check goes through. JSON keeps it unambiguous (the domain is text the
/// agent chose). Keys without a method or path are what they always were.
/// A proxied call for a sandbox also names the sandbox, so one sandbox's
/// approval, pending or given, never serves another sandbox or the proxy's
/// own machine; keys without a sandbox are what they always were.
pub(crate) fn target_key(grant_version: u64, action: &Action<'_>) -> String {
    let mut key = serde_json::json!([
        grant_version,
        permission_name(action.permission),
        action.vault.to_string(),
        action.project.to_string(),
        action.item.map(|i| i.to_string()).unwrap_or_default(),
        action
            .claims
            .domain
            .as_deref()
            .map(str::to_ascii_lowercase)
            .unwrap_or_default(),
    ]);
    if (action.claims.method.is_some() || action.claims.path.is_some())
        && let Some(parts) = key.as_array_mut()
    {
        parts.push(action.claims.method.clone().unwrap_or_default().into());
        parts.push(action.claims.path.clone().unwrap_or_default().into());
    }
    if let Some(sandbox) = action.sandbox
        && let Some(parts) = key.as_array_mut()
    {
        parts.push(sandbox.to_string().into());
    }
    // An orchestrator caller's approval serves that caller only (ADR 0059
    // §5.2): one nested part, so it never reads as a sandbox or another
    // position. Keys without a caller stay what they always were.
    if let Some(caller) = action.caller
        && let Some(parts) = key.as_array_mut()
    {
        parts.push(serde_json::json!(["caller", caller.to_string()]));
    }
    // A WebSocket tunnel's handshake (ADR 0052 §3, §10): one nested array,
    // `["upgrade", "websocket"]`, so it never reads as a sandbox or another
    // position, and an approval for a handshake never serves a plain call
    // to the same method and path, nor the other way round. Never with the
    // MCP part (`check_upgrade_claims`). Keys without it stay what they
    // always were.
    if let Some(upgrade) = action.claims.upgrade
        && let Some(parts) = key.as_array_mut()
    {
        parts.push(serde_json::json!(["upgrade", upgrade.as_str()]));
    }
    if let Some(mcp) = mcp_key_part(action, true)
        && let Some(parts) = key.as_array_mut()
    {
        parts.push(mcp);
    }
    if let Some(pg) = pg_key_part(action.claims)
        && let Some(parts) = key.as_array_mut()
    {
        parts.push(pg);
    }
    // An environment's approval for its protected items (ADR 0032 §3.1):
    // one nested array, `["items", …sorted IDs]`, so it never reads as
    // another position, and an approval for the environment alone never
    // serves a call with items, nor the other way round. Keys without
    // items stay what they always were.
    if !action.items.is_empty()
        && let Some(parts) = key.as_array_mut()
    {
        let mut items = vec![serde_json::Value::from("items")];
        items.extend(action.items.iter().map(|i| i.to_string().into()));
        parts.push(items.into());
    }
    key.to_string()
}

/// The MCP gateway's part of an approval's keys (ADR 0049 §5.4), after
/// method, path and sandbox: one nested array with fixed slots, `["mcp",
/// tool, args, local client]` (`""` for an absent one), so it never reads
/// as a sandbox or another position. `None` for a request without the
/// gateway's fields, whose keys stay what they always were. Without
/// `with_args`, the lease key's part: the same tool with any arguments.
fn mcp_key_part(action: &Action<'_>, with_args: bool) -> Option<serde_json::Value> {
    if !uses_mcp_gateway(action.claims, action.local_client) {
        return None;
    }
    let args = if with_args {
        action.claims.mcp_args.as_deref().unwrap_or_default()
    } else {
        ""
    };
    Some(serde_json::json!([
        "mcp",
        action.claims.mcp_tool.as_deref().unwrap_or_default(),
        args,
        action.local_client.unwrap_or_default(),
    ]))
}

/// The Postgres proxy's part of an approval's target key (ADR 0052 §9.6,
/// T292), after method, path and sandbox: one nested array with fixed
/// slots, `["pg", database, class, pg_sql]` (`""` for an absent one), so it
/// never reads as a sandbox or another position, a session's access and a
/// statement's never share a key, and "once" means the same statement with
/// the same parameters on the same database. Never with the HTTP, upgrade
/// or MCP parts (`check_pg_claims`). `None` without Postgres claims, whose
/// keys stay what they always were.
fn pg_key_part(claims: &Claims) -> Option<serde_json::Value> {
    if !claims.uses_pg() {
        return None;
    }
    Some(serde_json::json!([
        "pg",
        claims.pg_database.as_deref().unwrap_or_default(),
        claims
            .pg_class
            .map(policy::SqlClass::as_str)
            .unwrap_or_default(),
        claims.pg_sql.as_deref().unwrap_or_default(),
    ]))
}

/// The key a lease («for a while») on a Postgres statement also serves
/// (ADR 0052 §9.6): the target key with `["pg-lease", database, class,
/// first verb]` in place of the statement's part, so the same class and
/// leading verb on the same database, for the same sandbox, with any SQL.
/// Only `write` and `ddl`: `admin` and `unknown` always ask (§13 #11), and a
/// session's access serves its own key.
fn pg_lease_key(grant_version: u64, action: &Action<'_>) -> Option<String> {
    let class = action.claims.pg_class?;
    if !matches!(class, policy::SqlClass::Write | policy::SqlClass::Ddl) {
        return None;
    }
    let verb = action.claims.pg_verbs.first()?;
    let full = target_key(grant_version, action);
    let mut key: serde_json::Value = serde_json::from_str(&full).ok()?;
    let parts = key.as_array_mut()?;
    parts.pop();
    parts.push(serde_json::json!([
        "pg-lease",
        action.claims.pg_database.as_deref().unwrap_or_default(),
        class.as_str(),
        verb,
    ]));
    Some(key.to_string())
}

/// The key a lease («for a while») on an MCP tool call also serves (ADR
/// 0049 §5.4, T261): the target key without the argument digest, so the
/// same tool with any arguments, for the same caller. A Postgres statement
/// has its own ([`pg_lease_key`]). `None` for every other request: its
/// approvals serve their target key only.
pub(crate) fn lease_key(grant_version: u64, action: &Action<'_>) -> Option<String> {
    if action.claims.uses_pg() {
        return pg_lease_key(grant_version, action);
    }
    action.claims.mcp_tool.as_ref()?;
    // A handshake's approvals serve its target key only (and never come
    // with a tool: `check_upgrade_claims`).
    if action.claims.upgrade.is_some() {
        return None;
    }
    let full = target_key(grant_version, action);
    let mut key: serde_json::Value = serde_json::from_str(&full).ok()?;
    let parts = key.as_array_mut()?;
    parts.pop();
    parts.push(mcp_key_part(action, false)?);
    Some(key.to_string())
}

/// The live task that covers `action` (ADR 0021 §4), if any. With `only`,
/// just that task. Actions without an item (`create`) are never covered.
async fn task_for(
    state: &AppState,
    auth: &AgentAuth,
    action: &Action<'_>,
    only: Option<TaskId>,
) -> ApiResult<Option<TaskId>> {
    let Some(item) = action.item else {
        return Ok(None);
    };
    covering_task(
        state,
        auth.agent_id,
        action.permission,
        action.vault,
        action.project,
        item,
        action.claims.domain.as_deref(),
        only,
    )
    .await
}

/// Checks an action against the grant and the agent's tasks (ADR 0021 §5,
/// the server half of the double barrier): denies it, lets it through, or
/// turns it into an approval request.
///
/// * `passkey` and `rotate` pass only if a live task covers them; otherwise
///   they are `deny` ("ask for a task").
/// * Otherwise the current grant decides: `deny` stays `deny` (a task never
///   widens it), `allow` passes, and `ask` uses, in order: the
///   `approval_id` given; a live task that covers the action; a running
///   lease or an unspent approve-once decision for the same target; the
///   pending request for the same target; or a new request (ADR 0015 §2).
///
/// With `task_id`, only that task is considered. An action let through
/// while a task covers it logs that task.
///
/// With `probe` (`POST /v1/agent/approvals`, before a write's body is
/// sent), nothing is spent: an approve-once decision found for the target
/// is returned unspent, for the write to spend.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn gate(
    state: &AppState,
    auth: &AgentAuth,
    grant: &Grant,
    action: &Action<'_>,
    kind: &str,
    approval_id: Option<ApprovalId>,
    task_id: Option<TaskId>,
    probe: bool,
) -> ApiResult<Gate> {
    if !grant.covers(action) {
        return Err(ApiError::NotFound);
    }
    let now = now_ms();
    // An expired grant denies everything, tasks included (spec §13.5): the
    // task branch below never reaches `policy::evaluate`, which checks it.
    refuse_if_policy_expired(&grant.policy, now)?;
    if action.permission.requires_task() {
        // A protected item (ADR 0032 §3.1) never goes in a task, and
        // `passkey` and `rotate` only exist in one: a task signed before
        // the protection does not open it.
        if action.item.is_some_and(|item| grant.policy.protects(item)) {
            return Err(ApiError::Denied(format!(
                "`{}` is not available on a protected item: it always asks for approval and never goes in a task",
                permission_name(action.permission)
            )));
        }
        return match task_for(state, auth, action, task_id).await? {
            Some(task) => Ok(Gate::Allow {
                approval: None,
                task: Some(task),
            }),
            None => Err(ApiError::Denied(format!(
                "`{}` only works inside an approved task that covers this item and site: ask for one with request_task",
                permission_name(action.permission)
            ))),
        };
    }
    let request = policy_request(action, now);
    let decision = policy::evaluate(&grant.policy, &request);
    match decision.effect {
        Effect::Allow => Ok(Gate::Allow {
            approval: None,
            task: task_for(state, auth, action, task_id).await?,
        }),
        Effect::Deny => Err(ApiError::Denied(format!(
            "the policy denies `{}` here",
            permission_name(action.permission)
        ))),
        Effect::Ask => {
            // «Ask every time» (ADR 0032 §4.2), judged without trusting the
            // claims: no lease serves it and no task covers it, even one
            // signed before the rule. A call with items is always once, and
            // so is a Postgres statement of class `admin` or `unknown` (ADR
            // 0052 §13 #11).
            let once = !action.items.is_empty()
                || pg_always_once(action.claims)
                || grant.policy.may_require_once(&request);
            let key = target_key(grant.version, action);
            let lease = if once {
                None
            } else {
                lease_key(grant.version, action)
            };
            if let Some(id) = approval_id {
                use_approval(
                    state,
                    auth,
                    grant,
                    action,
                    &key,
                    lease.as_deref(),
                    id,
                    once,
                    now,
                )
                .await?;
                return Ok(Gate::Allow {
                    approval: Some(id),
                    task: None,
                });
            }
            // A Postgres statement is approved on its own card, with its
            // SQL, never through a task (tasks never hold `proxy` either).
            if !once
                && action.claims.pg_class.is_none()
                && let Some(task) = task_for(state, auth, action, task_id).await?
            {
                if !probe {
                    spend_once_for_target(state, auth, &key, task, now).await?;
                }
                return Ok(Gate::Allow {
                    approval: None,
                    task: Some(task),
                });
            }
            if let Some(id) = reuse_approved(
                state,
                auth,
                &key,
                lease.as_deref(),
                action.item,
                once,
                now,
                probe,
            )
            .await?
            {
                return Ok(Gate::Allow {
                    approval: Some(id),
                    task: None,
                });
            }
            Ok(Gate::Pending(
                ask(
                    state,
                    auth,
                    grant,
                    action,
                    &key,
                    lease.as_deref(),
                    kind,
                    task_id,
                    now,
                )
                .await?,
            ))
        }
    }
}

/// Logs an agent action and its outcome (design §6): the agent's signed
/// request goes with it.
#[allow(clippy::too_many_arguments)]
async fn record(
    state: &AppState,
    auth: &AgentAuth,
    grant: &Grant,
    action: &Action<'_>,
    kind: &str,
    outcome: &str,
    approval_id: Option<ApprovalId>,
    task_id: Option<TaskId>,
) -> ApiResult<()> {
    let event = agent_event(auth, action, kind, outcome, approval_id, task_id);
    let bridge = grant.bridge_of(action);
    append_agent_event(
        state,
        auth,
        action.sandbox,
        bridge.as_ref(),
        Some(action),
        outcome,
        event,
    )
    .await
}

/// The event of an agent action and its outcome, with the agent's signed
/// request.
fn agent_event(
    auth: &AgentAuth,
    action: &Action<'_>,
    kind: &str,
    outcome: &str,
    approval_id: Option<ApprovalId>,
    task_id: Option<TaskId>,
) -> AuditEvent {
    let mut event = AuditEvent::new(ActorKind::Agent, kind);
    event.task_id = task_id;
    event.agent_id = Some(auth.agent_id);
    event.vault_id = Some(action.vault);
    event.project_id = Some(action.project);
    event.item_id = action.item;
    event.permission = Some(action.permission);
    event.outcome = Some(outcome.to_owned());
    event.reason = Some(action.reason.to_owned());
    event.domain.clone_from(&action.claims.domain);
    event.method.clone_from(&action.claims.method);
    event.path.clone_from(&action.claims.path);
    if outcome == "allow" {
        event.attachments = action.attachments.to_vec();
    }
    event.approval_id = approval_id;
    event.agent_proof = Some(auth.proof.clone());
    // A credential-less bridge call (ADR 0058 §3.3) names its bridge and
    // target as signed; a call with an item names none (its claims carry
    // none), so its event keeps its bytes.
    event.bridge_id = action.claims.bridge_id;
    event.bridge_target.clone_from(&action.claims.bridge_target);
    event
}

/// Appends `event`, the agent's `outcome` on an action for `sandbox`
/// through `bridge` (see [`record`]).
async fn append_agent_event(
    state: &AppState,
    auth: &AgentAuth,
    sandbox: Option<klav_core::ids::SandboxId>,
    bridge: Option<&BridgeTargetRef>,
    action: Option<&Action<'_>>,
    outcome: &str,
    mut event: AuditEvent,
) -> ApiResult<()> {
    let caller = action.and_then(|action| action.caller);
    // Every agent append takes the account lock (`audit::append_in`); doing
    // it here also lets a caller or OAuth-refresh event re-read the signed
    // grant in the same serialization point as the write. A replacement
    // committed before this lock is therefore never crossed by a row the
    // person's verifier can only read against that replacement.
    let now = crate::db::now_ms();
    let mut extra = audit::alerts(state, &event, now).await?;
    event.alerts.append(&mut extra);
    let mut tx = state.db().pool.begin().await?;
    crate::routes::sandboxes::lock_account(&mut tx, auth.account_id).await?;
    // The proxy itself first, as the proxy's own writes check it: a proxy
    // revoked meanwhile gets the extractor's answer (`403 forbidden`), not
    // its sandbox's (`append_in` would refuse it after the barrier too).
    crate::agentauth::still_active(&mut *tx, auth.agent_id, auth.account_id, now).await?;
    if outcome == "allow" {
        // A sandbox's allowed call, or one through a private bridge: the
        // barriers again in the transaction that logs it (ADR 0036 E3.3,
        // ADR 0058 §2.3). A denial is auditable even when the sandbox or
        // bridge has meanwhile ended: it gave nothing out.
        if let Some(sandbox) = sandbox {
            crate::routes::sandboxes::barrier(&mut tx, auth, sandbox, now).await?;
        }
        if let Some(bridge) = bridge {
            crate::routes::bridges::bridge_works(&mut tx, auth.account_id, bridge.bridge(), now)
                .await?;
        }
    }
    if let (Some(caller_id), Some(item)) = (caller, action.and_then(|action| action.item)) {
        // Reload the grant under the same account lock as the audit write,
        // as sandbox issuance does for `current_issuer`: a replacement that
        // removed this caller or profile is already visible here. A denied
        // caller access needs the signed caller too: without it the row is
        // impossible to verify, so it is refused without being appended.
        let current = grant_of_in(&mut tx, auth.agent_id).await?;
        let caller = caller_in_grant(&current, item, caller_id).map_err(|_| ApiError::Forbidden)?;
        if outcome == "allow" {
            check_caller_active(&mut *tx, auth.account_id, caller, now).await?;
            check_caller_unpaused(&mut *tx, auth.account_id, caller, now).await?;
        }
    }
    if let Some(action) = action
        && action.claims.oauth_refresh
    {
        let current = grant_of_in(&mut tx, auth.agent_id).await?;
        revalidate_direct_refresh(&current, action, outcome, now)?;
    }
    audit::append_in(&mut tx, auth.account_id, &mut event, now).await?;
    tx.commit().await?;
    Ok(())
}

/// [`gate`], with the outcome logged before anything is returned: an
/// agent never gets details (or writes) without an audit event. An action
/// let through by an approval logs that approval's ID (its use).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn checked(
    state: &AppState,
    auth: &AgentAuth,
    grant: &Grant,
    action: &Action<'_>,
    kind: &str,
    approval_id: Option<ApprovalId>,
    task_id: Option<TaskId>,
    probe: bool,
) -> ApiResult<Gate> {
    check_oauth_switch(state, auth.account_id, action.claims).await?;
    check_pg_switch(state, auth.account_id, action.claims).await?;
    check_bridge_switch(state, auth.account_id, action.claims).await?;
    check_claims(action.permission, action.claims)?;
    check_tunnels_switch(state, auth.account_id, action.claims).await?;
    let result = gate(
        state,
        auth,
        grant,
        action,
        kind,
        approval_id,
        task_id,
        probe,
    )
    .await;
    match &result {
        Ok(Gate::Allow { approval, task }) => {
            let logged = record(state, auth, grant, action, kind, "allow", *approval, *task).await;
            if let (
                Err(
                    ApiError::Paused(_)
                    | ApiError::PausedCaller(_)
                    | ApiError::Unauthorized
                    | ApiError::BadRequest(_)
                    | ApiError::Forbidden
                    | ApiError::AccountDeleting(_)
                    | ApiError::Coded(_, klav_proto::ErrorCode::BridgeRevoked, _),
                ),
                Some(id),
            ) = (&logged, approval)
                && !probe
            {
                // Paused while in flight (ADR 0033 §7.6), revoked (the
                // agent, or the private bridge the call goes through, ADR
                // 0058 §2.3) or with the account's deletion asked for
                // meanwhile (all seen
                // under the account's lock as the action is logged), or
                // refused as it was logged (its signed time out of the
                // window by then): the action did not happen, so an
                // approve-once decision it spent is given back. A revoked
                // agent can never use it again; the record stays honest.
                // A probe only read the decision (`reuse_approved`), so it
                // has nothing to give back: another request may have spent
                // it meanwhile.
                unspend(state, *id, action.item).await?;
            }
            logged?;
        }
        // Logged by `ask`, a new request in the transaction that stores
        // it.
        Ok(Gate::Pending(_)) => {}
        Err(ApiError::Denied(_)) => {
            record(
                state,
                auth,
                grant,
                action,
                kind,
                "deny",
                approval_id,
                task_id,
            )
            .await?;
        }
        Err(_) => {}
    }
    result
}

pub(crate) fn permission_name(permission: Permission) -> String {
    serde_json::to_value(permission)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// Whether approval `id` covers several items (ADR 0032 §3.1): it has rows
/// in `approval_items`, one per item, spent one by one.
async fn is_bundle(conn: &mut sqlx::AnyConnection, id: &str) -> ApiResult<bool> {
    let rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM approval_items WHERE approval_id = $1")
            .bind(id)
            .fetch_one(&mut *conn)
            .await?;
    Ok(rows > 0)
}

/// Spends an approve-once decision, unless it was already spent (only one
/// concurrent request wins). An approval for an environment and its
/// protected items (ADR 0032 §3.1) spends only `item`'s access, and is
/// spent as a whole once every item's is: in one transaction, so two
/// concurrent uses of the same item never both win.
async fn spend(state: &AppState, id: &str, item: Option<ItemId>, now: i64) -> ApiResult<bool> {
    let mut tx = state.db().pool.begin().await?;
    if !is_bundle(&mut tx, id).await? {
        let spent =
            sqlx::query("UPDATE approvals SET used_at = $1 WHERE id = $2 AND used_at IS NULL")
                .bind(now)
                .bind(id)
                .execute(&mut *tx)
                .await?;
        tx.commit().await?;
        return Ok(spent.rows_affected() == 1);
    }
    let Some(item) = item else {
        return Ok(false);
    };
    let spent = sqlx::query(
        "UPDATE approval_items SET used_at = $1 \
         WHERE approval_id = $2 AND item_id = $3 AND used_at IS NULL",
    )
    .bind(now)
    .bind(id)
    .bind(item.to_string())
    .execute(&mut *tx)
    .await?;
    if spent.rows_affected() != 1 {
        return Ok(false);
    }
    let left: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM approval_items WHERE approval_id = $1 AND used_at IS NULL",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    if left == 0 {
        sqlx::query("UPDATE approvals SET used_at = $1 WHERE id = $2 AND used_at IS NULL")
            .bind(now)
            .bind(id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(true)
}

/// Gives back an approve-once decision spent by an action the log refused
/// (see [`checked`]). Leases are never spent, so they are left alone. For
/// an approval that covers several items, only `item`'s access comes back.
async fn unspend(state: &AppState, id: ApprovalId, item: Option<ItemId>) -> ApiResult<()> {
    let mut tx = state.db().pool.begin().await?;
    if is_bundle(&mut tx, &id.to_string()).await? {
        let Some(item) = item else {
            return Ok(());
        };
        sqlx::query(
            "UPDATE approval_items SET used_at = NULL WHERE approval_id = $1 AND item_id = $2",
        )
        .bind(id.to_string())
        .bind(item.to_string())
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query(
        "UPDATE approvals SET used_at = NULL \
         WHERE id = $1 AND (lease_until IS NULL OR lease_until = 0)",
    )
    .bind(id.to_string())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Spends the approve-once decision «Add to the task» left for `key` in
/// `task` when a use goes through that task instead (ADR 0021 §6): it
/// approved the pending request once so the agent's waiter exits, and must
/// not stay behind. Only approvals bound to that task: an approve-once the
/// person gave on its own keeps serving its window. Leases are left alone.
async fn spend_once_for_target(
    state: &AppState,
    auth: &AgentAuth,
    key: &str,
    task: TaskId,
    now: i64,
) -> ApiResult<()> {
    sqlx::query(
        "UPDATE approvals SET used_at = $1 \
         WHERE agent_id = $2 AND target_key = $3 AND status = $4 \
         AND (lease_until IS NULL OR lease_until = 0) AND used_at IS NULL AND task_id = $5",
    )
    .bind(now)
    .bind(auth.agent_id.to_string())
    .bind(key)
    .bind(ApprovalStatus::Approved.as_str())
    .bind(task.to_string())
    .execute(&state.db().pool)
    .await?;
    Ok(())
}

/// An approval for the same target that lets this request through without
/// asking (ADR 0015 §2): a running lease, or else an approve-once decision
/// taken less than [`ONCE_WINDOW_MS`] ago and not spent yet, which this
/// request spends (with `probe`, it is only returned). Never one bound to a
/// task by «Add to the task»: that one serves only by name, while its task
/// runs ([`use_approval`]).
#[allow(clippy::too_many_arguments)]
async fn reuse_approved(
    state: &AppState,
    auth: &AgentAuth,
    key: &str,
    lease: Option<&str>,
    item: Option<ItemId>,
    once: bool,
    now: i64,
    probe: bool,
) -> ApiResult<Option<ApprovalId>> {
    // An MCP tool call: a running lease on the same tool, whatever its
    // arguments (ADR 0049 §5.4). Never an approve-once decision, which
    // binds its arguments through the target key below.
    if let Some(lease) = lease {
        let id: Option<String> = sqlx::query_scalar(
            "SELECT id FROM approvals \
             WHERE agent_id = $1 AND lease_key = $2 AND status = $3 AND task_id IS NULL \
             AND lease_until > $4 ORDER BY decided_at LIMIT 1",
        )
        .bind(auth.agent_id.to_string())
        .bind(lease)
        .bind(ApprovalStatus::Approved.as_str())
        .bind(now)
        .fetch_optional(&state.db().pool)
        .await?;
        if let Some(id) = id {
            return Ok(Some(path_id(&id)?));
        }
    }
    let rows = sqlx::query(
        "SELECT id, lease_until FROM approvals \
         WHERE agent_id = $1 AND target_key = $2 AND status = $3 AND task_id IS NULL \
         AND (lease_until > $4 \
              OR ((lease_until IS NULL OR lease_until = 0) AND used_at IS NULL AND decided_at > $5)) \
         ORDER BY decided_at",
    )
    .bind(auth.agent_id.to_string())
    .bind(key)
    .bind(ApprovalStatus::Approved.as_str())
    .bind(now)
    .bind(now - ONCE_WINDOW_MS)
    .fetch_all(&state.db().pool)
    .await?;
    // A lease first: it does not need spending a one-time decision. Never
    // for a target that always asks (ADR 0032 §4.2), even a lease given
    // before the rule.
    for row in &rows {
        if !once && row.try_get::<Option<i64>, _>("lease_until")?.unwrap_or(0) > now {
            return Ok(Some(path_id(&row.try_get::<String, _>("id")?)?));
        }
    }
    for row in &rows {
        if row.try_get::<Option<i64>, _>("lease_until")?.unwrap_or(0) != 0 {
            continue;
        }
        let id: String = row.try_get("id")?;
        if probe {
            return Ok(Some(path_id(&id)?));
        }
        if spend(state, &id, item, now).await? {
            return Ok(Some(path_id(&id)?));
        }
    }
    Ok(None)
}

/// Uses an approval the agent named: it must be this agent's, for the same
/// target under the current grant, approved, and either leased until later
/// or approved once, less than [`ONCE_WINDOW_MS`] ago and not used yet.
#[allow(clippy::too_many_arguments)]
async fn use_approval(
    state: &AppState,
    auth: &AgentAuth,
    grant: &Grant,
    action: &Action<'_>,
    key: &str,
    lease: Option<&str>,
    id: ApprovalId,
    once: bool,
    now: i64,
) -> ApiResult<()> {
    let row = sqlx::query(
        "SELECT status, expires_at, target_key, grant_version, decided_at, lease_until, used_at, \
         task_id, lease_key, permission FROM approvals WHERE id = $1 AND agent_id = $2",
    )
    .bind(id.to_string())
    .bind(auth.agent_id.to_string())
    .fetch_optional(&state.db().pool)
    .await?
    .ok_or(ApiError::NotFound)?;
    if row.try_get::<i64, _>("grant_version")? != to_i64(grant.version)? {
        return Err(ApiError::conflict(
            "the grant changed since the approval: ask again",
        ));
    }
    // An approval for an environment and its protected items (ADR 0032
    // §3.1) also serves one access to each listed item, with the same
    // permission and without items of its own.
    let same_key = row.try_get::<Option<String>, _>("target_key")?.as_deref() == Some(key);
    let listed = match action.item {
        Some(item) if !same_key && action.items.is_empty() => {
            let found: Option<String> = sqlx::query_scalar(
                "SELECT item_id FROM approval_items WHERE approval_id = $1 AND item_id = $2",
            )
            .bind(id.to_string())
            .bind(item.to_string())
            .fetch_optional(&state.db().pool)
            .await?;
            found.is_some()
                && row.try_get::<String, _>("permission")? == permission_name(action.permission)
        }
        _ => false,
    };
    // The same tool with other arguments: only a lease on the tool serves
    // it (ADR 0049 §5.4), checked below once the status is known.
    let other_args = !same_key && !listed;
    if other_args
        && (lease.is_none() || row.try_get::<Option<String>, _>("lease_key")?.as_deref() != lease)
    {
        return Err(ApiError::bad_request(
            "approval_id is for another action, item or site",
        ));
    }
    let status = effective_approval_status(
        &row.try_get::<String, _>("status")?,
        row.try_get("expires_at")?,
        now,
    )?;
    match status {
        ApprovalStatus::Pending => {
            return Err(ApiError::conflict(
                "the approval is still pending: wait for the person",
            ));
        }
        ApprovalStatus::Denied => return Err(ApiError::Denied("the person denied it".into())),
        ApprovalStatus::Expired => {
            return Err(ApiError::conflict("the approval expired: ask again"));
        }
        ApprovalStatus::Approved => {}
    }
    // Bound to a task by «Add to the task»: only while that task runs.
    if let Some(task) = row.try_get::<Option<String>, _>("task_id")? {
        let running: Option<i64> = sqlx::query_scalar(
            "SELECT expires_at FROM tasks WHERE id = $1 AND agent_id = $2 AND status = $3 \
             AND expires_at > $4",
        )
        .bind(&task)
        .bind(auth.agent_id.to_string())
        .bind(TaskStatus::Approved.as_str())
        .bind(now)
        .fetch_optional(&state.db().pool)
        .await?;
        if running.is_none() {
            return Err(ApiError::conflict(
                "the approval was added to a task that is no longer running: ask again",
            ));
        }
    }
    let lease: i64 = row.try_get::<Option<i64>, _>("lease_until")?.unwrap_or(0);
    if once && lease != 0 {
        return Err(ApiError::conflict(
            "this target always asks for approval: a lease does not cover it, ask again",
        ));
    }
    if lease > now {
        return Ok(());
    }
    if lease != 0 {
        return Err(ApiError::conflict("the approval's lease ended: ask again"));
    }
    if other_args {
        return Err(ApiError::conflict(
            "the approval was once, for other arguments of this tool: ask again",
        ));
    }
    if row.try_get::<Option<i64>, _>("used_at")?.is_some() {
        return Err(ApiError::conflict(
            "the approval was already used: ask again",
        ));
    }
    let decided: i64 = row.try_get::<Option<i64>, _>("decided_at")?.unwrap_or(0);
    if decided <= now - ONCE_WINDOW_MS {
        return Err(ApiError::conflict(
            "the approval was not used within 10 minutes: ask again",
        ));
    }
    if spend(state, &id.to_string(), action.item, now).await? {
        Ok(())
    } else {
        Err(ApiError::conflict(
            "the approval was already used: ask again",
        ))
    }
}

/// The live pending request of this agent for `key`, if any.
async fn find_pending(
    state: &AppState,
    auth: &AgentAuth,
    key: &str,
    now: i64,
) -> ApiResult<Option<PendingApproval>> {
    let row = sqlx::query(
        "SELECT id, expires_at FROM approvals \
         WHERE agent_id = $1 AND target_key = $2 AND status = $3 AND expires_at > $4",
    )
    .bind(auth.agent_id.to_string())
    .bind(key)
    .bind(ApprovalStatus::Pending.as_str())
    .bind(now)
    .fetch_optional(&state.db().pool)
    .await?;
    row.map(|row| {
        Ok(PendingApproval {
            pending_approval_id: path_id(&row.try_get::<String, _>("id")?)?,
            expires_at: row.try_get("expires_at")?,
        })
    })
    .transpose()
}

/// A deterministic synchronization point for the proxy's grant-race E2E
/// test, in debug builds only. The test's server owns its data directory;
/// when the test writes `test-grant-race-arm` there, the next ask writes
/// `test-grant-race-reached` and waits for `test-grant-race-resume` before
/// it takes the account lock and reloads the grant. Release builds have no
/// such file protocol.
#[cfg(debug_assertions)]
async fn grant_race_test_point(state: &AppState) {
    let dir = &state.config().data_dir;
    let arm = dir.join("test-grant-race-arm");
    if !arm.exists() {
        return;
    }
    let _ = std::fs::remove_file(&arm);
    let _ = std::fs::write(dir.join("test-grant-race-reached"), b"");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !dir.join("test-grant-race-resume").exists() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// The approval request for the person: the pending one for the same
/// target if there is one (a retry gets the same ID), or a new one.
#[allow(clippy::too_many_arguments)]
async fn ask(
    state: &AppState,
    auth: &AgentAuth,
    grant: &Grant,
    action: &Action<'_>,
    key: &str,
    lease: Option<&str>,
    kind: &str,
    task_id: Option<TaskId>,
    now: i64,
) -> ApiResult<PendingApproval> {
    #[cfg(debug_assertions)]
    grant_race_test_point(state).await;
    // A request already pending for the target: nothing new is stored,
    // only this ask is logged.
    let reused = |pending: PendingApproval| async move {
        record(
            state,
            auth,
            grant,
            action,
            kind,
            "ask",
            Some(pending.pending_approval_id),
            task_id,
        )
        .await
        .map(|()| pending)
    };
    if let Some(pending) = find_pending(state, auth, key, now).await? {
        return reused(pending).await;
    }
    let id = ApprovalId::generate();
    let mut event = agent_event(auth, action, kind, "ask", Some(id), task_id);
    let mut extra = audit::alerts(state, &event, now).await?;
    event.alerts.append(&mut extra);
    // Count and insert as one step, under the agent's lock (layer 06 of
    // the 2026-11 round): concurrent requests cannot all pass the cap. The
    // account's lock first, as every transaction that logs in itself
    // takes it: the ask is logged in this transaction, so a request the log
    // refuses (its signed time out of the window by now) stores nothing.
    let mut tx = state.db().pool.begin().await?;
    crate::deletion::lock_account(&mut tx, auth.account_id).await?;
    lock_agent(&mut tx, auth.agent_id).await?;
    if let (Some(caller_id), Some(item)) = (action.caller, action.item) {
        // Reload the proxy's current signed grant under the same account lock
        // as the audit write and approval insert: a concurrent replacement
        // that removed this caller must not leave an orphaned approval or an
        // `agent.access outcome=ask` row `klav log verify` cannot attribute,
        // and any newer grant version invalidates the `ask` decision and
        // `target_key` computed under the older grant (ask the caller to retry).
        crate::agentauth::still_active(&mut *tx, auth.agent_id, auth.account_id, now).await?;
        let current = grant_of_in(&mut tx, auth.agent_id).await?;
        let caller = caller_in_grant(&current, item, caller_id).map_err(|_| ApiError::Forbidden)?;
        if current.version != grant.version {
            return Err(ApiError::conflict(
                "the agent's grant changed while this request was in flight: retry",
            ));
        }
        check_caller_active(&mut *tx, auth.account_id, caller, now).await?;
        check_caller_unpaused(&mut *tx, auth.account_id, caller, now).await?;
    }
    // Pending requests expire lazily: mark this agent's old ones, so the
    // unique index on pending targets only holds live requests.
    sqlx::query(
        "UPDATE approvals SET status = $1, sealed_blob = NULL \
         WHERE agent_id = $2 AND status = $3 AND expires_at <= $4",
    )
    .bind(ApprovalStatus::Expired.as_str())
    .bind(auth.agent_id.to_string())
    .bind(ApprovalStatus::Pending.as_str())
    .bind(now)
    .execute(&mut *tx)
    .await?;
    let pending: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM approvals WHERE agent_id = $1 AND status = $2 AND expires_at > $3",
    )
    .bind(auth.agent_id.to_string())
    .bind(ApprovalStatus::Pending.as_str())
    .bind(now)
    .fetch_one(&mut *tx)
    .await?;
    if pending >= MAX_PENDING_APPROVALS {
        return Err(ApiError::TooManyRequests {
            retry_after_secs: 60,
        });
    }
    // Who the call is for, under the person's signature (ADR 0049 §5.4),
    // only while the account's switch is on: otherwise the request's bytes
    // stay what older devices read. A Postgres access names its sandbox
    // too (ADR 0052 §9.6, the card's caller): it only exists while
    // `pg_guard` is on, which only devices that read `caller` turn on.
    let caller = match (action.sandbox, action.local_client, action.caller) {
        (None, None, None) => None,
        (sandbox, local, caller) => {
            let named = caller.is_some()
                || action.claims.uses_pg()
                || crate::routes::account::mcp_gateway_since(&mut *tx, auth.account_id)
                    .await?
                    .is_some();
            named.then(|| ApprovalCaller {
                sandbox_id: sandbox,
                local_client: local.map(str::to_owned),
                caller,
            })
        }
    };
    // A statement's request waits for its sealed SQL (ADR 0052 §9.6): hidden
    // from the person's devices, and not notified, until the agent uploads
    // it (`upload_sealed`).
    let sealed_kind = sealed_kind_for(action.claims).map(i64::from);
    let request = ApprovalRequest {
        v: 1,
        approval_id: id,
        agent_id: auth.agent_id,
        agent_name: auth.name.clone(),
        permission: action.permission,
        vault_id: action.vault,
        project_id: action.project,
        item_id: action.item,
        reason: action.reason.to_owned(),
        claims: action.claims.clone(),
        grant_version: grant.version,
        requested_at: now,
        caller,
        items: action.items.to_vec(),
    };
    let bytes = serde_json::to_vec(&request)
        .map_err(|e| ApiError::Internal(format!("approval request: {e}")))?;
    let expires_at = now + APPROVAL_TTL_MS;
    let inserted = sqlx::query(
        "INSERT INTO approvals (id, account_id, agent_id, status, permission, vault_id, \
         project_id, item_id, request, grant_version, created_at, expires_at, target_key, \
         lease_key, sealed_kind) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
    )
    .bind(id.to_string())
    .bind(auth.account_id.to_string())
    .bind(auth.agent_id.to_string())
    .bind(ApprovalStatus::Pending.as_str())
    .bind(permission_name(action.permission))
    .bind(action.vault.to_string())
    .bind(action.project.to_string())
    .bind(action.item.map(|i| i.to_string()))
    .bind(bytes)
    .bind(to_i64(grant.version)?)
    .bind(now)
    .bind(expires_at)
    .bind(key)
    .bind(lease)
    .bind(sealed_kind)
    .execute(&mut *tx)
    .await;
    match inserted {
        Ok(_) => {
            // One access to the environment and one to each listed item
            // (ADR 0032 §3.1).
            if !action.items.is_empty() {
                for item in action.item.iter().chain(action.items) {
                    sqlx::query(
                        "INSERT INTO approval_items (approval_id, item_id) VALUES ($1, $2)",
                    )
                    .bind(id.to_string())
                    .bind(item.to_string())
                    .execute(&mut *tx)
                    .await?;
                }
            }
            audit::append_in(&mut tx, auth.account_id, &mut event, now_ms()).await?;
            tx.commit().await?;
            // One that waits for a sealed blob is notified when it arrives.
            if sealed_kind.is_none() {
                state.push(auth.account_id, PushKind::Approval, id.to_string());
            }
            Ok(PendingApproval {
                pending_approval_id: id,
                expires_at,
            })
        }
        // A concurrent request for the same target won: use its request.
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            drop(tx);
            let pending = find_pending(state, auth, key, now).await?.ok_or_else(|| {
                ApiError::conflict("a request for the same action was just decided: retry")
            })?;
            reused(pending).await
        }
        Err(e) => Err(e.into()),
    }
}

/// `GET /v1/agent/items`: overviews and wrapped keys of the granted
/// projects whose `list` the policy allows (upper bound over tags: the
/// runtime applies the exact policy, ADR 0014 §4).
async fn list_items(State(state): State<AppState>, auth: AgentAuth) -> ApiResult<Json<AgentItems>> {
    let grant = load_grant(&state, &auth).await?;
    let now = now_ms();
    let mut projects = Vec::new();
    let mut granted: Vec<(&ProjectId, &VaultId)> = grant.projects.iter().collect();
    granted.sort_by_key(|(p, _)| **p);
    for (project, vault) in granted {
        let claims = Claims::default();
        let action = Action {
            permission: Permission::List,
            vault: *vault,
            project: *project,
            item: None,
            claims: &claims,
            reason: "",
            attachments: &[],
            sandbox: None,
            local_client: None,
            caller: None,
            items: &[],
        };
        let decision = policy::evaluate_upper_bound(&grant.policy, &policy_request(&action, now));
        if decision.effect != Effect::Allow {
            continue;
        }
        // Read first: if the key rotates before the items are read, the
        // runtime writes with a stale `project_version` and gets a 409.
        // A deleted vault is out of reach (until restored), like for the
        // person: its items wait for the purge.
        let Some(row) = sqlx::query(
            "SELECT p.version, p.meta FROM projects p JOIN vaults v ON v.id = p.vault_id \
             WHERE p.id = $1 AND p.vault_id = $2 AND p.deleted_at IS NULL \
             AND v.deleted_at IS NULL",
        )
        .bind(project.to_string())
        .bind(vault.to_string())
        .fetch_optional(&state.db().pool)
        .await?
        else {
            continue;
        };
        let project_version = to_u64(row.try_get("version")?);
        let project_meta: Option<Vec<u8>> = row.try_get("meta")?;
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {ITEM_COLUMNS} FROM items WHERE vault_id = $1 AND project_id = $2 \
             AND purged_at IS NULL AND trashed_at IS NULL \
             AND (expires_at IS NULL OR expires_at > {}) ORDER BY created_at, id",
            now_ms()
        )))
        .bind(vault.to_string())
        .bind(project.to_string())
        .fetch_all(&state.db().pool)
        .await?;
        let attachments = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {} FROM attachments a WHERE a.vault_id = $1 \
             AND a.completed_at IS NOT NULL AND a.deleted_at IS NULL \
             AND a.item_id IN (SELECT id FROM items WHERE vault_id = $1 AND project_id = $2 \
             AND purged_at IS NULL AND trashed_at IS NULL \
             AND (expires_at IS NULL OR expires_at > {})) ORDER BY a.created_at, a.id",
            prefixed_attachment_columns(),
            now_ms()
        )))
        .bind(vault.to_string())
        .bind(project.to_string())
        .fetch_all(&state.db().pool)
        .await?
        .iter()
        .map(attachment_from_row)
        .collect::<ApiResult<_>>()?;
        projects.push(AgentProjectItems {
            vault_id: *vault,
            project_id: *project,
            project_version,
            project_meta: klav_proto::Blob::new(project_meta.unwrap_or_default()),
            items: rows
                .iter()
                .map(|row| item_from_row(row, false))
                .collect::<ApiResult<_>>()?,
            attachments,
        });
    }
    Ok(Json(AgentItems {
        grant_version: grant.version,
        projects,
    }))
}

/// `a.id, a.vault_id, …`: the attachment columns, for a query that names
/// the table `a`.
fn prefixed_attachment_columns() -> String {
    ATTACHMENT_COLUMNS
        .split(',')
        .map(|c| format!("a.{}", c.trim()))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The completed, live attachments of `item`, for an `inject` that asked
/// for them (ADR 0016). Only their metadata: read before the decision is
/// logged, so an allowed access is logged with what it delivers. Their
/// contents are read by [`attachment_contents`], once the decision allows.
async fn attachment_metas(
    state: &AppState,
    item: &klav_proto::vault::Item,
) -> ApiResult<Vec<klav_proto::sync::Attachment>> {
    let metas: Vec<klav_proto::sync::Attachment> = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {ATTACHMENT_COLUMNS} FROM attachments WHERE vault_id = $1 AND item_id = $2 \
         AND completed_at IS NOT NULL AND deleted_at IS NULL ORDER BY created_at, id"
    )))
    .bind(item.vault_id.to_string())
    .bind(item.id.to_string())
    .fetch_all(&state.db().pool)
    .await?
    .iter()
    .map(attachment_from_row)
    .collect::<ApiResult<_>>()?;
    let total: u64 = metas.iter().map(|a| a.size).sum();
    if total > MAX_AGENT_ATTACHMENTS_BYTES {
        return Err(ApiError::bad_request(
            "the item's attachments are larger than 16 MiB: agents cannot receive them",
        ));
    }
    Ok(metas)
}

/// The ciphertext of `metas` (from [`attachment_metas`]). Called only for
/// an access the gate allowed: a denied or pending one never touches the
/// files.
async fn attachment_contents(
    state: &AppState,
    vault_id: VaultId,
    metas: Vec<klav_proto::sync::Attachment>,
) -> ApiResult<Vec<AgentAttachment>> {
    let mut out = Vec::with_capacity(metas.len());
    for attachment in metas {
        let path = state.attachments().path(vault_id, attachment.id);
        let content = tokio::fs::read(&path)
            .await
            .map_err(|e| ApiError::Internal(format!("attachment {}: {e}", attachment.id)))?;
        if content.len() as u64 != attachment.size {
            return Err(ApiError::Internal(format!(
                "attachment {} has {} bytes on disk, {} expected",
                attachment.id,
                content.len(),
                attachment.size
            )));
        }
        out.push(AgentAttachment {
            attachment,
            content: klav_proto::Blob::new(content),
        });
    }
    Ok(out)
}

/// The live item `item_id` (any vault), if the agent's grant covers it.
pub(crate) async fn granted_item(
    state: &AppState,
    grant: &Grant,
    item_id: ItemId,
) -> ApiResult<klav_proto::vault::Item> {
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {ITEM_COLUMNS} FROM items WHERE id = $1 AND purged_at IS NULL \
         AND trashed_at IS NULL \
         AND (expires_at IS NULL OR expires_at > {}) \
         AND vault_id IN (SELECT id FROM vaults WHERE deleted_at IS NULL)",
        now_ms()
    )))
    .bind(item_id.to_string())
    .fetch_optional(&state.db().pool)
    .await?
    .ok_or(ApiError::NotFound)?;
    let item = item_from_row(&row, true)?;
    if grant.projects.get(&item.project_id) != Some(&item.vault_id) {
        return Err(ApiError::NotFound);
    }
    Ok(item)
}

/// The live item `item_id` for a `proxy` access (ADR 0036 §2): it must be
/// one of the items granted one by one, still in the vault and project the
/// grant names (an item moved since then is out of reach until a new grant).
async fn granted_proxy_item(
    state: &AppState,
    grant: &Grant,
    item_id: ItemId,
) -> ApiResult<klav_proto::vault::Item> {
    let Some(&(vault, project)) = grant.items.get(&item_id) else {
        return Err(ApiError::NotFound);
    };
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {ITEM_COLUMNS} FROM items WHERE id = $1 AND vault_id = $2 AND project_id = $3 \
         AND purged_at IS NULL AND trashed_at IS NULL \
         AND (expires_at IS NULL OR expires_at > {}) \
         AND vault_id IN (SELECT id FROM vaults WHERE deleted_at IS NULL)",
        now_ms()
    )))
    .bind(item_id.to_string())
    .bind(vault.to_string())
    .bind(project.to_string())
    .fetch_optional(&state.db().pool)
    .await?
    .ok_or(ApiError::NotFound)?;
    item_from_row(&row, true)
}

/// `access` with `passkey` (ADR 0020 §9, step 1): only inside a task, for
/// the host of the person's tab (`claims.domain`, mandatory). The server
/// checks the task and logs the use **before** answering, and hands out
/// nothing of the item: the person's `klavd` checks the agent's signed
/// request and the task again, and signs in the browser.
async fn passkey_access(
    state: &AppState,
    auth: &AgentAuth,
    grant: &Grant,
    item: &klav_proto::vault::Item,
    req: &AccessRequest,
    reason: &str,
) -> ApiResult<Response> {
    let host = req.claims.domain.clone().ok_or_else(|| {
        ApiError::bad_request("claims.domain is mandatory: the host of the person's tab")
    })?;
    // As signed, the form `check_claims` asks of every other permission:
    // the event logs this host, and the person's log verifier compares it
    // with the signed one. Rewriting it would log a host the agent never
    // signed, and break the person's log for good.
    if policy::normalize_host(&host).as_deref() != Some(host.as_str()) {
        return Err(ApiError::bad_request(
            "claims.domain must be a host name in lowercase, without scheme, port or trailing dot",
        ));
    }
    let claims = Claims {
        tags: req.claims.tags.clone(),
        domain: Some(host.clone()),
        ..Claims::default()
    };
    let action = Action {
        permission: Permission::Passkey,
        vault: item.vault_id,
        project: item.project_id,
        item: Some(item.id),
        claims: &claims,
        reason,
        attachments: &[],
        sandbox: None,
        local_client: None,
        caller: None,
        items: &[],
    };
    match checked(
        state,
        auth,
        grant,
        &action,
        "agent.access",
        None,
        req.task_id,
        false,
    )
    .await?
    {
        Gate::Allow {
            task: Some(task), ..
        } => Ok(Json(PasskeyAccess {
            task_id: task,
            item_id: item.id,
            domain: host,
        })
        .into_response()),
        // `passkey` is never asked for one by one: only a task lets it pass.
        _ => Err(ApiError::Internal("passkey passed without a task".into())),
    }
}

fn oauth_https_endpoint(profile: &ProxyProfile) -> Option<(String, u16, String)> {
    let oauth = profile.oauth.as_ref()?;
    match klav_core::model::oauth::parse_oauth_token_url(&oauth.token_url)? {
        klav_core::model::oauth::OAuthTokenUrl::Https { host, port, path } => {
            Some((host, port, path))
        }
        klav_core::model::oauth::OAuthTokenUrl::Bridge { .. } => None,
    }
}

/// Whether a non-refresh proxy call targets one of the grant's signed OAuth
/// token endpoints. The port comes from the profile's signed upstream when
/// that profile is the one being called; a bare claim means the HTTPS
/// default. Sandbox and caller calls never inherit `POST token_url` this way.
fn targets_oauth_token_url(grant: &Grant, item: ItemId, claims: &Claims) -> bool {
    let Some(domain) = claims.domain.as_deref() else {
        return false;
    };
    let Some(host) = klav_core::policy::normalize_host(domain) else {
        return false;
    };
    let requested_port = grant
        .profiles
        .iter()
        .find(|p| p.item_id == Some(item))
        .and_then(ProxyProfile::upstream_host)
        .filter(|(upstream, _)| *upstream == host)
        .map(|(_, port)| port)
        .unwrap_or(443);
    let Some(path) = claims.path.as_deref() else {
        return false;
    };
    let path = without_trailing_slash(path);
    grant.profiles.iter().any(|profile| {
        profile.item_id.is_some()
            && oauth_https_endpoint(profile).is_some_and(|(token_host, port, token_path)| {
                token_host == host
                    && port == requested_port
                    && without_trailing_slash(&token_path) == path
            })
    })
}

fn without_trailing_slash(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() { "/" } else { trimmed }
}

/// Whether the signed grant currently covers this direct refresh exactly:
/// the item has an HTTPS OAuth profile and the claim is its host, port,
/// path and POST. A private-bridge token endpoint is never a direct refresh.
fn direct_refresh_matches(grant: &Grant, item: ItemId, claims: &Claims) -> bool {
    let Some(profile) = grant
        .profiles
        .iter()
        .find(|p| p.item_id == Some(item) && p.oauth.is_some())
    else {
        return false;
    };
    let Some((host, port, path)) = oauth_https_endpoint(profile) else {
        return false;
    };
    let claimed = claims
        .domain
        .as_deref()
        .and_then(klav_proto::agent::oauth_refresh_host_port);
    claims.method.as_deref() == Some("POST")
        && claimed == Some((host, port))
        && claims.path.as_deref() == Some(path.as_str())
}

/// The grant in force as the audit row is written must still authorize the
/// direct refresh the row records. An allow inside the expiry is impossible;
/// a denial for expiry is kept only while the current grant is expired too.
fn revalidate_direct_refresh(
    current: &Grant,
    action: &Action<'_>,
    outcome: &str,
    now: i64,
) -> ApiResult<()> {
    let Some(item) = action.item else {
        return Err(ApiError::Forbidden);
    };
    if !direct_refresh_matches(current, item, action.claims) {
        return Err(ApiError::Forbidden);
    }
    let expired = policy_is_expired(&current.policy, now);
    match (outcome, expired) {
        ("allow", true) => Err(policy_expired_error()),
        ("deny", false) => Err(ApiError::Forbidden),
        _ => Ok(()),
    }
}

/// `POST /v1/agent/access`.
async fn access(State(state): State<AppState>, auth: AgentAuth) -> ApiResult<Response> {
    let req: AccessRequest = auth.logged_json()?;
    // The OAuth and caller wire fields are checked before anything is
    // evaluated or logged: accepting either loosely would silently ignore
    // its security meaning.
    check_oauth_switch(&state, auth.account_id, &req.claims).await?;
    if req.caller.is_some() {
        crate::routes::account::require_proxy_callers(&state.db().pool, auth.account_id).await?;
    }
    // A call without an item, or with bridge claims, is a private bridge's
    // (ADR 0058 §3.3): only while the account's `private_bridges` switch is
    // on (`400 private_bridges_off`), and only in one shape: an item and no
    // bridge claims, or no item and a credential-less `proxy` call that
    // names its bridge target and nothing only an item has (`400`). Refused
    // before anything is evaluated or logged; a call with an item and no
    // bridge claims never reads the switch.
    if req.item_id.is_none() || req.claims.uses_bridge() {
        crate::routes::account::require_private_bridges(&state.db().pool, auth.account_id).await?;
    }
    if !req.caller_fields_ok() {
        return Err(ApiError::bad_request(
            "sandbox, local_client and caller are mutually exclusive, and caller only goes with proxy on a call that has an item",
        ));
    }
    if !req.oauth_fields_ok() {
        return Err(ApiError::bad_request(
            "claims.oauth_refresh is only a direct proxy refresh of one item: never a sandbox, local client, caller, bridge or Postgres call",
        ));
    }
    if !req.target_shape_ok() {
        return Err(ApiError::bad_request(match req.item_id {
            Some(_) => {
                "a call with item_id carries no claims.bridge_id or claims.bridge_target: its item's profile says where it goes"
            }
            None => {
                "a call without item_id is a credential-less bridge call: proxy, claims.bridge_id and claims.bridge_target with the host, method and path the proxy builds, and no tags, MCP, upgrade, Postgres, approval_id, task_id, attachments, items or local_client"
            }
        }));
    }
    let Some(item_id) = req.item_id else {
        return bridge_access(&state, &auth, &req).await;
    };
    if !matches!(
        req.permission,
        Permission::List
            | Permission::Fill
            | Permission::Inject
            | Permission::Totp
            | Permission::Reveal
            | Permission::Update
            | Permission::Passkey
            | Permission::Rotate
            | Permission::Proxy
    ) {
        return Err(ApiError::bad_request(
            "access takes list, fill, inject, totp, reveal, proxy or update (to read before writing); use the item endpoints to write",
        ));
    }
    // The Postgres proxy's claims only while the account's switch is on
    // (ADR 0052 §10), refused before anything is evaluated or logged.
    // Without them, nothing here reads the switch.
    check_pg_switch(&state, auth.account_id, &req.claims).await?;
    // A proxied call says where it goes; nothing else names a method or a
    // path (ADR 0036 §2). `checked` runs the same check for every route.
    check_http_claims(req.permission, &req.claims)?;
    // A Postgres session is a sandbox's, never a local client's (ADR 0052
    // §14: no Postgres for local agents in v1).
    if req.claims.uses_pg() && req.local_client.is_some() {
        return Err(ApiError::bad_request(
            "claims.pg_*: a local client never opens a Postgres session",
        ));
    }
    // A handshake is never a local client's (ADR 0052 §3, ADR 0049 §3.2).
    if req.claims.upgrade.is_some() && req.local_client.is_some() {
        return Err(ApiError::bad_request(
            "claims.upgrade: a local client never opens a tunnel",
        ));
    }
    // The MCP gateway's fields only while the account's switch is on (ADR
    // 0049 §9), and only in their grammars: refused before anything is
    // evaluated or logged. Without them, nothing here reads the switch.
    if uses_mcp_gateway(&req.claims, req.local_client.as_deref()) {
        if crate::routes::account::mcp_gateway_since(&state.db().pool, auth.account_id)
            .await?
            .is_none()
        {
            return Err(ApiError::mcp_gateway_off());
        }
        check_mcp_claims(
            req.permission,
            &req.claims,
            req.local_client.as_deref(),
            req.sandbox,
        )?;
    }
    // A WebSocket tunnel's handshake only while the account's switch is on
    // (ADR 0052 §10), refused before anything is evaluated or logged.
    // Without `upgrade`, nothing here reads the switch.
    check_tunnels_switch(&state, auth.account_id, &req.claims).await?;
    // A header value, never a file (ADR 0036 §2).
    if req.permission == Permission::Proxy && req.include_attachments {
        return Err(ApiError::bad_request("proxy never takes attachments"));
    }
    if req.include_attachments && req.permission != Permission::Inject {
        return Err(ApiError::bad_request(
            "attachments are only delivered for inject",
        ));
    }
    let reason = check_reason(&req.reason)?;
    // The second barrier for sandboxes (ADR 0036 E3.3): a proxied call for
    // a sandbox that ended, expired, was never logged, was revoked by the
    // person, or whose issuer is gone or paused is refused before anything
    // is evaluated or logged. An allowed call checks it again when it is
    // logged (`record`).
    if let Some(sandbox) = req.sandbox {
        if req.permission != Permission::Proxy {
            return Err(ApiError::bad_request("sandbox is only for proxy"));
        }
        let now = crate::db::now_ms();
        let mut tx = state.db().pool.begin().await?;
        crate::routes::sandboxes::lock_account(&mut tx, auth.account_id).await?;
        // The proxy itself first, as the proxy's own writes check it: a
        // proxy revoked since the extractor's read gets its answer
        // (`403 forbidden`), not its sandbox's.
        crate::agentauth::still_active(&mut *tx, auth.agent_id, auth.account_id, now).await?;
        crate::routes::sandboxes::barrier(&mut tx, &auth, sandbox, now).await?;
        tx.commit().await?;
    }
    let grant = load_grant(&state, &auth).await?;
    if req.permission == Permission::Proxy
        && req.sandbox.is_some()
        && grant
            .profiles
            .iter()
            .any(|p| p.item_id == Some(item_id) && p.caller_only)
    {
        return Err(ApiError::Forbidden);
    }
    if let Some(caller_id) = req.caller {
        check_caller(
            &state.db().pool,
            auth.account_id,
            &grant,
            item_id,
            caller_id,
            crate::db::now_ms(),
        )
        .await?;
    }
    // A local client the proxy's grant does not have for this item's MCP
    // profile is refused (`400`), never evaluated or logged (ADR 0049 §3.2).
    if let Some(name) = req.local_client.as_deref()
        && !grant.local_client_may_use(name, Some(item_id), None)
    {
        return Err(ApiError::bad_request(
            "local_client is not a local client of this proxy's grant for this item's MCP profile",
        ));
    }
    if req.permission == Permission::Proxy {
        grant.check_tunnel_target(Some(item_id), None, &req.claims)?;
        // A call through a profile that goes through a private bridge (ADR
        // 0058 §2.3, §3.1): only while that bridge is an active agent of the
        // account (`403 bridge_revoked`) and not paused (`403
        // agents_paused`), refused before anything is evaluated or logged.
        // An allowed call checks it again when it is logged (`record`).
        if let Some(target) = grant.bridge_of_item(item_id) {
            let mut conn = state.db().pool.acquire().await?;
            crate::routes::bridges::bridge_works(
                &mut conn,
                auth.account_id,
                target.bridge(),
                crate::db::now_ms(),
            )
            .await?;
        }
    }
    let item = if req.permission == Permission::Proxy {
        granted_proxy_item(&state, &grant, item_id).await?
    } else {
        granted_item(&state, &grant, item_id).await?
    };
    if req.permission == Permission::Passkey {
        return passkey_access(&state, &auth, &grant, &item, &req, &reason).await;
    }
    let metas = if req.include_attachments {
        attachment_metas(&state, &item).await?
    } else {
        Vec::new()
    };
    let delivered: Vec<AttachmentId> = metas.iter().map(|a| a.id).collect();
    let bundle = bundle_items(&state, &grant, &req, &item).await?;
    let action = Action {
        permission: req.permission,
        vault: item.vault_id,
        project: item.project_id,
        item: Some(item.id),
        claims: &req.claims,
        reason: &reason,
        attachments: &delivered,
        sandbox: req.sandbox,
        local_client: req.local_client.as_deref(),
        caller: req.caller,
        items: &bundle,
    };
    // A non-refresh proxy call never reaches a signed OAuth token endpoint,
    // even when a wide policy rule would allow it. Unlike a malformed direct
    // refresh, this is a policy-level refusal of a shaped call, so it is
    // audited; the append re-checks caller/grant barriers under the account
    // lock before the row exists.
    if req.permission == Permission::Proxy
        && !req.claims.oauth_refresh
        && targets_oauth_token_url(&grant, item_id, &req.claims)
    {
        record(
            &state,
            &auth,
            &grant,
            &action,
            "agent.access",
            "deny",
            req.approval_id,
            req.task_id,
        )
        .await?;
        return Err(ApiError::Denied(
            "an OAuth token endpoint is only reachable through claims.oauth_refresh".into(),
        ));
    }
    if req.claims.oauth_refresh {
        if req.approval_id.is_some() {
            return Err(ApiError::bad_request(
                "claims.oauth_refresh does not take approval_id",
            ));
        }
        check_claims(req.permission, &req.claims)?;
        let task = match req.task_id {
            Some(task_id) => Some(
                task_for(&state, &auth, &action, Some(task_id))
                    .await?
                    .ok_or_else(|| {
                        ApiError::bad_request(
                            "task_id is not a live task that covers this OAuth refresh",
                        )
                    })?,
            ),
            None => None,
        };
        let profile = grant
            .profiles
            .iter()
            .find(|p| p.item_id == Some(item_id) && p.oauth.is_some())
            .ok_or(ApiError::Forbidden)?;
        let (host, port, path) = oauth_https_endpoint(profile).ok_or_else(|| {
            ApiError::Denied(
                "an OAuth token endpoint behind a private bridge is not a direct refresh".into(),
            )
        })?;
        let claimed = req
            .claims
            .domain
            .as_deref()
            .and_then(klav_proto::agent::oauth_refresh_host_port)
            .ok_or_else(|| {
                ApiError::bad_request(
                    "claims.domain must be the token endpoint host, with :port for a non-default OAuth token endpoint",
                )
            })?;
        if req.claims.method.as_deref() != Some("POST")
            || claimed != (host, port)
            || req.claims.path.as_deref() != Some(path.as_str())
        {
            return Err(ApiError::Denied(
                "oauth_refresh does not match this item's signed OAuth token_url".into(),
            ));
        }
        if policy_is_expired(&grant.policy, crate::db::now_ms()) {
            record(
                &state,
                &auth,
                &grant,
                &action,
                "agent.access",
                "deny",
                None,
                task,
            )
            .await?;
            return Err(policy_expired_error());
        }
        // Direct authorization (ADR 0059 §4): the signed token_url alone
        // allows the refresh. No policy rule is consulted, so it can never
        // become an approval card, and no sandbox/caller rule can inherit it.
        // The audit append re-reads the grant under the account lock before
        // the row exists (`append_agent_event`).
        record(
            &state,
            &auth,
            &grant,
            &action,
            "agent.access",
            "allow",
            None,
            task,
        )
        .await?;
        let person_version = None;
        let sole_author = item.author_agent_id == Some(auth.agent_id)
            && sole_author(&state, item.id, auth.agent_id, item.version).await?;
        return Ok(Json(AccessGranted {
            item: Some(item),
            attachments: Vec::new(),
            oauth_state: crate::routes::oauth::current_state(&state, item_id).await?,
            approval_id: None,
            person_version,
            sole_author,
        })
        .into_response());
    }
    // `rotate` is used through `klavd` and its own route (ADR 0022), never
    // by handing the item to the agent: outside a task it is denied (and
    // logged) like any denial; inside one, `access` does not serve it.
    if req.permission.requires_task()
        && task_for(&state, &auth, &action, req.task_id)
            .await?
            .is_some()
    {
        return Err(ApiError::bad_request(format!(
            "`{}` is used through klavd and the browser, not through access",
            permission_name(req.permission)
        )));
    }
    match checked(
        &state,
        &auth,
        &grant,
        &action,
        "agent.access",
        req.approval_id,
        req.task_id,
        false,
    )
    .await?
    {
        Gate::Pending(p) => Ok(Gate::pending_response(p)),
        Gate::Allow { approval, .. } => {
            let attachments = attachment_contents(&state, item.vault_id, metas).await?;
            let mut item = item;
            // `list` is metadata: the secrets stay out.
            if req.permission == Permission::List {
                item.details = None;
            }
            // The confirmed sites matter to `fill` (ADR 0030 §7), not to a
            // proxy, whose hosts the account signed.
            let person_version = match item.author_agent_id {
                Some(_) if req.permission != Permission::Proxy => {
                    person_version(&state, item.id).await?
                }
                _ => None,
            };
            let sole_author = item.author_agent_id == Some(auth.agent_id)
                && person_version.is_none()
                && sole_author(&state, item.id, auth.agent_id, item.version).await?;
            Ok(Json(AccessGranted {
                item: Some(item),
                attachments,
                oauth_state: if grant
                    .profiles
                    .iter()
                    .any(|p| p.item_id == Some(item_id) && p.oauth.is_some())
                {
                    crate::routes::oauth::current_state(&state, item_id).await?
                } else {
                    None
                },
                approval_id: approval,
                person_version,
                sole_author,
            })
            .into_response())
        }
    }
}

/// `access` without an item: a private bridge's credential-less call (ADR
/// 0058 §3.3), already in its shape (`AccessRequest::target_shape_ok`) with
/// the account's `private_bridges` switch on.
///
/// The proxy's grant must have the bridge, the target among the bridge's
/// and a credential-less (`auth_none`) profile for it (`404` otherwise, as
/// an item the grant lacks), and the bridge must be an active agent of the
/// account (`403 bridge_revoked`) and not paused (`403 agents_paused`), all
/// before anything is evaluated or logged. Then the policy decides with no
/// item, vault or project and the bridge target: `allow` or `deny`, never
/// `ask` (no approval names a call without an item, ADR 0058 §3.3; the
/// policy denies one that would ask). The outcome is logged with no item,
/// the bridge and the target, and the proxy's signed request; an allowed
/// call is logged under the account's lock with the bridge (and sandbox)
/// checked again, and answered `200` with no item.
async fn bridge_access(
    state: &AppState,
    auth: &AgentAuth,
    req: &AccessRequest,
) -> ApiResult<Response> {
    check_claims(req.permission, &req.claims)?;
    let reason = check_reason(&req.reason)?;
    let target = req
        .claims
        .bridge_target_ref()
        .ok_or_else(|| ApiError::bad_request("claims.bridge_target is not a target name"))?;
    // The second barrier for sandboxes (ADR 0036 E3.3), as on a call with an
    // item.
    if let Some(sandbox) = req.sandbox {
        let now = crate::db::now_ms();
        let mut tx = state.db().pool.begin().await?;
        crate::routes::sandboxes::lock_account(&mut tx, auth.account_id).await?;
        crate::agentauth::still_active(&mut *tx, auth.agent_id, auth.account_id, now).await?;
        crate::routes::sandboxes::barrier(&mut tx, auth, sandbox, now).await?;
        tx.commit().await?;
    }
    let grant = load_grant(state, auth).await?;
    if grant.bridge_for(&target).is_none()
        || grant.profiles_of(None, Some(&target)).next().is_none()
    {
        return Err(ApiError::NotFound);
    }
    // Neither ever matches a credential-less profile (no MCP, no tunnel):
    // kept so the two checks cover every profile a call reaches.
    if let Some(name) = req.local_client.as_deref()
        && !grant.local_client_may_use(name, None, Some(&target))
    {
        return Err(ApiError::bad_request(
            "local_client is not a local client of this proxy's grant for this profile",
        ));
    }
    grant.check_tunnel_target(None, Some(&target), &req.claims)?;
    {
        let mut conn = state.db().pool.acquire().await?;
        crate::routes::bridges::bridge_works(
            &mut conn,
            auth.account_id,
            target.bridge(),
            crate::db::now_ms(),
        )
        .await?;
    }
    let now = now_ms();
    // In no vault or project: the nil IDs, which no grant names (a rule
    // with `vaults` or `projects` never matches a bridge target anyway).
    let request = policy::Request {
        permission: Permission::Proxy,
        vault: Target {
            id: VaultId::from_bytes([0; 16]),
            name: String::new(),
        },
        project: Target {
            id: ProjectId::from_bytes([0; 16]),
            name: String::new(),
        },
        tags: Vec::new(),
        domain: req.claims.domain.clone(),
        item: None,
        method: req.claims.method.clone(),
        path: req.claims.path.clone(),
        mcp_tool: None,
        upgrade: None,
        sql_class: None,
        bridge_target: Some(target.clone()),
        now: now_secs(now),
    };
    // `ask` never happens here: `Policy::check_proxy` refuses an `ask` rule
    // with `bridge_targets`, and `policy::evaluate` denies a bridge call
    // whose decision would ask. Anything but `allow` is a `deny`.
    let allowed = policy::evaluate(&grant.policy, &request).effect == Effect::Allow;
    let outcome = if allowed { "allow" } else { "deny" };
    let mut event = AuditEvent::new(ActorKind::Agent, "agent.access");
    event.agent_id = Some(auth.agent_id);
    event.permission = Some(Permission::Proxy);
    event.outcome = Some(outcome.to_owned());
    event.reason = Some(reason);
    event.domain.clone_from(&req.claims.domain);
    event.method.clone_from(&req.claims.method);
    event.path.clone_from(&req.claims.path);
    event.bridge_id = req.claims.bridge_id;
    event.bridge_target.clone_from(&req.claims.bridge_target);
    event.agent_proof = Some(auth.proof.clone());
    append_agent_event(
        state,
        auth,
        req.sandbox,
        Some(&target),
        None,
        outcome,
        event,
    )
    .await?;
    if !allowed {
        return Err(ApiError::Denied(
            "the policy denies `proxy` here".to_owned(),
        ));
    }
    Ok(Json(AccessGranted {
        item: None,
        attachments: Vec::new(),
        oauth_state: None,
        approval_id: None,
        person_version: None,
        sole_author: false,
    })
    .into_response())
}

/// The other items of an `inject` on an environment (ADR 0032 §3.1),
/// sorted: only with `inject`, at most [`MAX_APPROVAL_ITEMS`], without
/// repeats or the item itself, each granted (`404` otherwise, as for the
/// item) and not denied by the policy (a `deny` is never asked about).
async fn bundle_items(
    state: &AppState,
    grant: &Grant,
    req: &AccessRequest,
    item: &klav_proto::vault::Item,
) -> ApiResult<Vec<ItemId>> {
    if req.items.is_empty() {
        return Ok(Vec::new());
    }
    if req.permission != Permission::Inject {
        return Err(ApiError::bad_request("items only go with inject"));
    }
    if req.items.len() > MAX_APPROVAL_ITEMS {
        return Err(ApiError::bad_request(format!(
            "at most {MAX_APPROVAL_ITEMS} items in one approval"
        )));
    }
    let mut items = req.items.clone();
    items.sort();
    items.dedup();
    if items.len() != req.items.len() || items.contains(&item.id) {
        return Err(ApiError::bad_request(
            "items: each once, and not the item itself",
        ));
    }
    let now = now_ms();
    for id in &items {
        let other = granted_item(state, grant, *id).await?;
        let action = Action {
            permission: Permission::Inject,
            vault: other.vault_id,
            project: other.project_id,
            item: Some(other.id),
            claims: &Claims::default(),
            reason: "",
            attachments: &[],
            sandbox: None,
            local_client: None,
            caller: None,
            items: &[],
        };
        if policy::evaluate(&grant.policy, &policy_request(&action, now)).effect == Effect::Deny {
            return Err(ApiError::Denied(format!(
                "the policy denies `inject` on item {id}"
            )));
        }
    }
    Ok(items)
}

/// The last stored version of `item` the person wrote (ADR 0030 §7): its
/// overview carries the confirmed sites.
async fn person_version(state: &AppState, item: ItemId) -> ApiResult<Option<PersonVersion>> {
    let row = sqlx::query(
        "SELECT version, wrapped_key, overview FROM item_versions \
         WHERE item_id = $1 AND author_agent_id IS NULL ORDER BY version DESC LIMIT 1",
    )
    .bind(item.to_string())
    .fetch_optional(&state.db().pool)
    .await?;
    row.map(|row| {
        Ok(PersonVersion {
            version: to_u64(row.try_get("version")?),
            wrapped_key: Blob::new(row.try_get("wrapped_key")?),
            overview: Blob::new(row.try_get("overview")?),
        })
    })
    .transpose()
}

/// Whether `agent` wrote every stored previous version of `item` (the
/// current one is checked by the caller) and none is missing from the
/// history, so no version of the person or of another agent can hide in a
/// pruned one (ADR 0030 §7).
async fn sole_author(
    state: &AppState,
    item: ItemId,
    agent: AgentId,
    current: u64,
) -> ApiResult<bool> {
    let (stored, others): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COUNT(*) - COUNT(CASE WHEN author_agent_id = $2 THEN 1 END) \
         FROM item_versions WHERE item_id = $1",
    )
    .bind(item.to_string())
    .bind(agent.to_string())
    .fetch_one(&state.db().pool)
    .await?;
    Ok(others == 0 && to_u64(stored) == current.saturating_sub(1))
}

/// `POST /v1/agent/items`.
async fn create_item(State(state): State<AppState>, auth: AgentAuth) -> ApiResult<Response> {
    let req: AgentCreateItem = auth.json()?;
    let reason = check_reason(&req.reason)?;
    let grant = load_grant(&state, &auth).await?;
    let action = Action {
        permission: Permission::Create,
        vault: req.vault_id,
        project: req.item.project_id,
        item: None,
        claims: &req.claims,
        reason: &reason,
        attachments: &[],
        sandbox: None,
        local_client: None,
        caller: None,
        items: &[],
    };
    match checked(
        &state,
        &auth,
        &grant,
        &action,
        "agent.create",
        req.approval_id,
        req.task_id,
        false,
    )
    .await?
    {
        Gate::Pending(p) => Ok(Gate::pending_response(p)),
        Gate::Allow { approval, .. } => {
            let item = insert_item(
                &state,
                req.vault_id,
                req.item,
                Writer::Agent {
                    agent: auth.agent_id,
                    account: auth.account_id,
                },
            )
            .await?;
            Ok((
                StatusCode::CREATED,
                Json(AgentWritten {
                    item,
                    approval_id: approval,
                }),
            )
                .into_response())
        }
    }
}

/// `PUT /v1/agent/items/{item_id}`.
async fn update_item(
    State(state): State<AppState>,
    Path(item_id): Path<String>,
    auth: AgentAuth,
) -> ApiResult<Response> {
    let item_id: ItemId = path_id(&item_id)?;
    let req: AgentUpdateItem = auth.json()?;
    // Agents never write OAuth state, not even through fields a shared
    // `UpdateItem` type carries. Refuse before `checked` can evaluate or
    // log anything, whatever the account's oauth_profiles switch says.
    if req.item.reset_oauth_state
        || req.item.reset_oauth_epoch.is_some()
        || req.item.oauth_state.is_some()
    {
        return Err(ApiError::bad_request(
            "agents never write OAuth token state: only the person's devices reconnect or re-seal it",
        ));
    }
    if req.item.attachment_keys.is_some() {
        return Err(ApiError::bad_request(
            "agents do not change an item's key: only the person does",
        ));
    }
    let reason = check_reason(&req.reason)?;
    let grant = load_grant(&state, &auth).await?;
    let item = granted_item(&state, &grant, item_id).await?;
    // Expiring hard-purges the item past the trash `delete` guards (ADR
    // 0056): an agent's edit keeps the expiry it found. Refused before
    // `checked`, so the person is never asked to approve a write that
    // cannot happen; `write_version` checks it again under the lock.
    if req.item.expires_at != item.expires_at {
        return Err(ApiError::bad_request(AGENT_EXPIRY_REFUSED));
    }
    let action = Action {
        permission: Permission::Update,
        vault: item.vault_id,
        project: item.project_id,
        item: Some(item.id),
        claims: &req.claims,
        reason: &reason,
        attachments: &[],
        sandbox: None,
        local_client: None,
        caller: None,
        items: &[],
    };
    match checked(
        &state,
        &auth,
        &grant,
        &action,
        "agent.update",
        req.approval_id,
        req.task_id,
        false,
    )
    .await?
    {
        Gate::Pending(p) => Ok(Gate::pending_response(p)),
        Gate::Allow { approval, .. } => {
            let item = write_version(
                &state,
                item.vault_id,
                item.id,
                req.item,
                Writer::Agent {
                    agent: auth.agent_id,
                    account: auth.account_id,
                },
            )
            .await?;
            Ok(Json(AgentWritten {
                item,
                approval_id: approval,
            })
            .into_response())
        }
    }
}

/// `POST /v1/agent/items/{item_id}/trash`.
async fn trash_item(
    State(state): State<AppState>,
    Path(item_id): Path<String>,
    auth: AgentAuth,
) -> ApiResult<Response> {
    let item_id: ItemId = path_id(&item_id)?;
    let req: AgentTrashItem = auth.json()?;
    let reason = check_reason(&req.reason)?;
    let grant = load_grant(&state, &auth).await?;
    let item = granted_item(&state, &grant, item_id).await?;
    let action = Action {
        permission: Permission::Delete,
        vault: item.vault_id,
        project: item.project_id,
        item: Some(item.id),
        claims: &req.claims,
        reason: &reason,
        attachments: &[],
        sandbox: None,
        local_client: None,
        caller: None,
        items: &[],
    };
    match checked(
        &state,
        &auth,
        &grant,
        &action,
        "agent.trash",
        req.approval_id,
        req.task_id,
        false,
    )
    .await?
    {
        Gate::Pending(p) => Ok(Gate::pending_response(p)),
        Gate::Allow { approval, .. } => {
            move_to_trash(
                &state,
                item.vault_id,
                item.id,
                Writer::Agent {
                    agent: auth.agent_id,
                    account: auth.account_id,
                },
            )
            .await?;
            Ok(Json(AgentTrashed {
                approval_id: approval,
            })
            .into_response())
        }
    }
}

/// `POST /v1/agent/approvals`: the person is asked about a write before
/// its body is sent (ADR 0030 §3, residual risk 35). Same checks as the
/// write itself, without spending anything: `202` with the request, `200`
/// with what already lets it through ([`AgentAsked`]), or `403`. Logged
/// as `agent.ask`, with its body.
async fn ask_first(State(state): State<AppState>, auth: AgentAuth) -> ApiResult<Response> {
    let req: AgentAsk = auth.logged_json()?;
    if req.claims.oauth_refresh {
        crate::routes::account::require_oauth_profiles(&state.db().pool, auth.account_id).await?;
        return Err(ApiError::bad_request(
            "claims.oauth_refresh is only for POST /v1/agent/access and is never asked for",
        ));
    }
    match (req.permission, req.item_id) {
        (Permission::Create, None) | (Permission::Update | Permission::Delete, Some(_)) => {}
        (Permission::Create, Some(_)) => {
            return Err(ApiError::bad_request("create names no item"));
        }
        (Permission::Update | Permission::Delete, None) => {
            return Err(ApiError::bad_request("update and delete name the item"));
        }
        _ => {
            return Err(ApiError::bad_request(
                "only writes (create, update, delete) are asked for here: other actions ask through access",
            ));
        }
    }
    let reason = check_reason(&req.reason)?;
    let grant = load_grant(&state, &auth).await?;
    if let Some(item) = req.item_id {
        let item = granted_item(&state, &grant, item).await?;
        if item.vault_id != req.vault_id || item.project_id != req.project_id {
            return Err(ApiError::bad_request("the item is in another project"));
        }
    }
    let action = Action {
        permission: req.permission,
        vault: req.vault_id,
        project: req.project_id,
        item: req.item_id,
        claims: &req.claims,
        reason: &reason,
        attachments: &[],
        sandbox: None,
        local_client: None,
        caller: None,
        items: &[],
    };
    match checked(
        &state,
        &auth,
        &grant,
        &action,
        "agent.ask",
        None,
        req.task_id,
        true,
    )
    .await?
    {
        Gate::Pending(p) => Ok(Gate::pending_response(p)),
        Gate::Allow { approval, task } => Ok(Json(AgentAsked {
            approval_id: approval,
            task_id: task,
        })
        .into_response()),
    }
}

/// `?wait=` on [`approval_status`].
#[derive(Debug, Default, Deserialize)]
struct WaitQuery {
    /// Seconds to wait while the request is pending (at most
    /// [`MAX_APPROVAL_WAIT_SECS`]).
    #[serde(default)]
    wait: Option<u64>,
}

/// `GET /v1/agent/approvals/{approval_id}[?wait=N]`: the agent follows its
/// request. With `wait`, a long-poll (ADR 0015 §4): it answers as soon as
/// the request is decided or expires, or after `N` seconds.
async fn approval_status(
    State(state): State<AppState>,
    Path(approval_id): Path<String>,
    Query(query): Query<WaitQuery>,
    auth: AgentAuth,
) -> ApiResult<Json<ApprovalInfo>> {
    let id: ApprovalId = path_id(&approval_id)?;
    let wait = Duration::from_secs(query.wait.unwrap_or(0).min(MAX_APPROVAL_WAIT_SECS));
    let deadline = tokio::time::Instant::now() + wait;
    // Subscribe before reading, so a decision in between is not missed.
    let mut decided = state.subscribe_approvals();
    loop {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {} FROM approvals WHERE id = $1 AND agent_id = $2",
            crate::routes::approvals::APPROVAL_COLUMNS
        )))
        .bind(id.to_string())
        .bind(auth.agent_id.to_string())
        .fetch_optional(&state.db().pool)
        .await?
        .ok_or(ApiError::NotFound)?;
        let now = now_ms();
        let info = approval_from_row(&row, now)?;
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if info.status != ApprovalStatus::Pending || left.is_zero() {
            return Ok(Json(info));
        }
        // Wake up when it is decided here, when it expires, or to re-read.
        let until_expiry =
            Duration::from_millis(u64::try_from(info.expires_at - now).unwrap_or(0) + 1);
        let nap = WAIT_RECHECK.min(left).min(until_expiry);
        tokio::select! {
            () = decision_on(&mut decided, id) => {}
            () = tokio::time::sleep(nap) => {}
        }
    }
}

/// `PUT /v1/agent/approvals/{approval_id}/sealed`: the sealed blob a
/// pending approval waits for (ADR 0052 §9.6; the generic form of ADR 0041
/// §5.3's route, reused by ADR 0041 for `0x24` and ADR 0049 for `0x27`).
/// The body is the blob, opaque to the server, which reads only its
/// version and kind bytes and its length ([`sealed_blob_ok`]).
///
/// * Only the agent that asked: another agent's approval, or an unknown
///   one, is `404`.
/// * Only an approval whose request needs one (`400` otherwise), of the
///   kind it needs and within its bounds (`400`).
/// * Once, while pending: a second upload, or one after the approval was
///   decided or expired, is `409` and changes nothing. One conditional
///   write decides it, so two concurrent uploads never both land.
///
/// The approval then appears on the person's devices, with the blob, and is
/// notified with the fixed approval push (never its SQL, T294). It writes
/// no audit event: it is delivery, not an action; the `agent.access` with
/// its `pg_sql` digest was logged when the request was made.
async fn upload_sealed(
    State(state): State<AppState>,
    Path(approval_id): Path<String>,
    auth: AgentAuth,
) -> ApiResult<StatusCode> {
    let id: ApprovalId = path_id(&approval_id)?;
    let row = sqlx::query(
        "SELECT status, expires_at, sealed_kind, sealed_at FROM approvals \
         WHERE id = $1 AND agent_id = $2",
    )
    .bind(id.to_string())
    .bind(auth.agent_id.to_string())
    .fetch_optional(&state.db().pool)
    .await?
    .ok_or(ApiError::NotFound)?;
    let Some(kind) = row.try_get::<Option<i64>, _>("sealed_kind")? else {
        return Err(ApiError::bad_request("this approval takes no sealed blob"));
    };
    let kind = u8::try_from(kind).map_err(|_| ApiError::Internal("corrupt sealed kind".into()))?;
    let blob: &[u8] = &auth.body;
    if blob.len() > MAX_SEALED_BLOB || !sealed_blob_ok(kind, blob) {
        return Err(ApiError::bad_request(format!(
            "the body must be one sealed blob of kind 0x{kind:02x} (version 0x01, or 0x02 since ADR 0057), at most {MAX_SEALED_BLOB} bytes"
        )));
    }
    // After the cutover a statement is sealed in version 2 only (ADR 0057
    // stage B); "too large to show" stays the bare v1 header.
    if blob != SEALED_TOO_LARGE {
        super::cutover::refuse_v1_after_floor(
            &state.db().pool,
            auth.account_id,
            blob[0],
            "sealed blob",
        )
        .await?;
    }
    if row.try_get::<Option<i64>, _>("sealed_at")?.is_some() {
        return Err(ApiError::conflict(
            "the approval already has its sealed blob",
        ));
    }
    let now = now_ms();
    if effective_approval_status(
        &row.try_get::<String, _>("status")?,
        row.try_get("expires_at")?,
        now,
    )? != ApprovalStatus::Pending
    {
        return Err(ApiError::conflict(
            "the approval is no longer pending: ask again",
        ));
    }
    let stored = sqlx::query(
        "UPDATE approvals SET sealed_blob = $1, sealed_at = $2 \
         WHERE id = $3 AND agent_id = $4 AND status = $5 AND expires_at > $2 \
         AND sealed_kind IS NOT NULL AND sealed_at IS NULL",
    )
    .bind(blob.to_vec())
    .bind(now)
    .bind(id.to_string())
    .bind(auth.agent_id.to_string())
    .bind(ApprovalStatus::Pending.as_str())
    .execute(&state.db().pool)
    .await?;
    if stored.rows_affected() != 1 {
        return Err(ApiError::conflict(
            "the approval got its sealed blob, or was decided or expired, meanwhile",
        ));
    }
    state.push(auth.account_id, PushKind::Approval, id.to_string());
    Ok(StatusCode::NO_CONTENT)
}

/// Returns when `id` is announced as decided (or announcements were lost).
async fn decision_on(rx: &mut broadcast::Receiver<ApprovalId>, id: ApprovalId) {
    loop {
        match rx.recv().await {
            Ok(decided) if decided == id => return,
            Ok(_) => {}
            Err(broadcast::error::RecvError::Lagged(_)) => return,
            Err(broadcast::error::RecvError::Closed) => std::future::pending::<()>().await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Keys without a sandbox are byte for byte what they were, so the
    /// pending and approved requests stored before this change still match
    /// the same calls; a sandbox makes its own key.
    #[test]
    fn a_sandbox_extends_the_key_and_nothing_else_changes() {
        let (vault, project, item) = (
            VaultId::generate(),
            ProjectId::generate(),
            ItemId::generate(),
        );
        let claims = Claims {
            tags: Vec::new(),
            domain: Some("Backboard.Railway.app".into()),
            method: Some("POST".into()),
            path: Some("/graphql".into()),
            ..Claims::default()
        };
        let action = |sandbox| Action {
            permission: Permission::Proxy,
            vault,
            project,
            item: Some(item),
            claims: &claims,
            reason: "",
            attachments: &[],
            sandbox,
            local_client: None,
            caller: None,
            items: &[],
        };
        let before = format!(
            r#"[3,"proxy","{vault}","{project}","{item}","backboard.railway.app","POST","/graphql"]"#
        );
        assert_eq!(target_key(3, &action(None)), before);
        let (a, b) = (
            klav_core::ids::SandboxId::generate(),
            klav_core::ids::SandboxId::generate(),
        );
        assert_eq!(
            target_key(3, &action(Some(a))),
            format!(r#"{},"{a}"]"#, before.trim_end_matches(']'))
        );
        assert_ne!(
            target_key(3, &action(Some(a))),
            target_key(3, &action(Some(b)))
        );
        // Without a method or path (every other permission), unchanged too.
        let plain = Claims::default();
        let list = Action {
            permission: Permission::List,
            claims: &plain,
            ..action(None)
        };
        assert_eq!(
            target_key(3, &list),
            format!(r#"[3,"list","{vault}","{project}","{item}",""]"#)
        );
    }

    /// ADR 0049 §5.4: keys without the gateway's fields are what they
    /// were; with them, one fixed-slot part after the sandbox. «Once» binds
    /// the arguments, a lease only the tool, and no caller's key serves
    /// another caller.
    #[test]
    fn mcp_keys_bind_the_tool_the_arguments_and_the_caller() {
        let (vault, project, item) = (
            VaultId::generate(),
            ProjectId::generate(),
            ItemId::generate(),
        );
        let digest = |b: u8| klav_core::crypto::mcp::digest_text(&[b; 32]);
        let claims = |tool: Option<&str>, args: Option<String>| Claims {
            domain: Some("api.maple.dev".into()),
            method: Some("POST".into()),
            path: Some("/mcp".into()),
            mcp_tool: tool.map(str::to_owned),
            mcp_args: args,
            ..Claims::default()
        };
        let key = |c: &Claims, sandbox, local_client| {
            let action = Action {
                permission: Permission::Proxy,
                vault,
                project,
                item: Some(item),
                claims: c,
                reason: "",
                attachments: &[],
                sandbox,
                local_client,
                caller: None,
                items: &[],
            };
            (target_key(7, &action), lease_key(7, &action))
        };
        let base =
            format!(r#"[7,"proxy","{vault}","{project}","{item}","api.maple.dev","POST","/mcp""#);
        // No tool, no client: as before, and no lease key.
        let session = claims(None, None);
        assert_eq!(key(&session, None, None), (format!("{base}]"), None));
        // A tool call.
        let a1 = claims(Some("deploy"), Some(digest(1)));
        let a2 = claims(Some("deploy"), Some(digest(2)));
        let (t1, l1) = key(&a1, None, None);
        let (t2, l2) = key(&a2, None, None);
        assert_eq!(
            t1,
            format!(r#"{base},["mcp","deploy","{}",""]]"#, digest(1))
        );
        assert_eq!(
            l1.as_deref(),
            Some(&*format!(r#"{base},["mcp","deploy","",""]]"#))
        );
        assert_ne!(t1, t2, "once binds the arguments");
        assert_eq!(l1, l2, "a lease covers any arguments of the tool");
        assert_ne!(
            key(&claims(Some("deploy2"), Some(digest(1))), None, None).1,
            l1
        );
        // Callers never share a key.
        let sandbox = klav_core::ids::SandboxId::generate();
        let by_sandbox = key(&a1, Some(sandbox), None);
        let by_client = key(&a1, None, Some("cursor"));
        let by_other = key(&a1, None, Some("claude-code"));
        let keys = [&t1, &by_sandbox.0, &by_client.0, &by_other.0];
        let leases = [&l1, &by_sandbox.1, &by_client.1, &by_other.1];
        for i in 0..4 {
            for j in 0..4 {
                if i != j {
                    assert_ne!(keys[i], keys[j]);
                    assert_ne!(leases[i], leases[j]);
                }
            }
            assert_ne!(Some(keys[i]), leases[i].as_ref());
        }
        assert!(by_sandbox.0.contains(&format!(r#""{sandbox}",["mcp""#)));
        // A local client without a tool (initialize, tools/list): its own
        // target key, no lease key.
        let (t, l) = key(&session, None, Some("cursor"));
        assert_eq!(t, format!(r#"{base},["mcp","","","cursor"]]"#));
        assert_eq!(l, None);
        // A sandbox ID spelled as a tool cannot collide: the gateway's part
        // is an array, never a string slot.
        let tool_like = claims(Some(&sandbox.to_string()), Some(digest(1)));
        assert_ne!(key(&tool_like, None, None).0, by_sandbox.0);
    }

    fn handshake() -> Claims {
        Claims {
            domain: Some("tunnel.example.com".into()),
            method: Some("GET".into()),
            path: Some("/tunnel/x".into()),
            upgrade: Some(klav_core::policy::Upgrade::Websocket),
            ..Claims::default()
        }
    }

    /// ADR 0052 §3: `upgrade` only with `proxy` and `GET`, never with the
    /// MCP gateway's tool claims, on every route that checks claims.
    #[test]
    fn an_upgrade_claim_keeps_its_grammar() {
        let ok = handshake();
        assert!(check_http_claims(Permission::Proxy, &ok).is_ok());
        assert!(check_claims(Permission::Proxy, &ok).is_ok());
        for permission in [
            Permission::List,
            Permission::Fill,
            Permission::Inject,
            Permission::Totp,
            Permission::Reveal,
            Permission::Update,
            Permission::Create,
            Permission::Delete,
            Permission::Passkey,
            Permission::Rotate,
        ] {
            let mut claims = ok.clone();
            claims.method = None;
            claims.path = None;
            assert!(
                check_http_claims(permission, &claims).is_err(),
                "{permission:?}"
            );
            assert!(check_claims(permission, &claims).is_err(), "{permission:?}");
        }
        for method in ["POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"] {
            let claims = Claims {
                method: Some(method.into()),
                ..ok.clone()
            };
            assert!(
                check_claims(Permission::Proxy, &claims).is_err(),
                "{method}"
            );
        }
        let tool = Claims {
            mcp_tool: Some("query_logs".into()),
            mcp_args: Some(klav_core::crypto::mcp::digest_text(&[1; 32])),
            ..ok.clone()
        };
        assert!(check_claims(Permission::Proxy, &tool).is_err());
        // Without `upgrade`, what was accepted still is.
        let plain = Claims {
            upgrade: None,
            ..ok
        };
        assert!(check_claims(Permission::Proxy, &plain).is_ok());
    }

    /// ADR 0052 §3 and §10: a handshake's key is the plain call's with one
    /// tagged part, so an approval or a lease for one never serves the
    /// other; keys without `upgrade` are byte for byte what they were.
    #[test]
    fn an_upgrade_has_its_own_key_and_nothing_else_changes() {
        let (vault, project, item) = (
            VaultId::generate(),
            ProjectId::generate(),
            ItemId::generate(),
        );
        let tunnel = handshake();
        let plain = Claims {
            upgrade: None,
            ..tunnel.clone()
        };
        let key = |claims: &Claims, sandbox| {
            let action = Action {
                permission: Permission::Proxy,
                vault,
                project,
                item: Some(item),
                claims,
                reason: "",
                attachments: &[],
                sandbox,
                local_client: None,
                caller: None,
                items: &[],
            };
            (target_key(5, &action), lease_key(5, &action))
        };
        let base = format!(
            r#"[5,"proxy","{vault}","{project}","{item}","tunnel.example.com","GET","/tunnel/x""#
        );
        assert_eq!(key(&plain, None), (format!("{base}]"), None));
        assert_eq!(
            key(&tunnel, None),
            (format!(r#"{base},["upgrade","websocket"]]"#), None)
        );
        let sandbox = klav_core::ids::SandboxId::generate();
        assert_eq!(
            key(&plain, Some(sandbox)).0,
            format!(r#"{base},"{sandbox}"]"#)
        );
        assert_eq!(
            key(&tunnel, Some(sandbox)).0,
            format!(r#"{base},"{sandbox}",["upgrade","websocket"]]"#)
        );
        let keys = [
            key(&plain, None).0,
            key(&tunnel, None).0,
            key(&plain, Some(sandbox)).0,
            key(&tunnel, Some(sandbox)).0,
        ];
        for (i, a) in keys.iter().enumerate() {
            for b in &keys[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    /// Postgres refuses an index entry over 2704 bytes, and
    /// `approvals_agent_target` holds `(agent_id, target_key, status)`. The
    /// longest handshake key (a 253-byte host, the longest canonical path,
    /// a sandbox and the upgrade part, at the largest grant version) still
    /// fits with room for the agent, the status and the tuple's overhead.
    #[test]
    fn the_longest_upgrade_key_fits_the_indexes() {
        let host = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        let path = format!(
            "/tunnel/{}",
            "x".repeat(klav_core::policy::MAX_HTTP_PATH - "/tunnel/".len())
        );
        assert!(policy::is_canonical_path(&path));
        let claims = Claims {
            domain: Some(host),
            path: Some(path),
            ..handshake()
        };
        check_claims(Permission::Proxy, &claims).expect("in grammar");
        let action = Action {
            permission: Permission::Proxy,
            vault: VaultId::generate(),
            project: ProjectId::generate(),
            item: Some(ItemId::generate()),
            claims: &claims,
            reason: "",
            attachments: &[],
            sandbox: Some(klav_core::ids::SandboxId::generate()),
            local_client: None,
            caller: None,
            items: &[],
        };
        let key = target_key(u64::MAX, &action);
        let agent = AgentId::generate().to_string().len();
        let status = ApprovalStatus::Pending.as_str().len().max("approved".len());
        // Generous per-column and tuple headers.
        assert!(
            key.len() + agent + status + 64 <= 2704,
            "{} bytes",
            key.len()
        );
    }

    fn pg_session() -> Claims {
        Claims {
            domain: Some("db.example.com".into()),
            pg_database: Some("app".into()),
            ..Claims::default()
        }
    }

    fn pg_statement(class: klav_core::policy::SqlClass, verb: &str, digest: char) -> Claims {
        Claims {
            pg_class: Some(class),
            pg_verbs: vec![verb.into()],
            pg_sql: Some(digest.to_string().repeat(43)),
            ..pg_session()
        }
    }

    /// ADR 0052 §9.2, §9.6: the Postgres claims only in their grammar, on
    /// `proxy`, with a host and a database and nothing of HTTP, MCP or
    /// upgrades; the switch is the route's (`check_pg_switch`).
    #[test]
    fn postgres_claims_keep_their_grammar() {
        use klav_core::policy::SqlClass;
        let session = pg_session();
        let statement = pg_statement(SqlClass::Write, "DELETE", 'A');
        for ok in [&session, &statement] {
            check_claims(Permission::Proxy, ok).expect("in grammar");
            check_http_claims(Permission::Proxy, ok).expect("in grammar");
        }
        let wrong = [
            // A lone part, or one without a database or a host.
            Claims {
                pg_class: Some(SqlClass::Ddl),
                ..Claims::default()
            },
            Claims {
                pg_verbs: vec!["DROP TABLE".into()],
                ..Claims::default()
            },
            Claims {
                pg_sql: Some("A".repeat(43)),
                ..Claims::default()
            },
            Claims {
                domain: None,
                ..session.clone()
            },
            Claims {
                pg_database: None,
                ..statement.clone()
            },
            // `read` is the session's access, never a statement's.
            pg_statement(SqlClass::Read, "SELECT", 'A'),
            // A statement without verbs or digest, or a session with one.
            Claims {
                pg_verbs: Vec::new(),
                ..statement.clone()
            },
            Claims {
                pg_sql: None,
                ..statement.clone()
            },
            Claims {
                pg_sql: Some("A".repeat(43)),
                ..session.clone()
            },
            Claims {
                pg_sql: Some(format!("{}=", "A".repeat(43))),
                ..statement.clone()
            },
            Claims {
                pg_verbs: vec!["delete".into()],
                ..statement.clone()
            },
            Claims {
                pg_database: Some("a b".into()),
                ..session.clone()
            },
            // Never with HTTP, an upgrade or MCP.
            Claims {
                method: Some("GET".into()),
                path: Some("/".into()),
                ..session.clone()
            },
            Claims {
                upgrade: Some(klav_core::policy::Upgrade::Websocket),
                ..session.clone()
            },
            Claims {
                mcp_tool: Some("query".into()),
                mcp_args: Some("A".repeat(43)),
                ..statement.clone()
            },
        ];
        for claims in &wrong {
            let err = check_claims(Permission::Proxy, claims).expect_err("refused");
            assert!(
                format!("{err:?}").contains("claims.pg_"),
                "{claims:?}: {err:?}"
            );
        }
        // On any other permission, even in shape.
        for permission in [
            Permission::Fill,
            Permission::Rotate,
            Permission::Inject,
            Permission::Reveal,
        ] {
            for claims in [&session, &statement] {
                assert!(check_http_claims(permission, claims).is_err());
                assert!(check_claims(permission, claims).is_err());
            }
        }
        // Without them, a proxy call is what it was, and still needs its
        // method and path.
        let plain = Claims {
            domain: Some("api.example.com".into()),
            method: Some("GET".into()),
            path: Some("/v1".into()),
            ..Claims::default()
        };
        assert!(check_claims(Permission::Proxy, &plain).is_ok());
        let bare = Claims {
            domain: Some("api.example.com".into()),
            ..Claims::default()
        };
        assert!(check_claims(Permission::Proxy, &bare).is_err());
    }

    /// ADR 0052 §9.6 (T292, §13 #11): a Postgres access's key is the plain
    /// key with one tagged part binding the database, the class and the
    /// exact statement; a lease on `write` or `ddl` serves the same class
    /// and first verb on the same database and sandbox; `admin` and
    /// `unknown` have no lease and always ask. Keys without Postgres claims
    /// are byte for byte what they were.
    #[test]
    fn postgres_keys_bind_the_statement_and_nothing_else_changes() {
        use klav_core::policy::SqlClass;
        let (vault, project, item) = (
            VaultId::generate(),
            ProjectId::generate(),
            ItemId::generate(),
        );
        let key = |claims: &Claims, sandbox| {
            let action = Action {
                permission: Permission::Proxy,
                vault,
                project,
                item: Some(item),
                claims,
                reason: "",
                attachments: &[],
                sandbox,
                local_client: None,
                caller: None,
                items: &[],
            };
            (target_key(5, &action), lease_key(5, &action))
        };
        let base = format!(r#"[5,"proxy","{vault}","{project}","{item}","db.example.com""#);
        let session = pg_session();
        assert_eq!(
            key(&session, None),
            (format!(r#"{base},["pg","app","",""]]"#), None)
        );
        let a = "A".repeat(43);
        let delete = pg_statement(SqlClass::Write, "DELETE", 'A');
        let lease = format!(r#"{base},["pg-lease","app","write","DELETE"]]"#);
        assert_eq!(
            key(&delete, None),
            (
                format!(r#"{base},["pg","app","write","{a}"]]"#),
                Some(lease.clone())
            )
        );
        // Other SQL: another target, the same lease.
        let other = pg_statement(SqlClass::Write, "DELETE", 'B');
        assert_ne!(key(&other, None).0, key(&delete, None).0);
        assert_eq!(key(&other, None).1, Some(lease.clone()));
        // Another first verb: another lease (the target binds the SQL
        // through its digest, not the verbs the proxy read from it).
        let update = pg_statement(SqlClass::Write, "UPDATE", 'A');
        assert!(key(&update, None).1.is_some_and(|l| l != lease));
        // Another class or database: another target and lease.
        for claims in [
            pg_statement(SqlClass::Ddl, "DELETE", 'A'),
            Claims {
                pg_database: Some("other".into()),
                ..delete.clone()
            },
        ] {
            let (target, l) = key(&claims, None);
            assert_ne!(target, key(&delete, None).0);
            assert!(l.is_some_and(|l| l != lease));
        }
        // A sandbox goes before the part, in the target and the lease.
        let sandbox = klav_core::ids::SandboxId::generate();
        assert_eq!(
            key(&delete, Some(sandbox)),
            (
                format!(r#"{base},"{sandbox}",["pg","app","write","{a}"]]"#),
                Some(format!(
                    r#"{base},"{sandbox}",["pg-lease","app","write","DELETE"]]"#
                ))
            )
        );
        // `admin` and `unknown`: no lease, always once.
        for class in [SqlClass::Admin, SqlClass::Unknown] {
            let claims = pg_statement(class, "GRANT", 'A');
            assert_eq!(key(&claims, None).1, None);
            assert!(pg_always_once(&claims));
        }
        assert!(!pg_always_once(&delete) && !pg_always_once(&session));
        // A plain call on the same host is untouched.
        let plain = Claims {
            domain: Some("db.example.com".into()),
            method: Some("GET".into()),
            path: Some("/v1".into()),
            ..Claims::default()
        };
        assert_eq!(key(&plain, None), (format!(r#"{base},"GET","/v1"]"#), None));
    }

    /// The longest Postgres key (a 253-byte host, a sandbox, a 63-byte
    /// database, the longest class and the digest, at the largest grant
    /// version) and its lease (with the longest verb) fit
    /// `approvals_agent_target` and the lease index (see
    /// [`the_longest_upgrade_key_fits_the_indexes`]).
    #[test]
    fn the_longest_postgres_key_fits_the_indexes() {
        use klav_core::policy::SqlClass;
        let host = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        let verb = format!(
            "{} {} {}",
            "A".repeat(10),
            "B".repeat(10),
            "C".repeat(klav_proto::agent::MAX_PG_VERB - 22)
        );
        assert!(klav_proto::agent::pg_verb_ok(&verb));
        let claims = Claims {
            domain: Some(host),
            pg_database: Some("d".repeat(klav_core::crypto::pg::MAX_PG_DATABASE)),
            pg_verbs: vec![verb; klav_proto::agent::MAX_PG_VERBS],
            ..pg_statement(SqlClass::Unknown, "X", 'A')
        };
        check_claims(Permission::Proxy, &claims).expect("in grammar");
        let action = Action {
            permission: Permission::Proxy,
            vault: VaultId::generate(),
            project: ProjectId::generate(),
            item: Some(ItemId::generate()),
            claims: &claims,
            reason: "",
            attachments: &[],
            sandbox: Some(klav_core::ids::SandboxId::generate()),
            local_client: None,
            caller: None,
            items: &[],
        };
        let target = target_key(u64::MAX, &action);
        let write = Claims {
            pg_class: Some(SqlClass::Write),
            ..claims.clone()
        };
        let lease = lease_key(
            u64::MAX,
            &Action {
                claims: &write,
                ..action
            },
        )
        .expect("a lease");
        let agent = AgentId::generate().to_string().len();
        let status = ApprovalStatus::Pending.as_str().len().max("approved".len());
        for key in [target, lease] {
            assert!(
                key.len() + agent + status + 64 <= 2704,
                "{} bytes",
                key.len()
            );
        }
    }

    #[test]
    fn the_gateways_fields_are_checked_before_anything() {
        let ok = Claims {
            domain: Some("api.maple.dev".into()),
            method: Some("POST".into()),
            path: Some("/mcp".into()),
            mcp_tool: Some("query_logs".into()),
            mcp_args: Some(klav_core::crypto::mcp::digest_text(&[3; 32])),
            ..Claims::default()
        };
        let check = |c: &Claims, p, local: Option<&str>, sandbox| {
            check_mcp_claims(p, c, local, sandbox).is_ok()
        };
        assert!(check(&ok, Permission::Proxy, None, None));
        assert!(check(&ok, Permission::Proxy, Some("claude-code"), None));
        assert!(check(&Claims::default(), Permission::Inject, None, None));
        // Only proxy.
        assert!(!check(&ok, Permission::Inject, None, None));
        assert!(!check(
            &Claims::default(),
            Permission::Fill,
            Some("cursor"),
            None
        ));
        // Tool and arguments together.
        let alone = Claims {
            mcp_args: None,
            ..ok.clone()
        };
        assert!(!check(&alone, Permission::Proxy, None, None));
        let alone = Claims {
            mcp_tool: None,
            ..ok.clone()
        };
        assert!(!check(&alone, Permission::Proxy, None, None));
        // T260: the grammars.
        for tool in [
            "",
            "query logs",
            "q\u{202e}l",
            "quéry",
            "a\nb",
            &"a".repeat(129),
        ] {
            let bad = Claims {
                mcp_tool: Some(tool.into()),
                ..ok.clone()
            };
            assert!(!check(&bad, Permission::Proxy, None, None), "{tool:?}");
        }
        for name in ["", "Claude", "claude code", "a\u{202e}", &"a".repeat(33)] {
            assert!(!check(&ok, Permission::Proxy, Some(name), None), "{name:?}");
        }
        for args in ["", "abc", &"A".repeat(44), &format!("{}9", "_".repeat(42))] {
            let bad = Claims {
                mcp_args: Some(args.into()),
                ..ok.clone()
            };
            assert!(!check(&bad, Permission::Proxy, None, None), "{args:?}");
        }
        // One caller, and an endpoint-sized path.
        let sandbox = Some(klav_core::ids::SandboxId::generate());
        assert!(check(&ok, Permission::Proxy, None, sandbox));
        assert!(!check(&ok, Permission::Proxy, Some("cursor"), sandbox));
        let long = Claims {
            path: Some(format!("/{}", "a".repeat(64))),
            ..ok.clone()
        };
        assert!(!check(&long, Permission::Proxy, None, None));
        // `checked` runs the same check: a write never carries a tool.
        assert!(
            check_claims(
                Permission::Update,
                &Claims {
                    mcp_tool: Some("x".into()),
                    ..Claims::default()
                }
            )
            .is_err()
        );
    }
}
