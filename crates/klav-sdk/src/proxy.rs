//! One call of the credential proxy (ADR 0036 §2): the proxy, an agent
//! with a per-item grant, asks the server for one item for one HTTP
//! request it is about to build, and opens it with the item key its grant
//! carries (kind `0x23`).
//!
//! The authorization is asked for **on every call** and never cached: the
//! server evaluates the policy, logs the access (method, host and path,
//! never bodies or headers) and applies `ask`, revocation and the pause;
//! this runtime evaluates the same policy again, before the call and with
//! the tags of the version delivered. A `2xx` the local policy says needs
//! the person is only accepted with an approval the account signed for
//! exactly this request: same item, host, method and path, byte for byte.

use std::time::Duration;

use klav_client::{ClientError, ClientResult};
use klav_core::bridge::BridgeTargetRef;
use klav_core::ids::{ApprovalId, ItemId, ProjectId, VaultId};
use klav_core::model::{Item, SealedItem, check_server_expiry, is_expired, open_item};
use klav_core::policy::{self, Decision, Effect, Permission, Target};
use klav_proto::agent::{
    AccessGranted, AccessRequest, ApprovalStatus, Claims, OAuthCommitRequest, OAuthLeaseRequest,
    OAuthLeaseResponse, OAuthReauthRequiredRequest, OAuthReleaseRequest, PendingApproval,
};
use reqwest::{Method, StatusCode};

use crate::session::{Session, now_secs};

/// What one proxied request is: the item it needs and where it goes.
#[derive(Debug, Clone)]
pub struct ProxyCall<'a> {
    /// The granted item (a profile's `item_id`).
    pub item: ItemId,
    /// The upstream host, normalized (the profile's).
    pub host: &'a str,
    /// The request method, exactly as sent upstream.
    pub method: &'a str,
    /// The request path without query, exactly the bytes sent upstream.
    pub path: &'a str,
    /// The item's tags as last delivered (empty before the first call):
    /// sent as claims, and the policy is checked again with the real ones.
    pub tags: &'a [String],
    /// Why: shown to the person and kept in the audit log.
    pub reason: &'a str,
    /// The sandbox the call comes from, through the pinned channel (ADR
    /// 0036 E3.3): the server refuses it unless the sandbox and its issuer
    /// are live (`403 sandbox_revoked`).
    pub sandbox: Option<klav_core::ids::SandboxId>,
    /// The orchestrator caller the call comes from, through the pinned
    /// channel (ADR 0059 §5.2): the server checks it against the proxy's
    /// signed `callers` (`403` when it is not one, or no longer active) and
    /// its pause (`423 agents_paused`). Never with `sandbox`.
    pub caller: Option<klav_core::ids::AgentId>,
    /// An MCP `tools/call` (ADR 0049 §5.4): the tool's name, in the tool
    /// grammar, evaluated by the policy and sent as `claims.mcp_tool`.
    pub mcp_tool: Option<&'a str>,
    /// The argument digest's text form, sent as `claims.mcp_args` with
    /// `mcp_tool` (both or neither).
    pub mcp_args: Option<&'a str>,
    /// The local client the call comes from (ADR 0049 §3.2), sent as
    /// `local_client` only while the account's `mcp_gateway` switch is on.
    pub local_client: Option<&'a str>,
    /// The protocol upgrade the call asks for (ADR 0052 §3): `websocket`
    /// for a tunnel's handshake, evaluated by the policy and sent as
    /// `claims.upgrade`.
    pub upgrade: Option<policy::Upgrade>,
    /// A Postgres session's or statement's access (ADR 0052 §9.2, §9.6).
    /// With it, `method` and `path` are ignored: the claims carry no HTTP
    /// request, only the `pg_*` fields, and the policy judges the SQL
    /// class instead.
    pub pg: Option<PgCall<'a>>,
}

/// What a Postgres access adds (ADR 0052 §9.2, §9.6): the session's
/// database and, for one non-read statement or batch, its class, verbs
/// and digest. `class: None` opens or re-checks the session (a `read`).
#[derive(Debug, Clone, Copy)]
pub struct PgCall<'a> {
    /// The session's database.
    pub database: &'a str,
    /// The statement's class, never `read`; `None` for the session.
    pub class: Option<policy::SqlClass>,
    /// Its leading verbs (1–8), with `class` only.
    pub verbs: &'a [String],
    /// The `pg_sql` digest's text form, with `class` only.
    pub sql: Option<&'a str>,
}

impl PgCall<'_> {
    /// The class the policy judges: the statement's, or `read`.
    pub fn sql_class(&self) -> policy::SqlClass {
        self.class.unwrap_or(policy::SqlClass::Read)
    }
}

/// One proxied request through a private bridge's credential-less profile
/// (`auth_none`, ADR 0058 §3.3): no item, so nothing is decrypted; the
/// server judges the bridge target, host, method and path, logs the call
/// with no item, and answers `allow` or `deny`, never `ask`.
#[derive(Debug, Clone)]
pub struct BridgeCall<'a> {
    /// The profile's bridge and target.
    pub target: &'a BridgeTargetRef,
    /// The profile's nominal upstream host, normalized.
    pub host: &'a str,
    /// The request method, exactly as sent.
    pub method: &'a str,
    /// The request path without query, exactly as sent.
    pub path: &'a str,
    /// Why: kept in the audit log.
    pub reason: &'a str,
    /// The sandbox the call comes from, if any.
    pub sandbox: Option<klav_core::ids::SandboxId>,
    /// The orchestrator caller the call comes from, if any (ADR 0059 §5.2).
    pub caller: Option<klav_core::ids::AgentId>,
}

/// What the server answered.
pub enum ProxyAccess {
    /// The item, decrypted, and the approval the server used, if any.
    Granted {
        /// The item.
        item: Box<Item>,
        /// Its version (never lower than the one passed as `seen`).
        version: u64,
        /// The approval that let it through.
        approval_id: Option<ApprovalId>,
        /// Current sealed OAuth token state, when this is an OAuth proxy item
        /// and the server has one (ADR 0059 §3).
        oauth_state: Option<klav_proto::agent::OAuthStateBlob>,
    },
    /// The person has to decide first; a retry of the same request uses
    /// the decision once she takes it (ADR 0015 §2).
    Pending {
        /// The approval.
        approval_id: ApprovalId,
        /// Until when she can decide (Unix ms).
        expires_at: i64,
    },
}

/// The answer of the three-state OAuth refresh lease endpoint (ADR 0059
/// §3.3). The server uses `200`, `409` and `423` with the same state body;
/// `409 oauth_reauth_required` is its own coded error.
#[derive(Debug)]
pub enum OAuthLeaseAnswer {
    /// The caller holds the lease in the body.
    Acquired(OAuthLeaseResponse),
    /// The epoch or sequence conflicted; the body carries the newest state
    /// the server knows when it has one.
    Conflict(OAuthLeaseResponse),
    /// Another lease is live or indeterminate; wait `retry_after_secs`.
    Locked(OAuthLeaseResponse),
    /// The item was reconnected under another OAuth epoch. The caller must
    /// drop every stale OAuth value and read the fresh item before retrying.
    EpochMismatch,
    /// The one-shot recovery lease was already used, or the item was
    /// latched: the person must reconnect it.
    ReauthRequired,
}

/// What a direct OAuth refresh authorization returned: the freshly opened
/// item and the newest sealed token state the server attached.
pub struct OAuthRefreshAccess {
    /// The item, decrypted.
    pub item: Box<Item>,
    /// Its version.
    pub version: u64,
    /// Current sealed token state, if any.
    pub oauth_state: Option<klav_proto::agent::OAuthStateBlob>,
}

impl Session {
    /// The policy decision for `call` under the grant of this session, as
    /// the server takes it (grants name vaults and projects by ID only).
    pub fn evaluate_proxy(&self, call: &ProxyCall<'_>, tags: &[String]) -> Decision {
        let Some(granted) = self.grant.items.get(&call.item) else {
            return Decision {
                effect: Effect::Deny,
                reason: policy::Reason::OutOfScope,
                once: false,
            };
        };
        policy::evaluate(
            &self.grant.payload.policy,
            &policy::Request {
                permission: Permission::Proxy,
                vault: Target {
                    id: granted.ctx.vault,
                    name: String::new(),
                },
                project: Target {
                    id: granted.ctx.project,
                    name: String::new(),
                },
                tags: tags.to_vec(),
                domain: Some(call.host.to_owned()),
                item: Some(call.item),
                method: call.pg.is_none().then(|| call.method.to_owned()),
                path: call.pg.is_none().then(|| call.path.to_owned()),
                now: now_secs(),
                mcp_tool: call.mcp_tool.map(str::to_owned),
                upgrade: call.upgrade,
                sql_class: call.pg.map(|pg| pg.sql_class()),
                bridge_target: None,
            },
        )
    }

    /// The policy decision for a credential-less bridge call (ADR 0058
    /// §3.3) under the grant of this session: no item, vault or project
    /// (the nil IDs, which no rule names), and the bridge target.
    pub fn evaluate_bridge(&self, call: &BridgeCall<'_>) -> Decision {
        policy::evaluate(
            &self.grant.payload.policy,
            &policy::Request {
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
                domain: Some(call.host.to_owned()),
                item: None,
                method: Some(call.method.to_owned()),
                path: Some(call.path.to_owned()),
                now: now_secs(),
                mcp_tool: None,
                upgrade: None,
                sql_class: None,
                bridge_target: Some(call.target.clone()),
            },
        )
    }

    /// Asks the server whether a credential-less call through a private
    /// bridge may go (ADR 0058 §3.3): `POST /v1/agent/access` with no
    /// `item_id` and `claims.bridge_id`/`bridge_target`. Nothing is
    /// decrypted: the profile injects no value. Asked even when the policy
    /// here denies, so that the server logs the denial.
    ///
    /// Errors: [`ClientError::Denied`] when either policy refuses,
    /// [`ClientError::Paused`] when the proxy or the bridge is paused, an
    /// [`ClientError::Api`] with `bridge_revoked` when the bridge is
    /// revoked, [`ClientError::Security`] when the server answers with
    /// what a call without an item never gets (an item, an approval).
    pub async fn proxy_access_bridge(&self, call: &BridgeCall<'_>) -> ClientResult<()> {
        crate::text::check_declared("reason", call.reason)?;
        let decision = self.evaluate_bridge(call);
        let denied = || {
            ClientError::Denied(format!(
                "the policy does not allow {} {} on {} through bridge target {}",
                call.method,
                call.path,
                call.host,
                call.target.target()
            ))
        };
        let body = AccessRequest {
            item_id: None,
            permission: Permission::Proxy,
            reason: call.reason.trim().to_owned(),
            claims: Claims {
                domain: Some(call.host.to_owned()),
                method: Some(call.method.to_owned()),
                path: Some(call.path.to_owned()),
                bridge_id: Some(call.target.bridge()),
                bridge_target: Some(call.target.target().to_owned()),
                ..Claims::default()
            },
            approval_id: None,
            task_id: None,
            include_attachments: false,
            sandbox: call.sandbox,
            local_client: None,
            caller: call.caller,
            items: Vec::new(),
        };
        let bytes =
            serde_json::to_vec(&body).map_err(|e| ClientError::Invalid(format!("request: {e}")))?;
        let res = self
            .agent
            .send(Method::POST, "/v1/agent/access", Some(&bytes))
            .await?;
        match res.status() {
            StatusCode::FORBIDDEN => Err(forbidden_or_bridge(res, call.sandbox.is_some()).await),
            StatusCode::UNAUTHORIZED => Err(ClientError::Api {
                status: 401,
                code: None,
                message: "the server refused the proxy's signature (revoked or unknown agent, or a clock off by more than 5 minutes)".into(),
                current_version: None,
            }),
            // No approval ever names a call without an item.
            StatusCode::ACCEPTED => Err(ClientError::Security(
                "the server asked for an approval of a call without an item, which never asks"
                    .into(),
            )),
            _ if decision.effect == Effect::Deny => Err(denied()),
            _ => {
                let granted: AccessGranted = klav_client::api::json(res).await?;
                if granted.item.is_some() || granted.approval_id.is_some() {
                    return Err(ClientError::Security(
                        "the server answered a call without an item with an item or an approval"
                            .into(),
                    ));
                }
                // The local policy never asks for a bridge call: `ask` is
                // refused at signing, and `evaluate` denies one that would.
                if decision.effect != Effect::Allow {
                    return Err(denied());
                }
                Ok(())
            }
        }
    }

    /// Asks the server for `call.item` for this one request and opens it.
    /// `seen` is the highest version of the item this proxy already
    /// opened: an older one is a rollback and is refused.
    ///
    /// Errors: [`ClientError::Denied`] when either policy refuses (or the
    /// person denied an approval), [`ClientError::Paused`] when agents are
    /// paused, [`ClientError::Network`] when the server does not answer,
    /// [`ClientError::Security`] when the server let through what this
    /// runtime cannot verify.
    pub async fn proxy_access(&self, call: &ProxyCall<'_>, seen: u64) -> ClientResult<ProxyAccess> {
        crate::text::check_declared("reason", call.reason)?;
        let decision = self.evaluate_proxy(call, call.tags);
        let denied = || match (call.mcp_tool, call.pg) {
            (_, Some(pg)) => ClientError::Denied(format!(
                "the policy does not allow {} statements on {} ({})",
                pg.sql_class().as_str(),
                call.host,
                pg.database
            )),
            (Some(tool), None) => ClientError::Denied(format!(
                "the policy does not allow the tool {tool} on {}",
                call.host
            )),
            (None, None) => ClientError::Denied(format!(
                "the policy does not allow {} {} on {}",
                call.method, call.path, call.host
            )),
        };
        let granted_key = self
            .grant
            .items
            .get(&call.item)
            .ok_or_else(|| ClientError::NotFound(format!("item {} in the grant", call.item)))?;
        // Asked even when the policy here denies, so that the server logs
        // the denial (and alerts); nothing is decrypted then.
        let body = AccessRequest {
            item_id: Some(call.item),
            permission: Permission::Proxy,
            reason: call.reason.trim().to_owned(),
            claims: Claims {
                tags: call.tags.to_vec(),
                domain: Some(call.host.to_owned()),
                method: call.pg.is_none().then(|| call.method.to_owned()),
                path: call.pg.is_none().then(|| call.path.to_owned()),
                mcp_tool: call.mcp_tool.map(str::to_owned),
                mcp_args: call.mcp_args.map(str::to_owned),
                upgrade: call.upgrade,
                pg_database: call.pg.map(|pg| pg.database.to_owned()),
                pg_class: call.pg.and_then(|pg| pg.class),
                pg_verbs: call.pg.map(|pg| pg.verbs.to_vec()).unwrap_or_default(),
                pg_sql: call.pg.and_then(|pg| pg.sql.map(str::to_owned)),
                bridge_id: None,
                bridge_target: None,
                oauth_refresh: false,
            },
            approval_id: None,
            task_id: None,
            include_attachments: false,
            sandbox: call.sandbox,
            local_client: call.local_client.map(str::to_owned),
            caller: call.caller,
            items: Vec::new(),
        };
        let bytes =
            serde_json::to_vec(&body).map_err(|e| ClientError::Invalid(format!("request: {e}")))?;
        let res = self
            .agent
            .send(Method::POST, "/v1/agent/access", Some(&bytes))
            .await?;
        match res.status() {
            StatusCode::ACCEPTED => {
                let p: PendingApproval = klav_client::api::json(res).await?;
                if decision.effect == Effect::Deny {
                    return Err(denied());
                }
                Ok(ProxyAccess::Pending {
                    approval_id: p.pending_approval_id,
                    expires_at: p.expires_at,
                })
            }
            // The grant changed while this access was in flight (ADR 0059
            // §5.2): the caller retries against the new grant, which the
            // proxy loads first.
            StatusCode::CONFLICT => Err(ClientError::Api {
                status: 409,
                code: None,
                message: "the grant changed while this access was in flight: retry".into(),
                current_version: None,
            }),
            // A sandbox's call the server bars keeps its code: the proxy
            // ends nothing on it, and tells the sandbox it is over. A call
            // through a revoked private bridge keeps its code too: the
            // proxy closes that bridge (ADR 0058 §2.3).
            StatusCode::FORBIDDEN => Err(forbidden_or_bridge(res, call.sandbox.is_some()).await),
            // Passed on as a `401`, so the proxy tells it apart from a
            // denial by its status, not by its words.
            StatusCode::UNAUTHORIZED => Err(ClientError::Api {
                status: 401,
                code: None,
                message: "the server refused the proxy's signature (revoked or unknown agent, or a clock off by more than 5 minutes)".into(),
                current_version: None,
            }),
            _ if decision.effect == Effect::Deny => Err(denied()),
            _ => {
                let granted: AccessGranted = klav_client::api::json(res).await?;
                if decision.effect == Effect::Ask {
                    self.proxy_backed(call, granted.approval_id).await?;
                }
                // An answer without the item is for a call without one,
                // which this call is not: the server is wrong or lying.
                let Some(wire) = granted.item.as_ref() else {
                    return Err(ClientError::Security(
                        "the server granted the call without the item it is for".into(),
                    ));
                };
                if wire.id != call.item
                    || wire.vault_id != granted_key.ctx.vault
                    || wire.project_id != granted_key.ctx.project
                {
                    return Err(ClientError::Security(
                        "the server returned another item than the one granted".into(),
                    ));
                }
                if wire.version < seen {
                    return Err(ClientError::Rollback(format!(
                        "item {} went back from version {seen} to {}",
                        call.item, wire.version
                    )));
                }
                let sealed = SealedItem {
                    overview: wire
                        .overview
                        .as_ref()
                        .ok_or_else(|| ClientError::Corrupt("item without overview".into()))?
                        .as_bytes()
                        .to_vec(),
                    details: wire
                        .details
                        .as_ref()
                        .ok_or_else(|| ClientError::Corrupt("item without details".into()))?
                        .as_bytes()
                        .to_vec(),
                };
                let item = open_item(&granted_key.key, &granted_key.ctx, wire.version, &sealed)?;
                check_server_expiry(item.expires_at_ms(), wire.expires_at)
                    .map_err(|e| ClientError::Security(e.to_string()))?;
                if is_expired(item.expires_at_ms(), crate::agent::now_ms()) {
                    return Err(ClientError::NotFound(format!("item {}", call.item)));
                }
                // The policy again, with the tags of the version delivered.
                let real = self.evaluate_proxy(call, item.tags());
                if real.effect == Effect::Deny {
                    return Err(denied());
                }
                if real.effect > decision.effect {
                    self.proxy_backed(call, granted.approval_id).await?;
                }
                Ok(ProxyAccess::Granted {
                    item: Box::new(item),
                    version: wire.version,
                    approval_id: granted.approval_id,
                    oauth_state: granted.oauth_state,
                })
            }
        }
    }

    /// Takes the three-state OAuth refresh lease of `item` (ADR 0059 §3.3).
    /// The body is small and public-shaped; it never carries a token.
    pub async fn oauth_lease(
        &self,
        item: ItemId,
        req: &OAuthLeaseRequest,
    ) -> ClientResult<OAuthLeaseAnswer> {
        let bytes =
            serde_json::to_vec(req).map_err(|e| ClientError::Invalid(format!("request: {e}")))?;
        let res = self
            .agent
            .send(
                Method::POST,
                &format!("/v1/agent/proxy/oauth-state/{item}/lease"),
                Some(&bytes),
            )
            .await?;
        let status = res.status();
        let body = res
            .bytes()
            .await
            .map_err(|e| ClientError::Network(klav_client::api::without_url(&e)))?;
        let lease = || serde_json::from_slice::<OAuthLeaseResponse>(&body).ok();
        match status {
            StatusCode::OK => lease()
                .map(OAuthLeaseAnswer::Acquired)
                .ok_or_else(|| ClientError::Corrupt("OAuth lease answer".into())),
            StatusCode::LOCKED => lease()
                .map(OAuthLeaseAnswer::Locked)
                .ok_or_else(|| ClientError::Corrupt("OAuth lease locked answer".into())),
            StatusCode::CONFLICT => {
                let coded = serde_json::from_slice::<serde_json::Value>(&body)
                    .ok()
                    .and_then(|v| v.get("error")?.as_str().map(str::to_owned));
                if coded.as_deref() == Some("oauth_reauth_required") {
                    return Ok(OAuthLeaseAnswer::ReauthRequired);
                }
                if let Some(answer) = lease() {
                    if answer
                        .current
                        .as_ref()
                        .is_some_and(|current| current.oauth_epoch != req.oauth_epoch)
                    {
                        return Ok(OAuthLeaseAnswer::EpochMismatch);
                    }
                    return Ok(OAuthLeaseAnswer::Conflict(answer));
                }
                if coded.as_deref() == Some("conflict") {
                    return Ok(OAuthLeaseAnswer::EpochMismatch);
                }
                Err(ClientError::Corrupt("OAuth lease conflict answer".into()))
            }
            StatusCode::FORBIDDEN => Err(ClientError::Denied(
                "the server refused the OAuth refresh lease".into(),
            )),
            StatusCode::UNAUTHORIZED => Err(ClientError::Api {
                status: 401,
                code: None,
                message: "the server refused the proxy's signature".into(),
                current_version: None,
            }),
            _ => {
                let value: serde_json::Value = serde_json::from_slice(&body)
                    .map_err(|_| ClientError::Corrupt("OAuth lease error answer".into()))?;
                Err(ClientError::Api {
                    status: status.as_u16(),
                    code: serde_json::from_value::<klav_proto::ErrorCode>(
                        value
                            .get("error")
                            .cloned()
                            .unwrap_or(serde_json::Value::Null),
                    )
                    .ok(),
                    message: value
                        .get("message")
                        .and_then(|v| v.as_str())
                        .unwrap_or("the server refused the OAuth refresh lease")
                        .to_owned(),
                    current_version: None,
                })
            }
        }
    }

    /// Commits a newly sealed rotating refresh token under `lease_id`.
    pub async fn oauth_commit(&self, item: ItemId, req: &OAuthCommitRequest) -> ClientResult<()> {
        let bytes =
            serde_json::to_vec(req).map_err(|e| ClientError::Invalid(format!("request: {e}")))?;
        let res = self
            .agent
            .send(
                Method::POST,
                &format!("/v1/agent/proxy/oauth-state/{item}/commit"),
                Some(&bytes),
            )
            .await?;
        match res.status() {
            StatusCode::NO_CONTENT => Ok(()),
            StatusCode::CONFLICT => Err(ClientError::Denied(
                "the OAuth lease, epoch or sequence no longer matches the server".into(),
            )),
            StatusCode::FORBIDDEN => Err(ClientError::Denied(
                "the server refused the OAuth state commit".into(),
            )),
            StatusCode::UNAUTHORIZED => Err(ClientError::Api {
                status: 401,
                code: None,
                message: "the server refused the proxy's signature".into(),
                current_version: None,
            }),
            StatusCode::NOT_FOUND => Err(ClientError::NotFound(
                "the OAuth state or its item is gone".into(),
            )),
            _ => Err(ClientError::Network(format!(
                "the OAuth state commit failed with HTTP {}",
                res.status().as_u16()
            ))),
        }
    }

    /// Releases an OAuth refresh lease that produced no new refresh token.
    pub async fn oauth_release(&self, item: ItemId, req: &OAuthReleaseRequest) -> ClientResult<()> {
        let bytes =
            serde_json::to_vec(req).map_err(|e| ClientError::Invalid(format!("request: {e}")))?;
        let res = self
            .agent
            .send(
                Method::POST,
                &format!("/v1/agent/proxy/oauth-state/{item}/release"),
                Some(&bytes),
            )
            .await?;
        match res.status() {
            StatusCode::NO_CONTENT => Ok(()),
            StatusCode::CONFLICT | StatusCode::FORBIDDEN => Err(ClientError::Denied(
                "the OAuth lease no longer matches the server".into(),
            )),
            StatusCode::UNAUTHORIZED => Err(ClientError::Api {
                status: 401,
                code: None,
                message: "the server refused the proxy's signature".into(),
                current_version: None,
            }),
            StatusCode::NOT_FOUND => Err(ClientError::NotFound(
                "the OAuth lease or its item is gone".into(),
            )),
            _ => Err(ClientError::Network(format!(
                "the OAuth lease release failed with HTTP {}",
                res.status().as_u16()
            ))),
        }
    }

    /// Latches `invalid_grant` on the server, best effort and idempotent.
    pub async fn oauth_reauth_required(
        &self,
        item: ItemId,
        req: &OAuthReauthRequiredRequest,
    ) -> ClientResult<()> {
        let bytes =
            serde_json::to_vec(req).map_err(|e| ClientError::Invalid(format!("request: {e}")))?;
        let res = self
            .agent
            .send(
                Method::POST,
                &format!("/v1/agent/proxy/oauth-state/{item}/reauth-required"),
                Some(&bytes),
            )
            .await?;
        if res.status() == StatusCode::NO_CONTENT {
            return Ok(());
        }
        Err(ClientError::Network(format!(
            "the OAuth re-authentication notice failed with HTTP {}",
            res.status().as_u16()
        )))
    }

    /// Directly authorizes one OAuth token refresh against the signed token
    /// endpoint (ADR 0059 §4): `POST /v1/agent/access` with
    /// `claims.oauth_refresh`, never a sandbox, caller or approval. The item
    /// comes back decrypted; its OAuth state is the server's current `0x17`.
    pub async fn oauth_refresh_access(
        &self,
        item: ItemId,
        domain: &str,
        path: &str,
        seen: u64,
    ) -> ClientResult<OAuthRefreshAccess> {
        let body = AccessRequest {
            item_id: Some(item),
            permission: Permission::Proxy,
            reason: "OAuth token refresh".into(),
            claims: Claims {
                domain: Some(domain.to_owned()),
                method: Some("POST".into()),
                path: Some(path.to_owned()),
                oauth_refresh: true,
                ..Claims::default()
            },
            approval_id: None,
            task_id: None,
            include_attachments: false,
            sandbox: None,
            local_client: None,
            caller: None,
            items: Vec::new(),
        };
        let bytes =
            serde_json::to_vec(&body).map_err(|e| ClientError::Invalid(format!("request: {e}")))?;
        let res = self
            .agent
            .send(Method::POST, "/v1/agent/access", Some(&bytes))
            .await?;
        if res.status() == StatusCode::ACCEPTED {
            return Err(ClientError::Security(
                "the server asked for an approval of an OAuth refresh, which never asks".into(),
            ));
        }
        if res.status() == StatusCode::FORBIDDEN {
            return Err(ClientError::Denied(
                "the server refused the OAuth refresh authorization".into(),
            ));
        }
        let granted: AccessGranted = klav_client::api::json(res).await?;
        let granted_key = self
            .grant
            .items
            .get(&item)
            .ok_or_else(|| ClientError::NotFound(format!("item {item} in the grant")))?;
        let wire = granted.item.as_ref().ok_or_else(|| {
            ClientError::Security("the server granted the OAuth refresh without its item".into())
        })?;
        if wire.id != item
            || wire.vault_id != granted_key.ctx.vault
            || wire.project_id != granted_key.ctx.project
        {
            return Err(ClientError::Security(
                "the server returned another item than the one granted".into(),
            ));
        }
        if wire.version < seen {
            return Err(ClientError::Rollback(format!(
                "item {item} went back from version {seen} to {}",
                wire.version
            )));
        }
        let sealed = SealedItem {
            overview: wire
                .overview
                .as_ref()
                .ok_or_else(|| ClientError::Corrupt("item without overview".into()))?
                .as_bytes()
                .to_vec(),
            details: wire
                .details
                .as_ref()
                .ok_or_else(|| ClientError::Corrupt("item without details".into()))?
                .as_bytes()
                .to_vec(),
        };
        let opened = open_item(&granted_key.key, &granted_key.ctx, wire.version, &sealed)?;
        check_server_expiry(opened.expires_at_ms(), wire.expires_at)
            .map_err(|e| ClientError::Security(e.to_string()))?;
        if is_expired(opened.expires_at_ms(), crate::agent::now_ms()) {
            return Err(ClientError::NotFound(format!("item {item}")));
        }
        Ok(OAuthRefreshAccess {
            item: Box::new(opened),
            version: wire.version,
            oauth_state: granted.oauth_state,
        })
    }

    /// Seals one Postgres statement for its approval card (kind `0x29`,
    /// ADR 0052 §9.6) with HPKE to the pinned account identity, for this
    /// proxy and `item`: in v2 once the account's v2 identity verifies with
    /// it and every device reads v2, in v1 otherwise, and not at all when
    /// the listed v2 identity does not verify (ADR 0057 layer 08). Refused
    /// over 64 KiB (risk 119).
    pub fn seal_pg_statement(
        &self,
        item: ItemId,
        statement: &klav_core::crypto::pg::PgStatement<'_>,
    ) -> ClientResult<Vec<u8>> {
        let (account, devices_read_v2) = self.agent.account_recipient()?;
        let account_id = self.agent.account_id()?;
        Ok(account.seal_pg_statement(
            devices_read_v2,
            account_id,
            self.agent.id(),
            item,
            statement,
        )?)
    }

    /// Uploads a sealed statement for `approval` with a signed
    /// `PUT /v1/agent/approvals/{id}/sealed` (ADR 0052 §9.6, the generic
    /// sealed route of layer 14), whose body is the blob itself
    /// ([`Agent::upload_sealed`]). The server keeps the approval hidden
    /// until the blob arrives. A server without the route answers an
    /// error, and the statement is not run.
    pub async fn put_sealed(&self, approval: ApprovalId, blob: &[u8]) -> ClientResult<()> {
        self.agent.upload_sealed(approval, blob).await
    }

    /// A `2xx` for `call` when the policy here says `ask`: the server must
    /// name the approval it used, approved and signed by the account, still
    /// serving, and for exactly this request (item, host, method and path,
    /// the last two byte for byte). Tasks never cover `proxy`.
    async fn proxy_backed(
        &self,
        call: &ProxyCall<'_>,
        returned: Option<ApprovalId>,
    ) -> ClientResult<()> {
        let id = returned.ok_or_else(|| {
            ClientError::Security(
                "the server let a proxied call through without an approval, but the proxy's policy asks the person: its answer is refused".into(),
            )
        })?;
        let info = self.agent.approval(id, Duration::ZERO).await?;
        let request: klav_proto::agent::ApprovalRequest =
            serde_json::from_slice(info.request.as_bytes())
                .map_err(|_| ClientError::Corrupt("approval request".into()))?;
        if info.id != id
            || info.agent_id != self.agent.id()
            || request.approval_id != id
            || request.agent_id != self.agent.id()
        {
            return Err(ClientError::Security(
                "the server answered with another approval".into(),
            ));
        }
        if info.status != ApprovalStatus::Approved {
            return Err(ClientError::Security(format!(
                "the server let a proxied call through with approval {id}, which is not approved"
            )));
        }
        // Signed by the account and still serving (this request just spent
        // an approve-once decision).
        self.check_approval(&info, true).map_err(|e| match e {
            ClientError::Invalid(m) => ClientError::Security(format!(
                "the server let a proxied call through with an approval that no longer serves: {m}"
            )),
            other => other,
        })?;
        let granted = self.grant.items.get(&call.item);
        let fits = request.permission == Permission::Proxy
            && request.item_id == Some(call.item)
            && granted.is_some_and(|g| {
                request.vault_id == g.ctx.vault && request.project_id == g.ctx.project
            })
            && request.claims.domain.as_deref() == Some(call.host)
            && http_or_pg_fits(call, &request.claims)
            && mcp_fits(call, &request, info.lease_until.unwrap_or(0) > 0);
        if !fits {
            return Err(ClientError::Security(format!(
                "the server let a proxied call through with approval {id}, which is for another request"
            )));
        }
        Ok(())
    }
}

/// A `403` on a proxied call. `bridge_revoked` (ADR 0058 §2.3), and for a
/// sandbox's call `sandbox_revoked`, keep their code; a pause and an
/// account's deletion their own errors; anything else is a denial with the
/// server's words marked as its own.
async fn forbidden_or_bridge(res: reqwest::Response, sandbox: bool) -> ClientError {
    if !sandbox {
        return match klav_client::api::json::<serde_json::Value>(res).await {
            Err(
                e @ ClientError::Api {
                    code: Some(klav_proto::ErrorCode::BridgeRevoked),
                    ..
                },
            ) => e,
            Err(ClientError::Paused(p)) => ClientError::Paused(p),
            Err(ClientError::AccountDeleting(at)) => ClientError::AccountDeleting(at),
            Err(ClientError::QuotaExceeded(message) | ClientError::Api { message, .. }) => {
                ClientError::Denied(format!(
                    "the server refused it; {}",
                    crate::text::untrusted(&message)
                ))
            }
            _ => ClientError::Denied("the server refused it; forbidden".into()),
        };
    }
    match klav_client::api::json::<serde_json::Value>(res).await {
        Err(
            e @ ClientError::Api {
                code:
                    Some(
                        klav_proto::ErrorCode::SandboxRevoked
                        | klav_proto::ErrorCode::BridgeRevoked,
                    ),
                ..
            },
        ) => e,
        Err(ClientError::Paused(p)) => ClientError::Paused(p),
        Err(ClientError::AccountDeleting(at)) => ClientError::AccountDeleting(at),
        Err(ClientError::Api { message, .. }) => ClientError::Denied(format!(
            "the server refused it; {}",
            crate::text::untrusted(&message)
        )),
        _ => ClientError::Denied("the server refused it; forbidden".into()),
    }
}

/// Whether an approval names exactly `call`'s request: its method and
/// path byte for byte, or, for a Postgres statement (ADR 0052 §9.6), its
/// database, class, verbs and digest, with no HTTP fields. A session's
/// access never rides on an approval: reads are allowed by a rule, so a
/// `2xx` behind `ask` for one is refused.
fn http_or_pg_fits(call: &ProxyCall<'_>, claims: &Claims) -> bool {
    match call.pg {
        None => {
            !claims.uses_pg()
                && claims.method.as_deref() == Some(call.method)
                && claims.path.as_deref() == Some(call.path)
        }
        Some(pg) => {
            pg.class.is_some()
                && claims.method.is_none()
                && claims.path.is_none()
                && claims.pg_database.as_deref() == Some(pg.database)
                && claims.pg_class == pg.class
                && claims.pg_verbs == pg.verbs
                && claims.pg_sql.as_deref() == pg.sql
        }
    }
}

/// Whether an approval's MCP fields fit `call` (ADR 0049 §5.4, T261): the
/// same tool always; the same argument digest, unless the person signed a
/// lease (`lease_until` is under the account's signature, checked before
/// this); and, when the approval names its caller, this call's caller,
/// which a call from a local client must have. A call without a tool fits
/// only an approval without one.
fn mcp_fits(
    call: &ProxyCall<'_>,
    request: &klav_proto::agent::ApprovalRequest,
    leased: bool,
) -> bool {
    let claims = &request.claims;
    if claims.mcp_tool.as_deref() != call.mcp_tool {
        return false;
    }
    if claims.mcp_args.as_deref() != call.mcp_args
        && !(leased && call.mcp_tool.is_some() && claims.mcp_args.is_some())
    {
        return false;
    }
    match &request.caller {
        Some(caller) => {
            caller.caller == call.caller
                && caller.sandbox_id == call.sandbox
                && caller.local_client.as_deref() == call.local_client
        }
        None => call.local_client.is_none() && call.caller.is_none(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use klav_core::ids::{AgentId, ProjectId, SandboxId, VaultId};
    use klav_proto::agent::{ApprovalCaller, ApprovalRequest};

    fn approval(
        tool: Option<&str>,
        args: Option<&str>,
        caller: Option<ApprovalCaller>,
    ) -> ApprovalRequest {
        ApprovalRequest {
            v: 1,
            approval_id: ApprovalId::generate(),
            agent_id: AgentId::generate(),
            agent_name: "klav-proxy".into(),
            permission: Permission::Proxy,
            vault_id: VaultId::generate(),
            project_id: ProjectId::generate(),
            item_id: None,
            reason: "credential proxy call".into(),
            claims: Claims {
                mcp_tool: tool.map(str::to_owned),
                mcp_args: args.map(str::to_owned),
                ..Claims::default()
            },
            grant_version: 1,
            requested_at: 0,
            caller,
            items: Vec::new(),
        }
    }

    fn call<'a>(
        tool: Option<&'a str>,
        args: Option<&'a str>,
        sandbox: Option<SandboxId>,
        local: Option<&'a str>,
    ) -> ProxyCall<'a> {
        ProxyCall {
            item: ItemId::generate(),
            host: "api.example.com",
            method: "POST",
            path: "/mcp",
            tags: &[],
            reason: "credential proxy call",
            sandbox,
            caller: None,
            mcp_tool: tool,
            mcp_args: args,
            local_client: local,
            upgrade: None,
            pg: None,
        }
    }

    /// ADR 0049 §5.4 (T261): what the proxy accepts as the approval behind
    /// a server's "allowed" for an MCP call.
    #[test]
    fn an_approval_fits_only_its_tool_its_arguments_unless_leased_and_its_caller() {
        let local = |name: &str| {
            Some(ApprovalCaller {
                sandbox_id: None,
                local_client: Some(name.into()),
                caller: None,
            })
        };
        let sandbox = SandboxId::generate();
        let in_sandbox = Some(ApprovalCaller {
            sandbox_id: Some(sandbox),
            local_client: None,
            caller: None,
        });
        let a = approval(Some("delete_x"), Some("A"), local("claude-code"));
        let mine = |tool, args| call(tool, args, None, Some("claude-code"));
        // The same tool, arguments and caller.
        assert!(mcp_fits(&mine(Some("delete_x"), Some("A")), &a, false));
        // Another tool, leased or not.
        assert!(!mcp_fits(&mine(Some("delete_y"), Some("A")), &a, false));
        assert!(!mcp_fits(&mine(Some("delete_y"), Some("A")), &a, true));
        // Other arguments: only under a signed lease.
        assert!(!mcp_fits(&mine(Some("delete_x"), Some("B")), &a, false));
        assert!(mcp_fits(&mine(Some("delete_x"), Some("B")), &a, true));
        // Another caller, leased or not.
        let other = call(Some("delete_x"), Some("A"), None, Some("cursor"));
        assert!(!mcp_fits(&other, &a, true));
        let from_sandbox = call(Some("delete_x"), Some("A"), Some(sandbox), None);
        assert!(!mcp_fits(&from_sandbox, &a, true));
        // A local client's call needs an approval that names it.
        let unnamed = approval(Some("delete_x"), Some("A"), None);
        assert!(!mcp_fits(
            &mine(Some("delete_x"), Some("A")),
            &unnamed,
            true
        ));
        // A sandbox's call fits its own sandbox, and one without a caller
        // (the switch was off when it was asked).
        let for_sandbox = approval(Some("delete_x"), Some("A"), in_sandbox);
        assert!(mcp_fits(&from_sandbox, &for_sandbox, false));
        assert!(!mcp_fits(
            &call(
                Some("delete_x"),
                Some("A"),
                Some(SandboxId::generate()),
                None
            ),
            &for_sandbox,
            false
        ));
        assert!(mcp_fits(&from_sandbox, &unnamed, false));
        // A tool's approval never backs a call without a tool, and the
        // other way round.
        assert!(!mcp_fits(&call(None, None, None, None), &unnamed, true));
        let plain = approval(None, None, None);
        assert!(mcp_fits(&call(None, None, None, None), &plain, false));
        // An approval naming an orchestrator caller fits only that
        // caller's call (ADR 0059 §5.2): exactly one of the approval's
        // caller fields is ever set, so a caller's approval names no
        // sandbox and no local client.
        let caller_id = AgentId::generate();
        let orchestrated = approval(
            Some("delete_x"),
            Some("A"),
            Some(ApprovalCaller {
                sandbox_id: None,
                local_client: None,
                caller: Some(caller_id),
            }),
        );
        assert!(!mcp_fits(
            &mine(Some("delete_x"), Some("A")),
            &orchestrated,
            false
        ));
        let mut as_caller = call(Some("delete_x"), Some("A"), None, None);
        as_caller.caller = Some(caller_id);
        assert!(mcp_fits(&as_caller, &orchestrated, false));
        let mut other_caller = call(Some("delete_x"), Some("A"), None, None);
        other_caller.caller = Some(AgentId::generate());
        assert!(!mcp_fits(&other_caller, &orchestrated, false));
        // A caller's call never rides on an approval that names no caller.
        assert!(!mcp_fits(&as_caller, &unnamed, false));
        assert!(!mcp_fits(&as_caller, &plain, true));
        assert!(!mcp_fits(
            &call(Some("delete_x"), Some("A"), None, None),
            &plain,
            true
        ));
    }

    /// ADR 0052 §9.6: an approval behind a Postgres statement's `2xx` must
    /// name its database, class, verbs and digest, with no HTTP fields; an
    /// HTTP call never rides on a Postgres approval, nor a session's access
    /// on any approval.
    #[test]
    fn a_postgres_approval_fits_only_its_exact_statement() {
        let verbs = vec!["DELETE".to_owned()];
        let digest = "a".repeat(43);
        let statement = PgCall {
            database: "app",
            class: Some(policy::SqlClass::Write),
            verbs: &verbs,
            sql: Some(&digest),
        };
        let mut c = call(None, None, None, None);
        c.pg = Some(statement);
        let approved = Claims {
            domain: Some("api.example.com".into()),
            pg_database: Some("app".into()),
            pg_class: Some(policy::SqlClass::Write),
            pg_verbs: verbs.clone(),
            pg_sql: Some(digest.clone()),
            ..Claims::default()
        };
        assert!(http_or_pg_fits(&c, &approved));
        let other_digest = Claims {
            pg_sql: Some("b".repeat(43)),
            ..approved.clone()
        };
        assert!(!http_or_pg_fits(&c, &other_digest));
        let other_db = Claims {
            pg_database: Some("other".into()),
            ..approved.clone()
        };
        assert!(!http_or_pg_fits(&c, &other_db));
        let with_http = Claims {
            method: Some("POST".into()),
            ..approved.clone()
        };
        assert!(!http_or_pg_fits(&c, &with_http));
        // A session's access never rides on an approval.
        let mut session = call(None, None, None, None);
        session.pg = Some(PgCall {
            database: "app",
            class: None,
            verbs: &[],
            sql: None,
        });
        assert!(!http_or_pg_fits(&session, &approved));
        assert_eq!(
            session.pg.map(|p| p.sql_class()),
            Some(policy::SqlClass::Read)
        );
        // An HTTP call never rides on a Postgres approval.
        let http = call(None, None, None, None);
        let pg_and_http = Claims {
            method: Some("POST".into()),
            path: Some("/mcp".into()),
            ..approved
        };
        assert!(!http_or_pg_fits(&http, &pg_and_http));
        let plain = Claims {
            method: Some("POST".into()),
            path: Some("/mcp".into()),
            ..Claims::default()
        };
        assert!(http_or_pg_fits(&http, &plain));
    }
}
