//! Secret requests from sandboxes against the real server (ADR 0053 §3.2,
//! §5, §7, §9, layer 3): the account's `sandbox_secret_requests` switch, a
//! credential proxy asking on behalf of one of its live sandboxes (never for
//! itself, ADR 0046), the issuer's signed opt-in, the barrier (T299, T308),
//! the caps and the folding of identical proposals (Q4, T297), expiry when
//! the sandbox ends, `update` against the proxy's `grant.items` (Q5), and
//! the person's `attach_sandbox` (Q6, T301). Runs on SQLite, and on
//! Postgres when `KLAV_TEST_DATABASE_URL` says so.
//!
//! "Safe with older clients": with the switch off (the default for every
//! account), every answer an older client, proxy or agent can get is what it
//! was. The only new answer, `400 sandbox_secret_requests_off`, goes only to
//! a request that names a sandbox, a decision with `attach_sandbox` or a
//! `v: 6` grant, which only a new client or proxy sends.

mod common;

use std::sync::Arc;

use common::TestServer;
use common::agent::{TestAgent, now_ms};
use common::client::Session;
use common::vault::{TestProject, TestVault, login_item};
use klav_core::crypto::agent::{
    self, SecretRequestDecisionToSign, body_digest, seal_secret_request,
};
use klav_core::crypto::keys::ItemKey;
use klav_core::crypto::sandbox::{RevokeScope, RevokeToSign, sign_revoke};
use klav_core::ids::{AgentId, ItemId, SandboxId, SecretRequestId};
use klav_core::model::ItemKind;
use klav_core::policy::{
    DomainPattern, Effect, HttpMethod, PathPrefix, Permission, Policy, Rule, Scope,
};
use klav_core::secret_request::{
    SECRET_REQUEST_FORMAT_VERSION, SecretRequestDecision, SecretRequestMode, SecretRequestProposal,
    SecretRequestStatus,
};
use klav_proto::agent::{
    GRANT_PAYLOAD_VERSION_SANDBOX_REQUESTS, GRANT_PAYLOAD_VERSION_SANDBOXES, GrantPayload,
    IssuerGrant, ProxyProfile, SandboxIssuer, SandboxProxy, SandboxSecretRequestsSwitch,
    SignedGrant,
};
use klav_proto::audit::{AuditEvent, AuditPage};
use klav_proto::sandbox::{SandboxIssue, SandboxRevoke};
use klav_proto::secret_request::{
    CreateSecretRequest, DecideSecretRequest, MAX_PENDING_PROXY_SECRET_REQUESTS,
    MAX_PENDING_SANDBOX_SECRET_REQUESTS, MAX_SANDBOX_SECRET_REQUESTS_PER_HOUR,
    PendingSecretRequest, SECRET_REQUEST_TTL_MS, SecretRequestInfo, SecretRequestState,
};
use klav_proto::{Blob, ErrorBody, ErrorCode};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

const RAILWAY: &str = "backboard.railway.app";
const HOUR_MS: i64 = 60 * 60 * 1000;
const PATH: &str = "/v1/agent/secret-requests";

struct World {
    server: Arc<TestServer>,
    ana: Session,
    vault: TestVault,
    project: TestProject,
    proxy: TestAgent,
    issuer: TestAgent,
    /// An agent with a project grant: never a proxy.
    plain: TestAgent,
    /// The proxy's per-item grant, before any issuer.
    proxy_v2: GrantPayload,
    /// The item behind the proxy's `railway` profile, and its key.
    railway: ItemId,
    railway_key: ItemKey,
    /// An item of the same project the proxy was never granted.
    other: ItemId,
    /// The next version of the proxy's grant.
    proxy_version: std::sync::atomic::AtomicU64,
}

fn rule(permission: Permission, effect: Effect, scope: Scope) -> Rule {
    Rule {
        scope,
        ..Rule::new(permission, effect)
    }
}

async fn world() -> World {
    // Rate limits no test of many calls reaches.
    let server = Arc::new(
        TestServer::start_with(|config| {
            config.rate_limit.account_per_minute = 100_000;
            config.rate_limit.account_burst = 100_000;
            config.rate_limit.ip_per_minute = 100_000;
            config.rate_limit.ip_burst = 100_000;
        })
        .await,
    );
    let email = "ana@example.com";
    let ana = server
        .login(&server.signup(email, "pw").await, "laptop")
        .await;
    let vault = server.create_vault(&ana).await;
    let project = server.create_project(&ana, &vault).await;
    let railway = login_item("Railway", "ana", "railway-token");
    let (key, _) = server.create_item(&ana, &vault, &project, &railway).await;
    let other = login_item("Other", "ana", "other-token");
    server.create_item(&ana, &vault, &project, &other).await;
    let proxy = TestAgent::new();
    let issuer = TestAgent::new();
    let plain = TestAgent::new();
    for (agent, name) in [(&proxy, "proxy"), (&issuer, "t3-code"), (&plain, "plain")] {
        server.register_agent_ok(agent, email, name).await;
    }
    let mut rules = vec![rule(
        Permission::Proxy,
        Effect::Allow,
        Scope {
            items: vec![railway.id()],
            domains: vec![DomainPattern::parse(RAILWAY).expect("host")],
            methods: vec![HttpMethod::parse("POST").expect("method")],
            path_prefixes: vec![PathPrefix::parse("/graphql").expect("prefix")],
            ..Scope::default()
        },
    )];
    rules.extend(
        [Permission::Reveal, Permission::Inject, Permission::Fill]
            .into_iter()
            .map(|p| rule(p, Effect::Deny, Scope::default())),
    );
    let signed = TestServer::build_item_grant(
        &ana,
        &proxy,
        1,
        Policy {
            rules,
            expires_at: None,
        },
        &[(&vault, &project, railway.id(), &key)],
        vec![ProxyProfile {
            name: "railway".into(),
            item_id: Some(railway.id()),
            field: None,
            header: "authorization".into(),
            prefix: "Bearer ".into(),
            upstream: format!("https://{RAILWAY}"),
            rate_per_minute: None,
            mcp: None,
            tunnel: None,
            pg: None,
            oauth: None,
            caller_only: false,
            auth_none: false,
            bridge: None,
            request_timeout_secs: None,
        }],
    );
    let proxy_v2: GrantPayload = serde_json::from_slice(signed.payload.as_bytes()).expect("grant");
    let w = World {
        server,
        ana,
        vault,
        project,
        proxy,
        issuer,
        plain,
        proxy_v2,
        railway: railway.id(),
        railway_key: key,
        other: other.id(),
        proxy_version: std::sync::atomic::AtomicU64::new(2),
    };
    w.post_ok(&w.proxy, &signed).await;
    let plain_grant = TestServer::build_grant(
        &w.ana,
        &w.plain,
        1,
        Policy {
            rules: vec![Rule::new(Permission::Inject, Effect::Allow)],
            expires_at: None,
        },
        &[(&w.vault, &w.project)],
    );
    w.post_ok(&w.plain, &plain_grant).await;
    // The issuer's grant names the proxy.
    let issuer = GrantPayload {
        v: GRANT_PAYLOAD_VERSION_SANDBOXES,
        account_id: w.ana.account_id,
        agent_id: w.issuer.id,
        version: 1,
        issued_at: now_ms(),
        policy: Policy::default(),
        projects: Vec::new(),
        items: Vec::new(),
        profiles: Vec::new(),
        issuers: Vec::new(),
        sandbox: Some(IssuerGrant {
            proxy: Some(SandboxProxy {
                agent_id: w.proxy.id,
                public_identity: Blob::new(w.proxy.keys.public().encode().to_vec()),
                url: "tls://proxy.example.com:8443".into(),
            }),
        }),
        local_clients: Vec::new(),
        released: Vec::new(),
        bridges: Vec::new(),
        callers: Vec::new(),
        bridge: None,
    };
    w.post_ok(
        &w.issuer,
        &TestServer::sign_payload(&w.ana, &w.issuer, &issuer),
    )
    .await;
    w
}

async fn code(res: reqwest::Response) -> (StatusCode, ErrorCode) {
    let status = res.status();
    let body: ErrorBody = res.json().await.expect("error body");
    (status, body.error)
}

impl World {
    async fn post_ok(&self, agent: &TestAgent, grant: &SignedGrant) {
        let res = self.server.post_grant(&self.ana, agent, grant).await;
        assert!(
            res.status().is_success(),
            "{}",
            res.text().await.expect("body")
        );
    }

    /// The proxy's grant listing the issuer with `railway`, at most an hour,
    /// `max_live` sandboxes, and the opt-in when `opt_in` (`v: 6`), signed
    /// and posted. The response, for the tests of the switch.
    async fn proxy_grant(&self, opt_in: bool, max_live: u32) -> reqwest::Response {
        let version = self.proxy_version.load(std::sync::atomic::Ordering::SeqCst);
        let proxy = GrantPayload {
            v: if opt_in {
                GRANT_PAYLOAD_VERSION_SANDBOX_REQUESTS
            } else {
                GRANT_PAYLOAD_VERSION_SANDBOXES
            },
            version,
            issued_at: now_ms(),
            issuers: vec![SandboxIssuer {
                agent_id: self.issuer.id,
                public_identity: Blob::new(self.issuer.keys.public().encode().to_vec()),
                profiles: vec!["railway".into()],
                max_ttl_secs: 3600,
                max_live,
                secret_requests: opt_in,
            }],
            ..self.proxy_v2.clone()
        };
        proxy.check_format().expect("a well-formed grant");
        let res = self
            .server
            .post_grant(
                &self.ana,
                &self.proxy,
                &TestServer::sign_payload(&self.ana, &self.proxy, &proxy),
            )
            .await;
        // Only a grant the server took uses its version.
        if res.status().is_success() {
            self.proxy_version
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        res
    }

    async fn make_issuer(&self, opt_in: bool, max_live: u32) {
        let res = self.proxy_grant(opt_in, max_live).await;
        assert!(
            res.status().is_success(),
            "{}",
            res.text().await.expect("body")
        );
    }

    async fn switch(&self) -> SandboxSecretRequestsSwitch {
        let res = self
            .server
            .get_auth(&self.ana, "/v1/account/sandbox-secret-requests")
            .send()
            .await
            .expect("switch");
        assert_eq!(res.status(), StatusCode::OK);
        res.json().await.expect("switch")
    }

    async fn turn_on(&self) -> SandboxSecretRequestsSwitch {
        let res = self
            .server
            .post_auth(&self.ana, "/v1/account/sandbox-secret-requests")
            .json(&json!({}))
            .send()
            .await
            .expect("switch");
        assert_eq!(res.status(), StatusCode::OK);
        res.json().await.expect("switch")
    }

    /// The switch on and an issuer that opted in.
    async fn ready(&self, max_live: u32) {
        self.turn_on().await;
        self.make_issuer(true, max_live).await;
    }

    /// Issues a sandbox of the issuer ending at `expires_at`.
    async fn issue_until(&self, expires_at: i64) -> SandboxId {
        let id = SandboxId::generate();
        let body = serde_json::to_value(SandboxIssue {
            sandbox_id: id,
            issuer_id: self.issuer.id,
            label: "chat-123".into(),
            profiles: vec!["railway".into()],
            expires_at,
        })
        .expect("body");
        let res = self
            .server
            .agent_call(
                &self.proxy,
                Method::POST,
                "/v1/agent/sandboxes",
                Some(&body),
            )
            .await;
        assert_eq!(
            res.status(),
            StatusCode::NO_CONTENT,
            "{}",
            res.text().await.expect("body")
        );
        id
    }

    async fn issue(&self) -> SandboxId {
        self.issue_until(now_ms() + HOUR_MS).await
    }

    async fn end(&self, id: SandboxId, reason: &str) {
        let res = self
            .server
            .agent_call(
                &self.proxy,
                Method::POST,
                &format!("/v1/agent/sandboxes/{id}/revoked"),
                Some(&json!({ "reason": reason })),
            )
            .await;
        assert_eq!(res.status(), StatusCode::NO_CONTENT);
    }

    async fn person_revokes(&self, scope: RevokeScope) {
        let at = now_ms();
        let signature = sign_revoke(
            &self.ana.identity,
            &RevokeToSign {
                account: self.ana.account_id,
                proxy: self.proxy.id,
                scope,
                at_ms: u64::try_from(at).expect("time"),
            },
        );
        let body = SandboxRevoke {
            proxy_id: self.proxy.id,
            scope: match scope {
                RevokeScope::All => "all".into(),
                RevokeScope::Sandbox(id) => id.to_string(),
            },
            at,
            signature: Blob::new(signature.to_bytes().to_vec()),
        };
        let res = self
            .server
            .post_auth(&self.ana, "/v1/sandboxes/revoke")
            .json(&body)
            .send()
            .await
            .expect("revoke");
        assert_eq!(res.status(), StatusCode::OK);
    }

    /// A request sealed for the account by `agent`, for `sandbox` when
    /// given; `title` tells proposals apart (their digests differ).
    fn request(
        &self,
        agent: &TestAgent,
        sandbox: Option<SandboxId>,
        mode: SecretRequestMode,
        target: Option<ItemId>,
        title: &str,
    ) -> (CreateSecretRequest, [u8; 32]) {
        let id = SecretRequestId::generate();
        let create = mode == SecretRequestMode::Create;
        let proposal = SecretRequestProposal {
            v: SECRET_REQUEST_FORMAT_VERSION,
            mode,
            kind: create.then_some(ItemKind::ApiKey),
            title: create.then(|| title.into()),
            // A sandbox knows no vault or project (ADR 0053 §3.1).
            vault_id: sandbox.is_none().then_some(self.vault.id),
            project_id: sandbox.is_none().then_some(self.project.id),
            target_item_id: target,
            field: "api_key".into(),
            placeholder: None,
            setup_url: None,
            base_url: create.then(|| "https://api.example.com".into()),
            urls: vec![],
            notes: (!create).then(|| title.into()),
            proxy_proposal: None,
            // The proxy names the sandbox inside the sealed proposal too
            // (ADR 0053 layer 4).
            env_link: None,
            sandbox_id: sandbox,
        };
        let canonical = serde_json::to_vec(&proposal).expect("test");
        let digest = body_digest(&canonical);
        let blob = seal_secret_request(
            self.ana.identity.public(),
            self.ana.account_id,
            agent.id,
            id,
            &canonical,
        )
        .expect("test");
        (
            CreateSecretRequest {
                id,
                mode,
                target_item_id: target,
                reason: "the deploy needs it".into(),
                proposal_digest: Blob::new(digest.to_vec()),
                proposal_blob: Blob::new(blob),
                sandbox,
            },
            digest,
        )
    }

    fn sandbox_request(&self, sandbox: SandboxId, title: &str) -> (CreateSecretRequest, [u8; 32]) {
        self.request(
            &self.proxy,
            Some(sandbox),
            SecretRequestMode::Create,
            None,
            title,
        )
    }

    async fn send(&self, agent: &TestAgent, req: &CreateSecretRequest) -> reqwest::Response {
        self.server
            .agent_call(
                agent,
                Method::POST,
                PATH,
                Some(&serde_json::to_value(req).expect("body")),
            )
            .await
    }

    /// Sends `req` from the proxy and expects `202`; the answer.
    async fn ask(&self, req: &CreateSecretRequest) -> PendingSecretRequest {
        let res = self.send(&self.proxy, req).await;
        assert_eq!(
            res.status(),
            StatusCode::ACCEPTED,
            "{}",
            res.text().await.expect("body")
        );
        res.json().await.expect("pending")
    }

    async fn info(&self, id: SecretRequestId) -> SecretRequestInfo {
        let res = self
            .server
            .get_auth(&self.ana, &format!("/v1/secret-requests/{id}"))
            .send()
            .await
            .expect("info");
        assert_eq!(res.status(), StatusCode::OK);
        res.json().await.expect("info")
    }

    async fn decide(
        &self,
        id: SecretRequestId,
        agent: AgentId,
        digest: &[u8; 32],
        decision: &SecretRequestDecision,
    ) -> reqwest::Response {
        let decided_at = now_ms();
        let bytes = serde_json::to_vec(decision).expect("test");
        let sig = agent::sign_secret_request_decision(
            &self.ana.identity,
            &SecretRequestDecisionToSign {
                request: id,
                agent,
                proposal_digest: digest,
                decision: &bytes,
                decided_at_ms: u64::try_from(decided_at).expect("test"),
            },
        );
        self.server
            .post_auth(&self.ana, &format!("/v1/secret-requests/{id}/decide"))
            .json(&DecideSecretRequest {
                decision: Blob::new(bytes),
                signature: Blob::new(sig.to_bytes().to_vec()),
                decided_at,
            })
            .send()
            .await
            .expect("decide")
    }

    async fn deny(&self, id: SecretRequestId, digest: &[u8; 32]) {
        let res = self
            .decide(
                id,
                self.proxy.id,
                digest,
                &decision(id, self.proxy.id, None, None),
            )
            .await;
        assert_eq!(res.status(), StatusCode::OK);
    }

    async fn chain(&self) -> Vec<AuditEvent> {
        let page: AuditPage = self
            .server
            .get_auth(&self.ana, "/v1/audit?after=0")
            .send()
            .await
            .expect("request")
            .json()
            .await
            .expect("page");
        page.entries
            .iter()
            .map(|e| serde_json::from_slice(e.event.as_bytes()).expect("event"))
            .collect()
    }

    async fn blob_of(&self, id: SecretRequestId) -> Option<Vec<u8>> {
        let db = self.server.raw_db().await;
        sqlx::query_scalar("SELECT proposal_blob FROM secret_requests WHERE id = $1")
            .bind(id.to_string())
            .fetch_one(&db)
            .await
            .expect("blob")
    }

    async fn me(&self, agent: &TestAgent) -> Value {
        let res = self
            .server
            .agent_call(agent, Method::GET, "/v1/agent/me", None)
            .await;
        assert_eq!(res.status(), StatusCode::OK);
        res.json().await.expect("me")
    }

    async fn pause_issuer(&self, pause: bool) {
        use klav_core::crypto::agent::{PauseScope, PauseToSign, sign_pause};
        use klav_proto::agent::{PauseAgents, PauseState};
        let at = now_ms();
        let signature = sign_pause(
            &self.ana.identity,
            &PauseToSign {
                account: self.ana.account_id,
                scope: PauseScope::Agent(self.issuer.id),
                pause,
                at_ms: u64::try_from(at).expect("time"),
                until_ms: 0,
            },
        );
        let res = self
            .server
            .post_auth(&self.ana, &format!("/v1/agents/{}/pause", self.issuer.id))
            .json(&PauseAgents {
                state: if pause {
                    PauseState::Pause
                } else {
                    PauseState::Resume
                },
                at,
                until: 0,
                signature: Blob::new(signature.to_bytes().to_vec()),
            })
            .send()
            .await
            .expect("pause");
        assert!(res.status().is_success());
    }
}

/// A decision on a proxy's request: denied without a profile, fulfilled
/// with `proxy_profile` (and `attach` when given) otherwise.
fn decision(
    id: SecretRequestId,
    agent: AgentId,
    profile: Option<&str>,
    attach: Option<SandboxId>,
) -> SecretRequestDecision {
    SecretRequestDecision {
        v: SECRET_REQUEST_FORMAT_VERSION,
        request_id: id,
        agent_id: agent,
        status: if profile.is_some() {
            SecretRequestStatus::Fulfilled
        } else {
            SecretRequestStatus::Denied
        },
        in_grant: false,
        vault_id: None,
        project_id: None,
        item_id: None,
        field: profile.map(|_| "api_key".into()),
        proxy_profile: profile.map(str::to_owned),
        env_linked: None,
        attach_sandbox: attach,
    }
}

/// ADR 0053 §9, switch off (every account's default): the new answer goes
/// only to the new bytes, and every other answer is what it was.
#[tokio::test]
async fn with_the_switch_off_only_the_new_bytes_are_refused() {
    let w = world().await;
    assert_eq!(
        w.switch().await,
        SandboxSecretRequestsSwitch {
            sandbox_secret_requests: false,
            since: None
        }
    );
    // `v: 6` waits for the switch; the same issuer without the opt-in is a
    // `v: 3` grant, as before.
    assert_eq!(
        code(w.proxy_grant(true, 3).await).await,
        (StatusCode::BAD_REQUEST, ErrorCode::SandboxSecretRequestsOff)
    );
    w.make_issuer(false, 3).await;
    let sandbox = w.issue().await;
    assert!(
        w.me(&w.proxy)
            .await
            .get("sandbox_secret_requests")
            .is_none()
    );

    // The proxy on behalf of a sandbox, and any agent naming one.
    let (req, _) = w.sandbox_request(sandbox, "Maple key");
    assert_eq!(
        code(w.send(&w.proxy, &req).await).await,
        (StatusCode::BAD_REQUEST, ErrorCode::SandboxSecretRequestsOff)
    );
    let (mut req, _) = w.request(&w.plain, None, SecretRequestMode::Create, None, "Maple key");
    req.sandbox = Some(sandbox);
    assert_eq!(
        code(w.send(&w.plain, &req).await).await,
        (StatusCode::BAD_REQUEST, ErrorCode::SandboxSecretRequestsOff)
    );
    // The proxy for itself: ADR 0046's `403`, as before.
    let (req, _) = w.request(&w.proxy, None, SecretRequestMode::Create, None, "Maple key");
    assert_eq!(
        code(w.send(&w.proxy, &req).await).await,
        (StatusCode::FORBIDDEN, ErrorCode::Forbidden)
    );
    // A non-proxy agent's request is ADR 0046's, without the sandbox fields.
    let (req, _) = w.request(&w.plain, None, SecretRequestMode::Create, None, "Maple key");
    let res = w.send(&w.plain, &req).await;
    assert_eq!(res.status(), StatusCode::ACCEPTED);
    let text = serde_json::to_string(&w.info(req.id).await).expect("json");
    assert!(!text.contains("sandbox"), "{text}");
    let created = w
        .chain()
        .await
        .into_iter()
        .find(|e| e.action == "secret_request.created")
        .expect("created");
    assert!(created.sandbox_id.is_none());
    let db = w.server.raw_db().await;
    let stored: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM secret_requests WHERE sandbox_id IS NOT NULL")
            .fetch_one(&db)
            .await
            .expect("count");
    assert_eq!(stored, 0);
}

/// ADR 0053 §9: the switch goes on from the person's session, once, and
/// nothing turns it off; `/v1/agent/me` says so only then.
#[tokio::test]
async fn the_switch_turns_on_once_and_shows_in_agent_me() {
    let w = world().await;
    let on = w.turn_on().await;
    assert!(on.sandbox_secret_requests);
    let since = on.since.expect("since");
    let again = w.turn_on().await;
    assert_eq!(again.since, Some(since));
    assert_eq!(w.switch().await, again);
    assert_eq!(w.me(&w.proxy).await["sandbox_secret_requests"], json!(true));
    // A `v: 6` grant goes through now.
    w.make_issuer(true, 3).await;
    // An agent can't turn it on: the route is the person's.
    let res = w
        .server
        .agent_call(
            &w.proxy,
            Method::POST,
            "/v1/account/sandbox-secret-requests",
            Some(&json!({})),
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

/// ADR 0046's ban holds with the switch on: a proxy never asks for itself,
/// and only a proxy names a sandbox.
#[tokio::test]
async fn a_proxy_still_never_asks_for_itself() {
    let w = world().await;
    w.ready(3).await;
    let sandbox = w.issue().await;
    let (req, _) = w.request(&w.proxy, None, SecretRequestMode::Create, None, "Maple key");
    assert_eq!(
        code(w.send(&w.proxy, &req).await).await,
        (StatusCode::FORBIDDEN, ErrorCode::Forbidden)
    );
    let (mut req, _) = w.request(&w.plain, None, SecretRequestMode::Create, None, "Maple key");
    req.sandbox = Some(sandbox);
    assert_eq!(
        code(w.send(&w.plain, &req).await).await,
        (StatusCode::BAD_REQUEST, ErrorCode::BadRequest)
    );
    // A body that doesn't parse from a proxy is the same `403` as before.
    let res = w
        .server
        .agent_call(&w.proxy, Method::POST, PATH, Some(&json!({ "nope": 1 })))
        .await;
    assert_eq!(
        code(res).await,
        (StatusCode::FORBIDDEN, ErrorCode::Forbidden)
    );
}

/// Q3 (a): only sandboxes of an issuer the person signed `secret_requests`
/// for may ask.
#[tokio::test]
async fn an_issuer_without_the_opt_in_is_refused() {
    let w = world().await;
    w.turn_on().await;
    w.make_issuer(false, 3).await;
    let sandbox = w.issue().await;
    let (req, _) = w.sandbox_request(sandbox, "Maple key");
    assert_eq!(
        code(w.send(&w.proxy, &req).await).await,
        (StatusCode::FORBIDDEN, ErrorCode::Forbidden)
    );
    // The person opts the issuer in: the same sandbox may ask.
    w.make_issuer(true, 3).await;
    w.ask(&req).await;
}

/// The barrier (T299, T308): an unknown, ended, revoked or paused sandbox
/// raises no card; a live one does, named with its label.
#[tokio::test]
async fn only_a_live_sandbox_of_this_proxy_may_ask() {
    let w = world().await;
    w.ready(5).await;
    // Never logged by this proxy.
    let (req, _) = w.sandbox_request(SandboxId::generate(), "Maple key");
    assert_eq!(
        code(w.send(&w.proxy, &req).await).await,
        (StatusCode::FORBIDDEN, ErrorCode::SandboxRevoked)
    );
    // Ended by the proxy.
    let ended = w.issue().await;
    w.end(ended, "stop").await;
    let (req, _) = w.sandbox_request(ended, "Maple key");
    assert_eq!(
        code(w.send(&w.proxy, &req).await).await,
        (StatusCode::FORBIDDEN, ErrorCode::SandboxRevoked)
    );
    // Revoked by the person.
    let revoked = w.issue().await;
    w.person_revokes(RevokeScope::Sandbox(revoked)).await;
    let (req, _) = w.sandbox_request(revoked, "Maple key");
    assert_eq!(
        code(w.send(&w.proxy, &req).await).await,
        (StatusCode::FORBIDDEN, ErrorCode::SandboxRevoked)
    );
    // Expired, with no end recorded (a proxy that died before its `ttl`).
    let expired = w.issue().await;
    let db = w.server.raw_db().await;
    sqlx::query("UPDATE sandboxes SET expires_at = $1 WHERE id = $2")
        .bind(now_ms() - 1000)
        .bind(expired.to_string())
        .execute(&db)
        .await
        .expect("expire");
    let (req, _) = w.sandbox_request(expired, "Maple key");
    assert_eq!(
        code(w.send(&w.proxy, &req).await).await,
        (StatusCode::FORBIDDEN, ErrorCode::SandboxRevoked)
    );
    // Its issuer paused.
    let live = w.issue().await;
    w.pause_issuer(true).await;
    let (req, _) = w.sandbox_request(live, "Maple key");
    assert_eq!(
        code(w.send(&w.proxy, &req).await).await,
        (StatusCode::FORBIDDEN, ErrorCode::AgentsPaused)
    );
    w.pause_issuer(false).await;
    let stored: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM secret_requests")
        .fetch_one(&db)
        .await
        .expect("count");
    assert_eq!(stored, 0);

    // Live: stored with its sandbox, which the person's list shows.
    let pending = w.ask(&req).await;
    let info = w.info(pending.request_id).await;
    assert_eq!(info.sandbox_id, Some(live));
    assert_eq!(info.sandbox_label.as_deref(), Some("chat-123"));
    assert_eq!(info.agent_id, w.proxy.id);
    assert!(info.proposal_blob.is_some());
    // The proxy reads it back with the sandbox (§3.2), without the blob.
    let res = w
        .server
        .agent_call(
            &w.proxy,
            Method::GET,
            &format!("{PATH}/{}", pending.request_id),
            None,
        )
        .await;
    let back: SecretRequestInfo = res.json().await.expect("info");
    assert_eq!(back.sandbox_id, Some(live));
    assert!(back.proposal_blob.is_none());
    // The log names the sandbox on the created event (server-attested, the
    // signed body is not kept).
    let created = w
        .chain()
        .await
        .into_iter()
        .find(|e| e.action == "secret_request.created")
        .expect("created");
    assert_eq!(created.sandbox_id, Some(live));
    assert_eq!(created.agent_id, Some(w.proxy.id));
    assert!(created.agent_proof.expect("proof").body.is_none());
}

/// A sandbox's request never outlives it.
#[tokio::test]
async fn a_request_ends_with_its_sandbox_at_the_latest() {
    let w = world().await;
    w.ready(3).await;
    let soon = now_ms() + 10 * 60 * 1000;
    let short = w.issue_until(soon).await;
    let (req, _) = w.sandbox_request(short, "Maple key");
    assert_eq!(w.ask(&req).await.expires_at, soon);
    let long = w.issue().await;
    let (req, _) = w.sandbox_request(long, "Maple key");
    let pending = w.ask(&req).await;
    assert!(pending.expires_at <= now_ms() + SECRET_REQUEST_TTL_MS);
    assert!(pending.expires_at > soon);
}

/// Q4: identical proposals fold into one card; 2 pending per sandbox.
#[tokio::test]
async fn identical_proposals_fold_and_a_sandbox_holds_two() {
    let w = world().await;
    w.ready(3).await;
    let a = w.issue().await;
    let b = w.issue().await;
    let (first, _) = w.sandbox_request(a, "Maple key");
    let one = w.ask(&first).await;
    // The same proposal under a new ID is the same card.
    let (again, _) = w.sandbox_request(a, "Maple key");
    assert_eq!(again.proposal_digest, first.proposal_digest);
    let folded = w.ask(&again).await;
    assert_eq!(folded, one);
    // Another sandbox's identical proposal is its own card.
    let (other, _) = w.sandbox_request(b, "Maple key");
    assert_ne!(w.ask(&other).await.request_id, one.request_id);
    // A second card for `a`, then the cap.
    let (second, _) = w.sandbox_request(a, "Linear key");
    w.ask(&second).await;
    assert_eq!(MAX_PENDING_SANDBOX_SECRET_REQUESTS, 2);
    let (third, _) = w.sandbox_request(a, "GitHub token");
    assert_eq!(
        code(w.send(&w.proxy, &third).await).await,
        (StatusCode::TOO_MANY_REQUESTS, ErrorCode::TooManyRequests)
    );
    // Folding still answers at the cap: no new card, the open one.
    let (fourth, _) = w.sandbox_request(a, "Maple key");
    assert_eq!(w.ask(&fourth).await, one);
    // One `secret_request.created` per card.
    let created = w
        .chain()
        .await
        .iter()
        .filter(|e| e.action == "secret_request.created")
        .count();
    assert_eq!(created, 3);
}

/// Q4: 10 pending across the proxy's sandboxes.
#[tokio::test]
async fn a_proxy_holds_ten_across_its_sandboxes() {
    let w = world().await;
    w.ready(6).await;
    assert_eq!(MAX_PENDING_PROXY_SECRET_REQUESTS, 10);
    for _ in 0..5 {
        let sandbox = w.issue().await;
        for title in ["Maple key", "Linear key"] {
            let (req, _) = w.sandbox_request(sandbox, title);
            w.ask(&req).await;
        }
    }
    let sixth = w.issue().await;
    let (req, _) = w.sandbox_request(sixth, "Maple key");
    assert_eq!(
        code(w.send(&w.proxy, &req).await).await,
        (StatusCode::TOO_MANY_REQUESTS, ErrorCode::TooManyRequests)
    );
}

/// Q4: 6 created per sandbox per hour, decided or not.
#[tokio::test]
async fn a_sandbox_creates_six_an_hour() {
    let w = world().await;
    w.ready(3).await;
    let sandbox = w.issue().await;
    assert_eq!(MAX_SANDBOX_SECRET_REQUESTS_PER_HOUR, 6);
    for n in 0..6 {
        let (req, digest) = w.sandbox_request(sandbox, &format!("Key {n}"));
        let pending = w.ask(&req).await;
        w.deny(pending.request_id, &digest).await;
    }
    let (req, _) = w.sandbox_request(sandbox, "Key 6");
    let res = w.send(&w.proxy, &req).await;
    let retry: u64 = res
        .headers()
        .get("retry-after")
        .expect("retry-after")
        .to_str()
        .expect("text")
        .parse()
        .expect("secs");
    assert!(retry > 3000 && retry <= 3600, "{retry}");
    assert_eq!(
        code(res).await,
        (StatusCode::TOO_MANY_REQUESTS, ErrorCode::TooManyRequests)
    );
    // Another sandbox has its own hour.
    let other = w.issue().await;
    let (req, _) = w.sandbox_request(other, "Key 6");
    w.ask(&req).await;
}

/// §3.2, T308: the proxy's end and the person's revocation expire the
/// sandbox's pending requests and drop their blobs.
#[tokio::test]
async fn a_sandbox_end_expires_its_pending_requests() {
    let w = world().await;
    w.ready(4).await;
    let stopped = w.issue().await;
    let revoked = w.issue().await;
    let all_a = w.issue().await;
    let all_b = w.issue().await;
    let mut ids = Vec::new();
    for sandbox in [stopped, revoked, all_a, all_b] {
        let (req, _) = w.sandbox_request(sandbox, "Maple key");
        ids.push((sandbox, w.ask(&req).await.request_id));
    }
    // A non-proxy agent's request is untouched by any of it.
    let (plain, _) = w.request(&w.plain, None, SecretRequestMode::Create, None, "Maple key");
    assert_eq!(
        w.send(&w.plain, &plain).await.status(),
        StatusCode::ACCEPTED
    );

    w.end(stopped, "stop").await;
    let state = |info: SecretRequestInfo| info.status;
    assert_eq!(state(w.info(ids[0].1).await), SecretRequestState::Expired);
    assert!(w.blob_of(ids[0].1).await.is_none());
    assert_eq!(state(w.info(ids[1].1).await), SecretRequestState::Pending);

    w.person_revokes(RevokeScope::Sandbox(revoked)).await;
    assert_eq!(state(w.info(ids[1].1).await), SecretRequestState::Expired);
    assert!(w.blob_of(ids[1].1).await.is_none());
    assert_eq!(state(w.info(ids[2].1).await), SecretRequestState::Pending);

    w.person_revokes(RevokeScope::All).await;
    for (_, id) in &ids[2..] {
        assert_eq!(state(w.info(*id).await), SecretRequestState::Expired);
        assert!(w.blob_of(*id).await.is_none());
    }
    assert_eq!(state(w.info(plain.id).await), SecretRequestState::Pending);
    // A waiting proxy sees the end at once.
    let res = w
        .server
        .agent_call(
            &w.proxy,
            Method::GET,
            &format!("{PATH}/{}?wait=10", ids[0].1),
            None,
        )
        .await;
    let info: SecretRequestInfo = res.json().await.expect("info");
    assert_eq!(info.status, SecretRequestState::Expired);
}

/// Q5 (a): a sandbox updates an item of the proxy's grant; any other item
/// is the same `404` as an unknown one (T236, T302).
#[tokio::test]
async fn update_takes_only_items_of_the_proxys_grant() {
    let w = world().await;
    w.ready(3).await;
    let sandbox = w.issue().await;
    let update = |item| {
        w.request(
            &w.proxy,
            Some(sandbox),
            SecretRequestMode::Update,
            Some(item),
            "rotated",
        )
    };
    let (req, _) = update(w.railway);
    let pending = w.ask(&req).await;
    assert_eq!(
        w.info(pending.request_id).await.target_item_id,
        Some(w.railway)
    );
    for item in [w.other, ItemId::generate()] {
        let (req, _) = update(item);
        assert_eq!(
            code(w.send(&w.proxy, &req).await).await,
            (StatusCode::NOT_FOUND, ErrorCode::NotFound)
        );
    }
}

/// Q6 (a), T301, T308: `attach_sandbox` only on a sandbox's request, only
/// equal to its sandbox and only while it lives.
#[tokio::test]
async fn attach_sandbox_names_the_live_sandbox_that_asked() {
    let w = world().await;
    w.ready(3).await;
    let sandbox = w.issue().await;
    let other = w.issue().await;
    let (req, digest) = w.sandbox_request(sandbox, "Maple key");
    let id = w.ask(&req).await.request_id;
    let refused = |res: reqwest::Response| async move { code(res).await };

    // Another sandbox: refused.
    let wrong = decision(id, w.proxy.id, Some("maple"), Some(other));
    assert_eq!(
        refused(w.decide(id, w.proxy.id, &digest, &wrong).await).await,
        (StatusCode::BAD_REQUEST, ErrorCode::BadRequest)
    );
    // `in_grant: true` on a sandbox's request: refused.
    let mut in_grant = decision(id, w.proxy.id, Some("maple"), None);
    in_grant.in_grant = true;
    in_grant.vault_id = Some(w.vault.id);
    in_grant.project_id = Some(w.project.id);
    in_grant.item_id = Some(ItemId::generate());
    assert_eq!(
        refused(w.decide(id, w.proxy.id, &digest, &in_grant).await).await,
        (StatusCode::BAD_REQUEST, ErrorCode::BadRequest)
    );
    assert_eq!(w.info(id).await.status, SecretRequestState::Pending);
    // The sandbox that asked, live: accepted, signed bytes kept.
    let right = decision(id, w.proxy.id, Some("maple"), Some(sandbox));
    let res = w.decide(id, w.proxy.id, &digest, &right).await;
    assert_eq!(res.status(), StatusCode::OK);
    let info: SecretRequestInfo = res.json().await.expect("info");
    assert_eq!(info.status, SecretRequestState::Fulfilled);
    let kept: SecretRequestDecision =
        serde_json::from_slice(info.decision.expect("decision").as_bytes()).expect("decision");
    assert_eq!(kept.attach_sandbox, Some(sandbox));

    // On a request that names no sandbox: refused.
    let (plain, plain_digest) =
        w.request(&w.plain, None, SecretRequestMode::Create, None, "Maple key");
    assert_eq!(
        w.send(&w.plain, &plain).await.status(),
        StatusCode::ACCEPTED
    );
    let attach = decision(plain.id, w.plain.id, Some("maple"), Some(sandbox));
    assert_eq!(
        refused(w.decide(plain.id, w.plain.id, &plain_digest, &attach).await).await,
        (StatusCode::BAD_REQUEST, ErrorCode::BadRequest)
    );

    // Once the sandbox ends its request is gone, attach or not.
    let (late, late_digest) = w.sandbox_request(other, "Linear key");
    let late_id = w.ask(&late).await.request_id;
    w.end(other, "stop").await;
    let attach = decision(late_id, w.proxy.id, Some("linear"), Some(other));
    assert_eq!(
        refused(w.decide(late_id, w.proxy.id, &late_digest, &attach).await).await,
        (StatusCode::CONFLICT, ErrorCode::Conflict)
    );
}

/// T308: an attach is refused for a sandbox that ended while its request
/// still read as pending, under the lock its end takes.
#[tokio::test]
async fn attach_to_an_ended_sandbox_is_refused_under_the_lock() {
    let w = world().await;
    w.ready(3).await;
    let sandbox = w.issue().await;
    let (req, digest) = w.sandbox_request(sandbox, "Maple key");
    let id = w.ask(&req).await.request_id;
    // The sandbox's end recorded, its request left pending: what a request
    // looks like between the end's commit and an older server's sweep.
    let db = w.server.raw_db().await;
    sqlx::query("UPDATE sandboxes SET revoked_at = $1, revoke_reason = 'stop' WHERE id = $2")
        .bind(now_ms())
        .bind(sandbox.to_string())
        .execute(&db)
        .await
        .expect("end");
    let attach = decision(id, w.proxy.id, Some("maple"), Some(sandbox));
    assert_eq!(
        code(w.decide(id, w.proxy.id, &digest, &attach).await).await,
        (StatusCode::CONFLICT, ErrorCode::Conflict)
    );
    assert_eq!(w.info(id).await.status, SecretRequestState::Pending);
    // Without the attach the person can still save the item (§7).
    let plain = decision(id, w.proxy.id, Some("maple"), None);
    assert_eq!(
        w.decide(id, w.proxy.id, &digest, &plain).await.status(),
        StatusCode::OK
    );
}

/// T299: another credential proxy of the same account can't raise a card in
/// the name of this proxy's live sandbox, even with an opted-in issuer of
/// its own.
#[tokio::test]
async fn another_proxy_cant_ask_for_this_proxys_sandbox() {
    let w = world().await;
    w.ready(3).await;
    let sandbox = w.issue().await;
    let other = TestAgent::new();
    w.server
        .register_agent_ok(&other, "ana@example.com", "other-proxy")
        .await;
    let signed = TestServer::build_item_grant(
        &w.ana,
        &other,
        1,
        w.proxy_v2.policy.clone(),
        &[(&w.vault, &w.project, w.railway, &w.railway_key)],
        w.proxy_v2.profiles.clone(),
    );
    w.post_ok(&other, &signed).await;
    let (req, _) = w.request(
        &other,
        Some(sandbox),
        SecretRequestMode::Create,
        None,
        "Maple key",
    );
    assert_eq!(
        code(w.send(&other, &req).await).await,
        (StatusCode::FORBIDDEN, ErrorCode::SandboxRevoked)
    );
    let db = w.server.raw_db().await;
    let stored: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM secret_requests")
        .fetch_one(&db)
        .await
        .expect("count");
    assert_eq!(stored, 0);
    // The proxy that issued it may.
    let (req, _) = w.sandbox_request(sandbox, "Maple key");
    w.ask(&req).await;
}
