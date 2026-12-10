//! OAuth profiles and orchestrator callers against the real server (ADR
//! 0059, Layer 2). Runs on SQLite, and on Postgres when
//! `KLAV_TEST_DATABASE_URL` says so.

mod common;

use std::collections::HashMap;

use common::TestServer;
use common::agent::{TestAgent, now_ms};
use common::client::Session;
use common::vault::{TestProject, TestVault};
use klav_core::crypto::agent::{PauseScope, PauseToSign, sign_pause};
use klav_core::crypto::identity::PublicIdentity;
use klav_core::crypto::keys::ItemKey;
use klav_core::crypto::oauth::TOKEN_STATE_BLOB_OVERHEAD;
use klav_core::ids::{ItemId, SandboxId};
use klav_core::model::item::{Item, ItemKind};
use klav_core::model::oauth::{OAuthGrantType, OAuthTokenAuthMethod};
use klav_core::policy::{
    DomainPattern, Effect, HttpMethod, PathPrefix, Permission, Policy, Rule, Scope,
};
use klav_proto::agent::{
    AgentList, GRANT_PAYLOAD_VERSION_OAUTH_CALLERS, GRANT_PAYLOAD_VERSION_SANDBOXES, GrantPayload,
    IssuerGrant, OAuthLeaseResponse, OAuthProfile, PauseAgents, PauseState, ProxyCaller,
    ProxyProfile, SandboxIssuer, SandboxProxy,
};
use klav_proto::{Blob, ErrorBody, ErrorCode};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use sqlx::Row;

const EPOCH: &str = "0123456789abcdef0123456789abcdef";
const API_HOST: &str = "api.example.com";
const TOKEN_HOST: &str = "auth.example.com";
const TOKEN_PATH: &str = "/oauth/token";

fn oauth_item() -> Item {
    let mut item = Item::from_template(ItemKind::OAuth, "Boat OAuth").expect("template");
    for (name, value) in [
        ("provider", "boat"),
        ("grant_type", "refresh_token"),
        ("token_url", "https://auth.example.com/oauth/token"),
        ("authorize_url", "https://auth.example.com/oauth/authorize"),
        ("client_id", "client"),
        ("client_secret", "secret"),
        ("refresh_token", "refresh"),
        ("oauth_epoch", EPOCH),
        ("token_auth_method", "client_secret_basic"),
    ] {
        item.field_mut(name)
            .expect("field")
            .set_value(value)
            .expect("set");
    }
    item
}

fn blob() -> Vec<u8> {
    let mut blob = vec![0x01, 0x17];
    blob.resize(TOKEN_STATE_BLOB_OVERHEAD + 1, 0);
    blob
}

fn rule(item: ItemId, host: &str, methods: &[&str], prefixes: &[&str]) -> Rule {
    Rule {
        scope: Scope {
            items: vec![item],
            domains: vec![DomainPattern::parse(host).expect("host")],
            methods: methods
                .iter()
                .map(|m| HttpMethod::parse(m).expect("method"))
                .collect(),
            path_prefixes: prefixes
                .iter()
                .map(|p| PathPrefix::parse(p).expect("prefix"))
                .collect(),
            ..Scope::default()
        },
        ..Rule::new(Permission::Proxy, Effect::Allow)
    }
}

fn oauth_profile(item: ItemId) -> ProxyProfile {
    ProxyProfile {
        name: "boat".into(),
        item_id: Some(item),
        field: None,
        header: "authorization".into(),
        prefix: "Bearer ".into(),
        upstream: format!("https://{API_HOST}"),
        rate_per_minute: None,
        mcp: None,
        tunnel: None,
        pg: None,
        caller_only: false,
        oauth: Some(OAuthProfile {
            grant_type: OAuthGrantType::RefreshToken,
            token_url: format!("https://{TOKEN_HOST}{TOKEN_PATH}"),
            token_bridge: None,
            token_auth_method: OAuthTokenAuthMethod::ClientSecretBasic,
            rotating_refresh: true,
            extra_params: Default::default(),
            min_ttl_secs: 60,
            max_ttl_secs: 3600,
        }),
        auth_none: false,
        bridge: None,
        request_timeout_secs: None,
    }
}

fn policy(item: ItemId) -> Policy {
    let mut rules = vec![
        rule(item, API_HOST, &["GET"], &["/v1"]),
        rule(item, TOKEN_HOST, &["POST"], &[TOKEN_PATH]),
    ];
    // Every credential-proxy grant explicitly denies value extraction.
    rules.extend(
        [Permission::Reveal, Permission::Inject, Permission::Fill]
            .into_iter()
            .map(|p| Rule {
                scope: Scope::default(),
                ..Rule::new(p, Effect::Deny)
            }),
    );
    Policy {
        rules,
        expires_at: None,
    }
}

struct World {
    server: TestServer,
    ana: Session,
    vault: TestVault,
    project: TestProject,
    proxy: TestAgent,
    issuer: TestAgent,
    item: Item,
    item_key: ItemKey,
}

impl World {
    async fn new() -> Self {
        let server = TestServer::start().await;
        let ana = server
            .login(&server.signup("ana@example.com", "pw").await, "laptop")
            .await;
        let vault = server.create_vault(&ana).await;
        let project = server.create_project(&ana, &vault).await;
        let item = oauth_item();
        let (item_key, _) = server.create_item(&ana, &vault, &project, &item).await;
        let proxy = TestAgent::new();
        let issuer = TestAgent::new();
        for (agent, name) in [(&proxy, "proxy"), (&issuer, "issuer")] {
            server
                .register_agent_ok(agent, "ana@example.com", name)
                .await;
        }
        let world = Self {
            server,
            ana,
            vault,
            project,
            proxy,
            issuer,
            item,
            item_key,
        };
        world.activate(&world.proxy).await;
        world.activate(&world.issuer).await;
        world
    }

    fn payload(&self, callers: Vec<ProxyCaller>) -> GrantPayload {
        let base = TestServer::build_item_grant(
            &self.ana,
            &self.proxy,
            1,
            policy(self.item.id()),
            &[(&self.vault, &self.project, self.item.id(), &self.item_key)],
            vec![oauth_profile(self.item.id())],
        );
        let mut payload: GrantPayload =
            serde_json::from_slice(base.payload.as_bytes()).expect("payload");
        payload.v = GRANT_PAYLOAD_VERSION_OAUTH_CALLERS;
        payload.version = 2;
        payload.callers = callers;
        payload
    }

    async fn post_payload(&self, payload: &GrantPayload) -> reqwest::Response {
        self.post_payload_for(&self.proxy, payload).await
    }

    async fn post_payload_for(
        &self,
        agent: &TestAgent,
        payload: &GrantPayload,
    ) -> reqwest::Response {
        let grant = TestServer::sign_payload(&self.ana, agent, payload);
        self.server.post_grant(&self.ana, agent, &grant).await
    }

    /// Store a grant payload directly. The normal upload correctly refuses
    /// the caller-only/sandbox combination; this fixture injects that
    /// impossible stored state so the server-side defense in depth is what
    /// the test exercises, not the upload-time format check.
    async fn inject_proxy_payload(&self, payload: &GrantPayload) {
        let grant = TestServer::sign_payload(&self.ana, &self.proxy, payload);
        let db = self.server.raw_db().await;
        sqlx::query(
            "UPDATE agents SET grant_version = $1, grant_payload = $2, grant_signature = $3,              granted_at = $4 WHERE id = $5",
        )
        .bind(i64::try_from(payload.version).expect("version"))
        .bind(grant.payload.as_bytes().to_vec())
        .bind(grant.signature.as_bytes().to_vec())
        .bind(now_ms())
        .bind(self.proxy.id.to_string())
        .execute(&db)
        .await
        .expect("inject grant");
    }

    /// Gives `self.issuer` a sandbox-issuer grant and the proxy the matching
    /// issuer entry for its `boat` profile. Call after [`World::grant`], whose
    /// proxy payload is version 2.
    async fn make_issuer(&self) {
        let issuer_payload = GrantPayload {
            v: GRANT_PAYLOAD_VERSION_SANDBOXES,
            account_id: self.ana.account_id,
            agent_id: self.issuer.id,
            version: 2,
            issued_at: now_ms(),
            policy: Policy::default(),
            projects: Vec::new(),
            items: Vec::new(),
            profiles: Vec::new(),
            issuers: Vec::new(),
            sandbox: Some(IssuerGrant {
                proxy: Some(SandboxProxy {
                    agent_id: self.proxy.id,
                    public_identity: Blob::new(self.proxy.keys.public().encode().to_vec()),
                    url: "tls://proxy.example.com:8443".into(),
                }),
            }),
            local_clients: Vec::new(),
            released: Vec::new(),
            bridges: Vec::new(),
            callers: Vec::new(),
            bridge: None,
        };
        let res = self.post_payload_for(&self.issuer, &issuer_payload).await;
        let status = res.status();
        let text = res.text().await.unwrap_or_default();
        assert_eq!(status, StatusCode::OK, "issuer grant: {text}");

        let mut proxy_payload = self.payload(Vec::new());
        proxy_payload.version = 3;
        proxy_payload.issuers = vec![SandboxIssuer {
            agent_id: self.issuer.id,
            public_identity: Blob::new(self.issuer.keys.public().encode().to_vec()),
            profiles: vec!["boat".into()],
            max_ttl_secs: 3600,
            max_live: 4,
            secret_requests: false,
        }];
        let res = self.post_payload(&proxy_payload).await;
        let status = res.status();
        let text = res.text().await.unwrap_or_default();
        assert_eq!(status, StatusCode::OK, "proxy issuer grant: {text}");
    }

    async fn issue_sandbox(&self, id: SandboxId) -> reqwest::Response {
        let body = serde_json::to_value(klav_proto::sandbox::SandboxIssue {
            sandbox_id: id,
            issuer_id: self.issuer.id,
            label: "chat-123".into(),
            profiles: vec!["boat".into()],
            expires_at: now_ms() + 3_600_000,
        })
        .expect("sandbox body");
        self.agent_post("/v1/agent/sandboxes", &body).await
    }

    async fn access_sandbox(&self, id: SandboxId) -> reqwest::Response {
        let body = json!({
            "item_id": self.item.id(),
            "permission": "proxy",
            "reason": "deploy",
            "claims": {"domain": API_HOST, "method": "GET", "path": "/v1/projects"},
            "sandbox": id,
        });
        self.agent_post("/v1/agent/access", &body).await
    }

    async fn grant(&self, callers: Vec<ProxyCaller>) {
        let res = self.post_payload(&self.payload(callers)).await;
        let status = res.status();
        let text = res.text().await.unwrap_or_default();
        assert_eq!(status, StatusCode::OK, "{text}");
    }

    /// Activates an agent with an empty v1 grant (a grant is the approval).
    async fn activate(&self, agent: &TestAgent) {
        let grant = TestServer::build_grant(
            &self.ana,
            agent,
            1,
            Policy::default(),
            &[(&self.vault, &self.project)],
        );
        let res = self.server.post_grant(&self.ana, agent, &grant).await;
        let status = res.status();
        let text = res.text().await.unwrap_or_default();
        assert_eq!(status, StatusCode::OK, "{text}");
    }

    async fn switch(&self, path: &str) -> reqwest::Response {
        self.server
            .post_auth(&self.ana, path)
            .send()
            .await
            .expect("switch")
    }

    async fn lease(&self, expected_seq: u64, ttl_secs: u32) -> reqwest::Response {
        self.agent_post(
            &format!("/v1/agent/proxy/oauth-state/{}/lease", self.item.id()),
            &json!({"oauth_epoch": EPOCH, "expected_seq": expected_seq, "ttl_secs": ttl_secs}),
        )
        .await
    }

    async fn commit(&self, lease_id: &str, seq: u64, blob: Vec<u8>) -> reqwest::Response {
        self.agent_post(
            &format!("/v1/agent/proxy/oauth-state/{}/commit", self.item.id()),
            &json!({"lease_id": lease_id, "oauth_epoch": EPOCH, "seq": seq, "blob": Blob::new(blob), "access_expires_at": now_ms() + 3_600_000}),
        ).await
    }

    async fn release(&self, lease_id: &str) -> reqwest::Response {
        self.agent_post(
            &format!("/v1/agent/proxy/oauth-state/{}/release", self.item.id()),
            &json!({"lease_id": lease_id, "oauth_epoch": EPOCH}),
        )
        .await
    }

    async fn agent_post(&self, path: &str, body: &Value) -> reqwest::Response {
        self.server
            .agent_call(&self.proxy, Method::POST, path, Some(body))
            .await
    }

    async fn access(
        &self,
        method: &str,
        host: &str,
        path: &str,
        refresh: bool,
        caller: Option<klav_core::ids::AgentId>,
    ) -> reqwest::Response {
        let mut body = json!({
            "item_id": self.item.id(),
            "permission": "proxy",
            "reason": "use the API",
            "claims": {"domain": host, "method": method, "path": path, "oauth_refresh": refresh}
        });
        if let Some(caller) = caller {
            body["caller"] = json!(caller);
        }
        self.agent_post("/v1/agent/access", &body).await
    }

    /// Replaces the proxy grant inside the account-lock transaction while
    /// `send` is already waiting for that lock. Postgres only: that is the
    /// database whose row-lock queues make the race observable.
    async fn replace_grant_while_waiting<Fut>(
        &self,
        replacement: &GrantPayload,
        send: Fut,
    ) -> reqwest::Response
    where
        Fut: std::future::Future<Output = reqwest::Response>,
    {
        assert!(self.server.is_postgres());
        let grant = TestServer::sign_payload(&self.ana, &self.proxy, replacement);
        let db = self.server.raw_db().await;
        let held = self.server.raw_db().await;
        let mut account = held.begin().await.expect("test");
        sqlx::query("UPDATE accounts SET updated_at = updated_at WHERE id = $1")
            .bind(self.ana.account_id.to_string())
            .execute(&mut *account)
            .await
            .expect("test");
        let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *account)
            .await
            .expect("test");
        let replace = async {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            loop {
                let waiting: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM pg_stat_activity \
                     WHERE datname = current_database() AND $1 = ANY(pg_blocking_pids(pid)) \
                     AND query LIKE 'UPDATE accounts SET updated_at = updated_at%'",
                )
                .bind(holder)
                .fetch_one(&db)
                .await
                .expect("test");
                if waiting >= 1 {
                    break;
                }
                assert!(std::time::Instant::now() < deadline, "request never waited");
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            sqlx::query(
                "UPDATE agents SET grant_version = $1, grant_payload = $2, grant_signature = $3, granted_at = $4 WHERE id = $5",
            )
            .bind(i64::try_from(replacement.version).expect("version"))
            .bind(grant.payload.as_bytes().to_vec())
            .bind(grant.signature.as_bytes().to_vec())
            .bind(now_ms())
            .bind(self.proxy.id.to_string())
            .execute(&mut *account)
            .await
            .expect("replace grant");
            account.commit().await.expect("test");
        };
        let (res, ()) = tokio::join!(send, replace);
        res
    }

    /// The chain exactly as `klav log verify` reads it.
    async fn log_verifies(&self) {
        let page: klav_proto::audit::AuditPage = self
            .server
            .get_auth(&self.ana, "/v1/audit?after=0")
            .send()
            .await
            .expect("audit")
            .json()
            .await
            .expect("page");
        let entries: Vec<klav_client::audit::Entry> = page
            .entries
            .into_iter()
            .map(|e| klav_client::audit::Entry {
                seq: e.seq,
                hash: e.hash.as_bytes().try_into().expect("hash"),
                event: serde_json::from_slice(e.event.as_bytes()).expect("event"),
                bytes: e.event.into_bytes(),
            })
            .collect();
        let agents: AgentList = self
            .server
            .get_auth(&self.ana, "/v1/agents")
            .send()
            .await
            .expect("agents")
            .json()
            .await
            .expect("list");
        let agents: HashMap<_, PublicIdentity> = agents
            .agents
            .iter()
            .map(|a| {
                (
                    a.id,
                    PublicIdentity::decode(a.public_identity.as_bytes()).expect("identity"),
                )
            })
            .collect();
        let report = klav_client::audit::verify(
            self.ana.account_id,
            self.ana.identity.public(),
            &agents,
            &entries,
            &[],
            None,
        )
        .expect("klav log verify");
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    }

    async fn state_row(&self) -> Option<(String, i64, Option<Vec<u8>>)> {
        let db = self.server.raw_db().await;
        sqlx::query_as::<_, (String, i64, Option<Vec<u8>>)>(
            "SELECT lease_state, seq, ciphertext FROM item_oauth_state WHERE item_id = $1",
        )
        .bind(self.item.id().to_string())
        .fetch_optional(&db)
        .await
        .expect("state row")
    }

    async fn pause(&self, agent: klav_core::ids::AgentId) {
        self.set_pause(agent, true).await;
    }

    async fn resume(&self, agent: klav_core::ids::AgentId) {
        self.set_pause(agent, false).await;
    }

    async fn set_pause(&self, agent: klav_core::ids::AgentId, pause: bool) {
        let at = now_ms();
        let signature = sign_pause(
            &self.ana.identity,
            &PauseToSign {
                account: self.ana.account_id,
                scope: PauseScope::Agent(agent),
                pause,
                at_ms: u64::try_from(at).expect("time"),
                until_ms: 0,
            },
        );
        let body = PauseAgents {
            state: if pause {
                PauseState::Pause
            } else {
                PauseState::Resume
            },
            at,
            until: 0,
            signature: Blob::new(signature.to_bytes().to_vec()),
        };
        let res = self
            .server
            .post_auth(&self.ana, &format!("/v1/agents/{agent}/pause"))
            .json(&body)
            .send()
            .await
            .expect("pause");
        assert_eq!(res.status(), StatusCode::OK);
    }
}

fn error_code(body: &ErrorBody) -> &ErrorCode {
    &body.error
}

#[tokio::test]
async fn oauth_profiles_and_proxy_callers_are_one_way_switches_that_fail_closed() {
    let w = World::new().await;
    let res = w.post_payload(&w.payload(Vec::new())).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let body: ErrorBody = res.json().await.expect("error");
    assert_eq!(*error_code(&body), ErrorCode::OAuthProfilesOff);

    assert_eq!(w.lease(0, 30).await.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        w.switch("/v1/account/oauth-profiles").await.status(),
        StatusCode::OK
    );
    // One-way is implementational, not a route that can turn it off: posting
    // again is idempotent and the stored timestamp remains present.
    assert_eq!(
        w.switch("/v1/account/oauth-profiles").await.status(),
        StatusCode::OK
    );
    w.grant(Vec::new()).await;

    let caller = TestAgent::new();
    w.server
        .register_agent_ok(&caller, "ana@example.com", "caller")
        .await;
    w.activate(&caller).await;
    let mut payload = w.payload(vec![ProxyCaller {
        agent_id: caller.id,
        public_identity: Blob::new(caller.keys.public().encode().to_vec()),
        label: "caller".into(),
        profiles: vec!["boat".into()],
        rate_per_minute: 60,
    }]);
    payload.version = 3;
    let res = w.post_payload(&payload).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let body: ErrorBody = res.json().await.expect("error");
    assert_eq!(*error_code(&body), ErrorCode::ProxyCallersOff);
    assert_eq!(
        w.switch("/v1/account/proxy-callers").await.status(),
        StatusCode::OK
    );
    let res = w.post_payload(&payload).await;
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn the_three_state_refresh_lease_commits_blocks_recovers_and_releases() {
    let w = World::new().await;
    w.switch("/v1/account/oauth-profiles").await;
    w.grant(Vec::new()).await;

    let res = w.lease(0, 1).await;
    assert_eq!(res.status(), StatusCode::OK);
    let first: OAuthLeaseResponse = res.json().await.expect("lease");
    assert_eq!(first.state, klav_proto::agent::OAuthLeaseState::Leased);
    let lease = first.lease_id.expect("lease id");

    // A live lease blocks another replica with retry guidance.
    let res = w.lease(0, 30).await;
    assert_eq!(res.status(), StatusCode::LOCKED);
    let blocked: OAuthLeaseResponse = res.json().await.expect("blocked");
    assert!(blocked.retry_after_secs.is_some());

    // Only the held lease commits, exactly at stored sequence + 1.
    assert_eq!(
        w.commit(
            &klav_core::ids::OAuthLeaseId::generate().to_string(),
            1,
            blob()
        )
        .await
        .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        w.commit(lease.to_string().as_str(), 2, blob())
            .await
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        w.commit(lease.to_string().as_str(), 1, blob())
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(w.state_row().await.map(|(_, seq, _)| seq), Some(1));

    // After expiry a competing lease request makes the row indeterminate and
    // is refused; the original slow commit is still accepted with seq + 1.
    let res = w.lease(1, 1).await;
    assert_eq!(res.status(), StatusCode::OK);
    let second: OAuthLeaseResponse = res.json().await.expect("lease");
    let lease2 = second.lease_id.expect("lease id");
    let db = w.server.raw_db().await;
    sqlx::query("UPDATE item_oauth_state SET lease_expires_at = $1 WHERE item_id = $2")
        .bind(now_ms() - 1)
        .bind(w.item.id().to_string())
        .execute(&db)
        .await
        .expect("expire");
    let res = w.lease(1, 30).await;
    assert_eq!(res.status(), StatusCode::LOCKED);
    assert_eq!(
        w.state_row().await.map(|(state, _, _)| state).as_deref(),
        Some("indeterminate")
    );
    assert_eq!(
        w.commit(lease2.to_string().as_str(), 2, blob())
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        w.state_row().await.map(|(state, seq, _)| (state, seq)),
        Some(("idle".into(), 2))
    );

    // A stale expected sequence conflicts with the latest state; release is
    // lease-checked and returns the row to idle without touching the blob.
    let res = w.lease(1, 30).await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let conflict: OAuthLeaseResponse = res.json().await.expect("conflict");
    assert_eq!(conflict.current.as_ref().map(|c| c.seq), Some(2));
    let res = w.lease(2, 30).await;
    let lease3: OAuthLeaseResponse = res.json().await.expect("lease");
    let lease3 = lease3.lease_id.expect("lease");
    assert_eq!(
        w.release(&klav_core::ids::OAuthLeaseId::generate().to_string())
            .await
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        w.release(lease3.to_string().as_str()).await.status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        w.state_row().await.map(|(state, seq, _)| (state, seq)),
        Some(("idle".into(), 2))
    );
}

#[tokio::test]
async fn ordinary_edits_preserve_oauth_state_and_reconnect_deletes_it() {
    let w = World::new().await;
    w.switch("/v1/account/oauth-profiles").await;
    w.grant(Vec::new()).await;
    let lease: OAuthLeaseResponse = w.lease(0, 30).await.json().await.expect("lease");
    let lease = lease.lease_id.expect("lease");
    // Even with no ciphertext yet (`seq = 0`), a live proxy lease is enough
    // to block a bare item-key rotation: the proxy may be about to commit
    // the first token state under the old key.
    let new_key = ItemKey::generate();
    let mut null_state_rotation = w
        .server
        .update_item_body(&w.ana, &w.vault, &w.project, &w.item, &new_key, 2)
        .await;
    null_state_rotation.attachment_keys = Some(Vec::new());
    let res = w
        .server
        .put_auth(
            &w.ana,
            &format!("/v1/vaults/{}/items/{}", w.vault.id, w.item.id()),
        )
        .json(&null_state_rotation)
        .send()
        .await
        .expect("null-state rotation");
    assert_eq!(res.status(), StatusCode::CONFLICT);
    assert_eq!(
        w.commit(lease.to_string().as_str(), 1, blob())
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    let before = w.state_row().await.expect("state");

    let mut edited = w.item.clone();
    edited.add_tag("renamed").expect("tag");
    let res = w
        .server
        .put_item(&w.ana, &w.vault, &w.project, &edited, &w.item_key, 2)
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(w.state_row().await, Some(before));

    let mut body = w
        .server
        .update_item_body(&w.ana, &w.vault, &w.project, &edited, &w.item_key, 3)
        .await;
    body.reset_oauth_state = true;
    body.reset_oauth_epoch = Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into());
    let res = w
        .server
        .put_auth(
            &w.ana,
            &format!("/v1/vaults/{}/items/{}", w.vault.id, w.item.id()),
        )
        .json(&body)
        .send()
        .await
        .expect("update");
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        w.state_row()
            .await
            .map(|(state, seq, ciphertext)| (state, seq, ciphertext.is_some())),
        Some(("idle".into(), 0, false))
    );
    // The old epoch is now stale forever; the new empty epoch starts at sequence zero.
    // With no ciphertext left, the conflict is coded explicitly rather than
    // being indistinguishable from a sequence conflict.
    let stale = w.lease(0, 30).await;
    assert_eq!(stale.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = stale.json().await.expect("conflict body");
    assert_eq!(body.get("error").and_then(|v| v.as_str()), Some("conflict"));
    let new_lease = json!({"oauth_epoch": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "expected_seq": 0, "ttl_secs": 30});
    let res = w
        .agent_post(
            &format!("/v1/agent/proxy/oauth-state/{}/lease", w.item.id()),
            &new_lease,
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let lease: OAuthLeaseResponse = res.json().await.expect("lease");
    let id = lease.lease_id.expect("lease");
    let mut bad = blob();
    bad[1] = 0x11;
    assert_eq!(
        w.commit(id.to_string().as_str(), 1, bad).await.status(),
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn trashing_an_oauth_item_hard_deletes_its_token_state() {
    let w = World::new().await;
    w.switch("/v1/account/oauth-profiles").await;
    w.grant(Vec::new()).await;
    let lease: OAuthLeaseResponse = w.lease(0, 30).await.json().await.expect("lease");
    let lease = lease.lease_id.expect("lease");
    assert_eq!(
        w.commit(lease.to_string().as_str(), 1, blob())
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    assert!(w.state_row().await.is_some());
    let res = w
        .server
        .delete_auth(
            &w.ana,
            &format!("/v1/vaults/{}/items/{}", w.vault.id, w.item.id()),
        )
        .send()
        .await
        .expect("trash");
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    assert_eq!(w.state_row().await, None);
}

#[tokio::test]
async fn oauth_access_carries_state_and_direct_refresh_matches_the_signed_token_url() {
    let w = World::new().await;
    w.switch("/v1/account/oauth-profiles").await;
    w.grant(Vec::new()).await;
    let lease: OAuthLeaseResponse = w.lease(0, 30).await.json().await.expect("lease");
    let lease = lease.lease_id.expect("lease");
    assert_eq!(
        w.commit(lease.to_string().as_str(), 1, blob())
            .await
            .status(),
        StatusCode::NO_CONTENT
    );

    let res = w.access("GET", API_HOST, "/v1/projects", false, None).await;
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value = res.json().await.expect("access");
    assert_eq!(body["oauth_state"]["seq"], json!(1));

    for (method, host, path) in [
        ("GET", TOKEN_HOST, TOKEN_PATH),
        ("POST", API_HOST, TOKEN_PATH),
        ("POST", TOKEN_HOST, "/oauth/other"),
    ] {
        let res = w.access(method, host, path, true, None).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "{method} {host}{path}");
    }
    // The signed policy explicitly allows POST token_url in this fixture,
    // yet every non-refresh proxy access to it is still refused.
    assert_eq!(
        w.access("POST", TOKEN_HOST, TOKEN_PATH, false, None)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        w.access("POST", TOKEN_HOST, "/oauth/token/", false, None)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    let res = w.access("POST", TOKEN_HOST, TOKEN_PATH, true, None).await;
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value = res.json().await.expect("access");
    assert_eq!(body["oauth_state"]["seq"], json!(1));
}

#[tokio::test]
async fn an_orchestrator_caller_is_checked_and_its_pause_is_423_with_the_pause_body() {
    let w = World::new().await;
    w.switch("/v1/account/oauth-profiles").await;
    w.switch("/v1/account/proxy-callers").await;
    let caller = TestAgent::new();
    w.server
        .register_agent_ok(&caller, "ana@example.com", "caller")
        .await;
    w.activate(&caller).await;
    w.grant(vec![ProxyCaller {
        agent_id: caller.id,
        public_identity: Blob::new(caller.keys.public().encode().to_vec()),
        label: "caller".into(),
        profiles: vec!["boat".into()],
        rate_per_minute: 60,
    }])
    .await;

    let res = w
        .access("GET", API_HOST, "/v1/projects", false, Some(caller.id))
        .await;
    assert_eq!(res.status(), StatusCode::OK);

    let stranger = TestAgent::new();
    w.server
        .register_agent_ok(&stranger, "ana@example.com", "stranger")
        .await;
    let res = w
        .access("GET", API_HOST, "/v1/projects", false, Some(stranger.id))
        .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    w.pause(caller.id).await;
    let res = w
        .access("GET", API_HOST, "/v1/projects", false, Some(caller.id))
        .await;
    assert_eq!(res.status(), StatusCode::LOCKED);
    let body: ErrorBody = res.json().await.expect("paused body");
    assert_eq!(body.error, ErrorCode::AgentsPaused);
    let paused = body.paused.expect("pause payload");
    assert_eq!(paused.scope, klav_proto::agent::PauseScope::Agent);

    // A callerless call through the same proxy keeps the proxy's ordinary
    // semantics: only pausing the proxy itself is its 403 agents_paused.
    let res = w.access("GET", API_HOST, "/v1/projects", false, None).await;
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn item_key_rotation_reseals_oauth_state_atomically_under_the_device_lease() {
    let w = World::new().await;
    w.switch("/v1/account/oauth-profiles").await;
    w.grant(Vec::new()).await;
    let lease: OAuthLeaseResponse = w.lease(0, 30).await.json().await.expect("lease");
    let lease = lease.lease_id.expect("lease");
    assert_eq!(
        w.commit(lease.to_string().as_str(), 1, blob())
            .await
            .status(),
        StatusCode::NO_CONTENT
    );

    // A live proxy lease blocks the key rotation before the write starts:
    // the proxy may be about to commit a refresh token sealed under the old
    // item key. Releasing it makes the device path available again.
    let proxy_lease: OAuthLeaseResponse = w.lease(1, 30).await.json().await.expect("proxy lease");
    let proxy_lease = proxy_lease.lease_id.expect("proxy lease");
    let new_key = ItemKey::generate();
    let mut locked = w
        .server
        .update_item_body(&w.ana, &w.vault, &w.project, &w.item, &new_key, 2)
        .await;
    locked.attachment_keys = Some(Vec::new());
    let res = w
        .server
        .put_auth(
            &w.ana,
            &format!("/v1/vaults/{}/items/{}", w.vault.id, w.item.id()),
        )
        .json(&locked)
        .send()
        .await
        .expect("locked rotation");
    assert_eq!(res.status(), StatusCode::CONFLICT);
    assert_eq!(
        w.release(proxy_lease.to_string().as_str()).await.status(),
        StatusCode::NO_CONTENT
    );

    // The person's device takes the same lease with no agent holder.
    let body = json!({"oauth_epoch": EPOCH, "expected_seq": 1, "ttl_secs": 30});
    let res = w
        .server
        .post_auth(
            &w.ana,
            &format!("/v1/account/items/{}/oauth-lease", w.item.id()),
        )
        .json(&body)
        .send()
        .await
        .expect("device lease");
    assert_eq!(res.status(), StatusCode::OK);
    let device: OAuthLeaseResponse = res.json().await.expect("device lease");
    let device_lease = device.lease_id.expect("device lease");

    // With ciphertext present, a bare item-key rotation is impossible: it
    // must bring either the device-lease reseal or a reconnect reset.
    let mut bare = w
        .server
        .update_item_body(&w.ana, &w.vault, &w.project, &w.item, &new_key, 2)
        .await;
    bare.attachment_keys = Some(Vec::new());
    let res = w
        .server
        .put_auth(
            &w.ana,
            &format!("/v1/vaults/{}/items/{}", w.vault.id, w.item.id()),
        )
        .json(&bare)
        .send()
        .await
        .expect("bare rotation");
    assert_eq!(res.status(), StatusCode::CONFLICT);

    // A stale expected sequence rejects the whole item write.
    let mut update = w
        .server
        .update_item_body(&w.ana, &w.vault, &w.project, &w.item, &new_key, 2)
        .await;
    update.attachment_keys = Some(Vec::new());
    update.oauth_state = Some(klav_proto::agent::OAuthStateReseal {
        lease_id: device_lease,
        oauth_epoch: klav_proto::agent::OAuthEpoch::parse(EPOCH).expect("epoch"),
        expected_seq: 0,
        seq: 1,
        blob: Blob::new(blob()),
    });
    let res = w
        .server
        .put_auth(
            &w.ana,
            &format!("/v1/vaults/{}/items/{}", w.vault.id, w.item.id()),
        )
        .json(&update)
        .send()
        .await
        .expect("stale reseal");
    assert_eq!(res.status(), StatusCode::CONFLICT);
    assert_eq!(w.state_row().await.map(|(_, seq, _)| seq), Some(1));

    update.oauth_state = Some(klav_proto::agent::OAuthStateReseal {
        lease_id: device_lease,
        oauth_epoch: klav_proto::agent::OAuthEpoch::parse(EPOCH).expect("epoch"),
        expected_seq: 1,
        seq: 2,
        blob: Blob::new(blob()),
    });
    let res = w
        .server
        .put_auth(
            &w.ana,
            &format!("/v1/vaults/{}/items/{}", w.vault.id, w.item.id()),
        )
        .json(&update)
        .send()
        .await
        .expect("reseal");
    assert_eq!(res.status(), StatusCode::OK);
    let row = w.state_row().await.expect("state");
    assert_eq!((row.0.as_str(), row.1), ("idle", 2));

    // Without attachment_keys the same field is not an atomic key rotation.
    let lease_body = json!({"oauth_epoch": EPOCH, "expected_seq": 2, "ttl_secs": 30});
    let res = w
        .server
        .post_auth(
            &w.ana,
            &format!("/v1/account/items/{}/oauth-lease", w.item.id()),
        )
        .json(&lease_body)
        .send()
        .await
        .expect("device lease");
    let device: OAuthLeaseResponse = res.json().await.expect("device lease");
    let plain_lease = device.lease_id.expect("device lease");
    let mut plain = w
        .server
        .update_item_body(&w.ana, &w.vault, &w.project, &w.item, &w.item_key, 3)
        .await;
    plain.oauth_state = Some(klav_proto::agent::OAuthStateReseal {
        lease_id: plain_lease,
        oauth_epoch: klav_proto::agent::OAuthEpoch::parse(EPOCH).expect("epoch"),
        expected_seq: 2,
        seq: 3,
        blob: Blob::new(blob()),
    });
    let res = w
        .server
        .put_auth(
            &w.ana,
            &format!("/v1/vaults/{}/items/{}", w.vault.id, w.item.id()),
        )
        .json(&plain)
        .send()
        .await
        .expect("plain reseal");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    // `expected_seq + 1` is checked arithmetic: u64::MAX is a clean 400,
    // never a debug overflow panic.
    let mut overflowing = w
        .server
        .update_item_body(&w.ana, &w.vault, &w.project, &w.item, &new_key, 3)
        .await;
    overflowing.attachment_keys = Some(Vec::new());
    overflowing.oauth_state = Some(klav_proto::agent::OAuthStateReseal {
        lease_id: plain_lease,
        oauth_epoch: klav_proto::agent::OAuthEpoch::parse(EPOCH).expect("epoch"),
        expected_seq: u64::MAX,
        seq: 0,
        blob: Blob::new(blob()),
    });
    let res = w
        .server
        .put_auth(
            &w.ana,
            &format!("/v1/vaults/{}/items/{}", w.vault.id, w.item.id()),
        )
        .json(&overflowing)
        .send()
        .await
        .expect("overflowing reseal");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    // The other atomic rotation path is a reconnect reset: it carries no
    // resealed blob and starts the new epoch empty at sequence zero.
    let mut reset = w
        .server
        .update_item_body(&w.ana, &w.vault, &w.project, &w.item, &new_key, 3)
        .await;
    reset.attachment_keys = Some(Vec::new());
    reset.reset_oauth_state = true;
    reset.reset_oauth_epoch = Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into());
    let res = w
        .server
        .put_auth(
            &w.ana,
            &format!("/v1/vaults/{}/items/{}", w.vault.id, w.item.id()),
        )
        .json(&reset)
        .send()
        .await
        .expect("reset rotation");
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        w.state_row()
            .await
            .map(|(state, seq, ciphertext)| (state, seq, ciphertext.is_some())),
        Some(("idle".into(), 0, false))
    );
}

#[tokio::test]
async fn expiring_an_oauth_item_hard_deletes_its_token_state_and_reauth_is_audited() {
    let w = World::new().await;
    w.switch("/v1/account/oauth-profiles").await;
    w.grant(Vec::new()).await;
    let lease: OAuthLeaseResponse = w.lease(0, 30).await.json().await.expect("lease");
    let lease = lease.lease_id.expect("lease");
    assert_eq!(
        w.commit(lease.to_string().as_str(), 1, blob())
            .await
            .status(),
        StatusCode::NO_CONTENT
    );

    // The refresh-failure signal is agent-signed, checked against the stored
    // epoch, written to the audit chain and answered with 204.
    let reauth_path = format!(
        "/v1/agent/proxy/oauth-state/{}/reauth-required",
        w.item.id()
    );
    let wrong = json!({"oauth_epoch": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"});
    assert_eq!(
        w.agent_post(&reauth_path, &wrong).await.status(),
        StatusCode::CONFLICT
    );
    let body = json!({"oauth_epoch": EPOCH});
    assert_eq!(
        w.agent_post(&reauth_path, &body).await.status(),
        StatusCode::NO_CONTENT
    );
    let page: klav_proto::audit::AuditPage = w
        .server
        .get_auth(&w.ana, "/v1/audit?after=0")
        .send()
        .await
        .expect("audit")
        .json()
        .await
        .expect("audit page");
    assert!(page.entries.iter().any(|entry| {
        serde_json::from_slice::<klav_proto::audit::AuditEvent>(entry.event.as_bytes())
            .is_ok_and(|e| e.action == "oauth.reauth_required" && e.item_id == Some(w.item.id()))
    }));

    // Expiry is a hard purge of the companion row, not a trash tombstone.
    let db = w.server.raw_db().await;
    sqlx::query("UPDATE items SET expires_at = $1 WHERE id = $2")
        .bind(now_ms() - 1)
        .bind(w.item.id().to_string())
        .execute(&db)
        .await
        .expect("expire");
    let report = w
        .server
        .server_handle()
        .purge_expired(now_ms())
        .await
        .expect("purge");
    assert_eq!(report.temporary_items, 1);
    assert_eq!(w.state_row().await, None);
}

#[tokio::test]
async fn refresh_is_decoupled_from_policy_and_explicit_ports_match_exactly() {
    let w = World::new().await;
    w.switch("/v1/account/oauth-profiles").await;
    let mut payload = w.payload(Vec::new());
    payload
        .policy
        .rules
        .retain(|r| !r.scope.domains.iter().any(|d| d.to_string() == TOKEN_HOST));
    payload.profiles[0].upstream = format!("https://{API_HOST}");
    payload.profiles[0].oauth.as_mut().expect("oauth").token_url =
        format!("https://{TOKEN_HOST}:8443{TOKEN_PATH}");
    let res = w.post_payload(&payload).await;
    assert_eq!(res.status(), StatusCode::OK);

    // No Scope rule names the token endpoint, yet the signed endpoint itself
    // authorizes the refresh when host, explicit port, path and POST match.
    let res = w
        .access(
            "POST",
            &format!("{TOKEN_HOST}:8443"),
            TOKEN_PATH,
            true,
            None,
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        w.access("POST", "auth.example.com:443", TOKEN_PATH, true, None)
            .await
            .status(),
        StatusCode::BAD_REQUEST,
        "the default port is canonical only when omitted"
    );
    for host in [TOKEN_HOST, "auth.example.com:8444"] {
        assert_eq!(
            w.access("POST", host, TOKEN_PATH, true, None)
                .await
                .status(),
            StatusCode::FORBIDDEN,
            "{host}"
        );
    }
    for host in ["AUTH.EXAMPLE.COM:8443", "auth.example.com.:8443"] {
        assert_eq!(
            w.access("POST", host, TOKEN_PATH, true, None)
                .await
                .status(),
            StatusCode::BAD_REQUEST,
            "{host}"
        );
    }
    // The direct path runs the same claims grammar as every proxied call.
    for (host, path) in [
        ("AUTH.EXAMPLE.COM.", TOKEN_PATH),
        (TOKEN_HOST, "/oauth/token/../token"),
    ] {
        let body = json!({
            "item_id": w.item.id(), "permission": "proxy", "reason": "refresh",
            "claims": {"domain": host, "method": "POST", "path": path, "oauth_refresh": true}
        });
        assert_eq!(
            w.agent_post("/v1/agent/access", &body).await.status(),
            StatusCode::BAD_REQUEST
        );
    }
    let many_tags = (0..300).map(|n| format!("tag{n}")).collect::<Vec<_>>();
    for claims in [
        json!({"domain": format!("{TOKEN_HOST}:8443"), "method": "POST", "path": TOKEN_PATH, "oauth_refresh": true, "tags": many_tags}),
        json!({"domain": format!("{TOKEN_HOST}:8443"), "method": "POST", "path": TOKEN_PATH, "oauth_refresh": true}),
    ] {
        let mut body = json!({"item_id": w.item.id(), "permission": "proxy", "reason": "refresh", "claims": claims});
        if body["claims"]["tags"].is_null() {
            body["task_id"] = json!(klav_core::ids::TaskId::generate());
        }
        assert_eq!(
            w.agent_post("/v1/agent/access", &body).await.status(),
            StatusCode::BAD_REQUEST
        );
    }

    // With the upstream itself at the token endpoint's explicit port, a
    // non-refresh call is still closed even though the policy explicitly
    // allows POST token_url. This is the port-aware token-endpoint isolation,
    // not merely the absence of a policy rule.
    let mut isolated = w.payload(Vec::new());
    isolated.version = 3;
    isolated.profiles[0].upstream = format!("https://{TOKEN_HOST}:8443");
    isolated.profiles[0]
        .oauth
        .as_mut()
        .expect("oauth")
        .token_url = format!("https://{TOKEN_HOST}:8443{TOKEN_PATH}");
    let res = w.post_payload(&isolated).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        w.access("POST", TOKEN_HOST, TOKEN_PATH, false, None)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn reconnect_requires_a_new_epoch_and_agent_oauth_fields_never_log() {
    let w = World::new().await;
    w.switch("/v1/account/oauth-profiles").await;
    w.grant(Vec::new()).await;
    let update = w
        .server
        .update_item_body(&w.ana, &w.vault, &w.project, &w.item, &w.item_key, 2)
        .await;
    for (reset, epoch, oauth_state) in [
        (true, None, false),
        (
            false,
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into()),
            false,
        ),
        (true, Some("not-an-epoch".into()), false),
        (true, Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into()), true),
    ] {
        let mut body = update.clone();
        body.reset_oauth_state = reset;
        body.reset_oauth_epoch = epoch;
        if oauth_state {
            body.oauth_state = Some(klav_proto::agent::OAuthStateReseal {
                lease_id: klav_core::ids::OAuthLeaseId::generate(),
                oauth_epoch: klav_proto::agent::OAuthEpoch::parse(EPOCH).expect("epoch"),
                expected_seq: 0,
                seq: 1,
                blob: Blob::new(blob()),
            });
        }
        let res = w
            .server
            .put_auth(
                &w.ana,
                &format!("/v1/vaults/{}/items/{}", w.vault.id, w.item.id()),
            )
            .json(&body)
            .send()
            .await
            .expect("update");
        assert!(matches!(
            res.status(),
            StatusCode::BAD_REQUEST | StatusCode::CONFLICT
        ));
    }

    // An agent is refused before evaluation or audit logging, whether the
    // switch is on or off. The item-only proxy grant is irrelevant: this is
    // a 400 grammar/ownership barrier, not a policy denial.
    let mut body = update;
    body.reset_oauth_state = true;
    body.reset_oauth_epoch = Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into());
    let agent_body = json!({"item": body, "reason": "must never be evaluated", "claims": {}});
    let before: klav_proto::audit::AuditPage = w
        .server
        .get_auth(&w.ana, "/v1/audit?after=0")
        .send()
        .await
        .expect("audit")
        .json()
        .await
        .expect("audit page");
    let res = w
        .server
        .agent_call(
            &w.proxy,
            Method::PUT,
            &format!("/v1/agent/items/{}", w.item.id()),
            Some(&agent_body),
        )
        .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let after: klav_proto::audit::AuditPage = w
        .server
        .get_auth(&w.ana, "/v1/audit?after=0")
        .send()
        .await
        .expect("audit")
        .json()
        .await
        .expect("audit page");
    assert_eq!(before.entries.len(), after.entries.len());
}

#[tokio::test]
async fn reauth_latch_is_idempotent_and_recovery_is_one_shot() {
    let w = World::new().await;
    w.switch("/v1/account/oauth-profiles").await;
    w.grant(Vec::new()).await;
    let path = format!(
        "/v1/agent/proxy/oauth-state/{}/reauth-required",
        w.item.id()
    );
    let body = json!({"oauth_epoch": EPOCH});
    assert_eq!(
        w.agent_post(&path, &body).await.status(),
        StatusCode::NO_CONTENT
    );
    let count = || async {
        let page: klav_proto::audit::AuditPage = w
            .server
            .get_auth(&w.ana, "/v1/audit?after=0")
            .send()
            .await
            .expect("audit")
            .json()
            .await
            .expect("audit page");
        page.entries
            .iter()
            .filter(|entry| {
                serde_json::from_slice::<klav_proto::audit::AuditEvent>(entry.event.as_bytes())
                    .is_ok_and(|e| e.action == "oauth.reauth_required")
            })
            .count()
    };
    assert_eq!(count().await, 1);
    assert_eq!(
        w.agent_post(&path, &body).await.status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        count().await,
        1,
        "latched reauth appends no second audit row"
    );

    // Force an indeterminate row past its grace and access-token deadline:
    // the first probe is the single recovery lease, the next generation is
    // refused rather than recovering forever.
    let first: OAuthLeaseResponse = w.lease(0, 1).await.json().await.expect("lease");
    let first_id = first.lease_id.expect("lease");
    let db = w.server.raw_db().await;
    sqlx::query("UPDATE item_oauth_state SET lease_expires_at = $1, reauth_required_at = NULL WHERE item_id = $2")
        .bind(now_ms() - 1)
        .bind(w.item.id().to_string())
        .execute(&db)
        .await
        .expect("expire");
    assert_eq!(w.lease(0, 30).await.status(), StatusCode::LOCKED);
    sqlx::query("UPDATE item_oauth_state SET indeterminate_since = $1, last_access_expires_at = $1 WHERE item_id = $2")
        .bind(now_ms() - 61_000)
        .bind(w.item.id().to_string())
        .execute(&db)
        .await
        .expect("age indeterminate");
    let res = w.lease(0, 30).await;
    assert_eq!(res.status(), StatusCode::OK);
    let recovery: OAuthLeaseResponse = res.json().await.expect("recovery");
    assert!(recovery.recovery);
    let recovery_id = recovery.lease_id.expect("recovery lease");
    assert_eq!(
        w.commit(recovery_id.to_string().as_str(), 1, blob())
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    assert!(first_id != recovery_id);

    // A commit clears the one-shot marker and the re-authentication latch.
    let row: (i64, Option<i64>) = sqlx::query_as(
        "SELECT recovery_used, reauth_required_at FROM item_oauth_state WHERE item_id = $1",
    )
    .bind(w.item.id().to_string())
    .fetch_one(&db)
    .await
    .expect("row");
    assert_eq!(row, (0, None));
}

#[tokio::test]
async fn caller_only_profiles_never_enter_or_use_a_sandbox() {
    let w = World::new().await;
    w.switch("/v1/account/oauth-profiles").await;
    w.switch("/v1/account/proxy-callers").await;
    w.grant(Vec::new()).await;
    w.make_issuer().await;

    // A sandbox can use the profile while it is an ordinary proxy profile.
    let live = SandboxId::generate();
    assert_eq!(w.issue_sandbox(live).await.status(), StatusCode::NO_CONTENT);
    assert_eq!(w.access_sandbox(live).await.status(), StatusCode::OK);

    // The upload-time grant grammar already refuses this combination, so
    // inject the impossible stored grant to exercise the server barrier a
    // corrupted or downgraded row cannot bypass.
    let mut malicious = w.payload(Vec::new());
    malicious.version = 4;
    malicious.issuers = vec![SandboxIssuer {
        agent_id: w.issuer.id,
        public_identity: Blob::new(w.issuer.keys.public().encode().to_vec()),
        profiles: vec!["boat".into()],
        max_ttl_secs: 3600,
        max_live: 4,
        secret_requests: false,
    }];
    malicious.profiles[0].caller_only = true;
    w.inject_proxy_payload(&malicious).await;

    let res = w.issue_sandbox(SandboxId::generate()).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let body: ErrorBody = res.json().await.expect("profile error");
    assert_eq!(body.error, ErrorCode::ProfileNotAllowed);

    // The sandbox issued before the mutation is also cut off on access: the
    // caller-only check runs after the sandbox barrier and before policy.
    assert_eq!(w.access_sandbox(live).await.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn access_token_expiry_is_clamped_for_lease_and_commit() {
    let w = World::new().await;
    w.switch("/v1/account/oauth-profiles").await;
    w.grant(Vec::new()).await;
    let db = w.server.raw_db().await;
    let last_access = || async {
        sqlx::query_scalar::<_, Option<i64>>(
            "SELECT last_access_expires_at FROM item_oauth_state WHERE item_id = $1",
        )
        .bind(w.item.id().to_string())
        .fetch_one(&db)
        .await
        .expect("last access")
    };

    let before = now_ms();
    let body = json!({
        "oauth_epoch": EPOCH,
        "expected_seq": 0,
        "ttl_secs": 30,
        "current_access_expires_at": i64::MAX,
    });
    let res = w
        .agent_post(
            &format!("/v1/agent/proxy/oauth-state/{}/lease", w.item.id()),
            &body,
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let lease: OAuthLeaseResponse = res.json().await.expect("lease");
    let lease = lease.lease_id.expect("lease");
    let leased_expiry = last_access().await.expect("expiry");
    assert!(leased_expiry >= before);
    assert!(leased_expiry <= now_ms() + 86_400_000);

    let res = w
        .agent_post(
            &format!("/v1/agent/proxy/oauth-state/{}/commit", w.item.id()),
            &json!({"lease_id": lease, "oauth_epoch": EPOCH, "seq": 1, "blob": Blob::new(blob()), "access_expires_at": i64::MAX}),
        )
        .await;
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    let committed_expiry = last_access().await.expect("expiry");
    assert!(committed_expiry >= before);
    assert!(committed_expiry <= now_ms() + 86_400_000);

    // Past and negative provider times do not underflow or move the deadline
    // backwards: they clamp to the commit time.
    let lease: OAuthLeaseResponse = w.lease(1, 30).await.json().await.expect("lease");
    let lease = lease.lease_id.expect("lease");
    let negative_before = now_ms();
    let res = w
        .agent_post(
            &format!("/v1/agent/proxy/oauth-state/{}/commit", w.item.id()),
            &json!({"lease_id": lease, "oauth_epoch": EPOCH, "seq": 2, "blob": Blob::new(blob()), "access_expires_at": -1}),
        )
        .await;
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    let negative_expiry = last_access().await.expect("expiry");
    assert!(negative_expiry >= negative_before);
    assert!(negative_expiry <= now_ms());
}

#[tokio::test]
async fn lease_races_indeterminate_release_deadlines_and_one_shot_recovery_are_enforced() {
    let w = World::new().await;
    w.switch("/v1/account/oauth-profiles").await;
    w.grant(Vec::new()).await;

    // Two simultaneous lease requests are serialized by the account lock:
    // exactly one receives the lease and the other receives 423.
    let (a, b) = tokio::join!(w.lease(0, 30), w.lease(0, 30));
    let mut lease_id = None;
    let mut statuses = Vec::new();
    for res in [a, b] {
        statuses.push(res.status());
        if res.status() == StatusCode::OK {
            let body: OAuthLeaseResponse = res.json().await.expect("lease");
            lease_id = body.lease_id;
        }
    }
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::LOCKED]);
    let lease_id = lease_id.expect("one lease");

    // Once the lease expires and a competitor makes it indeterminate, its
    // original holder may release it back to idle with the original lease ID.
    let db = w.server.raw_db().await;
    sqlx::query("UPDATE item_oauth_state SET lease_expires_at = $1 WHERE item_id = $2")
        .bind(now_ms() - 1)
        .bind(w.item.id().to_string())
        .execute(&db)
        .await
        .expect("expire");
    assert_eq!(w.lease(0, 30).await.status(), StatusCode::LOCKED);
    assert_eq!(
        w.state_row().await.map(|(state, _, _)| state).as_deref(),
        Some("indeterminate")
    );
    assert_eq!(
        w.release(lease_id.to_string().as_str()).await.status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        w.state_row().await.map(|(state, _, _)| state).as_deref(),
        Some("idle")
    );

    // The recovery deadline is max(indeterminate_since + 60s,
    // last_access_expires_at): even after 61 seconds, a live access token
    // keeps every other replica out.
    let first: OAuthLeaseResponse = w.lease(0, 30).await.json().await.expect("lease");
    let first_id = first.lease_id.expect("lease");
    sqlx::query("UPDATE item_oauth_state SET lease_expires_at = $1 WHERE item_id = $2")
        .bind(now_ms() - 1)
        .bind(w.item.id().to_string())
        .execute(&db)
        .await
        .expect("expire");
    assert_eq!(w.lease(0, 30).await.status(), StatusCode::LOCKED);
    sqlx::query(
        "UPDATE item_oauth_state SET indeterminate_since = $1, last_access_expires_at = $2 WHERE item_id = $3",
    )
    .bind(now_ms() - 61_000)
    .bind(now_ms() + 3_600_000)
    .bind(w.item.id().to_string())
    .execute(&db)
    .await
    .expect("future access expiry");
    assert_eq!(w.lease(0, 30).await.status(), StatusCode::LOCKED);

    // Once both parts of the deadline have passed, exactly one recovery
    // lease exists. If it never commits, no second recovery generation is
    // issued: the item needs re-authentication instead of infinite retries.
    sqlx::query("UPDATE item_oauth_state SET last_access_expires_at = $1 WHERE item_id = $2")
        .bind(now_ms() - 1)
        .bind(w.item.id().to_string())
        .execute(&db)
        .await
        .expect("expire access");
    let res = w.lease(0, 30).await;
    assert_eq!(res.status(), StatusCode::OK);
    let recovery: OAuthLeaseResponse = res.json().await.expect("recovery");
    assert!(recovery.recovery);
    let recovery_id = recovery.lease_id.expect("recovery lease");
    assert_ne!(first_id, recovery_id);
    sqlx::query("UPDATE item_oauth_state SET lease_expires_at = $1 WHERE item_id = $2")
        .bind(now_ms() - 1)
        .bind(w.item.id().to_string())
        .execute(&db)
        .await
        .expect("expire recovery");
    assert_eq!(w.lease(0, 30).await.status(), StatusCode::LOCKED);
    sqlx::query(
        "UPDATE item_oauth_state SET indeterminate_since = $1, last_access_expires_at = $1 WHERE item_id = $2",
    )
    .bind(now_ms() - 61_000)
    .bind(w.item.id().to_string())
    .execute(&db)
    .await
    .expect("age recovery");
    let res = w.lease(0, 30).await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let body: ErrorBody = res.json().await.expect("reauth required");
    assert_eq!(body.error, ErrorCode::OAuthReauthRequired);
}

#[tokio::test]
async fn the_device_oauth_lease_release_route_releases_only_the_device_lease() {
    let w = World::new().await;
    w.switch("/v1/account/oauth-profiles").await;
    let lease_path = format!("/v1/account/items/{}/oauth-lease", w.item.id());
    let release_path = format!("/v1/account/items/{}/oauth-lease/release", w.item.id());
    let body = json!({"oauth_epoch": EPOCH, "expected_seq": 0, "ttl_secs": 30});
    let res = w
        .server
        .post_auth(&w.ana, &lease_path)
        .json(&body)
        .send()
        .await
        .expect("device lease");
    assert_eq!(res.status(), StatusCode::OK);
    let lease: OAuthLeaseResponse = res.json().await.expect("device lease");
    let lease_id = lease.lease_id.expect("lease");

    let wrong = json!({"lease_id": klav_core::ids::OAuthLeaseId::generate(), "oauth_epoch": EPOCH});
    assert_eq!(
        w.server
            .post_auth(&w.ana, &release_path)
            .json(&wrong)
            .send()
            .await
            .expect("wrong release")
            .status(),
        StatusCode::CONFLICT
    );
    let body = json!({"lease_id": lease_id, "oauth_epoch": EPOCH});
    let res = w
        .server
        .post_auth(&w.ana, &release_path)
        .json(&body)
        .send()
        .await
        .expect("device release");
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        w.state_row().await.map(|(state, _, _)| state).as_deref(),
        Some("idle")
    );
}

#[tokio::test]
async fn approvals_never_accept_oauth_refresh() {
    let w = World::new().await;
    w.switch("/v1/account/oauth-profiles").await;
    w.grant(Vec::new()).await;
    let body = json!({
        "permission": "update",
        "vault_id": w.vault.id,
        "project_id": w.project.id,
        "item_id": w.item.id(),
        "reason": "write",
        "claims": {"oauth_refresh": true},
    });
    assert_eq!(
        w.agent_post("/v1/agent/approvals", &body).await.status(),
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn agent_oauth_update_fields_never_log_with_the_switch_off_either() {
    let w = World::new().await;
    let update = w
        .server
        .update_item_body(&w.ana, &w.vault, &w.project, &w.item, &w.item_key, 2)
        .await;
    let mut body = update;
    body.reset_oauth_state = true;
    body.reset_oauth_epoch = Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into());
    let agent_body = json!({"item": body, "reason": "must never be evaluated", "claims": {}});
    let before: klav_proto::audit::AuditPage = w
        .server
        .get_auth(&w.ana, "/v1/audit?after=0")
        .send()
        .await
        .expect("audit")
        .json()
        .await
        .expect("audit page");
    let res = w
        .server
        .agent_call(
            &w.proxy,
            Method::PUT,
            &format!("/v1/agent/items/{}", w.item.id()),
            Some(&agent_body),
        )
        .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let after: klav_proto::audit::AuditPage = w
        .server
        .get_auth(&w.ana, "/v1/audit?after=0")
        .send()
        .await
        .expect("audit")
        .json()
        .await
        .expect("audit page");
    assert_eq!(before.entries.len(), after.entries.len());
}

#[tokio::test]
async fn oauth_and_caller_switches_close_every_route_before_validation() {
    let w = World::new().await;
    let oauth_off = |res: reqwest::Response| async {
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        let body: ErrorBody = res.json().await.expect("oauth off");
        assert_eq!(body.error, ErrorCode::OAuthProfilesOff);
    };
    let lease_id = klav_core::ids::OAuthLeaseId::generate();
    let lease_path = format!("/v1/agent/proxy/oauth-state/{}/lease", w.item.id());
    for (path, body) in [
        (
            lease_path,
            json!({"oauth_epoch": EPOCH, "expected_seq": 0, "ttl_secs": 30}),
        ),
        (
            format!("/v1/agent/proxy/oauth-state/{}/commit", w.item.id()),
            // Deliberately malformed as a token-state blob: the switch check
            // must win before blob validation.
            json!({"lease_id": lease_id, "oauth_epoch": EPOCH, "seq": 1, "blob": Blob::new(vec![1, 2]), "access_expires_at": now_ms()}),
        ),
        (
            format!("/v1/agent/proxy/oauth-state/{}/release", w.item.id()),
            json!({"lease_id": lease_id, "oauth_epoch": EPOCH}),
        ),
        (
            format!(
                "/v1/agent/proxy/oauth-state/{}/reauth-required",
                w.item.id()
            ),
            json!({"oauth_epoch": EPOCH}),
        ),
    ] {
        oauth_off(w.agent_post(&path, &body).await).await;
    }
    oauth_off(w.access("POST", TOKEN_HOST, TOKEN_PATH, true, None).await).await;

    let device_lease = format!("/v1/account/items/{}/oauth-lease", w.item.id());
    for (path, body) in [
        (
            device_lease,
            json!({"oauth_epoch": EPOCH, "expected_seq": 0, "ttl_secs": 30}),
        ),
        (
            format!("/v1/account/items/{}/oauth-lease/release", w.item.id()),
            json!({"lease_id": lease_id, "oauth_epoch": EPOCH}),
        ),
    ] {
        let res = w
            .server
            .post_auth(&w.ana, &path)
            .json(&body)
            .send()
            .await
            .expect("device oauth route");
        oauth_off(res).await;
    }

    let mut reset = w
        .server
        .update_item_body(&w.ana, &w.vault, &w.project, &w.item, &w.item_key, 2)
        .await;
    reset.reset_oauth_state = true;
    reset.reset_oauth_epoch = Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into());
    let mut reseal = w
        .server
        .update_item_body(&w.ana, &w.vault, &w.project, &w.item, &w.item_key, 2)
        .await;
    reseal.oauth_state = Some(klav_proto::agent::OAuthStateReseal {
        lease_id,
        oauth_epoch: klav_proto::agent::OAuthEpoch::parse(EPOCH).expect("epoch"),
        expected_seq: 0,
        seq: 1,
        blob: Blob::new(blob()),
    });
    for body in [reset, reseal] {
        let res = w
            .server
            .put_auth(
                &w.ana,
                &format!("/v1/vaults/{}/items/{}", w.vault.id, w.item.id()),
            )
            .json(&body)
            .send()
            .await
            .expect("oauth item update");
        oauth_off(res).await;
    }

    // The caller switch is independent: a caller field and every caller or
    // caller-only grant form fail closed with proxy_callers_off.
    let callers = World::new().await;
    callers.switch("/v1/account/oauth-profiles").await;
    callers.grant(Vec::new()).await;
    let caller = TestAgent::new();
    let res = callers
        .access("GET", API_HOST, "/v1/projects", false, Some(caller.id))
        .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let body: ErrorBody = res.json().await.expect("callers off");
    assert_eq!(body.error, ErrorCode::ProxyCallersOff);
    let mut payload = callers.payload(vec![ProxyCaller {
        agent_id: caller.id,
        public_identity: Blob::new(caller.keys.public().encode().to_vec()),
        label: "caller".into(),
        profiles: vec!["boat".into()],
        rate_per_minute: 60,
    }]);
    payload.version = 3;
    let res = callers.post_payload(&payload).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let body: ErrorBody = res.json().await.expect("caller grant off");
    assert_eq!(body.error, ErrorCode::ProxyCallersOff);
    let mut caller_only = callers.payload(Vec::new());
    caller_only.version = 3;
    caller_only.profiles[0].caller_only = true;
    let res = callers.post_payload(&caller_only).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let body: ErrorBody = res.json().await.expect("caller-only grant off");
    assert_eq!(body.error, ErrorCode::ProxyCallersOff);
}

#[tokio::test]
async fn a_restored_item_keeps_its_pinned_oauth_epoch() {
    let w = World::new().await;
    w.switch("/v1/account/oauth-profiles").await;
    w.grant(Vec::new()).await;
    // Pin epoch B by reconnecting, then hard-delete the state row in trash.
    let epoch_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let mut body = w
        .server
        .update_item_body(&w.ana, &w.vault, &w.project, &w.item, &w.item_key, 2)
        .await;
    body.reset_oauth_state = true;
    body.reset_oauth_epoch = Some(epoch_b.into());
    let res = w
        .server
        .put_auth(
            &w.ana,
            &format!("/v1/vaults/{}/items/{}", w.vault.id, w.item.id()),
        )
        .json(&body)
        .send()
        .await
        .expect("reset");
    assert_eq!(res.status(), StatusCode::OK);
    let item_path = format!("/v1/vaults/{}/items/{}", w.vault.id, w.item.id());
    assert_eq!(
        w.server
            .delete_auth(&w.ana, &item_path)
            .send()
            .await
            .expect("trash")
            .status(),
        StatusCode::NO_CONTENT
    );
    assert!(w.state_row().await.is_none());
    assert_eq!(
        w.server
            .post_auth(&w.ana, &format!("{item_path}/restore"))
            .send()
            .await
            .expect("restore")
            .status(),
        StatusCode::OK
    );

    let reauth_path = format!(
        "/v1/agent/proxy/oauth-state/{}/reauth-required",
        w.item.id()
    );
    let audit_before: klav_proto::audit::AuditPage = w
        .server
        .get_auth(&w.ana, "/v1/audit?after=0")
        .send()
        .await
        .expect("audit")
        .json()
        .await
        .expect("page");
    for (path, body) in [
        (
            format!("/v1/agent/proxy/oauth-state/{}/lease", w.item.id()),
            json!({"oauth_epoch": EPOCH, "expected_seq": 0, "ttl_secs": 30}),
        ),
        (reauth_path, json!({"oauth_epoch": EPOCH})),
    ] {
        assert_eq!(
            w.agent_post(&path, &body).await.status(),
            StatusCode::CONFLICT
        );
    }
    assert!(w.state_row().await.is_none(), "stale epoch created no row");
    let audit_after: klav_proto::audit::AuditPage = w
        .server
        .get_auth(&w.ana, "/v1/audit?after=0")
        .send()
        .await
        .expect("audit")
        .json()
        .await
        .expect("page");
    assert_eq!(audit_before.entries.len(), audit_after.entries.len());

    let fresh = json!({"oauth_epoch": epoch_b, "expected_seq": 0, "ttl_secs": 30});
    assert_eq!(
        w.agent_post(
            &format!("/v1/agent/proxy/oauth-state/{}/lease", w.item.id()),
            &fresh,
        )
        .await
        .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn an_expired_policy_refuses_direct_refresh_and_every_oauth_proxy_route() {
    let w = World::new().await;
    w.switch("/v1/account/oauth-profiles").await;
    let mut payload = w.payload(Vec::new());
    payload.policy.expires_at = Some(1);
    let res = w.post_payload(&payload).await;
    assert_eq!(res.status(), StatusCode::OK);

    assert_eq!(
        w.access("POST", TOKEN_HOST, TOKEN_PATH, true, None)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    let lease_id = klav_core::ids::OAuthLeaseId::generate();
    for (path, body) in [
        (
            format!("/v1/agent/proxy/oauth-state/{}/lease", w.item.id()),
            json!({"oauth_epoch": EPOCH, "expected_seq": 0, "ttl_secs": 30}),
        ),
        (
            format!("/v1/agent/proxy/oauth-state/{}/commit", w.item.id()),
            json!({"lease_id": lease_id, "oauth_epoch": EPOCH, "seq": 1, "blob": Blob::new(blob()), "access_expires_at": now_ms()}),
        ),
        (
            format!("/v1/agent/proxy/oauth-state/{}/release", w.item.id()),
            json!({"lease_id": lease_id, "oauth_epoch": EPOCH}),
        ),
        (
            format!(
                "/v1/agent/proxy/oauth-state/{}/reauth-required",
                w.item.id()
            ),
            json!({"oauth_epoch": EPOCH}),
        ),
    ] {
        assert_eq!(
            w.agent_post(&path, &body).await.status(),
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
}

/// The four audit-writing OAuth/caller paths re-read the signed grant under
/// the account lock. A replacement committed while the request waits is the
/// one the row is judged against, so `klav log verify` never meets a row it
/// cannot attribute to the grant in force. Postgres only (row-lock ordering).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grant_replacement_racing_oauth_audit_writes_never_breaks_verification() {
    for case in [
        "refresh",
        "commit",
        "reauth",
        "denied-caller",
        "ask-caller",
        "ask-caller-retained",
    ] {
        let w = World::new().await;
        if !w.server.is_postgres() {
            return;
        }
        w.switch("/v1/account/oauth-profiles").await;
        w.switch("/v1/account/proxy-callers").await;
        let caller = ProxyCaller {
            agent_id: w.issuer.id,
            public_identity: Blob::new(w.issuer.keys.public().encode().to_vec()),
            label: "issuer".into(),
            profiles: vec!["boat".into()],
            rate_per_minute: 60,
        };
        let mut initial = w.payload(vec![caller.clone()]);
        if case == "ask-caller" || case == "ask-caller-retained" {
            let mut ask_rule = rule(w.item.id(), API_HOST, &["DELETE"], &["/v1"]);
            ask_rule.effect = Effect::Ask;
            initial.policy.rules.push(ask_rule);
        }
        assert_eq!(w.post_payload(&initial).await.status(), StatusCode::OK);

        let replacement_callers = if case == "ask-caller-retained" {
            vec![caller]
        } else {
            Vec::new()
        };
        let mut replacement = w.payload(replacement_callers);
        replacement.version = 3;
        if case != "denied-caller" && case != "ask-caller" && case != "ask-caller-retained" {
            replacement.profiles.clear();
        }

        let res = match case {
            "refresh" => {
                w.replace_grant_while_waiting(
                    &replacement,
                    w.access("POST", TOKEN_HOST, TOKEN_PATH, true, None),
                )
                .await
            }
            "commit" => {
                let lease: OAuthLeaseResponse = w.lease(0, 30).await.json().await.expect("lease");
                let lease = lease.lease_id.expect("lease");
                w.replace_grant_while_waiting(
                    &replacement,
                    w.commit(lease.to_string().as_str(), 1, blob()),
                )
                .await
            }
            "reauth" => {
                w.replace_grant_while_waiting(
                    &replacement,
                    w.agent_post(
                        &format!(
                            "/v1/agent/proxy/oauth-state/{}/reauth-required",
                            w.item.id()
                        ),
                        &json!({"oauth_epoch": EPOCH}),
                    ),
                )
                .await
            }
            "ask-caller" | "ask-caller-retained" => {
                w.replace_grant_while_waiting(
                    &replacement,
                    w.access("DELETE", API_HOST, "/v1/drop", false, Some(w.issuer.id)),
                )
                .await
            }
            _ => {
                w.replace_grant_while_waiting(
                    &replacement,
                    w.access(
                        "GET",
                        API_HOST,
                        "/v1/policy-denied",
                        false,
                        Some(w.issuer.id),
                    ),
                )
                .await
            }
        };
        let expected = if case == "ask-caller-retained" {
            StatusCode::CONFLICT
        } else {
            StatusCode::FORBIDDEN
        };
        assert_eq!(res.status(), expected, "{case}");
        if case == "ask-caller" || case == "ask-caller-retained" {
            let db = w.server.raw_db().await;
            let pending: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM approvals WHERE agent_id = $1")
                    .bind(w.proxy.id.to_string())
                    .fetch_one(&db)
                    .await
                    .expect("approvals count");
            assert_eq!(pending, 0, "no orphaned approval stored on grant race");
        }
        w.log_verifies().await;
    }
}

/// Concurrent real HTTP `POST /v1/agents/{id}/grant` replacements racing an
/// `ask` caller access or a direct refresh never produce an audit chain that
/// `klav log verify` rejects (Round 3 D1), and direct refresh rejects an
/// unrelated `approval_id`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_http_grant_replacement_on_ask_and_refresh_always_verifies() {
    let w = World::new().await;
    w.switch("/v1/account/oauth-profiles").await;
    w.switch("/v1/account/proxy-callers").await;
    let caller = ProxyCaller {
        agent_id: w.issuer.id,
        public_identity: Blob::new(w.issuer.keys.public().encode().to_vec()),
        label: "issuer".into(),
        profiles: vec!["boat".into()],
        rate_per_minute: 60,
    };
    let mut initial = w.payload(vec![caller.clone()]);
    let mut ask_rule = rule(w.item.id(), API_HOST, &["DELETE"], &["/v1"]);
    ask_rule.effect = Effect::Ask;
    initial.policy.rules.push(ask_rule.clone());
    assert_eq!(w.post_payload(&initial).await.status(), StatusCode::OK);

    // Direct refresh rejects an unrelated approval_id cleanly.
    let bad_refresh = w
        .agent_post(
            "/v1/agent/access",
            &json!({
                "item_id": w.item.id(),
                "permission": "proxy",
                "reason": "refresh",
                "approval_id": klav_core::ids::ApprovalId::generate(),
                "claims": {"domain": TOKEN_HOST, "method": "POST", "path": TOKEN_PATH, "oauth_refresh": true}
            }),
        )
        .await;
    assert_eq!(bad_refresh.status(), StatusCode::BAD_REQUEST);

    let mut version = 2u64;
    for round in 0..8u64 {
        version += 1;
        let mut without_caller = w.payload(Vec::new());
        without_caller.version = version;
        without_caller.policy.rules.push(ask_rule.clone());
        let path = format!("/v1/race-{round}");
        let (grant_res, ask_res) = tokio::join!(
            w.post_payload(&without_caller),
            w.access("DELETE", API_HOST, &path, false, Some(w.issuer.id))
        );
        assert_eq!(grant_res.status(), StatusCode::OK, "round {round}");
        assert!(
            matches!(
                ask_res.status(),
                StatusCode::ACCEPTED | StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN
            ),
            "round {round}: {}",
            ask_res.status()
        );
        w.log_verifies().await;

        version += 1;
        let mut with_caller = w.payload(vec![caller.clone()]);
        with_caller.version = version;
        with_caller.policy.rules.push(ask_rule.clone());
        assert_eq!(w.post_payload(&with_caller).await.status(), StatusCode::OK);

        // Also race a caller-retaining grant replacement (Round 4 D3): any
        // stored pending approval must have a target_key matching its
        // grant_version (never a v{N} row keyed to v{N-1}), and stale in-flight
        // asks return 409 instead of rebinding to the new version.
        version += 1;
        let mut retained = w.payload(vec![caller.clone()]);
        retained.version = version;
        retained.policy.rules.push(ask_rule.clone());
        let path2 = format!("/v1/retained-{round}");
        let (grant_res, ask_res) = tokio::join!(
            w.post_payload(&retained),
            w.access("DELETE", API_HOST, &path2, false, Some(w.issuer.id))
        );
        assert_eq!(grant_res.status(), StatusCode::OK, "retained round {round}");
        assert!(
            matches!(
                ask_res.status(),
                StatusCode::ACCEPTED | StatusCode::CONFLICT
            ),
            "retained round {round}: {}",
            ask_res.status()
        );
        if ask_res.status() == StatusCode::ACCEPTED {
            let pending: klav_proto::agent::PendingApproval =
                ask_res.json().await.expect("pending");
            let db = w.server.raw_db().await;
            let row = sqlx::query("SELECT grant_version, target_key FROM approvals WHERE id = $1")
                .bind(pending.pending_approval_id.to_string())
                .fetch_one(&db)
                .await
                .expect("approval row");
            let stored_ver: i64 = row.try_get("grant_version").expect("ver");
            let target_key: String = row.try_get("target_key").expect("key");
            assert!(
                target_key.starts_with(&format!("[{stored_ver},")),
                "approval grant_version={stored_ver} must match target_key={target_key}"
            );
        }
        w.log_verifies().await;
    }
}

/// Round 3 D2: pausing an orchestrator caller while an approve-once access is
/// in flight returns `423 agents_paused` and unspends the approval so the same
/// `approval_id` succeeds once the person resumes the caller.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn paused_caller_in_flight_returns_approve_once_decision() {
    let w = World::new().await;
    w.switch("/v1/account/oauth-profiles").await;
    w.switch("/v1/account/proxy-callers").await;
    let caller = ProxyCaller {
        agent_id: w.issuer.id,
        public_identity: Blob::new(w.issuer.keys.public().encode().to_vec()),
        label: "issuer".into(),
        profiles: vec!["boat".into()],
        rate_per_minute: 60,
    };
    let mut payload = w.payload(vec![caller]);
    let mut ask_rule = rule(w.item.id(), API_HOST, &["DELETE"], &["/v1"]);
    ask_rule.effect = Effect::Ask;
    payload.policy.rules.push(ask_rule);
    assert_eq!(w.post_payload(&payload).await.status(), StatusCode::OK);

    let res = w
        .access("DELETE", API_HOST, "/v1/item-1", false, Some(w.issuer.id))
        .await;
    assert_eq!(res.status(), StatusCode::ACCEPTED);
    let pending: klav_proto::agent::PendingApproval = res.json().await.expect("pending");
    let decided = w
        .server
        .decide(&w.ana, pending.pending_approval_id, true, 0)
        .await;
    assert_eq!(decided.status(), StatusCode::OK);

    let approval_body = json!({
        "item_id": w.item.id(),
        "permission": "proxy",
        "reason": "use the API",
        "caller": w.issuer.id,
        "approval_id": pending.pending_approval_id,
        "claims": {"domain": API_HOST, "method": "DELETE", "path": "/v1/item-1", "oauth_refresh": false}
    });
    let use_approval = || w.agent_post("/v1/agent/access", &approval_body);

    if w.server.is_postgres() {
        // Deterministically hold the account lock after `gate()` spends the
        // approve-once decision, insert the caller's pause row while held,
        // and verify `checked()` returns `423` and unspends `used_at`.
        let db = w.server.raw_db().await;
        let held = w.server.raw_db().await;
        let mut account = held.begin().await.expect("begin");
        sqlx::query("UPDATE accounts SET updated_at = updated_at WHERE id = $1")
            .bind(w.ana.account_id.to_string())
            .execute(&mut *account)
            .await
            .expect("lock");
        let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *account)
            .await
            .expect("pid");
        let pause_while_waiting = async {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            loop {
                let waiting: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM pg_stat_activity \
                     WHERE datname = current_database() AND $1 = ANY(pg_blocking_pids(pid)) \
                     AND query LIKE 'UPDATE accounts SET updated_at = updated_at%'",
                )
                .bind(holder)
                .fetch_one(&db)
                .await
                .expect("waiting");
                if waiting >= 1 {
                    break;
                }
                assert!(std::time::Instant::now() < deadline, "request never waited");
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            let at = now_ms() - 1_000;
            let sig = sign_pause(
                &w.ana.identity,
                &PauseToSign {
                    account: w.ana.account_id,
                    scope: PauseScope::Agent(w.issuer.id),
                    pause: true,
                    at_ms: u64::try_from(at).expect("time"),
                    until_ms: 0,
                },
            );
            sqlx::query(
                "INSERT INTO agent_pauses (account_id, scope, state, at_ms, until_ms, signature) \
                 VALUES ($1, $2, 'pause', $3, 0, $4)",
            )
            .bind(w.ana.account_id.to_string())
            .bind(w.issuer.id.to_string())
            .bind(at)
            .bind(sig.to_bytes().to_vec())
            .execute(&mut *account)
            .await
            .expect("insert pause");
            account.commit().await.expect("commit");
        };
        let (res, ()) = tokio::join!(use_approval(), pause_while_waiting);
        assert_eq!(res.status(), StatusCode::LOCKED);
        let used: Option<i64> = sqlx::query_scalar("SELECT used_at FROM approvals WHERE id = $1")
            .bind(pending.pending_approval_id.to_string())
            .fetch_one(&db)
            .await
            .expect("used_at");
        assert_eq!(used, None, "approve-once decision must be returned on 423");
        w.resume(w.issuer.id).await;
        assert_eq!(use_approval().await.status(), StatusCode::OK);
    } else {
        // On SQLite, verify the up-front caller pause check leaves the
        // approve-once decision unspent across pause/resume (the in-flight
        // post-`spend()` race is exercised deterministically on Postgres above).
        w.pause(w.issuer.id).await;
        assert_eq!(use_approval().await.status(), StatusCode::LOCKED);
        w.resume(w.issuer.id).await;
        assert_eq!(use_approval().await.status(), StatusCode::OK);
    }
    w.log_verifies().await;
}
