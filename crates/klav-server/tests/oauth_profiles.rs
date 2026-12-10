//! OAuth profiles and orchestrator callers against the real server (ADR
//! 0059, Layer 2). Runs on SQLite, and on Postgres when
//! `KLAV_TEST_DATABASE_URL` says so.

mod common;

use common::TestServer;
use common::agent::{TestAgent, now_ms};
use common::client::Session;
use common::vault::{TestProject, TestVault};
use klav_core::crypto::agent::{PauseScope, PauseToSign, sign_pause};
use klav_core::crypto::keys::ItemKey;
use klav_core::crypto::oauth::TOKEN_STATE_BLOB_OVERHEAD;
use klav_core::ids::ItemId;
use klav_core::model::item::{Item, ItemKind};
use klav_core::model::oauth::{OAuthGrantType, OAuthTokenAuthMethod};
use klav_core::policy::{
    DomainPattern, Effect, HttpMethod, PathPrefix, Permission, Policy, Rule, Scope,
};
use klav_proto::agent::{
    GRANT_PAYLOAD_VERSION_OAUTH_CALLERS, GrantPayload, OAuthLeaseResponse, OAuthProfile,
    PauseAgents, PauseState, ProxyCaller, ProxyProfile,
};
use klav_proto::{Blob, ErrorBody, ErrorCode};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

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
        server
            .register_agent_ok(&proxy, "ana@example.com", "proxy")
            .await;
        let world = Self {
            server,
            ana,
            vault,
            project,
            proxy,
            item,
            item_key,
        };
        world.activate(&world.proxy).await;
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
        let grant = TestServer::sign_payload(&self.ana, &self.proxy, payload);
        self.server.post_grant(&self.ana, &self.proxy, &grant).await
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
        let at = now_ms();
        let signature = sign_pause(
            &self.ana.identity,
            &PauseToSign {
                account: self.ana.account_id,
                scope: PauseScope::Agent(agent),
                pause: true,
                at_ms: u64::try_from(at).expect("time"),
                until_ms: 0,
            },
        );
        let body = PauseAgents {
            state: PauseState::Pause,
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
    assert_eq!(w.state_row().await, None);

    // Malformed companion blobs are refused before anything is stored.
    let lease: OAuthLeaseResponse = w.lease(0, 30).await.json().await.expect("lease");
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

    // A stale expected sequence rejects the whole item write.
    let new_key = ItemKey::generate();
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
    let mut plain = w
        .server
        .update_item_body(&w.ana, &w.vault, &w.project, &w.item, &w.item_key, 3)
        .await;
    plain.oauth_state = Some(klav_proto::agent::OAuthStateReseal {
        lease_id: device.lease_id.expect("device lease"),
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
