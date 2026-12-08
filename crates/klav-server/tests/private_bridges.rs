//! Private bridges before the server has the account's `private_bridges`
//! switch (ADR 0058 §7, layer 2): the formats exist, the server takes none
//! of them. Runs on SQLite, and on Postgres when `KLAV_TEST_DATABASE_URL`
//! says so.
//!
//! "Safe with older clients": every answer an older client or agent can get
//! is what it was. A grant `v: 7`, an access without an item and the
//! `bridge_*` claims, which only a new client or agent sends, get `400`
//! before anything is stored, evaluated or logged.

mod common;

use common::TestServer;
use common::agent::TestAgent;
use common::client::Session;
use common::vault::{TestProject, TestVault, login_item};
use klav_core::crypto::keys::ItemKey;
use klav_core::ids::ItemId;
use klav_core::policy::{
    DomainPattern, Effect, HttpMethod, PathPrefix, Permission, Policy, Rule, Scope,
};
use klav_proto::agent::{GRANT_PAYLOAD_VERSION_BRIDGES, GrantPayload, ProxyProfile};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

const API: &str = "api.example.com";

struct World {
    server: TestServer,
    ana: Session,
    vault: TestVault,
    project: TestProject,
    proxy: TestAgent,
    api: (ItemId, ItemKey),
}

async fn world() -> World {
    let server = TestServer::start().await;
    let ana = server
        .login(&server.signup("ana@example.com", "pw").await, "laptop")
        .await;
    let vault = server.create_vault(&ana).await;
    let project = server.create_project(&ana, &vault).await;
    let api = login_item("API", "ana", "api-token");
    let (api_key, _) = server.create_item(&ana, &vault, &project, &api).await;
    let proxy = TestAgent::new();
    server
        .register_agent_ok(&proxy, "ana@example.com", "proxy")
        .await;
    World {
        server,
        ana,
        vault,
        project,
        proxy,
        api: (api.id(), api_key),
    }
}

impl World {
    /// The proxy's `v: 2` grant: `GET` on the API, values never leave.
    fn payload(&self, version: u64) -> GrantPayload {
        let mut rules = vec![Rule {
            scope: Scope {
                items: vec![self.api.0],
                domains: vec![DomainPattern::parse(API).expect("host")],
                methods: vec![HttpMethod::parse("GET").expect("method")],
                path_prefixes: vec![PathPrefix::parse("/v1").expect("prefix")],
                ..Scope::default()
            },
            ..Rule::new(Permission::Proxy, Effect::Allow)
        }];
        rules.extend(
            [Permission::Reveal, Permission::Inject, Permission::Fill]
                .into_iter()
                .map(|p| Rule::new(p, Effect::Deny)),
        );
        let profile = ProxyProfile {
            name: "api".into(),
            item_id: Some(self.api.0),
            field: None,
            header: "authorization".into(),
            prefix: "Bearer ".into(),
            upstream: format!("https://{API}"),
            rate_per_minute: None,
            mcp: None,
            tunnel: None,
            pg: None,
            bridge: None,
            auth_none: false,
            request_timeout_secs: None,
        };
        let signed = TestServer::build_item_grant(
            &self.ana,
            &self.proxy,
            version,
            Policy {
                rules,
                expires_at: None,
            },
            &[(&self.vault, &self.project, self.api.0, &self.api.1)],
            vec![profile],
        );
        serde_json::from_slice(signed.payload.as_bytes()).expect("payload")
    }

    async fn post(&self, payload: &GrantPayload) -> reqwest::Response {
        let grant = TestServer::sign_payload(&self.ana, &self.proxy, payload);
        self.server.post_grant(&self.ana, &self.proxy, &grant).await
    }

    async fn access(&self, body: Value) -> reqwest::Response {
        self.server
            .agent_call(&self.proxy, Method::POST, "/v1/agent/access", Some(&body))
            .await
    }
}

#[tokio::test]
async fn before_the_switch_bridges_are_refused_and_nothing_else_changes() {
    let w = world().await;
    // A grant `v: 7` (a signed request timeout is enough): `400`, nothing
    // stored, so the plain grant after it is still version 1.
    let mut bridged = w.payload(1);
    bridged.profiles[0].request_timeout_secs = Some(300);
    bridged.v = bridged.needed_version();
    assert_eq!(bridged.v, GRANT_PAYLOAD_VERSION_BRIDGES);
    bridged.check_format().expect("a well-formed v: 7 grant");
    let res = w.post(&bridged).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let v: Value = res.json().await.expect("error");
    assert!(
        v["message"]
            .as_str()
            .is_some_and(|m| m.contains("private_bridges")),
        "{v}"
    );
    assert_eq!(w.post(&w.payload(1)).await.status(), StatusCode::OK);
    // A plain call passes as before.
    let plain = json!({
        "item_id": w.api.0, "permission": "proxy", "reason": "list",
        "claims": {"domain": API, "method": "GET", "path": "/v1/x"},
    });
    assert_eq!(w.access(plain).await.status(), StatusCode::OK);
    // No item, or bridge claims: `400`, never evaluated or logged.
    let bridge = klav_core::ids::AgentId::generate();
    let mut wrong = Vec::new();
    for (what, body) in [
        (
            "a credential-less call",
            json!({
                "permission": "proxy", "reason": "chat",
                "claims": {"domain": "qwen4.lan", "method": "POST", "path": "/v1/chat",
                           "bridge_id": bridge, "bridge_target": "qwen4"},
            }),
        ),
        (
            "no item and no claims",
            json!({"permission": "proxy", "reason": "chat",
                   "claims": {"domain": API, "method": "GET", "path": "/v1/x"}}),
        ),
        (
            "bridge claims with an item",
            json!({
                "item_id": w.api.0, "permission": "proxy", "reason": "list",
                "claims": {"domain": API, "method": "GET", "path": "/v1/x",
                           "bridge_id": bridge, "bridge_target": "qwen4"},
            }),
        ),
        (
            "bridge claims on fill",
            json!({
                "item_id": w.api.0, "permission": "fill", "reason": "login",
                "claims": {"domain": API, "bridge_id": bridge, "bridge_target": "qwen4"},
            }),
        ),
    ] {
        w.server
            .refused_unlogged(
                &w.ana,
                what,
                StatusCode::BAD_REQUEST,
                w.access(body),
                &mut wrong,
            )
            .await;
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
