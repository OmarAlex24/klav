//! WebSocket tunnels against the real server (ADR 0052 §10, layer 4): the
//! account's `proxy_tunnels` switch, grants that use tunnels (`v: 5`), the
//! `upgrade` claim of a handshake checked against the grant's tunnel
//! profiles, and approvals keyed apart from plain calls. Runs on SQLite, and
//! on Postgres when `KLAV_TEST_DATABASE_URL` says so.
//!
//! The Postgres proxy (ADR 0052 Part 2) has its own switch, `pg_guard`
//! (layer 14, `tests/pg_guard.rs`): `proxy_tunnels` never opens it.
//!
//! "Safe with older clients": with the switch off (the default for every
//! account), every answer an older client or agent can get is what it was.
//! The only new answer, `400 proxy_tunnels_off`, goes only to a request with
//! the new claim or a `v: 5` grant, which only a new client or agent sends.

mod common;

use common::TestServer;
use common::agent::TestAgent;
use common::client::Session;
use common::vault::{TestProject, TestVault, login_item};
use klav_core::crypto::keys::ItemKey;
use klav_core::ids::{ApprovalId, ItemId};
use klav_core::policy::{
    DomainPattern, Effect, HttpMethod, PathPrefix, Permission, Policy, Rule, Scope, SqlClass,
    Upgrade,
};
use klav_proto::agent::{
    ApprovalInfo, ApprovalRequest, GRANT_PAYLOAD_VERSION_TUNNELS, GrantPayload, PgProfile, PgTls,
    PgTransport, ProxyProfile, ProxyTunnelsSwitch, TunnelProfile,
};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

const API: &str = "api.northflank.com";
const TUNNEL: &str = "tunnel.europe-west.northflank.com";

struct World {
    server: TestServer,
    ana: Session,
    vault: TestVault,
    project: TestProject,
    proxy: TestAgent,
    item: (ItemId, ItemKey),
}

fn rule(effect: Effect, scope: Scope) -> Rule {
    Rule {
        scope,
        ..Rule::new(Permission::Proxy, effect)
    }
}

fn get_on(item: ItemId, host: &str, prefix: &str) -> Scope {
    Scope {
        items: vec![item],
        domains: vec![DomainPattern::parse(host).expect("host")],
        methods: vec![HttpMethod::parse("GET").expect("method")],
        path_prefixes: vec![PathPrefix::parse(prefix).expect("prefix")],
        ..Scope::default()
    }
}

fn profile(item: ItemId) -> ProxyProfile {
    ProxyProfile {
        name: "northflank".into(),
        item_id: Some(item),
        field: None,
        header: "authorization".into(),
        prefix: "Bearer ".into(),
        upstream: format!("https://{API}"),
        rate_per_minute: None,
        mcp: None,
        tunnel: None,
        pg: None,
        oauth: None,
        caller_only: false,
        auth_none: false,
        bridge: None,
        request_timeout_secs: None,
    }
}

/// Plain `GET` on the API, and the values never leave.
fn plain_policy(item: ItemId) -> Policy {
    let mut rules = vec![rule(Effect::Allow, get_on(item, API, "/v1"))];
    rules.extend(
        [Permission::Reveal, Permission::Inject, Permission::Fill]
            .into_iter()
            .map(|p| Rule::new(p, Effect::Deny)),
    );
    Policy {
        rules,
        expires_at: None,
    }
}

async fn world() -> World {
    let server = TestServer::start().await;
    let ana = server
        .login(&server.signup("ana@example.com", "pw").await, "laptop")
        .await;
    let vault = server.create_vault(&ana).await;
    let project = server.create_project(&ana, &vault).await;
    let item = login_item("Northflank", "ana", "nf-api-token");
    let (key, _) = server.create_item(&ana, &vault, &project, &item).await;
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
        item: (item.id(), key),
    }
}

impl World {
    /// The proxy's `v: 2` grant: the API, no tunnel.
    fn plain_payload(&self, version: u64) -> GrantPayload {
        let signed = TestServer::build_item_grant(
            &self.ana,
            &self.proxy,
            version,
            plain_policy(self.item.0),
            &[(&self.vault, &self.project, self.item.0, &self.item.1)],
            vec![profile(self.item.0)],
        );
        serde_json::from_slice(signed.payload.as_bytes()).expect("payload")
    }

    /// The proxy's `v: 5` grant: the API, and a tunnel to `host` under
    /// `/tunnel` whose handshakes the rule `effect` judges.
    fn tunnel_payload(&self, version: u64, host: &str, effect: Effect) -> GrantPayload {
        let mut payload = self.plain_payload(version);
        payload.profiles[0].tunnel = Some(TunnelProfile {
            hosts: vec![host.parse().expect("tunnel host")],
            path_prefix: "/tunnel".parse().expect("prefix"),
            idle_secs: None,
            max_secs: None,
        });
        let mut handshake = get_on(self.item.0, host, "/tunnel");
        handshake.upgrades = vec![Upgrade::Websocket];
        payload.policy.rules.insert(1, rule(effect, handshake));
        payload.v = payload.needed_version();
        assert_eq!(payload.v, GRANT_PAYLOAD_VERSION_TUNNELS);
        payload
    }

    async fn post(&self, payload: &GrantPayload) -> reqwest::Response {
        let grant = TestServer::sign_payload(&self.ana, &self.proxy, payload);
        self.server.post_grant(&self.ana, &self.proxy, &grant).await
    }

    async fn switch_on(&self) -> ProxyTunnelsSwitch {
        let res = self
            .server
            .post_auth(&self.ana, "/v1/account/proxy-tunnels")
            .send()
            .await
            .expect("request");
        assert_eq!(res.status(), StatusCode::OK);
        res.json().await.expect("switch")
    }

    async fn switch(&self) -> ProxyTunnelsSwitch {
        let res = self
            .server
            .get_auth(&self.ana, "/v1/account/proxy-tunnels")
            .send()
            .await
            .expect("request");
        assert_eq!(res.status(), StatusCode::OK);
        res.json().await.expect("switch")
    }

    async fn me(&self) -> Value {
        let res = self
            .server
            .agent_call(&self.proxy, Method::GET, "/v1/agent/me", None)
            .await;
        assert_eq!(res.status(), StatusCode::OK);
        res.json().await.expect("me")
    }

    async fn access(&self, body: Value) -> reqwest::Response {
        self.server
            .agent_call(&self.proxy, Method::POST, "/v1/agent/access", Some(&body))
            .await
    }

    /// A proxied call to `host` and `path`, a handshake with `upgrade`, and
    /// whatever `extra` adds.
    fn call(&self, host: &str, path: &str, upgrade: bool, extra: Value) -> Value {
        let mut claims = json!({"domain": host, "method": "GET", "path": path});
        if upgrade {
            claims["upgrade"] = "websocket".into();
        }
        let mut body = json!({
            "item_id": self.item.0,
            "permission": "proxy",
            "reason": "psql through the tunnel",
            "claims": claims,
        });
        if let Value::Object(extra) = extra {
            body.as_object_mut().expect("object").extend(extra);
        }
        body
    }

    fn handshake(&self, path: &str) -> Value {
        self.call(TUNNEL, path, true, json!({}))
    }

    async fn status(&self, body: Value) -> StatusCode {
        self.access(body).await.status()
    }

    async fn pending(&self, body: Value) -> ApprovalId {
        let res = self.access(body).await;
        assert_eq!(res.status(), StatusCode::ACCEPTED);
        let v: Value = res.json().await.expect("pending");
        v["pending_approval_id"]
            .as_str()
            .expect("id")
            .parse()
            .expect("approval id")
    }

    async fn approval(&self, id: ApprovalId) -> (ApprovalRequest, Value) {
        let res = self
            .server
            .get_auth(&self.ana, &format!("/v1/approvals/{id}"))
            .send()
            .await
            .expect("request");
        assert_eq!(res.status(), StatusCode::OK);
        let info: ApprovalInfo = res.json().await.expect("approval");
        let request: ApprovalRequest =
            serde_json::from_slice(info.request.as_bytes()).expect("request");
        let raw: Value = serde_json::from_slice(info.request.as_bytes()).expect("json");
        (request, raw)
    }

    async fn decide(&self, id: ApprovalId, lease_ms: i64) {
        let res = self.server.decide(&self.ana, id, true, lease_ms).await;
        assert_eq!(res.status(), StatusCode::OK);
    }

    /// `(status, error code, message)` of a refused call.
    async fn refused(&self, body: Value) -> (StatusCode, String, String) {
        let res = self.access(body).await;
        let status = res.status();
        let v: Value = res.json().await.unwrap_or_default();
        (
            status,
            v["error"].as_str().unwrap_or_default().to_owned(),
            v["message"].as_str().unwrap_or_default().to_owned(),
        )
    }
}

#[tokio::test]
async fn with_the_switch_off_nothing_changes_and_tunnels_are_refused() {
    let w = world().await;
    assert_eq!(
        w.switch().await,
        ProxyTunnelsSwitch {
            proxy_tunnels: false,
            since: None
        }
    );
    // A grant with a tunnel: `400 proxy_tunnels_off`, nothing stored.
    let res = w.post(&w.tunnel_payload(1, TUNNEL, Effect::Allow)).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let v: Value = res.json().await.expect("error");
    assert_eq!(v["error"], "proxy_tunnels_off", "{v}");
    // A grant without one, as before.
    assert_eq!(w.post(&w.plain_payload(1)).await.status(), StatusCode::OK);
    // `/v1/agent/me` says nothing of it: the same keys as before.
    let me = w.me().await;
    assert!(me.get("proxy_tunnels").is_none(), "{me}");
    // A plain call, as before.
    let plain = w.call(API, "/v1/projects", false, json!({}));
    assert_eq!(w.status(plain.clone()).await, StatusCode::OK);
    // A handshake, even on the API host: `400 proxy_tunnels_off`, never
    // evaluated or logged.
    let mut wrong = Vec::new();
    for (what, body) in [
        ("a handshake", w.handshake("/tunnel/x")),
        (
            "a handshake on the API",
            w.call(API, "/v1/projects", true, json!({})),
        ),
        (
            "a handshake for a sandbox",
            w.call(
                API,
                "/v1/projects",
                true,
                json!({"sandbox": klav_core::ids::SandboxId::generate()}),
            ),
        ),
    ] {
        let (status, code, message) = w.refused(body.clone()).await;
        if (status, code.as_str()) != (StatusCode::BAD_REQUEST, "proxy_tunnels_off") {
            wrong.push(format!("{what}: {status} {code} {message}"));
        }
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
    assert_eq!(w.status(plain).await, StatusCode::OK);
    assert!(w.server.proofs_the_log_refuses(&w.ana).await.is_empty());
    // Once on, the same grant is taken.
    w.switch_on().await;
    assert_eq!(
        w.post(&w.tunnel_payload(2, TUNNEL, Effect::Allow))
            .await
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn the_switch_turns_on_once_by_the_person_only() {
    let w = world().await;
    assert_eq!(w.post(&w.plain_payload(1)).await.status(), StatusCode::OK);
    // Not by an agent: it has no session.
    let res = w
        .server
        .agent_call(&w.proxy, Method::POST, "/v1/account/proxy-tunnels", None)
        .await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert!(!w.switch().await.proxy_tunnels);
    let before = w.server.chain_of(&w.ana).await.len();
    let on = w.switch_on().await;
    assert!(on.proxy_tunnels);
    let since = on.since.expect("since");
    // It writes no audit event.
    assert_eq!(w.server.chain_of(&w.ana).await.len(), before);
    // Again: still on, from the first time. Nothing turns it off.
    assert_eq!(w.switch_on().await.since, Some(since));
    assert_eq!(w.switch().await.since, Some(since));
    let res = w
        .server
        .delete_auth(&w.ana, "/v1/account/proxy-tunnels")
        .send()
        .await
        .expect("request");
    assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(w.me().await["proxy_tunnels"], json!(true));
    // The MCP gateway's switch is its own.
    assert!(w.me().await.get("mcp_gateway").is_none());
}

#[tokio::test]
async fn a_handshake_goes_only_where_the_tunnel_profile_says() {
    let w = world().await;
    w.switch_on().await;
    assert_eq!(
        w.post(&w.tunnel_payload(1, TUNNEL, Effect::Allow))
            .await
            .status(),
        StatusCode::OK
    );
    let res = w.access(w.handshake("/tunnel/projects/p/addons/pg")).await;
    assert_eq!(res.status(), StatusCode::OK);
    // A plain call on the API still passes.
    assert_eq!(
        w.status(w.call(API, "/v1/projects", false, json!({})))
            .await,
        StatusCode::OK
    );
    let mut wrong = Vec::new();
    for (what, body, says) in [
        (
            "a plain call to the tunnel host",
            w.call(TUNNEL, "/tunnel/x", false, json!({})),
            "not an API host",
        ),
        (
            "a handshake to the API host",
            w.call(API, "/v1/projects", true, json!({})),
            "not a tunnel host",
        ),
        (
            "a handshake to another host",
            w.call("tunnel.example.com", "/tunnel/x", true, json!({})),
            "not a tunnel host",
        ),
        (
            "a handshake outside the prefix",
            w.handshake("/other"),
            "path prefix",
        ),
        (
            "a handshake by a local client",
            w.call(TUNNEL, "/tunnel/x", true, json!({"local_client": "cursor"})),
            "local client",
        ),
        (
            "a POST handshake",
            {
                let mut b = w.handshake("/tunnel/x");
                b["claims"]["method"] = "POST".into();
                b
            },
            "is a GET",
        ),
    ] {
        let (status, code, message) = w.refused(body.clone()).await;
        if status != StatusCode::BAD_REQUEST || code != "bad_request" || !message.contains(says) {
            wrong.push(format!("{what}: {status} {code} {message}"));
        }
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
    // The handshake's signed body, with `upgrade`, is in the log, which
    // verifies.
    let chain = w.server.chain_of(&w.ana).await;
    let handshakes = chain
        .iter()
        .filter(|e| e.action == "agent.access")
        .filter_map(|e| e.agent_proof.as_ref()?.body.as_ref())
        .filter_map(|b| serde_json::from_slice::<Value>(b.as_bytes()).ok())
        .filter(|b| b["claims"]["upgrade"] == "websocket")
        .count();
    assert_eq!(handshakes, 1);
    assert!(w.server.proofs_the_log_refuses(&w.ana).await.is_empty());
}

/// ADR 0052 §3 and §10: an approval for a handshake carries `upgrade` under
/// the person's signature, and once or with a lease it serves that
/// handshake's target only.
#[tokio::test]
async fn a_handshakes_approval_serves_only_that_handshake() {
    let w = world().await;
    w.switch_on().await;
    assert_eq!(
        w.post(&w.tunnel_payload(1, TUNNEL, Effect::Ask))
            .await
            .status(),
        StatusCode::OK
    );
    let a = w.handshake("/tunnel/a");
    let id = w.pending(a.clone()).await;
    // A retry waits on the same request; another path is its own.
    assert_eq!(w.pending(a.clone()).await, id);
    let b = w.pending(w.handshake("/tunnel/b")).await;
    assert_ne!(b, id);
    let (request, raw) = w.approval(id).await;
    assert_eq!(request.claims.upgrade, Some(Upgrade::Websocket));
    assert_eq!(raw["claims"]["upgrade"], "websocket", "{raw}");
    // Plain calls never wait on the person: the API is allowed.
    let plain = w.call(API, "/v1/projects", false, json!({}));
    assert_eq!(w.status(plain.clone()).await, StatusCode::OK);
    // Approved with a lease: that handshake passes, the other still waits.
    w.decide(id, 60_000).await;
    for _ in 0..2 {
        let res = w.access(a.clone()).await;
        assert_eq!(res.status(), StatusCode::OK);
        let granted: Value = res.json().await.expect("granted");
        assert_eq!(granted["approval_id"], json!(id));
    }
    assert_eq!(
        w.status(w.handshake("/tunnel/b")).await,
        StatusCode::ACCEPTED
    );
    // Named for another handshake: refused.
    let (status, _, message) = w
        .refused(w.call(TUNNEL, "/tunnel/b", true, json!({"approval_id": id})))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{message}");
    assert!(message.contains("another action"), "{message}");
    // A plain call is judged on its own (allowed by policy), never through
    // the handshake's approval.
    let res = w.access(plain).await;
    assert_eq!(res.status(), StatusCode::OK);
    let granted: Value = res.json().await.expect("granted");
    assert!(
        granted.get("approval_id").is_none_or(Value::is_null),
        "{granted}"
    );
    // The person signed exactly those bytes, and the log verifies.
    let chain = w.server.chain_of(&w.ana).await;
    let decided = chain
        .iter()
        .find(|e| e.action == "approval.decided" && e.approval_id == Some(id))
        .expect("decision logged");
    let signed: Value =
        serde_json::from_slice(decided.signed.as_ref().expect("signed").as_bytes()).expect("json");
    assert_eq!(signed["claims"]["upgrade"], "websocket");
    assert!(w.server.proofs_the_log_refuses(&w.ana).await.is_empty());
}

/// The longest handshake key (a 253-byte tunnel host and the longest
/// canonical path, of characters that do not repeat in a pattern so Postgres
/// cannot compress the index entry) fits the approvals' indexes, on Postgres
/// too: the request waits for the person, and a lease serves it.
#[tokio::test]
async fn the_longest_handshake_keys_fit_the_indexes() {
    let w = world().await;
    let host = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    assert_eq!(host.len(), 253);
    w.switch_on().await;
    let res = w.post(&w.tunnel_payload(1, &host, Effect::Ask)).await;
    assert_eq!(
        res.status(),
        StatusCode::OK,
        "{}",
        res.text().await.unwrap_or_default()
    );
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut path = String::from("/tunnel/");
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    while path.len() < klav_core::policy::MAX_HTTP_PATH {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        path.push(ALPHABET[(x % 62) as usize] as char);
    }
    let body = w.call(&host, &path, true, json!({}));
    let id = w.pending(body.clone()).await;
    w.decide(id, 60_000).await;
    assert_eq!(w.status(body).await, StatusCode::OK);
}

/// ADR 0052 §10: a grant with a Postgres profile and SQL rules, and every
/// `pg_*` claim, are refused (`400 pg_guard_off`) while the `pg_guard`
/// switch is off, even with `proxy_tunnels` on, before anything is
/// evaluated, stored or logged. Everything else answers as before.
#[tokio::test]
async fn postgres_grants_and_claims_wait_for_pg_guard_not_tunnels() {
    const DB: &str = "db.example.com";
    let w = world().await;
    let db_item = login_item("Postgres", "app_ro", "pg-password");
    let (db_key, _) = w
        .server
        .create_item(&w.ana, &w.vault, &w.project, &db_item)
        .await;
    let pg_payload = |version| {
        let mut policy = plain_policy(w.item.0);
        policy.rules.insert(
            1,
            rule(
                Effect::Allow,
                Scope {
                    items: vec![db_item.id()],
                    domains: vec![DomainPattern::parse(DB).expect("host")],
                    sql_classes: vec![SqlClass::Read],
                    ..Scope::default()
                },
            ),
        );
        let pg = ProxyProfile {
            name: "postgres".into(),
            item_id: Some(db_item.id()),
            field: None,
            header: String::new(),
            prefix: String::new(),
            upstream: String::new(),
            rate_per_minute: None,
            mcp: None,
            tunnel: None,
            pg: Some(PgProfile {
                transport: PgTransport::Direct {
                    host: DB.into(),
                    port: 5432,
                },
                databases: vec!["app".into()],
                user_field: "username".into(),
                tls: PgTls::VerifyFull,
                write_item_id: None,
                allow_cleartext_over_tls: false,
            }),
            oauth: None,
            caller_only: false,
            auth_none: false,
            bridge: None,
            request_timeout_secs: None,
        };
        let signed = TestServer::build_item_grant(
            &w.ana,
            &w.proxy,
            version,
            policy,
            &[
                (&w.vault, &w.project, w.item.0, &w.item.1),
                (&w.vault, &w.project, db_item.id(), &db_key),
            ],
            vec![profile(w.item.0), pg],
        );
        let mut payload: GrantPayload =
            serde_json::from_slice(signed.payload.as_bytes()).expect("payload");
        payload.v = payload.needed_version();
        assert_eq!(payload.v, GRANT_PAYLOAD_VERSION_TUNNELS);
        payload
            .check_format()
            .expect("a well-formed v: 5 Postgres grant");
        assert!(payload.uses_pg() && !payload.uses_tunnels());
        payload
    };
    let refused_grant = |res: reqwest::Response| async move {
        let status = res.status();
        let text = res.text().await.unwrap_or_default();
        assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
        assert!(text.contains("\"pg_guard_off\""), "{text}");
    };
    refused_grant(w.post(&pg_payload(1)).await).await;
    assert_eq!(w.post(&w.plain_payload(1)).await.status(), StatusCode::OK);
    // `proxy_tunnels` does not open it.
    w.switch_on().await;
    refused_grant(w.post(&pg_payload(2)).await).await;
    // A tunnel grant still goes in.
    assert_eq!(
        w.post(&w.tunnel_payload(2, TUNNEL, Effect::Allow))
            .await
            .status(),
        StatusCode::OK
    );
    let me = w.me().await;
    assert!(me.get("pg_guard").is_none(), "{me}");
    // Every `pg_*` claim, on any permission: `400`, never logged.
    let plain = w.call(API, "/v1/projects", false, json!({}));
    assert_eq!(w.status(plain.clone()).await, StatusCode::OK);
    let digest = "A".repeat(43);
    let mut wrong = Vec::new();
    for (what, permission, claims) in [
        (
            "a session access",
            "proxy",
            json!({"domain": DB, "pg_database": "app"}),
        ),
        (
            "a statement access",
            "proxy",
            json!({"domain": DB, "pg_database": "app", "pg_class": "write",
                   "pg_verbs": ["DELETE"], "pg_sql": digest}),
        ),
        (
            "a database on a plain call",
            "proxy",
            json!({"domain": API, "method": "GET", "path": "/v1/projects", "pg_database": "app"}),
        ),
        (
            "a class on fill",
            "fill",
            json!({"domain": API, "pg_class": "ddl"}),
        ),
        ("a digest on inject", "inject", json!({"pg_sql": digest})),
    ] {
        let body = json!({
            "item_id": w.item.0, "permission": permission,
            "reason": "psql", "claims": claims,
        });
        let (status, code, message) = w.refused(body.clone()).await;
        if (status, code.as_str()) != (StatusCode::BAD_REQUEST, "pg_guard_off") {
            wrong.push(format!("{what}: {status} {code} {message}"));
        }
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
    assert_eq!(w.status(plain).await, StatusCode::OK);
    assert!(w.server.proofs_the_log_refuses(&w.ana).await.is_empty());
}
