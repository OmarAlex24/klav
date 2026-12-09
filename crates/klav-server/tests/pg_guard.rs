//! The Postgres proxy against the real server (ADR 0052 §9.6, §10, layer
//! 14): the account's `pg_guard` switch, grants with a Postgres profile and
//! SQL rules, the `pg_*` claims and their keys, and the generic sealed-blob
//! route `PUT /v1/agent/approvals/{id}/sealed`, with the approval hidden
//! until its blob arrives and the blob deleted once the approval is decided
//! or expires. Runs on SQLite, and on Postgres when
//! `KLAV_TEST_DATABASE_URL` says so.
//!
//! "Safe with older clients": with the switch off (the default for every
//! account), every answer an older client or agent can get is what it was.
//! The only new answer, `400 pg_guard_off`, goes only to a request with a
//! `pg_*` claim or a grant with a Postgres profile, which only a new client
//! or agent sends.

mod common;

use common::TestServer;
use common::agent::TestAgent;
use common::client::Session;
use common::vault::{TestProject, TestVault, login_item};
use klav_core::crypto::keys::ItemKey;
use klav_core::crypto::pg::{MAX_SEALED_PG_STATEMENT, PG_STATEMENT_BLOB_OVERHEAD};
use klav_core::ids::{ApprovalId, ItemId};
use klav_core::policy::{
    DomainPattern, Effect, HttpMethod, PathPrefix, Permission, Policy, Rule, Scope, SqlClass,
};
use klav_proto::agent::{
    ApprovalInfo, ApprovalList, ApprovalRequest, GRANT_PAYLOAD_VERSION_TUNNELS, GrantPayload,
    PgGuardSwitch, PgProfile, PgTls, PgTransport, ProxyProfile, SEALED_TOO_LARGE,
};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

const API: &str = "api.example.com";
const DB: &str = "db.example.com";

struct World {
    server: TestServer,
    ana: Session,
    vault: TestVault,
    project: TestProject,
    proxy: TestAgent,
    api: (ItemId, ItemKey),
    db: (ItemId, ItemKey),
}

fn rule(effect: Effect, scope: Scope) -> Rule {
    Rule {
        scope,
        ..Rule::new(Permission::Proxy, effect)
    }
}

fn api_profile(item: ItemId) -> ProxyProfile {
    ProxyProfile {
        name: "api".into(),
        item_id: Some(item),
        field: None,
        header: "authorization".into(),
        prefix: "Bearer ".into(),
        upstream: format!("https://{API}"),
        rate_per_minute: None,
        mcp: None,
        tunnel: None,
        pg: None,
        caller_only: false,
        oauth: None,
        auth_none: false,
        bridge: None,
        request_timeout_secs: None,
    }
}

fn pg_profile(item: ItemId) -> ProxyProfile {
    ProxyProfile {
        name: "postgres".into(),
        item_id: Some(item),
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
        caller_only: false,
        oauth: None,
        auth_none: false,
        bridge: None,
        request_timeout_secs: None,
    }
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
    let db = login_item("Postgres", "app_rw", "pg-password");
    let (db_key, _) = server.create_item(&ana, &vault, &project, &db).await;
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
        db: (db.id(), db_key),
    }
}

impl World {
    /// The proxy's `v: 2` grant: `GET` on the API, no Postgres.
    fn plain_payload(&self, version: u64) -> GrantPayload {
        // `GET` on the API, and the values never leave.
        let mut rules = vec![rule(
            Effect::Allow,
            Scope {
                items: vec![self.api.0],
                domains: vec![DomainPattern::parse(API).expect("host")],
                methods: vec![HttpMethod::parse("GET").expect("method")],
                path_prefixes: vec![PathPrefix::parse("/v1").expect("prefix")],
                ..Scope::default()
            },
        )];
        rules.extend(
            [Permission::Reveal, Permission::Inject, Permission::Fill]
                .into_iter()
                .map(|p| Rule::new(p, Effect::Deny)),
        );
        let policy = Policy {
            rules,
            expires_at: None,
        };
        let signed = TestServer::build_item_grant(
            &self.ana,
            &self.proxy,
            version,
            policy,
            &[(&self.vault, &self.project, self.api.0, &self.api.1)],
            vec![api_profile(self.api.0)],
        );
        serde_json::from_slice(signed.payload.as_bytes()).expect("payload")
    }

    /// The proxy's `v: 5` grant: the API, and the database with reads
    /// allowed and every other class asked.
    fn pg_payload(&self, version: u64) -> GrantPayload {
        let mut payload = self.plain_payload(version);
        let db_scope = |classes: Vec<SqlClass>| Scope {
            items: vec![self.db.0],
            domains: vec![DomainPattern::parse(DB).expect("host")],
            sql_classes: classes,
            ..Scope::default()
        };
        let mut policy = payload.policy.clone();
        policy
            .rules
            .insert(1, rule(Effect::Allow, db_scope(vec![SqlClass::Read])));
        policy.rules.insert(
            2,
            rule(
                Effect::Ask,
                db_scope(vec![
                    SqlClass::Write,
                    SqlClass::Ddl,
                    SqlClass::Admin,
                    SqlClass::Unknown,
                ]),
            ),
        );
        let signed = TestServer::build_item_grant(
            &self.ana,
            &self.proxy,
            version,
            policy,
            &[
                (&self.vault, &self.project, self.api.0, &self.api.1),
                (&self.vault, &self.project, self.db.0, &self.db.1),
            ],
            vec![api_profile(self.api.0), pg_profile(self.db.0)],
        );
        payload = serde_json::from_slice(signed.payload.as_bytes()).expect("payload");
        payload.v = payload.needed_version();
        assert_eq!(payload.v, GRANT_PAYLOAD_VERSION_TUNNELS);
        payload.check_format().expect("a well-formed v: 5 grant");
        assert!(payload.uses_pg() && !payload.uses_tunnels());
        payload
    }

    async fn post(&self, payload: &GrantPayload) -> reqwest::Response {
        let grant = TestServer::sign_payload(&self.ana, &self.proxy, payload);
        self.server.post_grant(&self.ana, &self.proxy, &grant).await
    }

    async fn switch_on(&self) -> PgGuardSwitch {
        let res = self
            .server
            .post_auth(&self.ana, "/v1/account/pg-guard")
            .send()
            .await
            .expect("request");
        assert_eq!(res.status(), StatusCode::OK);
        res.json().await.expect("switch")
    }

    async fn switch(&self) -> PgGuardSwitch {
        let res = self
            .server
            .get_auth(&self.ana, "/v1/account/pg-guard")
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

    /// A session's access to database `app`, with whatever `extra` adds.
    fn session(&self, extra: Value) -> Value {
        self.body(json!({"domain": DB, "pg_database": "app"}), extra)
    }

    /// One statement's access: `class`, its first verb, and a digest made
    /// of `sql` repeated (a stand-in: the server never sees the SQL; `A`,
    /// `Q`, `g` and `w` end a canonical one).
    fn statement(&self, class: &str, verb: &str, sql: char) -> Value {
        self.body(
            json!({"domain": DB, "pg_database": "app", "pg_class": class,
                   "pg_verbs": [verb], "pg_sql": sql.to_string().repeat(43)}),
            json!({}),
        )
    }

    fn body(&self, claims: Value, extra: Value) -> Value {
        let mut body = json!({
            "item_id": self.db.0,
            "permission": "proxy",
            "reason": "psql",
            "claims": claims,
        });
        if let Value::Object(extra) = extra {
            body.as_object_mut().expect("object").extend(extra);
        }
        body
    }

    async fn status(&self, body: Value) -> StatusCode {
        self.access(body).await.status()
    }

    async fn pending(&self, body: Value) -> ApprovalId {
        let res = self.access(body).await;
        let status = res.status();
        let v: Value = res.json().await.expect("pending");
        assert_eq!(status, StatusCode::ACCEPTED, "{v}");
        v["pending_approval_id"]
            .as_str()
            .expect("id")
            .parse()
            .expect("approval id")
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

    async fn upload(&self, agent: &TestAgent, id: ApprovalId, blob: &[u8]) -> StatusCode {
        let path = format!("/v1/agent/approvals/{id}/sealed");
        let signed = agent.sign("PUT", &path, blob, common::agent::now_ms());
        self.server
            .agent_raw(agent, Method::PUT, &path, Some(blob), &signed)
            .await
            .status()
    }

    /// The person's list, as JSON.
    async fn list(&self) -> Vec<Value> {
        let res = self
            .server
            .get_auth(&self.ana, "/v1/approvals")
            .send()
            .await
            .expect("request");
        assert_eq!(res.status(), StatusCode::OK);
        let v: Value = res.json().await.expect("list");
        v["approvals"].as_array().cloned().unwrap_or_default()
    }

    async fn listed(&self, id: ApprovalId) -> Option<Value> {
        self.list()
            .await
            .into_iter()
            .find(|a| a["id"] == id.to_string())
    }

    async fn person_get(&self, id: ApprovalId) -> (StatusCode, Option<ApprovalInfo>) {
        let res = self
            .server
            .get_auth(&self.ana, &format!("/v1/approvals/{id}"))
            .send()
            .await
            .expect("request");
        let status = res.status();
        (status, res.json().await.ok())
    }

    async fn agent_get(&self, id: ApprovalId) -> Value {
        let res = self
            .server
            .agent_call(
                &self.proxy,
                Method::GET,
                &format!("/v1/agent/approvals/{id}"),
                None,
            )
            .await;
        assert_eq!(res.status(), StatusCode::OK);
        res.json().await.expect("approval")
    }

    async fn decide(&self, id: ApprovalId, approve: bool, lease_ms: i64) -> StatusCode {
        self.server
            .decide(&self.ana, id, approve, lease_ms)
            .await
            .status()
    }

    async fn stored_blob(&self, id: ApprovalId) -> Option<Vec<u8>> {
        let db = self.server.raw_db().await;
        sqlx::query_scalar("SELECT sealed_blob FROM approvals WHERE id = $1")
            .bind(id.to_string())
            .fetch_one(&db)
            .await
            .expect("row")
    }
}

/// A blob with the shape of a sealed statement (kind `0x29`) of `n` bytes
/// of ciphertext. The server never opens it.
fn sealed(n: usize) -> Vec<u8> {
    let mut blob = vec![0x01, 0x29];
    blob.resize(PG_STATEMENT_BLOB_OVERHEAD + n, 0x5a);
    blob
}

#[tokio::test]
async fn with_the_switch_off_nothing_changes_and_postgres_is_refused() {
    let w = world().await;
    assert_eq!(
        w.switch().await,
        PgGuardSwitch {
            pg_guard: false,
            since: None
        }
    );
    // A grant with a Postgres profile: `400 pg_guard_off`, nothing stored,
    // whatever `proxy_tunnels` says.
    for tunnels in [false, true] {
        if tunnels {
            let res = w
                .server
                .post_auth(&w.ana, "/v1/account/proxy-tunnels")
                .send()
                .await
                .expect("request");
            assert_eq!(res.status(), StatusCode::OK);
        }
        let res = w.post(&w.pg_payload(1)).await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        let v: Value = res.json().await.expect("error");
        assert_eq!(v["error"], "pg_guard_off", "{v}");
    }
    // A grant without one, as before.
    assert_eq!(w.post(&w.plain_payload(1)).await.status(), StatusCode::OK);
    // `/v1/agent/me` says nothing of it.
    let me = w.me().await;
    assert!(me.get("pg_guard").is_none(), "{me}");
    // A plain call asks or passes as before, and its approval answers carry
    // no new key.
    let plain = json!({
        "item_id": w.api.0, "permission": "proxy", "reason": "list",
        "claims": {"domain": API, "method": "GET", "path": "/v1/x"},
    });
    assert_eq!(w.status(plain.clone()).await, StatusCode::OK);
    // Every `pg_*` claim, on any permission, even out of its grammar:
    // `400 pg_guard_off`, never evaluated or logged.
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
            json!({"domain": API, "method": "GET", "path": "/v1/x", "pg_database": "app"}),
        ),
        (
            "a class on fill",
            "fill",
            json!({"domain": API, "pg_class": "ddl"}),
        ),
        ("a digest on inject", "inject", json!({"pg_sql": digest})),
    ] {
        let body = json!({
            "item_id": w.api.0, "permission": permission,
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
    // The sealed route has nothing to take: an approval of a plain call
    // needs no blob, and another agent's or an unknown one is `404`.
    assert_eq!(
        w.upload(&w.proxy, ApprovalId::generate(), &sealed(10))
            .await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(w.status(plain).await, StatusCode::OK);
    assert!(w.server.proofs_the_log_refuses(&w.ana).await.is_empty());
    // Once on, the same grant is taken.
    let on = w.switch_on().await;
    assert!(on.pg_guard && on.since.is_some());
    assert_eq!(
        w.switch_on().await,
        on,
        "turning it on again keeps its time"
    );
    assert_eq!(w.post(&w.pg_payload(2)).await.status(), StatusCode::OK);
    assert_eq!(w.me().await["pg_guard"], true);
}

/// "Safe with older clients": an approval that needs no blob (every one an
/// older agent can ask for) is listed, notified and answered as before,
/// with no new key in any answer, also once the switch is on.
#[tokio::test]
async fn approvals_without_a_blob_answer_as_before() {
    let w = world().await;
    let mut payload = w.plain_payload(1);
    payload.policy.rules[0].effect = Effect::Ask;
    assert_eq!(w.post(&payload).await.status(), StatusCode::OK);
    let ask = json!({
        "item_id": w.api.0, "permission": "proxy", "reason": "list",
        "claims": {"domain": API, "method": "GET", "path": "/v1/x"},
    });
    let keys = |v: &Value| {
        let mut k: Vec<String> = v.as_object().expect("object").keys().cloned().collect();
        k.sort();
        k
    };
    let before = [
        "agent_id",
        "created_at",
        "expires_at",
        "id",
        "request",
        "status",
    ];
    for on in [false, true] {
        if on {
            w.switch_on().await;
        }
        let id = w.pending(ask.clone()).await;
        let listed = w.listed(id).await.expect("listed at once");
        assert_eq!(keys(&listed), before, "{listed}");
        assert_eq!(keys(&w.agent_get(id).await), before);
        // Not a request that takes a blob.
        assert_eq!(
            w.upload(&w.proxy, id, &sealed(10)).await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(w.decide(id, true, 0).await, StatusCode::OK);
        let (status, info) = w.person_get(id).await;
        assert_eq!(status, StatusCode::OK);
        assert!(info.expect("info").sealed_blob.is_none());
        assert_eq!(w.status(ask.clone()).await, StatusCode::OK);
    }
}

#[tokio::test]
async fn a_statement_waits_for_its_sealed_sql_and_the_blob_goes_when_decided() {
    let w = world().await;
    w.switch_on().await;
    assert_eq!(w.post(&w.pg_payload(1)).await.status(), StatusCode::OK);
    // A session's access is a read: allowed by the grant.
    assert_eq!(w.status(w.session(json!({}))).await, StatusCode::OK);
    // Never a local client's.
    let (status, _, message) = w
        .refused(w.session(json!({"local_client": "claude"})))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{message}");
    // Out of the grammar: `400`, before anything is logged.
    let mut wrong = Vec::new();
    for (what, claims) in [
        (
            "a statement without a digest",
            json!({"domain": DB, "pg_database": "app", "pg_class": "write", "pg_verbs": ["DELETE"]}),
        ),
        (
            "a read statement",
            json!({"domain": DB, "pg_database": "app", "pg_class": "read",
                   "pg_verbs": ["SELECT"], "pg_sql": "A".repeat(43)}),
        ),
        (
            "an HTTP request with a database",
            json!({"domain": DB, "method": "GET", "path": "/", "pg_database": "app"}),
        ),
    ] {
        w.server
            .refused_unlogged(
                &w.ana,
                what,
                StatusCode::BAD_REQUEST,
                w.access(w.body(claims, json!({}))),
                &mut wrong,
            )
            .await;
    }
    assert!(wrong.is_empty(), "{wrong:#?}");

    // A `DELETE`: pending, hidden from the person until its blob arrives.
    let id = w.pending(w.statement("write", "DELETE", 'A')).await;
    assert!(w.listed(id).await.is_none());
    assert_eq!(w.person_get(id).await.0, StatusCode::NOT_FOUND);
    assert_eq!(w.decide(id, true, 0).await, StatusCode::NOT_FOUND);
    // The agent follows it as any other.
    let seen = w.agent_get(id).await;
    assert_eq!(seen["status"], "pending");
    assert!(seen.get("sealed_blob").is_none());
    // A retry gets the same request.
    assert_eq!(w.pending(w.statement("write", "DELETE", 'A')).await, id);

    // Only the agent that asked, only a blob of its kind and size.
    let other = TestAgent::new();
    w.server
        .register_agent_ok(&other, "ana@example.com", "other")
        .await;
    let grant = TestServer::build_grant(
        &w.ana,
        &other,
        1,
        Policy::default(),
        &[(&w.vault, &w.project)],
    );
    assert_eq!(
        w.server.post_grant(&w.ana, &other, &grant).await.status(),
        StatusCode::OK
    );
    assert_eq!(
        w.upload(&other, id, &sealed(10)).await,
        StatusCode::NOT_FOUND
    );
    let mut wrong_kind = sealed(10);
    wrong_kind[1] = 0x24;
    let mut wrong_version = sealed(10);
    wrong_version[0] = 0x02;
    for blob in [
        Vec::new(),
        vec![0x01],
        wrong_kind,
        wrong_version,
        sealed(0),
        sealed(MAX_SEALED_PG_STATEMENT + 1),
        vec![0x01, 0x29, 0x00],
    ] {
        assert_eq!(
            w.upload(&w.proxy, id, &blob).await,
            StatusCode::BAD_REQUEST,
            "{} bytes",
            blob.len()
        );
    }
    assert!(w.listed(id).await.is_none());
    // The largest one lands, once; nothing about it is logged.
    let chain = w.server.chain_of(&w.ana).await.len();
    let blob = sealed(MAX_SEALED_PG_STATEMENT);
    assert_eq!(w.upload(&w.proxy, id, &blob).await, StatusCode::NO_CONTENT);
    assert_eq!(w.server.chain_of(&w.ana).await.len(), chain);
    assert_eq!(
        w.upload(&w.proxy, id, &blob).await,
        StatusCode::CONFLICT,
        "once"
    );
    assert_eq!(
        w.upload(&w.proxy, id, &sealed(10)).await,
        StatusCode::CONFLICT
    );
    // Now the person sees it, with the blob, and the request names the
    // statement and the sandbox-less caller as signed.
    let listed = w.listed(id).await.expect("listed");
    let (status, info) = w.person_get(id).await;
    assert_eq!(status, StatusCode::OK);
    let info = info.expect("info");
    assert_eq!(
        info.sealed_blob.as_ref().map(|b| b.as_bytes()),
        Some(&blob[..])
    );
    assert_eq!(
        listed["sealed_blob"],
        serde_json::to_value(info.sealed_blob.clone()).expect("blob")
    );
    let request: ApprovalRequest =
        serde_json::from_slice(info.request.as_bytes()).expect("request");
    assert_eq!(request.claims.pg_class, Some(SqlClass::Write));
    assert_eq!(request.claims.pg_sql.as_deref(), Some(&*"A".repeat(43)));
    // The agent never gets it back.
    assert!(w.agent_get(id).await.get("sealed_blob").is_none());

    // Approved once: the blob is gone, from the answers and the database.
    assert_eq!(w.decide(id, true, 0).await, StatusCode::OK);
    assert!(
        w.person_get(id)
            .await
            .1
            .expect("info")
            .sealed_blob
            .is_none()
    );
    assert!(
        w.listed(id)
            .await
            .expect("still listed")
            .get("sealed_blob")
            .is_none()
    );
    assert_eq!(w.stored_blob(id).await, None);
    assert_eq!(
        w.upload(&w.proxy, id, &sealed(10)).await,
        StatusCode::CONFLICT
    );
    // "Once" is the same statement with the same parameters (T292): other
    // SQL asks again; the same is let through once.
    let other_sql = w.pending(w.statement("write", "DELETE", 'Q')).await;
    assert_ne!(other_sql, id);
    assert_eq!(
        w.status(w.statement("write", "DELETE", 'A')).await,
        StatusCode::OK
    );
    assert_ne!(w.pending(w.statement("write", "DELETE", 'A')).await, id);
    // A denial deletes the blob too.
    assert_eq!(
        w.upload(&w.proxy, other_sql, &SEALED_TOO_LARGE).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        w.stored_blob(other_sql).await,
        Some(SEALED_TOO_LARGE.to_vec())
    );
    assert_eq!(w.decide(other_sql, false, 0).await, StatusCode::OK);
    assert_eq!(w.stored_blob(other_sql).await, None);
    assert!(w.server.proofs_the_log_refuses(&w.ana).await.is_empty());
}

/// ADR 0057 layer 08: a statement sealed in v2 (`0x02 ‖ 0x29`, 1138 bytes
/// around up to 64 KiB) lands as v1 does, within its own bounds; the "too
/// large" marker stays the v1 header.
#[tokio::test]
async fn a_v2_sealed_statement_lands_within_its_own_bounds() {
    use klav_core::crypto::v2::PG_STATEMENT_V2_OVERHEAD;
    let w = world().await;
    w.switch_on().await;
    assert_eq!(w.post(&w.pg_payload(1)).await.status(), StatusCode::OK);
    let v2 = |n: usize| {
        let mut blob = vec![0x02, 0x29];
        blob.resize(PG_STATEMENT_V2_OVERHEAD + n, 0x5a);
        blob
    };
    let id = w.pending(w.statement("write", "DELETE", 'E')).await;
    let mut v3 = v2(10);
    v3[0] = 0x03;
    let mut v0 = sealed(10);
    v0[0] = 0x00;
    // A v1 header on a v2 size, a v2 header on a v1 size.
    let mut v1_long = v2(MAX_SEALED_PG_STATEMENT);
    v1_long[0] = 0x01;
    for (what, blob) in [
        ("v2 without ciphertext", v2(0)),
        ("v2 past 64 KiB", v2(MAX_SEALED_PG_STATEMENT + 1)),
        ("v2 header, v1 size", {
            let mut b = sealed(10);
            b[0] = 0x02;
            b
        }),
        ("v1 header, the largest v2 size", v1_long),
        ("version 3", v3),
        ("version 0", v0),
        ("the v2 bare header", vec![0x02, 0x29]),
    ] {
        assert_eq!(
            w.upload(&w.proxy, id, &blob).await,
            StatusCode::BAD_REQUEST,
            "{what}"
        );
    }
    assert!(w.listed(id).await.is_none());
    // The largest v2 statement (66 674 bytes) lands, and the person gets
    // it byte for byte.
    let blob = v2(MAX_SEALED_PG_STATEMENT);
    assert_eq!(blob.len(), 66_674);
    assert_eq!(w.upload(&w.proxy, id, &blob).await, StatusCode::NO_CONTENT);
    let (status, info) = w.person_get(id).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        info.expect("info")
            .sealed_blob
            .as_ref()
            .map(|b| b.as_bytes()),
        Some(&blob[..])
    );
    // The smallest v2 one too.
    let small = w.pending(w.statement("write", "DELETE", 'I')).await;
    assert_eq!(
        w.upload(&w.proxy, small, &v2(1)).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(w.stored_blob(small).await, Some(v2(1)));
}

#[tokio::test]
async fn leases_cover_a_class_and_verb_but_never_admin_or_unknown() {
    let w = world().await;
    w.switch_on().await;
    assert_eq!(w.post(&w.pg_payload(1)).await.status(), StatusCode::OK);
    let id = w.pending(w.statement("write", "DELETE", 'A')).await;
    assert_eq!(
        w.upload(&w.proxy, id, &sealed(5)).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(w.decide(id, true, 60_000).await, StatusCode::OK);
    // The same class and first verb on the same database, with any SQL.
    for sql in ['A', 'Q', 'g'] {
        assert_eq!(
            w.status(w.statement("write", "DELETE", sql)).await,
            StatusCode::OK
        );
    }
    // Another verb or class asks (another statement, so another digest).
    w.pending(w.statement("write", "UPDATE", 'w')).await;
    w.pending(w.statement("ddl", "DELETE", 'w')).await;
    // `admin` and `unknown`: approved once only, never with a lease.
    for (class, verb) in [("admin", "GRANT"), ("unknown", "PREPARE")] {
        let id = w.pending(w.statement(class, verb, 'A')).await;
        assert_eq!(
            w.upload(&w.proxy, id, &sealed(5)).await,
            StatusCode::NO_CONTENT
        );
        let res = w.server.decide(&w.ana, id, true, 60_000).await;
        let status = res.status();
        let text = res.text().await.unwrap_or_default();
        assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
        assert!(text.contains("always asks"), "{text}");
        assert_eq!(w.decide(id, true, 0).await, StatusCode::OK);
        assert_eq!(
            w.status(w.statement(class, verb, 'A')).await,
            StatusCode::OK
        );
        // Spent: the same statement asks again.
        w.pending(w.statement(class, verb, 'A')).await;
    }
    assert!(w.server.proofs_the_log_refuses(&w.ana).await.is_empty());
}

#[tokio::test]
async fn an_unread_blob_goes_with_the_expiry_and_the_purge() {
    let w = world().await;
    w.switch_on().await;
    assert_eq!(w.post(&w.pg_payload(1)).await.status(), StatusCode::OK);
    // One that never gets its blob, and one that does but is never read.
    let unsent = w.pending(w.statement("write", "DELETE", 'A')).await;
    let unread = w.pending(w.statement("write", "DELETE", 'Q')).await;
    assert_eq!(
        w.upload(&w.proxy, unread, &sealed(5)).await,
        StatusCode::NO_CONTENT
    );
    assert!(w.stored_blob(unread).await.is_some());
    // The purge leaves a live one alone.
    let now = common::agent::now_ms();
    w.server
        .server_handle()
        .purge_expired(now)
        .await
        .expect("purge");
    assert!(w.stored_blob(unread).await.is_some());
    // Past their expiry (10 minutes): the purge deletes the blob, and an
    // upload is refused.
    let later = now + 11 * 60 * 1000;
    w.server
        .server_handle()
        .purge_expired(later)
        .await
        .expect("purge");
    assert_eq!(w.stored_blob(unread).await, None);
    assert_eq!(w.stored_blob(unsent).await, None);
    // Expired for real (the clock can't move here): mark it so.
    let db = w.server.raw_db().await;
    sqlx::query("UPDATE approvals SET expires_at = $1 WHERE id = $2")
        .bind(now - 1)
        .bind(unsent.to_string())
        .execute(&db)
        .await
        .expect("expire");
    assert_eq!(
        w.upload(&w.proxy, unsent, &sealed(5)).await,
        StatusCode::CONFLICT
    );
    // One that never got its blob is never shown, even expired.
    assert!(w.listed(unsent).await.is_none());
    let list: ApprovalList =
        serde_json::from_value(json!({"approvals": w.list().await})).expect("list");
    assert!(list.approvals.iter().all(|a| a.sealed_blob.is_none()));
}

/// A3 of ADR 0057 layer 11's review: after the cutover (the account's
/// format version floor at 2) a statement is sealed in v2 only: a v1 blob
/// is refused (`400`) and the approval waits on; "too large to show" stays
/// the bare v1 header and is still taken, and so is a v2 blob.
#[tokio::test]
async fn after_the_cutover_a_v1_sealed_statement_is_refused() {
    use klav_core::crypto::v2::PG_STATEMENT_V2_OVERHEAD;
    let w = world().await;
    w.switch_on().await;
    assert_eq!(w.post(&w.pg_payload(1)).await.status(), StatusCode::OK);
    let v1 = w.pending(w.statement("write", "DELETE", 'M')).await;
    let large = w.pending(w.statement("write", "DELETE", 'U')).await;
    let v2 = w.pending(w.statement("write", "DELETE", 'Y')).await;
    let db = w.server.raw_db().await;
    sqlx::query("UPDATE accounts SET format_version_floor = 2 WHERE id = $1")
        .bind(w.ana.account_id.to_string())
        .execute(&db)
        .await
        .expect("floor");
    assert_eq!(
        w.upload(&w.proxy, v1, &sealed(10)).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(w.stored_blob(v1).await, None);
    assert_eq!(
        w.upload(&w.proxy, large, &SEALED_TOO_LARGE).await,
        StatusCode::NO_CONTENT
    );
    let mut blob = vec![0x02, 0x29];
    blob.resize(PG_STATEMENT_V2_OVERHEAD + 10, 0x5a);
    assert_eq!(w.upload(&w.proxy, v2, &blob).await, StatusCode::NO_CONTENT);
    assert_eq!(w.stored_blob(v2).await, Some(blob));
}
