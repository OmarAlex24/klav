//! The sandbox view end to end (ADR 0053 §2, §10 T301–T303, §13; layer
//! 5): a real `klav-server`, a grant with an HTTP, a tunnel, an MCP and a
//! Postgres profile and two the sandbox was not given, two sandboxes of
//! one issuer, and `GET /_klav/sandbox` over the pinned channel.
//!
//! The grant holds the hard cases on purpose: a rule shared by an item in
//! the sandbox and one outside it, naming both hosts; a `deny` with no
//! items that reaches only a profile outside it; a Postgres profile with a
//! write item. Item titles share nothing with profile names, so a title in
//! the answer cannot hide behind a name.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use klav_client::issuers::IssuerSpec;
use klav_client::item_grants::ItemGrantRequest;
use klav_client::proxy_admin::PairingCheck;
use klav_client::{ItemLocation, Unlocked};
use klav_core::crypto::sandbox::decode_package;
use klav_core::ids::SandboxId;
use klav_core::model::item::{Item, ItemKind};
use klav_core::policy::{
    DomainPattern, Effect, HttpMethod, PathPrefix, Permission, Policy, Rule, Scope, SqlClass,
    ToolPattern, Upgrade,
};
use klav_proto::agent::{McpProfile, PgProfile, PgTls, PgTransport, ProxyProfile, TunnelProfile};
use klav_sdk::Agent;
use klav_sdk::sandbox as issuer_api;
use serde_json::Value;

use crate::channel::ChannelLimits;
use crate::channel_e2e_tests::{Raw, claim_request, key, serve_configured, upstream_client};
use crate::e2e_tests::common::ServerProcess;
use crate::proxy::ProxyState;
use crate::sandbox_e2e_tests::{
    Manual, URL, account, real_now, register, register_with_code, request,
};

const WAIT: Duration = Duration::from_secs(10);
/// What the forwarder relays from `klav-forward mcp`: a loopback `Host`.
const LOCAL: &str = "host: 127.0.0.1:8790\r\n";
/// The sandbox's profiles, in the order it was started with.
const MINE: [&str; 4] = ["alpha", "bravo", "charlie", "delta"];
const LABEL_A: &str = "chat-alpha";
const LABEL_B: &str = "chat-quiet-neighbour";

/// A claimed sandbox: its ID and the channel key that claimed it.
struct Claimed {
    id: SandboxId,
    key: Arc<rustls::ClientConfig>,
}

struct World {
    _server: ServerProcess,
    _dir: tempfile::TempDir,
    ana: Unlocked,
    t3: Agent,
    state: Arc<ProxyState>,
    port: u16,
    addr: SocketAddr,
    clock: Arc<Manual>,
    /// The proxy's channel pin (no secret: every package carries it).
    pin: [u8; 32],
    /// Sandbox A: `alpha`, `bravo`, `charlie`, `delta`.
    a: Claimed,
    /// Sandbox B: `echo` only.
    b: Claimed,
    /// What no view may ever contain: every item ID, title, field name
    /// and value of the grant, the vault and project, the issuer's and the
    /// proxy's IDs.
    never: Vec<String>,
}

async fn add(ana: &mut Unlocked, title: &str, user: &str, secret: &str) -> ItemLocation {
    let vault = ana.find_vault("Personal").expect("vault");
    let project = ana.find_project(vault, "General").expect("project");
    let mut item = Item::from_template(ItemKind::Login, title).expect("item");
    item.field_mut("username")
        .expect("username")
        .set_value(user)
        .expect("set");
    item.field_mut("password")
        .expect("password")
        .set_value(secret)
        .expect("set");
    ana.add_item(vault, project, &item).await.expect("add item")
}

fn domains(hosts: &[&str]) -> Vec<DomainPattern> {
    hosts
        .iter()
        .map(|h| DomainPattern::parse(h).expect("host"))
        .collect()
}

fn methods(m: &[&str]) -> Vec<HttpMethod> {
    m.iter()
        .map(|m| HttpMethod::parse(m).expect("method"))
        .collect()
}

fn paths(p: &[&str]) -> Vec<PathPrefix> {
    p.iter()
        .map(|p| PathPrefix::parse(p).expect("prefix"))
        .collect()
}

fn rule(effect: Effect, scope: Scope) -> Rule {
    Rule {
        scope,
        ..Rule::new(Permission::Proxy, effect)
    }
}

fn http(name: &str, item: &ItemLocation, upstream: &str) -> ProxyProfile {
    ProxyProfile {
        name: name.into(),
        item_id: Some(item.item),
        field: None,
        header: "authorization".into(),
        prefix: "Bearer ".into(),
        upstream: upstream.into(),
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

async fn world() -> World {
    let server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut ana = account(&server, &dir).await;
    let (proxy, pairing) = register_with_code(&server, &dir, "klav-proxy").await;
    let prepared = ana
        .prepare_proxy_use(Some("klav-proxy"))
        .await
        .expect("use");
    ana.commit_proxy_use(prepared).await.expect("use");
    // The switches first: the server takes no `v: 5` grant without them.
    assert!(
        ana.turn_proxy_tunnels_on()
            .await
            .expect("switch")
            .proxy_tunnels
    );
    assert!(ana.turn_pg_guard_on().await.expect("switch").pg_guard);
    ana.turn_mcp_gateway_on().await.expect("switch");

    let kilo = add(&mut ana, "Item Kilo", "user-kilo", "secret-kilo-0123456789").await;
    let lima = add(&mut ana, "Item Lima", "user-lima", "secret-lima-0123456789").await;
    let mike = add(&mut ana, "Item Mike", "user-mike", "secret-mike-0123456789").await;
    let november = add(
        &mut ana,
        "Item November",
        "role_ro",
        "secret-nov-0123456789",
    )
    .await;
    let papa = add(&mut ana, "Item Papa", "role_rw", "secret-papa-0123456789").await;
    let oscar = add(
        &mut ana,
        "Item Oscar",
        "user-oscar",
        "secret-oscar-0123456789",
    )
    .await;
    let quebec = add(
        &mut ana,
        "Item Quebec",
        "user-quebec",
        "secret-que-0123456789",
    )
    .await;

    let rules = vec![
        // Shared by alpha's item and echo's, naming both hosts.
        rule(
            Effect::Allow,
            Scope {
                items: vec![kilo.item, oscar.item],
                domains: domains(&["alpha.test", "echo-secret.test"]),
                methods: methods(&["GET", "POST"]),
                path_prefixes: paths(&["/v1"]),
                ..Scope::default()
            },
        ),
        rule(
            Effect::Ask,
            Scope {
                items: vec![kilo.item],
                domains: domains(&["alpha.test"]),
                methods: methods(&["DELETE"]),
                path_prefixes: paths(&["/v1/admin"]),
                ..Scope::default()
            },
        ),
        // alpha's item on every host.
        rule(
            Effect::Deny,
            Scope {
                items: vec![kilo.item],
                methods: methods(&["PUT"]),
                ..Scope::default()
            },
        ),
        // Every item, but only echo's host.
        rule(
            Effect::Deny,
            Scope {
                domains: domains(&["echo-secret.test"]),
                path_prefixes: paths(&["/v1/billing"]),
                ..Scope::default()
            },
        ),
        // bravo: its API and its tunnel.
        rule(
            Effect::Allow,
            Scope {
                items: vec![lima.item],
                domains: domains(&["bravo-api.test"]),
                methods: methods(&["GET"]),
                path_prefixes: paths(&["/v2"]),
                ..Scope::default()
            },
        ),
        rule(
            Effect::Allow,
            Scope {
                items: vec![lima.item],
                domains: domains(&["tunnel.bravo.test"]),
                methods: methods(&["GET"]),
                path_prefixes: paths(&["/tunnel"]),
                upgrades: vec![Upgrade::Websocket],
                ..Scope::default()
            },
        ),
        // charlie: the MCP session, reads allowed, creations asked.
        rule(
            Effect::Allow,
            Scope {
                items: vec![mike.item],
                domains: domains(&["mcp.charlie.test"]),
                methods: methods(&["POST", "GET", "DELETE"]),
                path_prefixes: paths(&["/mcp"]),
                ..Scope::default()
            },
        ),
        rule(
            Effect::Allow,
            Scope {
                items: vec![mike.item],
                domains: domains(&["mcp.charlie.test"]),
                methods: methods(&["POST"]),
                path_prefixes: paths(&["/mcp"]),
                mcp_tools: vec![ToolPattern::parse("query_*").expect("tool")],
                ..Scope::default()
            },
        ),
        rule(
            Effect::Ask,
            Scope {
                items: vec![mike.item],
                domains: domains(&["mcp.charlie.test"]),
                methods: methods(&["POST"]),
                path_prefixes: paths(&["/mcp"]),
                mcp_tools: vec![ToolPattern::parse("create_*").expect("tool")],
                ..Scope::default()
            },
        ),
        // delta: reads allowed, writes asked.
        rule(
            Effect::Allow,
            Scope {
                items: vec![november.item],
                domains: domains(&["db.example.com"]),
                sql_classes: vec![SqlClass::Read],
                ..Scope::default()
            },
        ),
        rule(
            Effect::Ask,
            Scope {
                items: vec![november.item],
                domains: domains(&["db.example.com"]),
                sql_classes: vec![SqlClass::Write],
                ..Scope::default()
            },
        ),
        // delta's write role, with no SQL class: a deny like this still
        // matches its statements (only a deny without classes does), so
        // it is one of delta's rules.
        rule(
            Effect::Deny,
            Scope {
                items: vec![papa.item],
                domains: domains(&["db.example.com"]),
                ..Scope::default()
            },
        ),
        // foxtrot, in the grant and in no sandbox.
        rule(
            Effect::Allow,
            Scope {
                items: vec![quebec.item],
                domains: domains(&["foxtrot-hidden.test"]),
                methods: methods(&["GET"]),
                ..Scope::default()
            },
        ),
        Rule::new(Permission::Reveal, Effect::Deny),
        Rule::new(Permission::Inject, Effect::Deny),
        Rule::new(Permission::Fill, Effect::Deny),
    ];
    let mut bravo = http("bravo", &lima, "https://bravo-api.test");
    bravo.tunnel = Some(TunnelProfile {
        hosts: vec!["tunnel.bravo.test".parse().expect("tunnel host")],
        path_prefix: "/tunnel".parse().expect("prefix"),
        idle_secs: Some(120),
        max_secs: None,
    });
    let mut charlie = http("charlie", &mike, "https://mcp.charlie.test");
    charlie.mcp = Some(McpProfile {
        endpoint: "/mcp".into(),
        headers: Vec::new(),
    });
    let delta = ProxyProfile {
        name: "delta".into(),
        item_id: Some(november.item),
        field: None,
        header: String::new(),
        prefix: String::new(),
        upstream: String::new(),
        rate_per_minute: None,
        mcp: None,
        tunnel: None,
        pg: Some(PgProfile {
            transport: PgTransport::Direct {
                host: "db.example.com".into(),
                port: 5432,
            },
            databases: vec!["app".into()],
            user_field: "username".into(),
            tls: PgTls::VerifyFull,
            write_item_id: Some(papa.item),
            allow_cleartext_over_tls: false,
        }),
        oauth: None,
        caller_only: false,
        auth_none: false,
        bridge: None,
        request_timeout_secs: None,
    };
    let profiles = vec![
        http("alpha", &kilo, "https://alpha.test:8443"),
        bravo,
        charlie,
        delta,
        http("echo", &oscar, "https://echo-secret.test"),
        http("foxtrot", &quebec, "https://foxtrot-hidden.test"),
    ];
    let items = vec![kilo, lima, mike, november, papa, oscar, quebec];
    let report = ana
        .grant_items(
            proxy.id(),
            ItemGrantRequest {
                items: items.clone(),
                profiles,
                policy: Policy {
                    rules,
                    expires_at: None,
                },
                issuers: Vec::new(),
                local_clients: Vec::new(),
                bridges: Vec::new(),
                callers: Vec::new(),
            },
            &pairing,
        )
        .await
        .expect("grant");
    assert!(report.complete());
    let mut t3 = register(&server, &dir, "t3-code").await;
    let prepared = ana
        .prepare_issuer_add(
            "t3-code",
            &IssuerSpec {
                profiles: ["alpha", "bravo", "charlie", "delta", "echo"]
                    .iter()
                    .map(|p| (*p).to_owned())
                    .collect(),
                url: URL.into(),
                max_live: Some(3),
                ..IssuerSpec::default()
            },
            PairingCheck::InPrompt,
        )
        .await
        .expect("issuer add");
    prepared.require_updated_devices(true).expect("ack");
    assert!(
        ana.commit_issuer_change(prepared)
            .await
            .expect("add")
            .complete()
    );

    let mut never: Vec<String> = Vec::new();
    for loc in &items {
        never.push(loc.item.to_string());
    }
    let vault = ana.find_vault("Personal").expect("vault");
    let project = ana.find_project(vault, "General").expect("project");
    never.extend([
        vault.to_string(),
        project.to_string(),
        "Personal".into(),
        "General".into(),
        "Item ".into(),
        "Northflank".into(),
        "password".into(),
        "username".into(),
        "user-".into(),
        "role_r".into(),
        "secret-".into(),
        "token-0123456789".into(),
        t3.id().to_string(),
        proxy.id().to_string(),
    ]);

    let clock = Arc::new(Manual(AtomicI64::new(real_now())));
    let (state, port, addr, _stop) = serve_configured(
        proxy,
        Arc::clone(&clock),
        dir.path().join("proxy.sandbox-store"),
        upstream_client(),
        ChannelLimits::default(),
        None,
        |s| s,
    )
    .await;
    state.refresh().await.expect("refresh");

    let mut claimed = Vec::new();
    let mut pin = [0u8; 32];
    for (label, profiles) in [(LABEL_A, &MINE[..]), (LABEL_B, &["echo"][..])] {
        let started = issuer_api::start(&mut t3, port, &request(label, profiles))
            .await
            .expect("start");
        let package = decode_package(&started.package).expect("package");
        pin = package.proxy_pin;
        let key = key(package.proxy_pin);
        let mut claimer = Raw::with(&key, addr).await;
        claimer.send(&claim_request(&package)).await.expect("send");
        let (status, body) = claimer.answer(WAIT).await.expect("claim answer");
        assert_eq!(status, 200, "{body}");
        claimed.push(Claimed {
            id: started.sandbox_id,
            key,
        });
    }
    let b = claimed.pop().expect("B");
    let a = claimed.pop().expect("A");
    World {
        _server: server,
        _dir: dir,
        ana,
        t3,
        state,
        port,
        addr,
        clock,
        pin,
        a,
        b,
        never,
    }
}

/// `GET path` on a fresh connection with `key`, with these header lines:
/// the status, the `Klav-Error` (or ""), the lowercased head and the body.
async fn get(
    key: &Arc<rustls::ClientConfig>,
    addr: SocketAddr,
    path: &str,
    headers: &str,
) -> (u16, String, String, String) {
    let mut raw = Raw::with(key, addr).await;
    raw.send(format!("GET {path} HTTP/1.1\r\n{headers}\r\n").as_bytes())
        .await
        .expect("send");
    let (status, head, body) = raw.whole(WAIT).await.expect("an answer");
    let code = head
        .lines()
        .find_map(|l| l.strip_prefix("klav-error:"))
        .map(|c| c.trim().to_owned())
        .unwrap_or_default();
    (status, code, head, body)
}

impl World {
    async fn view(&self, who: &Claimed) -> Value {
        let (status, code, head, body) = get(&who.key, self.addr, crate::view::ROUTE, LOCAL).await;
        assert_eq!(status, 200, "{code} {body}");
        assert!(head.contains("content-type: application/json"), "{head}");
        assert!(head.contains("cache-control: no-store"), "{head}");
        self.never_in(&body);
        serde_json::from_str(&body).expect("json")
    }

    /// Fails if `text` holds anything of [`World::never`].
    fn never_in(&self, text: &str) {
        for word in &self.never {
            assert!(!text.contains(word.as_str()), "{word:?} in {text}");
        }
    }
}

fn keys(v: &Value) -> Vec<&str> {
    v.as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect()
}

/// Every key of the answer is one the view defines: a field added later
/// fails here until this test, and its isolation, say what it may hold.
fn closed(view: &Value) {
    let within = |v: &Value, allowed: &[&str]| {
        for k in keys(v) {
            assert!(allowed.contains(&k), "unexpected key {k:?} in {v}");
        }
    };
    within(
        view,
        &[
            "v",
            "sandbox_id",
            "label",
            "expires_at",
            "paused",
            "profiles",
            // ADR 0053 §2, layer 7: the sandbox's own requests.
            "pending_requests",
        ],
    );
    for p in view["profiles"].as_array().expect("profiles") {
        within(
            p,
            &[
                "name",
                "kind",
                "local_path",
                "upstream_host",
                "mcp",
                "tunnel",
                "pg",
                "rules",
                // ADR 0053 §5, layer 7: added by the person for it.
                "attached",
                "request_id",
            ],
        );
        if !p["mcp"].is_null() {
            within(&p["mcp"], &["endpoint"]);
        }
        if !p["tunnel"].is_null() {
            within(
                &p["tunnel"],
                &["hosts", "path_prefix", "idle_secs", "max_secs"],
            );
        }
        if !p["pg"].is_null() {
            within(&p["pg"], &["databases", "transport"]);
        }
        for r in p["rules"].as_array().expect("rules") {
            within(
                r,
                &[
                    "effect",
                    "once",
                    "hosts",
                    "methods",
                    "paths",
                    "tools",
                    "upgrades",
                    "sql_classes",
                    "expires_at",
                    "conditional",
                ],
            );
        }
    }
}

fn profile<'a>(view: &'a Value, name: &str) -> &'a Value {
    view["profiles"]
        .as_array()
        .expect("profiles")
        .iter()
        .find(|p| p["name"] == name)
        .unwrap_or_else(|| panic!("{name} in {view}"))
}

/// The happy path for the four kinds, and T301/T302: sandbox A sees its
/// four profiles and their rules, and nothing of `echo`, `foxtrot`,
/// sandbox B, the items or the issuer, even where a rule names them; B
/// sees `echo` only. A sandbox ID in the query changes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_sandbox_sees_only_its_own_profiles_and_their_rules() {
    let w = world().await;
    let view = w.view(&w.a).await;
    closed(&view);
    assert_eq!(view["v"], 1);
    assert_eq!(view["sandbox_id"], w.a.id.to_string());
    assert_eq!(view["label"], LABEL_A);
    assert_eq!(view["paused"], false);
    assert!(view["expires_at"].as_i64().expect("expiry") > real_now());
    let names: Vec<&str> = view["profiles"]
        .as_array()
        .expect("profiles")
        .iter()
        .map(|p| p["name"].as_str().expect("name"))
        .collect();
    assert_eq!(names, MINE);

    // HTTP: its own host only, also in the rule shared with echo's item.
    let alpha = profile(&view, "alpha");
    assert_eq!(alpha["kind"], "http");
    assert_eq!(alpha["local_path"], "/alpha");
    assert_eq!(alpha["upstream_host"], "alpha.test:8443");
    assert_eq!(
        alpha["rules"],
        serde_json::json!([
            {"effect": "allow", "hosts": ["alpha.test:8443"], "methods": ["GET", "POST"], "paths": ["/v1"]},
            {"effect": "ask", "hosts": ["alpha.test:8443"], "methods": ["DELETE"], "paths": ["/v1/admin"]},
            {"effect": "deny", "hosts": ["alpha.test:8443"], "methods": ["PUT"]},
        ])
    );
    // Tunnel.
    let bravo = profile(&view, "bravo");
    assert_eq!(bravo["kind"], "tunnel");
    assert_eq!(bravo["local_path"], "/bravo");
    assert_eq!(bravo["upstream_host"], "bravo-api.test");
    assert_eq!(
        bravo["tunnel"],
        serde_json::json!({"hosts": ["tunnel.bravo.test"], "path_prefix": "/tunnel", "idle_secs": 120, "max_secs": klav_proto::agent::DEFAULT_TUNNEL_MAX_SECS})
    );
    assert_eq!(
        bravo["rules"],
        serde_json::json!([
            {"effect": "allow", "hosts": ["bravo-api.test"], "methods": ["GET"], "paths": ["/v2"]},
            {"effect": "allow", "hosts": ["tunnel.bravo.test"], "methods": ["GET"], "paths": ["/tunnel"], "upgrades": ["websocket"]},
        ])
    );
    // MCP.
    let charlie = profile(&view, "charlie");
    assert_eq!(charlie["kind"], "mcp");
    assert_eq!(charlie["local_path"], "/charlie");
    assert_eq!(charlie["mcp"], serde_json::json!({"endpoint": "/mcp"}));
    let tools: Vec<(&str, &Value)> = charlie["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .filter(|r| !r["tools"].is_null())
        .map(|r| (r["effect"].as_str().expect("effect"), &r["tools"]))
        .collect();
    assert_eq!(
        tools,
        [
            ("allow", &serde_json::json!(["query_*"])),
            ("ask", &serde_json::json!(["create_*"]))
        ]
    );
    // Postgres: no local path, upstream or host; its write item is not
    // in the answer (checked by `never`).
    let delta = profile(&view, "delta");
    assert_eq!(delta["kind"], "pg");
    assert!(delta["local_path"].is_null() && delta["upstream_host"].is_null());
    assert_eq!(
        delta["pg"],
        serde_json::json!({"databases": ["app"], "transport": "direct db.example.com:5432"})
    );
    assert_eq!(
        delta["rules"],
        serde_json::json!([
            {"effect": "allow", "sql_classes": ["read"]},
            {"effect": "ask", "sql_classes": ["write"]},
            {"effect": "deny"},
        ])
    );

    // Nothing of the profiles outside it, or of sandbox B.
    let raw = view.to_string();
    for word in [
        "echo",
        "echo-secret.test",
        "foxtrot",
        "foxtrot-hidden.test",
        "/v1/billing",
        LABEL_B,
        &w.b.id.to_string(),
    ] {
        assert!(!raw.contains(word), "{word:?} in {raw}");
    }

    // The query names B: still A's view, byte for byte.
    let (status, _, _, body) = get(
        &w.a.key,
        w.addr,
        &format!("{}?sandbox_id={}", crate::view::ROUTE, w.b.id),
        LOCAL,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let again: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(again, view);

    // B: echo only, with only echo's host in the rule shared with alpha.
    let view = w.view(&w.b).await;
    closed(&view);
    assert_eq!(view["sandbox_id"], w.b.id.to_string());
    assert_eq!(view["label"], LABEL_B);
    let echo = profile(&view, "echo");
    assert_eq!(view["profiles"].as_array().expect("profiles").len(), 1);
    assert_eq!(echo["kind"], "http");
    assert_eq!(
        echo["rules"],
        serde_json::json!([
            {"effect": "allow", "hosts": ["echo-secret.test"], "methods": ["GET", "POST"], "paths": ["/v1"]},
            {"effect": "deny", "hosts": ["echo-secret.test"], "paths": ["/v1/billing"]},
        ])
    );
    let raw = view.to_string();
    for word in [
        "alpha",
        "bravo",
        "charlie",
        "delta",
        "foxtrot",
        "db.example",
        LABEL_A,
    ] {
        assert!(!raw.contains(word), "{word:?} in {raw}");
    }
    assert!(!raw.contains(&w.a.id.to_string()));
    drop((w.ana, w.t3));
}

/// T303: a web page in the sandbox never reads the view, whatever it
/// sends, and is refused before the sandbox is looked up (an unbound key
/// with a page's headers gets the page's refusal, not the sandbox's).
#[tokio::test(flavor = "multi_thread")]
async fn a_web_page_never_reads_the_view() {
    let w = world().await;
    let route = crate::view::ROUTE;
    for headers in [
        format!("{LOCAL}origin: http://evil.example\r\n"),
        format!("{LOCAL}sec-fetch-site: cross-site\r\n"),
        format!("{LOCAL}sec-fetch-site: same-origin\r\n"),
        "host: klav-proxy\r\norigin: null\r\n".to_owned(),
        "host: evil.example:8790\r\n".to_owned(),
        "host: 127.0.0.1\r\n".to_owned(),
        "host: [::1]:8790\r\n".to_owned(),
        "host: 127.0.0.1:0\r\n".to_owned(),
        format!("{LOCAL}{LOCAL}"),
    ] {
        let (status, code, _, body) = get(&w.a.key, w.addr, route, &headers).await;
        assert_eq!(
            (status, code.as_str()),
            (403, "klav_not_allowed"),
            "{headers}"
        );
        assert!(body.contains("view"), "{body}");
        assert!(!body.contains(&w.a.id.to_string()), "{body}");
        assert!(!body.contains(LABEL_A), "{body}");
    }
    // The forwarder's own name and `localhost` pass.
    for headers in ["host: klav-proxy\r\n", "host: localhost:41234\r\n"] {
        let (status, _, _, body) = get(&w.a.key, w.addr, route, headers).await;
        assert_eq!(status, 200, "{headers} {body}");
    }
    // A key bound to nothing: a page gets the page's refusal, a program
    // the sandbox's.
    let stranger = key(w.pin);
    let (status, code, _, _) = get(
        &stranger,
        w.addr,
        route,
        &format!("{LOCAL}origin: http://evil.example\r\n"),
    )
    .await;
    assert_eq!((status, code.as_str()), (403, "klav_not_allowed"));
    let (status, code, _, _) = get(&stranger, w.addr, route, LOCAL).await;
    assert_eq!((status, code.as_str()), (401, "klav_sandbox_revoked"));
    drop((w.ana, w.t3));
}

/// ADR 0053 §13, checked: an older proxy has no `/_klav/sandbox` route, so
/// the request falls to the channel's fallback, a call to a profile named
/// `_klav`, which no profile can be. That fallback is still what any
/// other unrouted `/_klav/…` path reaches, so it stands in for the older
/// proxy here: `403 klav_not_allowed` ("no profile with that name") with
/// the loopback `Host` the forwarder relays, `403 klav_not_allowed` with
/// the forwarder's own `Host: klav-proxy` (not a loopback address and
/// port), and `401 klav_sandbox_revoked` on a key bound to nothing.
#[tokio::test(flavor = "multi_thread")]
async fn an_older_proxy_answers_the_view_from_its_call_fallback() {
    let w = world().await;
    let unrouted = "/_klav/not-a-route";
    let (status, code, _, body) = get(&w.a.key, w.addr, unrouted, LOCAL).await;
    assert_eq!((status, code.as_str()), (403, "klav_not_allowed"), "{body}");
    assert!(body.contains("no profile with that name"), "{body}");
    let (status, code, _, body) = get(&w.a.key, w.addr, unrouted, "host: klav-proxy\r\n").await;
    assert_eq!((status, code.as_str()), (403, "klav_not_allowed"), "{body}");
    let stranger = key(w.pin);
    let (status, code, _, _) = get(&stranger, w.addr, unrouted, LOCAL).await;
    assert_eq!((status, code.as_str()), (401, "klav_sandbox_revoked"));
    drop((w.ana, w.t3));
}

/// A stopped sandbox, and one past its time, have no view; the other
/// sandbox still has its own.
#[tokio::test(flavor = "multi_thread")]
async fn an_ended_sandbox_has_no_view() {
    let w = world().await;
    assert!(issuer_api::stop(&w.t3, w.port, w.a.id).await.expect("stop"));
    let (status, code, _, body) = get(&w.a.key, w.addr, crate::view::ROUTE, LOCAL).await;
    assert_eq!(
        (status, code.as_str()),
        (401, "klav_sandbox_revoked"),
        "{body}"
    );
    assert_eq!(w.view(&w.b).await["sandbox_id"], w.b.id.to_string());

    let expires_at = w.view(&w.b).await["expires_at"].as_i64().expect("expiry");
    w.clock.0.store(expires_at, Ordering::SeqCst);
    let (status, code, _, body) = get(&w.b.key, w.addr, crate::view::ROUTE, LOCAL).await;
    assert_eq!(
        (status, code.as_str()),
        (401, "klav_sandbox_expired"),
        "{body}"
    );
    drop((w.ana, w.t3));
}

/// Q10, T304: the view is one of the channel's own routes. A sandbox
/// whose four call slots are taken still reads it, while its next call
/// to a profile is refused for a slot.
#[tokio::test(flavor = "multi_thread")]
async fn the_view_takes_no_call_slot() {
    let w = world().await;
    let mut held = Vec::new();
    while let Ok(slots) = w
        .state
        .take_slots(crate::proxy::SlotOwner::Sandbox(w.a.id))
        .await
    {
        held.push(slots);
    }
    assert_eq!(held.len(), crate::proxy::SANDBOX_IN_FLIGHT);
    let (status, code, _, _) = get(&w.a.key, w.addr, "/alpha/v1/things", LOCAL).await;
    assert_eq!((status, code.as_str()), (429, "klav_rate_limited"));
    let view = w.view(&w.a).await;
    assert_eq!(view["sandbox_id"], w.a.id.to_string());
    drop(held);
    drop((w.ana, w.t3));
}

/// With the agents paused, the view still answers, and says so: it
/// returns no value and reaches no provider.
#[tokio::test(flavor = "multi_thread")]
async fn a_paused_proxy_still_shows_the_view_and_says_so() {
    let mut w = world().await;
    w.ana.pause_agents(None, 0).await.expect("pause");
    assert!(w.state.refresh().await.is_err(), "the server refuses it");
    let view = w.view(&w.a).await;
    assert_eq!(view["paused"], true);
    assert_eq!(view["profiles"].as_array().expect("profiles").len(), 4);
    w.ana.resume_agents(None).await.expect("resume");
    w.state.refresh().await.expect("refresh");
    assert_eq!(w.view(&w.a).await["paused"], false);
    drop(w.t3);
}

/// The issuer's list says this proxy serves the view (ADR 0053 §4), so
/// `klav sandbox start` can add the `klav-sandbox` lines.
#[tokio::test(flavor = "multi_thread")]
async fn the_issuers_list_says_the_proxy_serves_the_view() {
    let w = world().await;
    let path = format!("{}?port={}", issuer_api::API, w.port);
    let proof = w.t3.sign_request(&reqwest::Method::GET, &path, b"");
    let res = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client")
        .get(format!("http://127.0.0.1:{}{path}", w.port))
        .header("klav-agent", w.t3.id().to_string())
        .header("klav-timestamp", proof.timestamp_ms.to_string())
        .header("klav-nonce", proof.nonce.to_text())
        .header("klav-signature", proof.signature.to_text())
        .send()
        .await
        .expect("send");
    assert_eq!(res.status().as_u16(), 200);
    let answer: Value = res.json().await.expect("json");
    assert_eq!(answer["sandbox_view"], true, "{answer}");
    assert_eq!(answer["sandboxes"].as_array().expect("list").len(), 2);
    drop(w.ana);
}

/// Layer 6 end to end: `klav-forward mcp` (its `serve`, the code the
/// binary runs over stdin and stdout) asks a real forwarder, which claimed
/// a third sandbox of A's four profiles on the pinned channel and relays
/// `GET /_klav/sandbox` like any call. `sandbox_info` gives each profile's
/// local URL on that forwarder's port, the MCP client lines, the Postgres
/// URL of the listener `up` would have opened, and nothing of the items,
/// the vault, the issuer or the other sandboxes. Once the issuer stops the
/// sandbox, the same call passes on the proxy's refusal.
#[tokio::test(flavor = "multi_thread")]
async fn sandbox_info_through_a_real_forwarder() {
    use klav_core::crypto::channel::TlsSigner;
    use klav_forward::{forward, mcp, pg, setup};

    let mut w = world().await;
    let started = issuer_api::start(&mut w.t3, w.port, &request("chat-mcp", &MINE))
        .await
        .expect("start");
    let package = decode_package(&started.package).expect("package");
    let proxy = forward::Proxy::new(
        &format!("tls://{}", w.addr),
        package.proxy_pin,
        TlsSigner::channel_key(),
    )
    .expect("proxy");
    let bound = proxy.claim(&package).await.expect("claim");
    drop(package);
    assert_eq!(bound.sandbox_id, started.sandbox_id.to_string());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(forward::serve_with(
        listener,
        Arc::new(proxy),
        forward::RelayLimits::default(),
    ));

    // What `up` leaves: `state.json`, and `pg.json` with the listeners it
    // opened (port 0: whatever the system gives).
    let dir = tempfile::tempdir().expect("tempdir");
    setup::save_state(
        dir.path(),
        &setup::State {
            v: 1,
            pid: std::process::id(),
            port,
            sandbox: bound.without_hosts(),
        },
    )
    .expect("state");
    let listed = bound.pg.clone().expect("the claim lists Postgres");
    let opened = pg::bind(0, &listed).await;
    let listeners: Vec<pg::Listener> = opened.iter().map(|(l, _)| l.clone()).collect();
    let pg_port = listeners[0].port.expect("a listener");
    pg::write_state(
        dir.path(),
        &pg::PgState {
            v: pg::STATE_VERSION,
            pid: std::process::id(),
            sandbox_id: bound.sandbox_id.clone(),
            listeners,
        },
    )
    .expect("pg.json");

    let server = mcp::Server::new(dir.path().to_owned());
    let session = |input: &'static str| {
        let server = &server;
        async move {
            let mut out = Vec::new();
            mcp::serve(server, input.as_bytes(), &mut out)
                .await
                .expect("serve");
            let lines: Vec<Value> = String::from_utf8(out)
                .expect("utf-8")
                .lines()
                .map(|l| serde_json::from_str(l).expect("every line is JSON-RPC"))
                .collect();
            for l in &lines {
                assert_eq!(l["jsonrpc"], "2.0", "{l}");
            }
            lines
        }
    };
    let input = concat!(
        r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sandbox_info","arguments":{}}}"#,
        "\n",
    );
    let lines = session(input).await;
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], "klav-sandbox");
    assert_eq!(lines[1]["result"]["tools"][0]["name"], "sandbox_info");
    let result = &lines[2]["result"];
    assert_eq!(result["isError"], false, "{result}");
    let text = result["content"][0]["text"].as_str().expect("text");
    w.never_in(text);
    assert!(!text.contains(LABEL_B) && !text.contains("echo") && !text.contains("foxtrot"));
    assert!(!text.contains(&w.a.id.to_string()) && !text.contains(&w.b.id.to_string()));
    let info: Value = serde_json::from_str(text).expect("json");
    let base = format!("http://127.0.0.1:{port}");
    assert_eq!(info["sandbox_id"], started.sandbox_id.to_string());
    assert_eq!(info["label"], "chat-mcp");
    assert_eq!(info["url"], base);
    assert_eq!(info["paused"], false);
    assert_eq!(info["scope"], mcp::NOT_THE_VAULT);
    let names: Vec<&str> = info["profiles"]
        .as_array()
        .expect("profiles")
        .iter()
        .map(|p| p["name"].as_str().expect("name"))
        .collect();
    assert_eq!(names, MINE);

    let alpha = profile(&info, "alpha");
    assert_eq!(alpha["kind"], "http");
    assert_eq!(alpha["local_url"], format!("{base}/alpha"));
    assert_eq!(alpha["env"], "KLAV_FORWARD_ALPHA_URL");
    assert_eq!(alpha["upstream_host"], "alpha.test:8443");
    assert!(!alpha["rules"].as_array().expect("rules").is_empty());

    let bravo = profile(&info, "bravo");
    assert_eq!(bravo["kind"], "tunnel");
    assert_eq!(
        bravo["tunnel"]["hosts"],
        serde_json::json!(["tunnel.bravo.test"])
    );

    let charlie = profile(&info, "charlie");
    let url = format!("{base}/charlie/mcp");
    assert_eq!(charlie["mcp"]["url"], url);
    assert_eq!(
        charlie["mcp"]["client_setup"],
        serde_json::json!(setup::mcp_client_lines("charlie", &url))
    );
    let tools: Vec<&str> = charlie["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .flat_map(|r| r["tools"].as_array().into_iter().flatten())
        .map(|t| t.as_str().expect("tool"))
        .collect();
    assert_eq!(tools, ["query_*", "create_*"]);

    let delta = profile(&info, "delta");
    assert_eq!(delta["kind"], "pg");
    assert!(delta.get("local_url").is_none());
    assert_eq!(delta["pg"]["urls"]["app"], pg::url(pg_port, "app"));
    assert_eq!(delta["pg"]["env"], "KLAV_FORWARD_DELTA_DATABASE_URL");

    // The issuer stops it: the forwarder relays the proxy's refusal.
    assert!(
        issuer_api::stop(&w.t3, w.port, started.sandbox_id)
            .await
            .expect("stop")
    );
    let lines = session(concat!(
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sandbox_info"}}"#,
        "\n",
    ))
    .await;
    let result = &lines[0]["result"];
    assert_eq!(result["isError"], true, "{result}");
    let refused: Value =
        serde_json::from_str(result["content"][0]["text"].as_str().expect("text")).expect("json");
    assert_eq!(refused["error"], "klav_sandbox_revoked", "{refused}");
    drop(opened);
    drop(w.ana);
}
