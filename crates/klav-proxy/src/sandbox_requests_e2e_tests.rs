//! Secret requests from a sandbox, end to end (ADR 0053 §3–§5, §7, §10
//! T299–T308, T311; layer 7): a real `klav-server`, a real `klav-proxy`
//! (this crate's state and channel), real `klav-forward` relays in front of
//! two sandboxes of one issuer, and the person (`klav-client`) answering
//! the cards.
//!
//! - sandbox A asks for a new API key with a base-URL `proxy_proposal`; the
//!   person fulfills it with "also let this sandbox use it now"; the proxy
//!   verifies the signed decision, refreshes its grant, attaches the profile
//!   to A in its store, and A's very next call through its forwarder reaches
//!   the provider with the new credential and gets the value redacted;
//! - A asks to update its own profile by name; a foreign and an unknown
//!   name get the same refusal, and nothing A reads names an item, a vault
//!   or a project;
//! - sandbox B cannot read A's request, nor call A's attached profile;
//! - a wait takes none of the 4 call slots, and a second wait is refused;
//! - a page's request is refused before the sandbox is looked up;
//! - once A is stopped its attachment is gone and it raises nothing more.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicI64;
use std::time::Duration;

use klav_client::Unlocked;
use klav_client::issuers::IssuerSpec;
use klav_client::proxy_admin::PairingCheck;
use klav_client::secret_requests::FulfillSecretRequest;
use klav_core::crypto::channel::TlsSigner;
use klav_core::crypto::sandbox::decode_package;
use klav_core::ids::{SandboxId, SecretRequestId};
use klav_core::model::item::{Item, ItemKind};
use klav_sdk::Agent;
use klav_sdk::sandbox as issuer_api;
use serde_json::{Value, json};

use crate::channel::ChannelLimits;
use crate::channel_e2e_tests::{serve_configured, upstream_client};
use crate::e2e_tests::Upstream;
use crate::e2e_tests::common::ServerProcess;
use crate::proxy::ProxyState;
use crate::sandbox_e2e_tests::{
    Manual, URL, account, credential_at, real_now, register, register_with_code, request,
};

/// What the person types into the hidden field for the new key.
const NEW_KEY: &str = "tok_vercel_attached_0123456789abcdef";
/// What the person types to update `northflank`.
const ROTATED: &str = "tok_northflank_rotated_0123456789abcdef";
const LABEL_A: &str = "chat-asks";
const LABEL_B: &str = "chat-neighbour";

/// A claimed sandbox behind its own real forwarder.
struct Sandbox {
    id: SandboxId,
    /// The forwarder's loopback port.
    port: u16,
}

struct World {
    _server: ServerProcess,
    dir: tempfile::TempDir,
    ana: Unlocked,
    t3: Agent,
    state: Arc<ProxyState>,
    port: u16,
    /// The channel's address.
    addr: SocketAddr,
    upstream: Upstream,
    a: Sandbox,
    b: Sandbox,
    store: std::path::PathBuf,
}

async fn add_login(ana: &mut Unlocked, title: &str, secret: &str) {
    let vault = ana.find_vault("Personal").expect("vault");
    let project = ana.find_project(vault, "General").expect("project");
    let mut item = Item::from_template(ItemKind::Login, title).expect("item");
    item.field_mut("password")
        .expect("password")
        .set_value(secret)
        .expect("set");
    ana.add_item(vault, project, &item).await.expect("add item");
}

/// A real forwarder claimed for `package`, relaying a loopback port.
async fn forwarder(addr: SocketAddr, started: &issuer_api::Started) -> Sandbox {
    let package = decode_package(&started.package).expect("package");
    let proxy = klav_forward::forward::Proxy::new(
        &format!("tls://{addr}"),
        package.proxy_pin,
        TlsSigner::channel_key(),
    )
    .expect("forwarder");
    proxy.claim(&package).await.expect("claim");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(klav_forward::forward::serve_with(
        listener,
        Arc::new(proxy),
        klav_forward::forward::RelayLimits::default(),
    ));
    Sandbox {
        id: started.sandbox_id,
        port,
    }
}

async fn world() -> World {
    let server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let upstream = Upstream::start().await;
    let base = format!("https://upstream.test:{}", upstream.port);
    let mut ana = account(&server, &dir).await;
    add_login(&mut ana, "Railway", "tok_railway_0123456789abcdef").await;
    let (proxy, _) = register_with_code(&server, &dir, "klav-proxy").await;
    let prepared = ana
        .prepare_proxy_use(Some("klav-proxy"))
        .await
        .expect("use");
    ana.commit_proxy_use(prepared).await.expect("use");
    // The switch first: the server takes no `v: 6` grant without it.
    assert!(
        ana.turn_sandbox_secret_requests_on()
            .await
            .expect("switch")
            .sandbox_secret_requests
    );
    for (title, profile) in [("Northflank", "northflank"), ("Railway", "railway")] {
        let prepared = ana
            .prepare_proxy_grant(
                title,
                &credential_at(profile, &base),
                PairingCheck::InPrompt,
            )
            .await
            .expect("grant");
        prepared.require_updated_devices(true).expect("ack");
        assert!(
            ana.commit_proxy_change(prepared)
                .await
                .expect("grant")
                .complete()
        );
    }
    let mut t3 = register(&server, &dir, "t3-code").await;
    let prepared = ana
        .prepare_issuer_add(
            "t3-code",
            &IssuerSpec {
                profiles: vec!["northflank".into(), "railway".into()],
                url: URL.into(),
                max_live: Some(3),
                secret_requests: Some(true),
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
    let clock = Arc::new(Manual(AtomicI64::new(real_now())));
    let store = dir.path().join("proxy.sandbox-store");
    let (state, port, addr, _) = serve_configured(
        proxy,
        clock,
        store.clone(),
        upstream_client(),
        ChannelLimits::default(),
        None,
        |s| s,
    )
    .await;
    state.refresh().await.expect("refresh");
    assert!(
        state.sandbox_secret_requests(),
        "the switch reached the proxy"
    );
    let started_a = issuer_api::start(&mut t3, port, &request(LABEL_A, &["northflank"]))
        .await
        .expect("start A");
    let a = forwarder(addr, &started_a).await;
    let started_b = issuer_api::start(&mut t3, port, &request(LABEL_B, &["railway"]))
        .await
        .expect("start B");
    let b = forwarder(addr, &started_b).await;
    World {
        _server: server,
        dir,
        ana,
        t3,
        state,
        port,
        addr,
        upstream,
        a,
        b,
        store,
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client")
}

/// `method path` on a sandbox's forwarder, as `klav-forward mcp` sends it:
/// the status, the JSON and the raw body.
async fn on(
    sandbox: &Sandbox,
    method: reqwest::Method,
    path: &str,
    body: Option<&Value>,
    headers: &[(&str, &str)],
) -> (u16, Value, String) {
    let mut req = client().request(method, format!("http://127.0.0.1:{}{path}", sandbox.port));
    for (n, v) in headers {
        req = req.header(*n, *v);
    }
    if let Some(body) = body {
        req = req.json(body);
    }
    let res = req.send().await.expect("send");
    let status = res.status().as_u16();
    let text = res.text().await.expect("body");
    (
        status,
        serde_json::from_str(&text).unwrap_or(Value::Null),
        text,
    )
}

async fn raise(sandbox: &Sandbox, body: &Value) -> (u16, Value, String) {
    on(
        sandbox,
        reqwest::Method::POST,
        crate::sandbox_requests::ROUTE,
        Some(body),
        &[],
    )
    .await
}

async fn read(sandbox: &Sandbox, id: &str, wait: u64) -> (u16, Value, String) {
    on(
        sandbox,
        reqwest::Method::GET,
        &format!("{}/{id}?wait={wait}", crate::sandbox_requests::ROUTE),
        None,
        &[],
    )
    .await
}

fn new_key_request(base: &str) -> Value {
    json!({
        "reason": "Deploy the preview to Vercel",
        "proposal": {
            "mode": "create",
            "kind": "api_key",
            "title": "Vercel deploy token",
            "field": "api_key",
            "placeholder": "vck_…",
            "setup_url": "https://vercel.com/account/tokens",
            "proxy_proposal": {
                "profile": "vercel",
                "upstream": base,
                "header": "authorization",
                "prefix": "Bearer ",
                "methods": ["GET"],
                "path_prefixes": ["/v1"]
            }
        }
    })
}

/// The person answers `id` on their device: the value typed in the hidden
/// field, the proxy toggle and, with `attach`, "also let this sandbox use it
/// now".
async fn fulfill(
    ana: &mut Unlocked,
    id: SecretRequestId,
    value: &str,
    grant_proxy: bool,
    attach: bool,
) -> klav_client::secret_requests::FulfillSecretResult {
    let card = ana.secret_request(&id.to_string()).await.expect("card");
    assert!(card.from_sandbox(), "badged as a sandbox's");
    assert!(card.proposal_error.is_none(), "{:?}", card.proposal_error);
    let input: FulfillSecretRequest = serde_json::from_value(json!({
        "digest": card.proposal_digest,
        "secret": value,
        "grant_proxy": grant_proxy,
        "attach_sandbox": attach,
        "every_device_updated": true,
    }))
    .expect("input");
    ana.fulfill_secret_request(id, &input)
        .await
        .expect("fulfill")
}

/// Every key of a read's answer is one the outcome defines: no ID of the
/// vault can hide in a field added later.
fn closed_outcome(v: &Value) {
    for k in v.as_object().expect("object").keys() {
        assert!(
            [
                "v",
                "request_id",
                "status",
                "expires_at",
                "field",
                "proxy_profile",
                "attached",
                "profile",
                "next"
            ]
            .contains(&k.as_str()),
            "unexpected key {k:?} in {v}"
        );
    }
}

/// The happy path of ADR 0053 §5 (Q6 (a)), with T301, T302, T306, T308 and
/// T311 along it.
#[tokio::test(flavor = "multi_thread")]
async fn a_sandbox_asks_the_person_attaches_and_it_calls_the_new_profile_at_once() {
    let mut w = world().await;
    let base = format!("https://upstream.test:{}", w.upstream.port);

    let (status, raised, text) = raise(&w.a, &new_key_request(&base)).await;
    assert_eq!(status, 200, "{text}");
    assert_eq!(raised["status"], "pending");
    assert!(raised.get("already_open").is_none());
    let id_text = raised["request_id"].as_str().expect("id").to_owned();
    let id: SecretRequestId = id_text.parse().expect("id");
    // The same proposal again is that card (Q4, T297).
    let (status, again, _) = raise(&w.a, &new_key_request(&base)).await;
    assert_eq!(status, 200);
    assert_eq!(again["request_id"], id_text);
    assert_eq!(again["already_open"], true);

    // Not decided yet: pending, and the profile does not exist for A.
    let (status, pending, _) = read(&w.a, &id_text, 1).await;
    assert_eq!(status, 200);
    assert_eq!(pending["status"], "pending");
    assert_eq!(pending["attached"], false);
    let (status, _, _) = on(&w.a, reqwest::Method::GET, "/vercel/v1/echo", None, &[]).await;
    assert_eq!(status, 403, "no such profile yet");

    // B never sees A's request: the same answer as an unknown ID (T302).
    let (s_b, _, foreign) = read(&w.b, &id_text, 0).await;
    let (s_u, _, unknown) = read(&w.b, &SecretRequestId::generate().to_string(), 0).await;
    let (s_m, _, malformed) = read(&w.b, "not-an-id", 0).await;
    assert_eq!((s_b, s_u, s_m), (404, 404, 404));
    assert_eq!(foreign, unknown);
    assert_eq!(foreign, malformed);

    // The person: a card that names A's label from the verified log, the
    // proxy toggle and the attach.
    let card = w.ana.secret_request(&id_text).await.expect("card");
    assert_eq!(
        card.sandbox.as_ref().map(|s| s.label.as_str()),
        Some(LABEL_A)
    );
    assert!(card.attach_available, "the card offers the attach");
    let done = fulfill(&mut w.ana, id, NEW_KEY, true, true).await;
    assert_eq!(done.attached_sandbox, Some(w.a.id));
    assert_eq!(done.proxy_profile.as_deref(), Some("vercel"));
    let never = [
        done.item.id.to_string(),
        done.item.vault_id.to_string(),
        done.item.project_id.to_string(),
        NEW_KEY.to_owned(),
        "Personal".to_owned(),
        "General".to_owned(),
    ];

    // A reads it: verified, attached, and nothing of the vault.
    let (status, outcome, text) = read(&w.a, &id_text, 5).await;
    assert_eq!(status, 200, "{text}");
    closed_outcome(&outcome);
    assert_eq!(outcome["status"], "fulfilled");
    assert_eq!(outcome["field"], "api_key");
    assert_eq!(outcome["proxy_profile"], "vercel");
    assert_eq!(outcome["attached"], true, "{outcome}");
    for word in &never {
        assert!(!text.contains(word.as_str()), "{word:?} in {text}");
    }

    // And calls it at once, through its forwarder: the new credential goes
    // to the provider and its echo comes back redacted.
    let before = w.upstream.requests().len();
    let (status, _, body) = on(&w.a, reqwest::Method::GET, "/vercel/v1/echo", None, &[]).await;
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains(NEW_KEY), "the value is redacted: {body}");
    let seen = w.upstream.requests();
    assert_eq!(seen.len(), before + 1);
    assert_eq!(
        seen[before].header("authorization"),
        Some(format!("Bearer {NEW_KEY}").as_str())
    );

    // Its view and the issuer's list show it as added for A.
    let (status, view, view_text) =
        on(&w.a, reqwest::Method::GET, crate::view::ROUTE, None, &[]).await;
    assert_eq!(status, 200);
    let vercel = view["profiles"]
        .as_array()
        .expect("profiles")
        .iter()
        .find(|p| p["name"] == "vercel")
        .expect("vercel in the view")
        .clone();
    assert_eq!(vercel["attached"], true);
    assert_eq!(vercel["request_id"], id_text);
    assert_eq!(vercel["kind"], "http");
    assert_eq!(view["pending_requests"][0]["request_id"], id_text);
    assert_eq!(view["pending_requests"][0]["status"], "fulfilled");
    for word in &never {
        assert!(
            !view_text.contains(word.as_str()),
            "{word:?} in {view_text}"
        );
    }
    let listed = issuer_api::list(&w.t3, w.port).await.expect("list");
    let mine = listed.iter().find(|s| s.sandbox_id == w.a.id).expect("A");
    assert_eq!(mine.attached, ["vercel"]);
    let theirs = listed.iter().find(|s| s.sandbox_id == w.b.id).expect("B");
    assert!(theirs.attached.is_empty());

    // B was given nothing (T301).
    let (status, _, _) = on(&w.b, reqwest::Method::GET, "/vercel/v1/echo", None, &[]).await;
    assert_eq!(status, 403);

    // A restarted proxy reads the attachment back from its file (T311).
    let reopened =
        crate::sandboxes::Sandboxes::open(w.store.clone(), Arc::new(crate::sandboxes::SystemClock))
            .expect("store");
    assert_eq!(
        reopened.store.lock().await.requests.attached_to(w.a.id),
        ["vercel"]
    );
    drop(reopened);

    // A ends: its attachment goes with it, and it asks nothing more (T308).
    assert!(issuer_api::stop(&w.t3, w.port, w.a.id).await.expect("stop"));
    crate::sandboxes::sweep(&w.state).await;
    assert!(
        w.state
            .sandboxes()
            .store
            .lock()
            .await
            .requests
            .attached_to(w.a.id)
            .is_empty()
    );
    let (status, refused, _) = raise(&w.a, &new_key_request(&base)).await;
    assert_eq!(status, 401);
    assert_eq!(refused["error"], "klav_sandbox_revoked");
    let (status, _, _) = on(&w.a, reqwest::Method::GET, "/vercel/v1/echo", None, &[]).await;
    assert_eq!(status, 401);
    drop(w.dir);
}

/// Q5 (a) and T302: an update names the sandbox's own profile; another
/// sandbox's profile, the proxy's others and an unknown name are refused
/// alike, and the body can name no sandbox, vault, project or item (T299).
#[tokio::test(flavor = "multi_thread")]
async fn an_update_names_its_own_profile_and_learns_no_item() {
    let mut w = world().await;
    let update = |profile: &str| {
        json!({
            "reason": "The Northflank token expired",
            "proposal": {"mode": "update", "profile": profile, "field": "password"}
        })
    };
    let (s_f, foreign, _) = raise(&w.a, &update("railway")).await;
    let (s_u, unknown, _) = raise(&w.a, &update("nope")).await;
    assert_eq!((s_f, s_u), (404, 404));
    assert_eq!(
        foreign, unknown,
        "a foreign profile reads as an unknown one"
    );
    assert_eq!(foreign["error"], "klav_not_found");
    for named in [
        json!({"reason": "x", "proposal": {"mode": "update", "target_item_id": SandboxId::generate().to_string(), "field": "password"}}),
        json!({"reason": "x", "sandbox_id": w.b.id.to_string(), "proposal": {"mode": "create", "kind": "api_key", "title": "T", "field": "api_key"}}),
        json!({"reason": "x", "proposal": {"mode": "create", "kind": "api_key", "title": "T", "field": "api_key", "sandbox_id": w.b.id.to_string()}}),
        json!({"reason": "x", "proposal": {"mode": "create", "kind": "api_key", "title": "T", "field": "api_key", "vault_id": SandboxId::generate().to_string()}}),
    ] {
        let (status, refused, _) = raise(&w.a, &named).await;
        assert_eq!(status, 400, "{named}");
        assert_eq!(refused["error"], "klav_bad_request");
    }

    let (status, raised, text) = raise(&w.a, &update("northflank")).await;
    assert_eq!(status, 200, "{text}");
    let id_text = raised["request_id"].as_str().expect("id").to_owned();
    let id: SecretRequestId = id_text.parse().expect("id");
    // The person's card reads the real item from their vault.
    let card = w.ana.secret_request(&id_text).await.expect("card");
    assert_eq!(card.target_title.as_deref(), Some("Northflank"));
    let target = card.target_item_id.expect("target").to_string();
    let done = fulfill(&mut w.ana, id, ROTATED, false, false).await;
    assert_eq!(done.item.id.to_string(), target);

    let (status, outcome, text) = read(&w.a, &id_text, 5).await;
    assert_eq!(status, 200, "{text}");
    closed_outcome(&outcome);
    assert_eq!(outcome["status"], "fulfilled");
    assert_eq!(outcome["profile"], "northflank");
    assert_eq!(outcome["attached"], false);
    assert!(!text.contains(&target), "no item ID: {text}");
    assert!(!text.contains(ROTATED));
    // The next call through the profile carries the new value.
    let (status, _, body) = on(&w.a, reqwest::Method::GET, "/northflank/v1/echo", None, &[]).await;
    assert_eq!(status, 200, "{body}");
    let last = w.upstream.requests().pop().expect("a call");
    assert_eq!(
        last.header("authorization"),
        Some(format!("Bearer {ROTATED}").as_str())
    );

    // A pause (§7): nothing is raised, and reads wait for the resume, since
    // the server answers a paused proxy nothing but `me`.
    w.ana.pause_agents(None, 0).await.expect("pause");
    assert!(w.state.refresh().await.is_err(), "the server refuses it");
    let (status, refused, _) = raise(&w.a, &update("northflank")).await;
    assert_eq!(status, 423);
    assert_eq!(refused["error"], "klav_agents_paused");
    let (status, refused, _) = read(&w.a, &id_text, 0).await;
    assert_eq!(status, 423);
    assert_eq!(refused["error"], "klav_agents_paused");
    w.ana.resume_agents(None).await.expect("resume");
    w.state.refresh().await.expect("refresh");
    let (status, outcome, _) = read(&w.a, &id_text, 0).await;
    assert_eq!(status, 200);
    assert_eq!(outcome["status"], "fulfilled");
    drop(w.t3);
}

/// T303 and T304 (Q10): a page's request is refused before the sandbox is
/// looked up; a wait takes none of the sandbox's 4 call slots, and a second
/// wait of the same sandbox is refused while the first runs.
#[tokio::test(flavor = "multi_thread")]
async fn waits_take_no_call_slot_and_pages_are_refused() {
    let w = world().await;
    let base = format!("https://upstream.test:{}", w.upstream.port);
    for header in [
        ("origin", "http://evil.example"),
        ("sec-fetch-site", "cross-site"),
    ] {
        let (status, refused, _) = on(
            &w.a,
            reqwest::Method::POST,
            crate::sandbox_requests::ROUTE,
            Some(&new_key_request(&base)),
            &[header],
        )
        .await;
        assert_eq!(status, 403, "{header:?}");
        assert_eq!(refused["error"], "klav_not_allowed");
        let (status, _, _) = on(
            &w.a,
            reqwest::Method::GET,
            &format!(
                "{}/{}",
                crate::sandbox_requests::ROUTE,
                SecretRequestId::generate()
            ),
            None,
            &[header],
        )
        .await;
        assert_eq!(status, 403, "{header:?}");
    }
    assert!(
        w.state
            .sandboxes()
            .store
            .lock()
            .await
            .requests
            .raised
            .is_empty(),
        "a page raised nothing"
    );

    let (status, raised, text) = raise(&w.a, &new_key_request(&base)).await;
    assert_eq!(status, 200, "{text}");
    let id_text = raised["request_id"].as_str().expect("id").to_owned();
    // Every call slot of A taken.
    let mut held = Vec::new();
    while let Ok(slots) = w
        .state
        .take_slots(crate::proxy::SlotOwner::Sandbox(w.a.id))
        .await
    {
        held.push(slots);
    }
    assert_eq!(held.len(), crate::proxy::SANDBOX_IN_FLIGHT);
    let a = Sandbox {
        id: w.a.id,
        port: w.a.port,
    };
    let waiting = {
        let id = id_text.clone();
        // The longest wait the route takes (ADR 0053 §13): through the real
        // forwarder and channel, past the channel's 20 s idle and header
        // limits, still pending.
        tokio::spawn(async move { read(&a, &id, crate::sandbox_requests::MAX_WAIT_SECS).await })
    };
    let started = std::time::Instant::now();
    while w.state.sandbox_waits().waiting() == 0 {
        assert!(started.elapsed() < Duration::from_secs(5), "never waited");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // A second wait of A is refused at once; a read without a wait is not.
    let (status, refused, _) = read(&w.a, &id_text, 4).await;
    assert_eq!(status, 429);
    assert_eq!(refused["error"], "klav_rate_limited");
    let (status, now, _) = read(&w.a, &id_text, 0).await;
    assert_eq!(status, 200);
    assert_eq!(now["status"], "pending");
    // The slots go back while the wait still runs: a call goes through.
    drop(held);
    let (status, _, body) = on(&w.a, reqwest::Method::GET, "/northflank/v1/echo", None, &[]).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(w.state.sandbox_waits().waiting(), 1, "still waiting");
    let (status, outcome, _) = waiting.await.expect("wait");
    assert_eq!(status, 200);
    assert_eq!(outcome["status"], "pending");
    assert!(
        started.elapsed() >= Duration::from_secs(crate::sandbox_requests::MAX_WAIT_SECS - 1),
        "it waited the whole {} s",
        crate::sandbox_requests::MAX_WAIT_SECS
    );
    assert_eq!(w.state.sandbox_waits().waiting(), 0);
    drop((w.ana, w.t3));
}

/// One tool call through `klav-forward mcp`'s server, framed as stdio
/// carries it (one JSON-RPC line in, one out): the parsed text and
/// whether it is an error.
async fn tool(
    server: &klav_forward::mcp::Server,
    name: &str,
    args: Value,
) -> (Value, bool, String) {
    let line = format!(
        "{}\n",
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": name, "arguments": args } })
    );
    let mut out = Vec::new();
    klav_forward::mcp::serve(server, line.as_bytes(), &mut out)
        .await
        .expect("serve");
    let out = String::from_utf8(out).expect("utf-8");
    let answer: Value = serde_json::from_str(out.trim()).expect("one JSON-RPC line");
    let text = answer["result"]["content"][0]["text"]
        .as_str()
        .expect("text")
        .to_owned();
    (
        serde_json::from_str(&text).expect("json text"),
        answer["result"]["isError"].as_bool().expect("isError"),
        text,
    )
}

/// ADR 0053 layer 8, end to end: an agent in a sandbox asks through
/// `klav-forward mcp` (`request_secret`, with a base-URL `proxy_proposal`),
/// the person fulfills it with "also let this sandbox use it now" on their
/// device, `get_secret_request` reports it attached with its local URL,
/// `sandbox_info` lists the profile, and a call to that URL goes through
/// the sandbox's real forwarder and comes back with the value redacted.
/// Nothing the tools answer names the item, its vault or project, or the
/// value.
#[tokio::test(flavor = "multi_thread")]
async fn klav_forward_mcp_asks_and_the_attached_profile_works() {
    use klav_forward::{forward, mcp, setup};

    let mut w = world().await;
    let base = format!("https://upstream.test:{}", w.upstream.port);

    // A third sandbox of the issuer, with what `up` leaves: a real
    // forwarder on a loopback port and its `state.json`.
    let started = issuer_api::start(&mut w.t3, w.port, &request("chat-mcp", &["northflank"]))
        .await
        .expect("start");
    let package = decode_package(&started.package).expect("package");
    let addr = w.addr;
    let proxy = forward::Proxy::new(
        &format!("tls://{addr}"),
        package.proxy_pin,
        TlsSigner::channel_key(),
    )
    .expect("forwarder");
    let bound = proxy.claim(&package).await.expect("claim");
    drop(package);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(forward::serve_with(
        listener,
        Arc::new(proxy),
        forward::RelayLimits::default(),
    ));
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
    let server = mcp::Server::new(dir.path().to_owned());

    // The agent asks: pending, with the command to wait in the background.
    let (asked, is_error, _) = tool(
        &server,
        mcp::REQUEST_SECRET,
        json!({
            "reason": "Deploy the preview to Vercel",
            "type": "api_key",
            "title": "Vercel deploy token",
            "placeholder": "vck_…",
            "setup_url": "https://vercel.com/account/tokens",
            "proxy_proposal": {
                "profile": "vercel", "upstream": base, "header": "authorization",
                "prefix": "Bearer ", "methods": ["GET"], "path_prefixes": ["/v1"]
            },
            "wait_seconds": 1
        }),
    )
    .await;
    assert!(!is_error, "{asked}");
    assert_eq!(asked["status"], "pending");
    let id_text = asked["request_id"].as_str().expect("id").to_owned();
    let id: SecretRequestId = id_text.parse().expect("id");
    assert!(
        asked["wait_command"]
            .as_str()
            .expect("wait_command")
            .starts_with(&format!(
                "klav-forward secret-request wait {id_text} --timeout 10m --json"
            ))
    );
    // Not attached yet: no such profile for this sandbox.
    let echo = format!("http://127.0.0.1:{port}/vercel/v1/echo");
    let res = client().get(&echo).send().await.expect("send");
    assert_eq!(res.status(), 403);

    // The person: the card names this sandbox, and they attach.
    let card = w.ana.secret_request(&id_text).await.expect("card");
    assert_eq!(
        card.sandbox.as_ref().map(|s| s.label.as_str()),
        Some("chat-mcp")
    );
    let done = fulfill(&mut w.ana, id, NEW_KEY, true, true).await;
    assert_eq!(done.attached_sandbox, Some(started.sandbox_id));
    let never = [
        done.item.id.to_string(),
        done.item.vault_id.to_string(),
        done.item.project_id.to_string(),
        NEW_KEY.to_owned(),
        "Personal".to_owned(),
        "General".to_owned(),
    ];

    // The agent reads it: attached, with its local URL and variable. The
    // proxy refreshes its grant for an attach at most every 5 s, so a read
    // that comes too soon says "read again in a few seconds", as the agent
    // would.
    let mut tries = 0;
    let (outcome, is_error, text) = loop {
        let read = tool(
            &server,
            mcp::GET_SECRET_REQUEST,
            json!({ "request_id": id_text, "wait_seconds": 10 }),
        )
        .await;
        tries += 1;
        if read.0["attached"] == true || tries == 3 {
            break read;
        }
        tokio::time::sleep(Duration::from_secs(6)).await;
    };
    assert!(!is_error, "{outcome}");
    assert_eq!(outcome["status"], "fulfilled");
    assert_eq!(outcome["attached"], true, "{outcome}");
    assert_eq!(outcome["proxy_profile"], "vercel");
    assert_eq!(
        outcome["local_url"],
        format!("http://127.0.0.1:{port}/vercel")
    );
    assert_eq!(outcome["env"], "KLAV_FORWARD_VERCEL_URL");
    for word in &never {
        assert!(!text.contains(word.as_str()), "{word:?} in {text}");
    }

    // `sandbox_info` lists it, added for this sandbox, and the request.
    let (info, is_error, info_text) = tool(&server, mcp::SANDBOX_INFO, json!({})).await;
    assert!(!is_error, "{info}");
    let vercel = info["profiles"]
        .as_array()
        .expect("profiles")
        .iter()
        .find(|p| p["name"] == "vercel")
        .expect("vercel")
        .clone();
    assert_eq!(vercel["attached"], true);
    assert_eq!(vercel["request_id"], id_text);
    assert_eq!(
        vercel["local_url"],
        format!("http://127.0.0.1:{port}/vercel")
    );
    assert_eq!(info["pending_requests"][0]["request_id"], id_text);
    assert_eq!(info["pending_requests"][0]["status"], "fulfilled");
    for word in &never {
        assert!(
            !info_text.contains(word.as_str()),
            "{word:?} in {info_text}"
        );
    }

    // And the call: through the forwarder, the new credential reaches the
    // provider, and its echo comes back redacted.
    let before = w.upstream.requests().len();
    let local_url = outcome["local_url"].as_str().expect("url");
    let res = client()
        .get(format!("{local_url}/v1/echo"))
        .send()
        .await
        .expect("send");
    assert_eq!(res.status(), 200);
    let body = res.text().await.expect("body");
    assert!(!body.contains(NEW_KEY), "the value is redacted: {body}");
    let seen = w.upstream.requests();
    assert_eq!(seen.len(), before + 1);
    assert_eq!(
        seen[before].header("authorization"),
        Some(format!("Bearer {NEW_KEY}").as_str())
    );
    drop((dir, w.dir));
}

/// `klav-forward mcp` tells an older proxy's answer to these routes from a
/// new proxy's refusal by this text: it must stay the call fallback's.
#[test]
fn the_older_proxy_text_klav_forward_reads_is_the_fallbacks() {
    use crate::errors::{NotAllowed, ProxyError};
    assert_eq!(
        ProxyError::NotAllowed(NotAllowed::UnknownProfile).message(),
        klav_forward::mcp::requests::UNKNOWN_PROFILE
    );
}

/// What the person answers with, over the request `id` as their card shows it.
async fn answer(
    w: &mut World,
    id: &str,
    edit: Value,
) -> klav_client::ClientResult<klav_client::secret_requests::FulfillSecretResult> {
    let card = w.ana.secret_request(id).await.expect("card");
    assert!(card.proposal_error.is_none(), "{:?}", card.proposal_error);
    let mut input = json!({
        "digest": card.proposal_digest,
        "grant_proxy": true,
        "proxy_base_version": card.proxy_base_version,
    });
    for (key, value) in edit.as_object().expect("object") {
        input[key] = value.clone();
    }
    let input: FulfillSecretRequest = serde_json::from_value(input).expect("input");
    w.ana.fulfill_secret_request(card.id, &input).await
}

/// The proxy's grant as the person's device verifies it.
async fn proxy_grant(w: &mut World) -> klav_client::agents::GrantView {
    w.ana
        .agents()
        .await
        .expect("agents")
        .into_iter()
        .find(|a| a.credential_proxy)
        .and_then(|a| a.grant)
        .expect("the proxy's grant")
}

/// The profiles `t3-code` may give its next sandboxes.
fn issuer_profiles(grant: &klav_client::agents::GrantView) -> Vec<String> {
    grant.issuers[0].profiles.clone()
}

/// Asks for `profile` at `upstream` from A, and gives back the request ID.
async fn ask_for(w: &World, profile: &str, upstream: &str) -> String {
    let (status, raised, text) = raise(
        &w.a,
        &json!({
            "reason": "Read the deployments",
            "proposal": {
                "mode": "create", "kind": "api_key", "field": "api_key",
                "title": "upstream.test",
                "proxy_proposal": {
                    "profile": profile, "upstream": upstream,
                    "header": "authorization", "prefix": "Bearer ",
                    "methods": ["GET"], "path_prefixes": ["/v1"]
                }
            }
        }),
    )
    .await;
    assert_eq!(status, 200, "{text}");
    // T394: the answer to the asking says nothing about a match.
    assert_eq!(raised["status"], "pending");
    for key in raised.as_object().expect("object").keys() {
        assert!(
            ["v", "request_id", "status", "expires_at", "next"].contains(&key.as_str()),
            "{key}"
        );
    }
    raised["request_id"].as_str().expect("id").to_owned()
}

/// ADR 0068 §8, with a real server, proxy and forwarders: the person answers
/// with a profile the proxy already has. A calls it at once, the profile and
/// its item don't change, its issuer gets it only when the person says so,
/// and nobody else gains anything.
#[tokio::test(flavor = "multi_thread")]
async fn a_profile_the_proxy_has_answers_with_nothing_typed_and_nothing_re_pointed() {
    let mut w = world().await;
    let base = format!("https://upstream.test:{}", w.upstream.port);
    // A has `northflank`; `railway` is B's and the issuer's. A calls its
    // request what it likes: the card goes by the host.
    let id = ask_for(&w, "northflank", &base).await;
    let before = proxy_grant(&mut w).await;
    let card = w.ana.secret_request(&id).await.expect("card");
    let names: Vec<&str> = card
        .existing_profiles
        .iter()
        .map(|p| p.name.as_str())
        .collect();
    assert_eq!(names, ["northflank", "railway"]);
    assert!(card.existing_profiles.iter().all(|p| p.attachable));
    assert!(card.existing_profiles.iter().all(|p| p.issuer_has));
    assert_eq!(card.existing_profiles[1].title, "Railway");
    assert_eq!(card.proxy_base_version, Some(before.version));
    assert!(card.proxy_issuers.is_empty(), "a sandbox's has no choice");

    // Nobody chosen, a stale card, and a typed value next to it: refused,
    // and nothing changes.
    for (edit, why) in [
        (
            json!({ "existing_profile": "railway" }),
            "choose who may use",
        ),
        (
            json!({ "existing_profile": "railway", "attach_sandbox": true, "proxy_base_version": 1 }),
            "changed since it was shown",
        ),
        (
            json!({ "existing_profile": "railway", "attach_sandbox": true, "secret": "x" }),
            "not both",
        ),
        (
            json!({ "existing_profile": "railway", "attach_sandbox": true, "proxy_base_version": null }),
            "needs the version",
        ),
        (
            json!({ "existing_profile": "nope", "attach_sandbox": true }),
            "nope",
        ),
        (
            json!({ "existing_profile": "railway", "attach_sandbox": true, "grant_to_issuers": [before.issuers[0].agent_id] }),
            "only the issuer that started",
        ),
    ] {
        let err = answer(&mut w, &id, edit.clone())
            .await
            .expect_err("refused")
            .to_string();
        assert!(err.contains(why), "{edit}: {err}");
    }
    assert_eq!(proxy_grant(&mut w).await.version, before.version);

    let done = answer(
        &mut w,
        &id,
        json!({ "existing_profile": "railway", "attach_sandbox": true }),
    )
    .await
    .expect("answer");
    assert_eq!(done.proxy_profile.as_deref(), Some("railway"));
    assert_eq!(done.attached_sandbox, Some(w.a.id));
    assert_eq!(done.item.title, "Railway");
    // Not even the grant was signed again: the decision alone attaches it.
    let after = proxy_grant(&mut w).await;
    assert_eq!(after.version, before.version);

    let (status, outcome, text) = read(&w.a, &id, 5).await;
    assert_eq!(status, 200, "{text}");
    closed_outcome(&outcome);
    assert_eq!(outcome["attached"], true, "{outcome}");
    assert_eq!(outcome["proxy_profile"], "railway");
    // The field is the one A named, not the vault's (`password`).
    assert_eq!(outcome["field"], "api_key");
    for word in [
        done.item.id.to_string(),
        "Railway".into(),
        "Personal".into(),
        "password".into(),
    ] {
        assert!(!text.contains(&word), "{word:?} in {text}");
    }
    let (status, _, body) = on(&w.a, reqwest::Method::GET, "/railway/v1/echo", None, &[]).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        w.upstream
            .requests()
            .pop()
            .expect("a call")
            .header("authorization"),
        Some("Bearer tok_railway_0123456789abcdef")
    );
    drop(w.t3);
}

/// ADR 0068 §8: the person answers with an item of their vault the proxy
/// didn't have. No item is created, the proxy gets that one under the
/// proposed name, and the same item can't be shared twice: that would replace
/// its profile for everyone (T300).
#[tokio::test(flavor = "multi_thread")]
async fn an_item_of_the_vault_answers_and_can_not_be_shared_twice() {
    const TOKEN: &str = "tok_existing_item_0123456789abcdef";
    let mut w = world().await;
    let base = format!("https://upstream.test:{}", w.upstream.port);
    add_login(&mut w.ana, "Deploys", TOKEN).await;
    let edit: klav_client::ops::ItemPatch =
        serde_json::from_value(json!({ "add_urls": ["https://upstream.test"] })).expect("patch");
    let deploys = w.ana.edit("Deploys", &edit).await.expect("edit");
    add_login(&mut w.ana, "Bank", "correct horse").await;
    let edit: klav_client::ops::ItemPatch =
        serde_json::from_value(json!({ "add_urls": ["https://bank.example"] })).expect("patch");
    let bank = w.ana.edit("Bank", &edit).await.expect("edit");
    let count = |ana: &Unlocked| ana.list_items(&Default::default()).expect("list").len();
    let items = count(&w.ana);

    let id = ask_for(&w, "deploys", &base).await;
    let card = w.ana.secret_request(&id).await.expect("card");
    let offered: Vec<&str> = card
        .existing_items
        .iter()
        .map(|i| i.title.as_str())
        .collect();
    assert_eq!(offered, ["Deploys"], "the bank is for another site");
    let before = proxy_grant(&mut w).await;

    // One the proxy has, and one saved for another site, which needs the
    // person's word.
    let held = before
        .items
        .iter()
        .find(|i| i.title == "Railway")
        .expect("railway")
        .item_id;
    for (item, why) in [
        (held, "as the profile \"railway\""),
        (bank.id, "another site"),
    ] {
        let err = answer(
            &mut w,
            &id,
            json!({ "existing_item": item, "attach_sandbox": true }),
        )
        .await
        .expect_err("refused")
        .to_string();
        assert!(err.contains(why), "{err}");
    }
    assert_eq!(proxy_grant(&mut w).await.version, before.version);

    let done = answer(
        &mut w,
        &id,
        json!({ "existing_item": deploys.id, "attach_sandbox": true, "future_sandboxes": true }),
    )
    .await
    .expect("answer");
    assert_eq!(done.item.id, deploys.id);
    assert_eq!(done.proxy_profile.as_deref(), Some("deploys"));
    assert_eq!(done.future_issuer, Some(before.issuers[0].agent_id));
    assert_eq!(count(&w.ana), items, "nothing was created");
    let after = proxy_grant(&mut w).await;
    assert_eq!(
        issuer_profiles(&after),
        ["northflank", "railway", "deploys"]
    );
    // The others are as they were, item by item.
    for name in ["northflank", "railway"] {
        let of = |g: &klav_client::agents::GrantView| {
            g.profiles
                .iter()
                .find(|p| p.name == name)
                .cloned()
                .expect("profile")
        };
        assert_eq!(of(&after), of(&before), "{name}");
    }

    let (status, outcome, text) = read(&w.a, &id, 5).await;
    assert_eq!(status, 200, "{text}");
    closed_outcome(&outcome);
    assert_eq!(outcome["attached"], true, "{outcome}");
    assert_eq!(outcome["field"], "api_key");
    assert!(
        !text.contains(TOKEN) && !text.contains("Personal"),
        "{text}"
    );
    let (status, _, body) = on(&w.a, reqwest::Method::GET, "/deploys/v1/echo", None, &[]).await;
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains(TOKEN), "redacted: {body}");
    assert_eq!(
        w.upstream
            .requests()
            .pop()
            .expect("a call")
            .header("authorization"),
        Some(format!("Bearer {TOKEN}").as_str())
    );
    // B, of the same issuer but started before, gained nothing.
    let (status, _, _) = on(&w.b, reqwest::Method::GET, "/deploys/v1/echo", None, &[]).await;
    assert_eq!(status, 403);
}

/// ADR 0068 §8, T395: a request for another host is never matched by the
/// names in it, and a profile for elsewhere is given only when the person
/// says so. Given to the issuer alone, the sandbox that asked doesn't get it.
#[tokio::test(flavor = "multi_thread")]
async fn names_match_nothing_and_the_issuer_alone_can_get_a_profile() {
    let mut w = world().await;
    // The issuer has only `northflank` from here on (ADR 0068 §9): its
    // limits, address and opt-in stay.
    let was = proxy_grant(&mut w).await.issuers[0].clone();
    for (profiles, why) in [
        (vec!["nope".to_owned()], "no profile"),
        (Vec::new(), "at least one"),
        (was.profiles.clone(), "already"),
    ] {
        let err = w
            .ana
            .prepare_issuer_profiles("t3-code", &profiles)
            .await
            .err()
            .expect("refused");
        assert!(err.to_string().contains(why), "{err}");
    }
    let change = w
        .ana
        .prepare_issuer_profiles("t3-code", &["northflank".to_owned()])
        .await
        .expect("prepare");
    assert!(change.view().proxy_changes && !change.view().issuer_changes);
    assert_eq!(change.view().url, URL);
    assert!(
        w.ana
            .commit_issuer_change(change)
            .await
            .expect("change")
            .complete()
    );
    let now = proxy_grant(&mut w).await.issuers[0].clone();
    assert_eq!(now.profiles, ["northflank"]);
    assert_eq!(
        (now.max_live, now.max_ttl_secs, now.secret_requests),
        (was.max_live, was.max_ttl_secs, true)
    );

    let id = ask_for(&w, "railway", "https://railway.upstream.example").await;
    let card = w.ana.secret_request(&id).await.expect("card");
    assert!(card.proxy_profile_taken, "the name is in use");
    assert!(card.existing_profiles.is_empty(), "and matches nothing");
    assert!(card.existing_items.is_empty());

    let only_future = json!({ "existing_profile": "railway", "future_sandboxes": true });
    let err = answer(&mut w, &id, only_future.clone())
        .await
        .expect_err("another host")
        .to_string();
    assert!(err.contains("not what was asked for"), "{err}");
    let mut accepted = only_future;
    accepted["accept_other_site"] = true.into();
    let done = answer(&mut w, &id, accepted).await.expect("answer");
    assert_eq!(done.attached_sandbox, None);
    assert_eq!(done.future_issuer, Some(was.agent_id));
    let after = proxy_grant(&mut w).await;
    assert_eq!(issuer_profiles(&after), ["northflank", "railway"]);

    let (status, outcome, text) = read(&w.a, &id, 5).await;
    assert_eq!(status, 200, "{text}");
    closed_outcome(&outcome);
    assert_eq!(outcome["attached"], false, "{outcome}");
    let (status, _, _) = on(&w.a, reqwest::Method::GET, "/railway/v1/echo", None, &[]).await;
    assert_eq!(status, 403, "only its issuer's next ones");
}
