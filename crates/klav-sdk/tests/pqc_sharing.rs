//! ADR 0057 layer 07 end to end: project and item keys shared with agents
//! and with the credential proxy (Sentinel) in v1 or v2, against a real
//! server.
//!
//! - An updated agent publishes its v2 identity when it registers, so the
//!   person's grant seals its keys in v2 (1170 bytes), which it opens; the
//!   person's log still verifies.
//! - An older agent never publishes one, so its keys stay in v1 (82 bytes),
//!   which every runtime reads. Once it updates and publishes, the person
//!   moves its grant to v2 (`upgrade_agent_grants`).
//! - A server that forges, swaps or half-lists an agent's v2 identity gets
//!   no key sealed, in v2 or in v1, and one that stops listing it cannot
//!   take a v2 grant back to v1, not even by also rolling the grant back to
//!   its earlier, validly signed v1 version: the device that sealed or saw
//!   the v2 grant remembers it.
//!
//! The older agent is this build behind a forwarder that hides what layer
//! 07 added (`formats` in `/v1/agent/me`, `404` for
//! `PUT /v1/agent/identity-v2`), as a server or runtime before it would. A
//! malicious server is played by editing its SQLite file while it is
//! stopped.

#[path = "../../klav-client/tests/common/mod.rs"]
mod common;

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::response::Response;
use common::ServerProcess;
use klav_client::agents::GrantRequest;
use klav_client::item_grants::ItemGrantRequest;
use klav_client::{
    ClientError, Home, ItemLocation, LoginRequest, SignupRequest, Unlocked, login, signup,
};
use klav_core::crypto::CryptoError;
use klav_core::crypto::identity::IdentityKeyPair;
use klav_core::crypto::kdf::MasterPassword;
use klav_core::crypto::secret_key::SecretKey;
use klav_core::crypto::share;
use klav_core::crypto::v2;
use klav_core::ids::{AgentId, ItemId};
use klav_core::model::item::{Item, ItemKind};
use klav_core::model::{SealedItem, open_item};
use klav_core::policy::{
    DomainPattern, Effect, HttpMethod, PathPrefix, Permission, Policy, Rule, Scope,
};
use klav_proto::agent::{AccessGranted, AccessRequest, Claims, ProxyProfile};
use klav_sdk::{Agent, KeyStore, Registration, Session};
use reqwest::Method;
use secrecy::ExposeSecret;
use serde_json::Value;
use sqlx::AnyPool;
use sqlx::Row;
use sqlx::any::AnyPoolOptions;

const PASSWORD: &str = "correct horse battery staple";
const EMAIL: &str = "ana@example.com";
const RAILWAY: &str = "backboard.railway.app";

// --------------------------------------------------------------- the door --

/// A forwarder that plays a server before layer 07 for the agents behind
/// it, until [`Door::update`]: then it passes everything, as if the agent
/// updated.
struct Door {
    upstream: String,
    http: reqwest::Client,
    updated: AtomicBool,
}

fn hide_formats(value: &mut Value) {
    if let Value::Object(map) = value {
        map.remove("formats");
    }
}

async fn forward(State(door): State<Arc<Door>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let older = !door.updated.load(Ordering::SeqCst);
    if older && parts.uri.path() == klav_proto::agent::AGENT_IDENTITY_V2_PATH {
        return Response::builder()
            .status(404)
            .body(Body::empty())
            .expect("response");
    }
    let body = axum::body::to_bytes(body, 64 * 1024 * 1024)
        .await
        .expect("body");
    let path = parts
        .uri
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_owned();
    let mut out = door
        .http
        .request(parts.method, format!("{}{path}", door.upstream));
    for (name, value) in &parts.headers {
        if name != "host" && name != "content-length" {
            out = out.header(name, value);
        }
    }
    let res = out.body(body).send().await.expect("forward");
    let mut back = Response::builder().status(res.status().as_u16());
    for (name, value) in res.headers() {
        if name != "content-length" && name != "transfer-encoding" {
            back = back.header(name, value);
        }
    }
    let bytes = res.bytes().await.expect("answer");
    let bytes = match serde_json::from_slice::<Value>(&bytes) {
        Ok(mut json) if older => {
            hide_formats(&mut json);
            serde_json::to_vec(&json).expect("json").into()
        }
        _ => bytes,
    };
    back.body(Body::from(bytes)).expect("response")
}

impl Door {
    async fn open(server: &ServerProcess) -> (Arc<Self>, String) {
        let door = Arc::new(Self {
            upstream: server.url.trim_end_matches('/').to_owned(),
            http: reqwest::Client::new(),
            updated: AtomicBool::new(false),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let app = Router::new().fallback(forward).with_state(door.clone());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (door, url)
    }

    fn update(&self) {
        self.updated.store(true, Ordering::SeqCst);
    }
}

// --------------------------------------------------------------- helpers --

/// Runs `edit` on the server database with the server stopped.
async fn with_db<F, Fut, T>(server: &mut ServerProcess, edit: F) -> T
where
    F: FnOnce(AnyPool) -> Fut,
    Fut: Future<Output = T>,
{
    server.stop();
    sqlx::any::install_default_drivers();
    let url = format!("sqlite://{}", server.dir.path().join("klav.db").display());
    let pool = AnyPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .expect("open server db");
    let out = edit(pool.clone()).await;
    pool.close().await;
    server.restart();
    out
}

/// The v2 identity and signature the server stores for `agent`.
type Listed = (Option<Vec<u8>>, Option<Vec<u8>>);

async fn listed(server: &mut ServerProcess, agent: AgentId) -> Listed {
    with_db(server, |pool| async move {
        let row = sqlx::query(
            "SELECT public_identity_v2, public_identity_v2_signature FROM agents WHERE id = $1",
        )
        .bind(agent.to_string())
        .fetch_one(&pool)
        .await
        .expect("agent row");
        (
            row.get("public_identity_v2"),
            row.get("public_identity_v2_signature"),
        )
    })
    .await
}

async fn set_listed(server: &mut ServerProcess, agent: AgentId, to: Listed) {
    with_db(server, |pool| async move {
        sqlx::query(
            "UPDATE agents SET public_identity_v2 = $1, public_identity_v2_signature = $2 \
             WHERE id = $3",
        )
        .bind(to.0)
        .bind(to.1)
        .bind(agent.to_string())
        .execute(&pool)
        .await
        .expect("edit agent row");
    })
    .await;
}

/// The grant the server stores for `agent`: its version, payload and
/// signature, as they are in the row.
type StoredGrant = (i64, Option<Vec<u8>>, Option<Vec<u8>>);

async fn stored_grant(server: &mut ServerProcess, agent: AgentId) -> StoredGrant {
    with_db(server, |pool| async move {
        let row = sqlx::query(
            "SELECT grant_version, grant_payload, grant_signature FROM agents WHERE id = $1",
        )
        .bind(agent.to_string())
        .fetch_one(&pool)
        .await
        .expect("agent row");
        (
            row.get("grant_version"),
            row.get("grant_payload"),
            row.get("grant_signature"),
        )
    })
    .await
}

/// A malicious server in one edit: `agent`'s row gets back the grant
/// `grant` (an earlier one, validly signed) and loses its v2 identity.
async fn roll_back(server: &mut ServerProcess, agent: AgentId, grant: StoredGrant) {
    with_db(server, |pool| async move {
        sqlx::query(
            "UPDATE agents SET grant_version = $1, grant_payload = $2, grant_signature = $3, \
             public_identity_v2 = NULL, public_identity_v2_signature = NULL WHERE id = $4",
        )
        .bind(grant.0)
        .bind(grant.1)
        .bind(grant.2)
        .bind(agent.to_string())
        .execute(&pool)
        .await
        .expect("edit agent row");
    })
    .await;
}

async fn account(server: &ServerProcess, dir: &tempfile::TempDir) -> Unlocked {
    account_and_kit(server, dir).await.0
}

/// The person's laptop, and the Secret Key of the account (to log in
/// another device).
async fn account_and_kit(server: &ServerProcess, dir: &tempfile::TempDir) -> (Unlocked, String) {
    let (u, kit) = signup(
        &Home::at(dir.path().join("laptop")),
        SignupRequest {
            server: server.url.clone(),
            email: EMAIL.into(),
            password: MasterPassword::new(PASSWORD),
            device_name: "laptop".into(),
            device_kind: klav_proto::auth::DeviceKind::Cli,
            invite: None,
        },
    )
    .await
    .expect("sign-up");
    let secret = kit.secret_key().to_text().expose_secret().to_owned();
    (u, secret)
}

fn agent_home(dir: &tempfile::TempDir, name: &str) -> Home {
    Home::at(dir.path().join(format!("agent-{name}")))
}

fn key_store(dir: &tempfile::TempDir, name: &str) -> KeyStore {
    KeyStore::File {
        path: dir.path().join(format!("{name}.key")),
    }
}

async fn register(url: &str, dir: &tempfile::TempDir, name: &str) -> Agent {
    let (agent, _) = Agent::register(
        &agent_home(dir, name),
        Registration {
            name: name.into(),
            server: url.to_owned(),
            email: EMAIL.into(),
            note: None,
            key_store: key_store(dir, name),
        },
    )
    .await
    .expect("register");
    agent
}

/// The agent's private keys, from its key file (a v1-only reader uses
/// them).
fn keys_of(dir: &tempfile::TempDir, name: &str, agent: AgentId) -> IdentityKeyPair {
    key_store(dir, name).load(agent).expect("agent key")
}

async fn add(ana: &mut Unlocked, title: &str) -> ItemLocation {
    let vault = ana.find_vault("Personal").expect("vault");
    let project = ana.find_project(vault, "General").expect("project");
    let mut item = Item::from_template(ItemKind::Login, title).expect("item");
    item.field_mut("password")
        .expect("password")
        .set_value("token-of-the-provider")
        .expect("set");
    ana.add_item(vault, project, &item).await.expect("add item")
}

fn projects_request() -> GrantRequest {
    GrantRequest {
        projects: vec!["Personal/General".into()],
        vaults: Vec::new(),
        policy: Policy {
            rules: vec![Rule::new(Permission::Reveal, Effect::Allow)],
            expires_at: None,
        },
    }
}

fn items_request(item: ItemLocation) -> ItemGrantRequest {
    let mut rules = vec![Rule {
        scope: Scope {
            items: vec![item.item],
            domains: vec![DomainPattern::parse(RAILWAY).expect("host")],
            methods: vec![HttpMethod::parse("POST").expect("method")],
            path_prefixes: vec![PathPrefix::parse("/graphql").expect("prefix")],
            ..Scope::default()
        },
        ..Rule::new(Permission::Proxy, Effect::Allow)
    }];
    for p in [Permission::Reveal, Permission::Inject, Permission::Fill] {
        rules.push(Rule::new(p, Effect::Deny));
    }
    ItemGrantRequest {
        items: vec![item],
        bridges: Vec::new(),
        profiles: vec![ProxyProfile {
            name: "railway".into(),
            item_id: Some(item.item),
            field: Some("password".into()),
            header: "authorization".into(),
            prefix: "Bearer ".into(),
            upstream: format!("https://{RAILWAY}"),
            rate_per_minute: None,
            mcp: None,
            tunnel: None,
            pg: None,
            caller_only: false,
            oauth: None,
            auth_none: false,
            bridge: None,
            request_timeout_secs: None,
        }],
        policy: Policy {
            rules,
            expires_at: None,
        },
        issuers: Vec::new(),
        local_clients: Vec::new(),
        callers: Vec::new(),
    }
}

/// The header and length of every key a session's grant carries.
fn sealed(session: &Session) -> Vec<(u8, u8, usize)> {
    let payload = &session.grant().payload;
    payload
        .projects
        .iter()
        .map(|p| &p.shared_key)
        .chain(payload.items.iter().map(|i| &i.shared_key))
        .map(|k| (k.as_bytes()[0], k.as_bytes()[1], k.len()))
        .collect()
}

/// A call the credential proxy makes through the server, opened with its
/// grant's item key.
async fn proxied(session: &Session, item: ItemId) -> Result<Item, ClientError> {
    let granted: AccessGranted = session
        .agent()
        .call(
            Method::POST,
            "/v1/agent/access",
            Some(&AccessRequest {
                item_id: Some(item),
                permission: Permission::Proxy,
                reason: "deploy".into(),
                claims: Claims {
                    domain: Some(RAILWAY.into()),
                    method: Some("POST".into()),
                    path: Some("/graphql".into()),
                    ..Claims::default()
                },
                approval_id: None,
                task_id: None,
                include_attachments: false,
                sandbox: None,
                local_client: None,
                caller: None,
                items: Vec::new(),
            }),
        )
        .await?;
    let key = session
        .grant()
        .items
        .get(&item)
        .ok_or_else(|| ClientError::NotFound("item key".into()))?;
    let wire = granted.item.expect("item");
    Ok(open_item(
        &key.key,
        &key.ctx,
        wire.version,
        &SealedItem {
            overview: wire.overview.expect("overview").into_bytes(),
            details: wire.details.expect("details").into_bytes(),
        },
    )?)
}

/// The project key in `session`'s grant opened, and its labels with it.
fn opens_the_project(session: &Session) {
    let keys = &session.grant().keys;
    assert_eq!(keys.len(), 1);
    let granted = keys.values().next().expect("project");
    assert_eq!(
        (
            granted.labels.vault.as_str(),
            granted.labels.project.as_str()
        ),
        ("Personal", "General")
    );
}

// ----------------------------------------------------------------- tests --

#[tokio::test(flavor = "multi_thread")]
async fn an_updated_agent_and_proxy_get_v2_keys_they_open_and_the_log_verifies() {
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut ana = account(&server, &dir).await;
    let railway = add(&mut ana, "Railway").await;

    // Both publish their v2 identity when they register.
    let bot = register(&server.url, &dir, "bot").await;
    let proxy = register(&server.url, &dir, "proxy").await;
    let (bot_id, proxy_id) = (bot.id(), proxy.id());
    for id in [bot_id, proxy_id] {
        let (identity, signature) = listed(&mut server, id).await;
        assert_eq!(identity.map(|i| i.len()), Some(v2::PUBLIC_IDENTITY_V2_LEN));
        assert_eq!(signature.map(|s| s.len()), Some(64));
    }

    ana.approve_agent(bot_id, projects_request(), &bot.pairing_code())
        .await
        .expect("approve bot");
    let report = ana
        .grant_items(proxy_id, items_request(railway), &proxy.pairing_code())
        .await
        .expect("grant proxy");
    assert!(report.granted, "{report:?}");

    // Sealed in v2, and opened by the updated runtime.
    let bot = Session::open(bot).await.expect("bot session");
    assert_eq!(sealed(&bot), vec![(0x02, 0x21, v2::SHARED_KEY_V2_LEN)]);
    opens_the_project(&bot);
    let proxy = Session::open(proxy).await.expect("proxy session");
    assert_eq!(sealed(&proxy), vec![(0x02, 0x23, v2::SHARED_KEY_V2_LEN)]);
    let item = proxied(&proxy, railway.item).await.expect("proxy opens it");
    assert_eq!(item.title(), "Railway");

    // A runtime that reads only v1 is told to update, not that the grant
    // is corrupt.
    let keys = keys_of(&dir, "bot", bot_id);
    let granted = bot.grant().keys.values().next().expect("project");
    let blob = bot.grant().payload.projects[0].shared_key.as_bytes();
    assert!(matches!(
        share::open_shared_project_key(&keys, &granted.ctx, blob),
        Err(CryptoError::UnsupportedVersion(2))
    ));

    // The grants are in the person's log, and it verifies.
    let report = ana.verify_audit().await.expect("the log verifies");
    assert!(report.account_signatures >= 2, "{report:?}");
    // Nothing left to move to v2.
    let upgrades = ana.upgrade_agent_grants(None).await.expect("upgrade");
    assert_eq!(upgrades, klav_client::item_grants::GrantUpgrades::default());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_older_agent_keeps_v1_until_it_updates_then_its_grant_moves_to_v2() {
    let server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut ana = account(&server, &dir).await;
    let railway = add(&mut ana, "Railway").await;
    let (door, door_url) = Door::open(&server).await;

    // Behind the door: no v2 identity published.
    let bot = register(&door_url, &dir, "bot").await;
    let proxy = register(&door_url, &dir, "proxy").await;
    let (bot_id, proxy_id) = (bot.id(), proxy.id());
    ana.approve_agent(bot_id, projects_request(), &bot.pairing_code())
        .await
        .expect("approve bot");
    ana.grant_items(proxy_id, items_request(railway), &proxy.pairing_code())
        .await
        .expect("grant proxy");

    // v1, which the older runtime and a v1-only reader both open.
    let bot = Session::open(bot).await.expect("bot session");
    assert_eq!(sealed(&bot), vec![(0x01, 0x21, share::SHARED_KEY_LEN)]);
    opens_the_project(&bot);
    let keys = keys_of(&dir, "bot", bot_id);
    let granted = bot.grant().keys.values().next().expect("project");
    share::open_shared_project_key(
        &keys,
        &granted.ctx,
        bot.grant().payload.projects[0].shared_key.as_bytes(),
    )
    .expect("a v1-only reader opens it");
    let proxy = Session::open(proxy).await.expect("proxy session");
    assert_eq!(sealed(&proxy), vec![(0x01, 0x23, share::SHARED_KEY_LEN)]);
    proxied(&proxy, railway.item)
        .await
        .expect("the older proxy opens it");

    // Nothing to move yet: both wait for a v2 identity.
    let upgrades = ana.upgrade_agent_grants(None).await.expect("upgrade");
    let mut waiting = upgrades.waiting.clone();
    waiting.sort();
    assert_eq!(waiting, vec!["bot".to_owned(), "proxy".to_owned()]);
    assert!(upgrades.upgraded.is_empty() && upgrades.failed.is_empty());

    // The agents update: their next `me` publishes the v2 identity.
    door.update();
    drop((bot, proxy));
    let bot = Agent::load(&agent_home(&dir, "bot"), "bot").expect("load bot");
    let bot = Session::open(bot).await.expect("bot session");
    let proxy = Agent::load(&agent_home(&dir, "proxy"), "proxy").expect("load proxy");
    let mut proxy = Session::open(proxy).await.expect("proxy session");
    // Still v1 until the person moves them.
    assert_eq!(sealed(&bot)[0].0, 0x01);

    // One agent at a time, then the rest.
    let upgrades = ana
        .upgrade_agent_grants(Some(bot_id))
        .await
        .expect("upgrade bot");
    assert_eq!(upgrades.upgraded, vec!["bot".to_owned()]);
    let upgrades = ana.upgrade_agent_grants(None).await.expect("upgrade all");
    assert_eq!(upgrades.upgraded, vec!["proxy".to_owned()]);
    assert!(upgrades.waiting.is_empty() && upgrades.failed.is_empty());

    let bot = Session::open(Agent::load(&agent_home(&dir, "bot"), "bot").expect("load"))
        .await
        .expect("bot session");
    assert_eq!(sealed(&bot), vec![(0x02, 0x21, v2::SHARED_KEY_V2_LEN)]);
    opens_the_project(&bot);
    let before = proxy.grant().payload.clone();
    proxy.refresh().await.expect("refresh");
    let after = &proxy.grant().payload;
    assert_eq!(sealed(&proxy), vec![(0x02, 0x23, v2::SHARED_KEY_V2_LEN)]);
    // Everything else stays as signed.
    assert_eq!(after.version, before.version + 1);
    assert_eq!(after.policy, before.policy);
    assert_eq!(after.profiles, before.profiles);
    assert_eq!(after.v, before.v);
    let item = proxied(&proxy, railway.item)
        .await
        .expect("the proxy opens the v2 key");
    assert_eq!(item.title(), "Railway");

    // The log holds the v1 grants and their v2 re-issues, and verifies.
    let report = ana.verify_audit().await.expect("the log verifies");
    assert!(report.account_signatures >= 4, "{report:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_forges_an_agents_v2_identity_gets_no_key_and_cannot_downgrade_it() {
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut ana = account(&server, &dir).await;
    let bot = register(&server.url, &dir, "bot").await;
    let bot_id = bot.id();
    let code = bot.pairing_code();
    let honest = listed(&mut server, bot_id).await;
    let (identity, signature) = (
        honest.0.clone().expect("identity"),
        honest.1.clone().expect("signature"),
    );

    // What a malicious server could list instead.
    let stranger = IdentityKeyPair::generate();
    let stranger_v2 = stranger.v2();
    let stranger_sig =
        v2::sign_identity_v2(&stranger, bot_id.as_bytes(), stranger_v2.public()).expect("sign");
    let mut swapped = identity.clone();
    swapped[2..2 + v2::XWING_PUBLIC_KEY_LEN]
        .copy_from_slice(stranger_v2.public().xwing_public_key());
    let mut bad_sig = signature.clone();
    bad_sig[10] ^= 1;
    let forgeries: Vec<(&str, Listed)> = vec![
        (
            "another key's identity and signature",
            (
                Some(stranger_v2.public().encode()),
                Some(stranger_sig.to_bytes().to_vec()),
            ),
        ),
        (
            "the server's X-Wing half",
            (Some(swapped), Some(signature.clone())),
        ),
        (
            "a changed signature",
            (Some(identity.clone()), Some(bad_sig)),
        ),
        ("no signature", (Some(identity.clone()), None)),
    ];
    for (what, forged) in forgeries {
        set_listed(&mut server, bot_id, forged).await;
        let err = ana
            .approve_agent(bot_id, projects_request(), &code)
            .await
            .expect_err(what);
        assert!(matches!(err, ClientError::Security(_)), "{what}: {err:?}");
    }
    // Nothing was granted, in v2 or in v1.
    let me = Session::open(Agent::load(&agent_home(&dir, "bot"), "bot").expect("load")).await;
    assert!(me.is_err(), "the agent has no grant yet");

    // The honest listing: v2.
    set_listed(&mut server, bot_id, honest).await;
    ana.approve_agent(bot_id, projects_request(), &code)
        .await
        .expect("approve");
    let session = Session::open(Agent::load(&agent_home(&dir, "bot"), "bot").expect("load"))
        .await
        .expect("session");
    assert_eq!(sealed(&session)[0].0, 0x02);

    // A server that stops listing it cannot have the grant re-issued in v1,
    // by a new approval or by the upgrade pass. The agent itself would
    // publish it again on its next `me`, so the server is edited after.
    set_listed(&mut server, bot_id, (None, None)).await;
    let err = ana
        .approve_agent(bot_id, projects_request(), &code)
        .await
        .expect_err("no downgrade");
    assert!(matches!(err, ClientError::Security(_)), "{err:?}");
    let upgrades = ana.upgrade_agent_grants(None).await.expect("upgrade");
    assert_eq!(upgrades, klav_client::item_grants::GrantUpgrades::default());
    let session = Session::open(Agent::load(&agent_home(&dir, "bot"), "bot").expect("load"))
        .await
        .expect("session");
    assert_eq!(sealed(&session)[0].0, 0x02, "the grant stayed in v2");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_rolls_a_v2_grant_back_to_v1_and_strips_the_identity_gets_no_v1_key() {
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut ana, secret) = account_and_kit(&server, &dir).await;
    let (door, door_url) = Door::open(&server).await;

    // `bot` starts older (v1), and its v1 grant is kept as the server
    // could keep it.
    let bot = register(&door_url, &dir, "bot").await;
    let (bot_id, code) = (bot.id(), bot.pairing_code());
    ana.approve_agent(bot_id, projects_request(), &code)
        .await
        .expect("approve bot");
    let v1_grant = stored_grant(&mut server, bot_id).await;
    assert_eq!(v1_grant.0, 1);
    // Another agent on the same project, revoked later with the key change.
    let other = register(&server.url, &dir, "other").await;
    let other_id = other.id();
    ana.approve_agent(other_id, projects_request(), &other.pairing_code())
        .await
        .expect("approve other");

    // `bot` updates and publishes its v2 identity; its grant moves to v2.
    door.update();
    let session = Session::open(Agent::load(&agent_home(&dir, "bot"), "bot").expect("load"))
        .await
        .expect("bot session");
    drop(session);
    let upgrades = ana.upgrade_agent_grants(None).await.expect("upgrade");
    assert_eq!(upgrades.upgraded, vec!["bot".to_owned()]);
    let session = Session::open(Agent::load(&agent_home(&dir, "bot"), "bot").expect("load"))
        .await
        .expect("bot session");
    assert_eq!(sealed(&session), vec![(0x02, 0x21, v2::SHARED_KEY_V2_LEN)]);
    assert_eq!(session.grant().payload.version, 2);
    drop(session);
    // No `bot` session from here on: its next `me` would publish the v2
    // identity again.

    // The server rolls `bot`'s row back to the v1 grant and stops listing
    // its v2 identity.
    roll_back(&mut server, bot_id, v1_grant.clone()).await;

    // Revoking `other` changes the project's key; `bot` does not get the
    // new key in v1, and its row keeps the old grant.
    let report = ana.revoke_agent(other_id, true).await.expect("revoke");
    assert!(
        report
            .not_regranted
            .iter()
            .any(|e| e.starts_with("bot: SECURITY:") && e.contains("older")),
        "{report:?}"
    );
    assert!(!report.regranted.contains(&"bot".to_owned()), "{report:?}");
    assert!(report.failed.is_some(), "{report:?}");
    assert_eq!(
        stored_grant(&mut server, bot_id).await,
        v1_grant,
        "no grant with the new key went to the server"
    );
    // The upgrade pass refuses it too, and never says it waits.
    let upgrades = ana.upgrade_agent_grants(None).await.expect("upgrade");
    assert!(
        upgrades.upgraded.is_empty() && upgrades.waiting.is_empty(),
        "{upgrades:?}"
    );
    assert_eq!(upgrades.failed.len(), 1, "{upgrades:?}");
    assert!(
        upgrades.failed[0].starts_with("bot: SECURITY:"),
        "{upgrades:?}"
    );
    // And a new approval.
    let err = ana
        .approve_agent(bot_id, projects_request(), &code)
        .await
        .expect_err("no grant over the rolled-back one");
    assert!(matches!(err, ClientError::Security(_)), "{err:?}");

    // The boundary: a new device of the person, which never sealed or saw
    // the v2 grant, has nothing to compare with and takes the server's
    // word (the residual risk the threat model states for ADR 0057 layer
    // 07). Its later v1 grant is validly signed and not older...
    let mut phone = login(
        &Home::at(dir.path().join("phone")),
        LoginRequest {
            server: server.url.clone(),
            email: EMAIL.into(),
            password: MasterPassword::new(PASSWORD),
            secret_key: SecretKey::parse(&secret).expect("secret key"),
            device_name: "phone".into(),
            device_kind: klav_proto::auth::DeviceKind::Cli,
        },
    )
    .await
    .expect("login");
    phone
        .approve_agent(bot_id, projects_request(), &code)
        .await
        .expect("a device without the record seals v1");
    assert_eq!(stored_grant(&mut server, bot_id).await.0, 2);
    // ...but the laptop, which sealed v2 for `bot`, still refuses to seal
    // anything for it in v1.
    let upgrades = ana.upgrade_agent_grants(None).await.expect("upgrade");
    assert!(upgrades.waiting.is_empty(), "{upgrades:?}");
    assert_eq!(upgrades.failed.len(), 1, "{upgrades:?}");
    assert!(
        upgrades.failed[0].starts_with("bot: SECURITY:")
            && upgrades.failed[0].contains("v2 identity"),
        "{upgrades:?}"
    );
    let err = ana
        .approve_agent(bot_id, projects_request(), &code)
        .await
        .expect_err("no v1 from the laptop");
    match err {
        ClientError::Security(text) => assert!(text.contains("v2 identity"), "{text}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(stored_grant(&mut server, bot_id).await.0, 2);
}

/// The same attack against a device that only verified the v2 grant: the
/// phone upgrades it, the laptop lists it (and never signs over it), then
/// the server rolls it back and strips the identity. The laptop wrote the
/// grant down when it verified it, so its re-grant refuses too.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_only_listed_the_v2_grant_still_refuses_the_rollback() {
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut ana, secret) = account_and_kit(&server, &dir).await;
    let (door, door_url) = Door::open(&server).await;

    let bot = register(&door_url, &dir, "bot").await;
    let bot_id = bot.id();
    ana.approve_agent(bot_id, projects_request(), &bot.pairing_code())
        .await
        .expect("approve bot");
    let v1_grant = stored_grant(&mut server, bot_id).await;
    assert_eq!(v1_grant.0, 1);
    let other = register(&server.url, &dir, "other").await;
    let other_id = other.id();
    ana.approve_agent(other_id, projects_request(), &other.pairing_code())
        .await
        .expect("approve other");

    // The phone, not the laptop, moves `bot`'s grant to v2.
    let mut phone = login(
        &Home::at(dir.path().join("phone")),
        LoginRequest {
            server: server.url.clone(),
            email: EMAIL.into(),
            password: MasterPassword::new(PASSWORD),
            secret_key: SecretKey::parse(&secret).expect("secret key"),
            device_name: "phone".into(),
            device_kind: klav_proto::auth::DeviceKind::Cli,
        },
    )
    .await
    .expect("login");
    door.update();
    let session = Session::open(Agent::load(&agent_home(&dir, "bot"), "bot").expect("load"))
        .await
        .expect("bot session");
    drop(session);
    let upgrades = phone.upgrade_agent_grants(None).await.expect("upgrade");
    assert_eq!(upgrades.upgraded, vec!["bot".to_owned()]);
    assert_eq!(stored_grant(&mut server, bot_id).await.0, 2);

    // The laptop only lists it: it verifies the v2 grant, signs nothing.
    let listed = ana.agents().await.expect("agents");
    let view = listed.iter().find(|a| a.id == bot_id).expect("bot listed");
    assert_eq!(view.grant.as_ref().expect("grant").version, 2, "{view:?}");
    let view = ana.agent("bot").await.expect("agent");
    assert_eq!(view.grant.as_ref().expect("grant").version, 2, "{view:?}");
    assert_eq!(stored_grant(&mut server, bot_id).await.0, 2);

    roll_back(&mut server, bot_id, v1_grant.clone()).await;

    // Revoking `other` changes the project's key; the laptop seals none of
    // it to `bot` in v1 (no `01 21`), and `bot`'s row keeps the old grant.
    let report = ana.revoke_agent(other_id, true).await.expect("revoke");
    assert!(
        report
            .not_regranted
            .iter()
            .any(|e| e.starts_with("bot: SECURITY:")),
        "{report:?}"
    );
    assert!(!report.regranted.contains(&"bot".to_owned()), "{report:?}");
    assert_eq!(
        stored_grant(&mut server, bot_id).await,
        v1_grant,
        "no grant with the new key went to the server"
    );
}
