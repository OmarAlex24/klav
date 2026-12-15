//! ADR 0057 stage B end to end (layer 11): the person's post-quantum
//! cutover against a real server, with agents of this build (which publish
//! their v2 identity when they register), a credential proxy holding one
//! item, a second device, passkeys and password records.
//!
//! - The cutover refuses to start while a device reads only version 1 or an
//!   active agent has no verified version-2 identity, and changes nothing.
//! - Once ready, it rotates every vault key to an owner wrap alone (the
//!   `0x20` deleted from the database), seals again the passkeys and the
//!   password records, rotates every project key and the key of every item
//!   an agent holds alone, grants every agent again in version 2, and
//!   raises the account's floor to 2. Agents keep working; the old project
//!   key opens nothing written afterwards; the log verifies; new vaults are
//!   `0x09` only; a build older than the floor is told to update Klav; the
//!   inventory lists what was written before the cutover.
//! - Cut short after the vaults, it resumes to the floor, on the same
//!   device or on another one.
//! - A server that shows a device another wrap at a generation it already
//!   trusted (a forked history) is refused as a rollback.
//!
//! A malicious server, or an older device, is played by editing the
//! server's SQLite file while it is stopped.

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
use klav_client::bridges::BridgePairing;
use klav_client::item_grants::ItemGrantRequest;
use klav_client::passkey_outbox::PasskeyQueuedOutcome;
use klav_client::passkeys::{PasskeyCreateOutcome, PasskeyCreateRequest};
use klav_client::{
    ClientError, Home, ItemLocation, LoginRequest, SignupRequest, Unlocked, login, signup,
};
use klav_core::crypto::context::{ItemContext, ProjectContext};
use klav_core::crypto::identity::IdentityKeyPair;
use klav_core::crypto::kdf::MasterPassword;
use klav_core::crypto::secret_key::SecretKey;
use klav_core::crypto::v2::{self, SharedKeyOpener};
use klav_core::crypto::wrap::unwrap_item_key;
use klav_core::ids::{AgentId, ItemId};
use klav_core::model::item::{Item, ItemKind};
use klav_core::policy::{
    DomainPattern, Effect, HttpMethod, PathPrefix, Permission, Policy, Rule, Scope,
};
use klav_proto::agent::{GrantPayload, ProxyProfile};
use klav_sdk::{Agent, KeyStore, Registration, Session};
use secrecy::ExposeSecret;
use serde_json::Value;
use sqlx::AnyPool;
use sqlx::Row;
use sqlx::any::AnyPoolOptions;

const PASSWORD: &str = "correct horse battery staple";
const EMAIL: &str = "ana@example.com";
const RAILWAY: &str = "backboard.railway.app";
const B64: data_encoding::Encoding = data_encoding::BASE64URL_NOPAD;

// --------------------------------------------------------------- the door --

/// A forwarder that plays a runtime before layer 07 for the agents behind
/// it: `PUT /v1/agent/identity-v2` is `404`, and `formats` is hidden.
struct Door {
    upstream: String,
    http: reqwest::Client,
    updated: AtomicBool,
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
            if let Value::Object(map) = &mut json {
                map.remove("formats");
            }
            serde_json::to_vec(&json).expect("json").into()
        }
        _ => bytes,
    };
    back.body(Body::from(bytes)).expect("response")
}

async fn door(server: &ServerProcess) -> String {
    let door = Arc::new(Door {
        upstream: server.url.trim_end_matches('/').to_owned(),
        http: reqwest::Client::new(),
        updated: AtomicBool::new(false),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    let app = Router::new().fallback(forward).with_state(door);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    url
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

/// What the database holds of the account's vault keys: per vault, its
/// `shared_key`, generation and stage A wrap.
type VaultRow = (String, Vec<u8>, Option<i64>, Option<Vec<u8>>);

async fn vault_rows(server: &mut ServerProcess) -> Vec<VaultRow> {
    with_db(server, |pool| async move {
        sqlx::query(
            "SELECT vault_id, shared_key, shared_key_generation, owner_wrap FROM vault_members",
        )
        .fetch_all(&pool)
        .await
        .expect("members")
        .iter()
        .map(|r| {
            (
                r.get("vault_id"),
                r.get("shared_key"),
                r.get("shared_key_generation"),
                r.get("owner_wrap"),
            )
        })
        .collect()
    })
    .await
}

/// The grant payloads the database holds for the account's active agents.
async fn active_grants(server: &mut ServerProcess) -> Vec<GrantPayload> {
    with_db(server, |pool| async move {
        sqlx::query("SELECT grant_payload FROM agents WHERE status = 'active'")
            .fetch_all(&pool)
            .await
            .expect("agents")
            .iter()
            .map(|r| {
                serde_json::from_slice(&r.get::<Vec<u8>, _>("grant_payload")).expect("payload")
            })
            .collect()
    })
    .await
}

async fn floor(server: &mut ServerProcess) -> (i64, Option<i64>) {
    with_db(server, |pool| async move {
        let row = sqlx::query("SELECT format_version_floor, pqc_cutover_at FROM accounts")
            .fetch_one(&pool)
            .await
            .expect("account");
        (row.get("format_version_floor"), row.get("pqc_cutover_at"))
    })
    .await
}

async fn set_device_format(server: &mut ServerProcess, name: &str, version: i64) {
    let name = name.to_owned();
    with_db(server, |pool| async move {
        sqlx::query("UPDATE devices SET format_version = $1 WHERE name = $2")
            .bind(version)
            .bind(name)
            .execute(&pool)
            .await
            .expect("device");
    })
    .await;
}

/// The person's laptop, and the Secret Key of the account.
async fn account(server: &ServerProcess, dir: &tempfile::TempDir) -> (Unlocked, String) {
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
    (u, kit.secret_key().to_text().expose_secret().to_owned())
}

async fn device(
    server: &ServerProcess,
    dir: &tempfile::TempDir,
    secret: &str,
    name: &str,
) -> Unlocked {
    login(
        &Home::at(dir.path().join(name)),
        LoginRequest {
            server: server.url.clone(),
            email: EMAIL.into(),
            password: MasterPassword::new(PASSWORD),
            secret_key: SecretKey::parse(secret).expect("secret key"),
            device_name: name.into(),
            device_kind: klav_proto::auth::DeviceKind::Cli,
        },
    )
    .await
    .expect("log in")
}

fn key_store(dir: &tempfile::TempDir, name: &str) -> KeyStore {
    KeyStore::File {
        path: dir.path().join(format!("{name}.key")),
    }
}

async fn register(url: &str, dir: &tempfile::TempDir, name: &str) -> Agent {
    let (agent, _) = Agent::register(
        &Home::at(dir.path().join(format!("agent-{name}"))),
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

fn reload(dir: &tempfile::TempDir, name: &str) -> Agent {
    Agent::load(&Home::at(dir.path().join(format!("agent-{name}"))), name).expect("load agent")
}

async fn add(
    ana: &mut Unlocked,
    vault: &str,
    kind: ItemKind,
    title: &str,
    field: &str,
) -> ItemLocation {
    let v = ana.find_vault(vault).expect("vault");
    let p = ana.find_project(v, "General").expect("project");
    let mut item = Item::from_template(kind, title).expect("item");
    item.field_mut(field)
        .expect("field")
        .set_value("value-of-the-provider")
        .expect("set");
    if kind == ItemKind::Login {
        item.add_url(&format!("https://{}.example", title.to_lowercase()))
            .expect("url");
    }
    ana.add_item(v, p, &item).await.expect("add item")
}

fn projects_request(vault: &str) -> GrantRequest {
    GrantRequest {
        projects: vec![format!("{vault}/General")],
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
        profiles: vec![ProxyProfile {
            name: "railway".into(),
            item_id: Some(item.item),
            field: Some("api_key".into()),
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
        bridges: Vec::new(),
        callers: Vec::new(),
    }
}

fn passkey_request() -> PasskeyCreateRequest {
    PasskeyCreateRequest {
        origin: "https://login.shop.example".into(),
        rp_id: Some("shop.example".into()),
        rp_name: Some("Shop".into()),
        user_id: B64.encode(b"user-ana"),
        user_name: "ana".into(),
        user_display_name: Some("Ana".into()),
        challenge: B64.encode(b"create-challenge-0123456789"),
        ..PasskeyCreateRequest::default()
    }
}

/// The header and length of every key a grant holds.
fn keys(payload: &GrantPayload) -> Vec<(u8, u8, usize)> {
    payload
        .projects
        .iter()
        .map(|p| &p.shared_key)
        .chain(payload.items.iter().map(|i| &i.shared_key))
        .map(|k| (k.as_bytes()[0], k.as_bytes()[1], k.len()))
        .collect()
}

/// An account with two vaults, items of every kind the inventory groups,
/// a password record, a passkey, a second device, an agent holding the
/// `Personal/General` project and a credential proxy holding one item.
struct World {
    dir: tempfile::TempDir,
    ana: Unlocked,
    secret: String,
    phone: Unlocked,
    railway: ItemLocation,
    github: ItemLocation,
    passkey: ItemId,
    bot: AgentId,
    proxy: AgentId,
}

async fn world(server: &ServerProcess) -> World {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut ana, secret) = account(server, &dir).await;
    ana.create_vault("Work").await.expect("work vault");
    let github = add(&mut ana, "Personal", ItemKind::Login, "GitHub", "password").await;
    // A new password: the old one goes to the item's record (`0x16`).
    let mut item = ana.open_item(github).expect("open");
    item.field_mut("password")
        .expect("password")
        .set_value("the-new-one")
        .expect("set");
    ana.update_item(github, &item).await.expect("edit");
    assert_eq!(
        ana.password_history(github).expect("history").entries.len(),
        1
    );
    let railway = add(&mut ana, "Personal", ItemKind::ApiKey, "Railway", "api_key").await;
    add(&mut ana, "Work", ItemKind::Database, "Prod DB", "url").await;
    add(
        &mut ana,
        "Work",
        ItemKind::SshKey,
        "Deploy key",
        "private_key",
    )
    .await;
    let created = ana
        .passkey_create(&passkey_request(), true)
        .await
        .expect("passkey");
    let PasskeyCreateOutcome::Created(reg) = created else {
        panic!("not created: {created:?}");
    };
    let phone = device(server, &dir, &secret, "phone").await;

    let bot = register(&server.url, &dir, "bot").await;
    let proxy = register(&server.url, &dir, "proxy").await;
    ana.approve_agent(bot.id(), projects_request("Personal"), &bot.pairing_code())
        .await
        .expect("approve bot");
    let report = ana
        .grant_items(proxy.id(), items_request(railway), &proxy.pairing_code())
        .await
        .expect("grant proxy");
    assert!(report.granted, "{report:?}");
    World {
        dir,
        ana,
        secret,
        phone,
        railway,
        github,
        passkey: reg.item,
        bot: bot.id(),
        proxy: proxy.id(),
    }
}

// ----------------------------------------------------------------- tests --

#[tokio::test(flavor = "multi_thread")]
async fn the_cutover_refuses_while_a_device_or_an_agent_is_behind() {
    let mut server = ServerProcess::start(900);
    let mut w = world(&server).await;

    // A device that reports only version 1.
    set_device_format(&mut server, "phone", 1).await;
    let status = w.ana.pqc_status().await.expect("status");
    assert!(!status.ready_for_cutover);
    assert_eq!(status.devices_to_update, vec!["phone".to_owned()]);
    assert_eq!(status.vaults_to_rotate.len(), 2);
    let refused = w.ana.pqc_cutover().await.expect_err("refused");
    assert!(
        matches!(&refused, ClientError::Invalid(why) if why.contains("phone")),
        "{refused}"
    );
    let rows = vault_rows(&mut server).await;
    assert!(rows.iter().all(|(_, key, _, _)| key[..2] == [0x01, 0x20]));
    w.phone
        .sync()
        .await
        .expect("the phone reports version 2 again");

    // An agent that never published a version-2 identity.
    let url = door(&server).await;
    let old = register(&url, &w.dir, "old").await;
    w.ana
        .approve_agent(old.id(), projects_request("Work"), &old.pairing_code())
        .await
        .expect("approve old");
    let status = w.ana.pqc_status().await.expect("status");
    assert!(status.devices_to_update.is_empty(), "{status:?}");
    assert!(!status.ready_for_cutover);
    assert!(
        status.agents_to_update.iter().any(|a| a.starts_with("old")),
        "{status:?}"
    );
    assert_eq!(status.agents_with_v1_keys, vec!["old".to_owned()]);
    let refused = w.ana.pqc_cutover().await.expect_err("refused");
    assert!(
        matches!(&refused, ClientError::Invalid(why) if why.contains("old")),
        "{refused}"
    );
    assert_eq!(floor(&mut server).await.0, 1);

    // Revoked, it no longer holds the account back.
    w.ana.revoke_agent(old.id(), false).await.expect("revoke");
    let status = w.ana.pqc_status().await.expect("status");
    assert!(status.ready_for_cutover, "{status:?}");
    assert!(status.blockers.is_empty());
    assert!(!status.complete);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_full_cutover_rotates_everything_and_older_builds_fail_closed() {
    let mut server = ServerProcess::start(900);
    let mut w = world(&server).await;
    let status = w.ana.pqc_status().await.expect("status");
    assert!(status.ready_for_cutover, "{status:?}");
    assert_eq!(status.format_version_floor, 1);
    assert!(status.agents_to_update.is_empty());

    // What an adversary who later breaks X25519 would hold: the bot's
    // project key as its grant sealed it before the cutover.
    let bot_keys = key_store(&w.dir, "bot").load(w.bot).expect("bot key");
    let before = active_grants(&mut server).await;
    let old_bot_grant = before
        .iter()
        .find(|g| g.agent_id == w.bot)
        .expect("bot grant")
        .clone();
    let rows = vault_rows(&mut server).await;
    assert!(
        rows.iter()
            .all(|(_, key, _, wrap)| key[..2] == [0x01, 0x20] && wrap.is_some())
    );

    let report = w.ana.pqc_cutover().await.expect("cutover");
    assert_eq!(report.vaults_rotated.len(), 2, "{report:?}");
    assert_eq!(
        report.items_resealed, 2,
        "the record and the passkey: {report:?}"
    );
    assert!(report.projects_rotated >= 2, "{report:?}");
    assert_eq!(report.items_rekeyed, 1, "{report:?}");
    let mut regranted = report.agents_regranted.clone();
    regranted.sort();
    assert_eq!(regranted, vec!["bot".to_owned(), "proxy".to_owned()]);
    assert_eq!(report.format_version_floor, 2);
    let cutover_at = report.cutover_at.expect("cutover time");
    assert!(report.left.is_empty(), "{report:?}");
    assert!(!w.dir.path().join("laptop").join("pqc-cutover.bin").exists());

    // The database: no `0x20` and no stage A wrap left, every key an owner
    // wrap at generation 2; every active grant in version 2 only; the
    // floor at 2.
    let rows = vault_rows(&mut server).await;
    assert_eq!(rows.len(), 2);
    for (vault, key, generation, wrap) in &rows {
        assert_eq!(&key[..2], &[0x01, 0x09], "{vault}");
        assert_eq!(key.len(), 74);
        assert_eq!(*generation, Some(2), "{vault}");
        assert!(wrap.is_none(), "{vault}");
    }
    for grant in active_grants(&mut server).await {
        assert!(
            keys(&grant)
                .iter()
                .all(|k| k.0 == 0x02 && k.2 == v2::SHARED_KEY_V2_LEN),
            "{:?}",
            keys(&grant)
        );
    }
    assert_eq!(floor(&mut server).await, (2, Some(cutover_at)));

    // The person's things still work: the record, the passkey, every item.
    w.ana.sync().await.expect("sync");
    assert_eq!(
        w.ana
            .password_history(w.github)
            .expect("history")
            .entries
            .len(),
        1
    );
    let assertion = w
        .ana
        .passkey_get(
            "https://shop.example",
            None,
            &B64.encode(b"get-challenge-0123456789abcdef"),
            &w.passkey.to_string(),
            true,
        )
        .expect("the passkey signs");
    assert!(!assertion.signature.is_empty());
    // The phone follows (its pins go up to generation 2).
    w.phone.sync().await.expect("phone sync");
    assert_eq!(
        w.phone
            .password_history(w.github)
            .expect("history")
            .entries
            .len(),
        1
    );

    // The agents open their new version-2 grants and keep working.
    let bot = Session::open(reload(&w.dir, "bot"))
        .await
        .expect("bot session");
    assert_eq!(
        keys(&bot.grant().payload),
        vec![(0x02, 0x21, v2::SHARED_KEY_V2_LEN)]
    );
    let proxy = Session::open(reload(&w.dir, "proxy"))
        .await
        .expect("proxy session");
    assert_eq!(
        keys(&proxy.grant().payload),
        vec![(0x02, 0x23, v2::SHARED_KEY_V2_LEN)]
    );
    assert_eq!(proxy.agent().id(), w.proxy);
    assert!(proxy.grant().items.contains_key(&w.railway.item));

    // The project key from before opens nothing written after it.
    let after = w
        .ana
        .add_item(
            w.ana.find_vault("Personal").expect("vault"),
            w.ana
                .find_project(w.ana.find_vault("Personal").expect("vault"), "General")
                .expect("project"),
            &Item::from_template(ItemKind::Note, "After").expect("note"),
        )
        .await
        .expect("a new item");
    let old_project = &old_bot_grant.projects[0];
    let pctx = ProjectContext {
        account: old_project.owner_account_id,
        vault: old_project.vault_id,
        project: old_project.project_id,
    };
    let old_key = SharedKeyOpener::new(&bot_keys)
        .project_key(&pctx, old_project.shared_key.as_bytes())
        .expect("the old grant opens to the old project key");
    let wrapped = wrapped_key(&mut server, after.item).await;
    let ictx = ItemContext {
        account: pctx.account,
        vault: pctx.vault,
        project: pctx.project,
        item: after.item,
    };
    assert!(unwrap_item_key(&old_key, &ictx, &wrapped).is_err());
    let new_key = &bot.grant().keys[&old_project.project_id].key;
    assert!(unwrap_item_key(new_key, &ictx, &wrapped).is_ok());

    // The log verifies, with the rotations in it.
    let verified = w.ana.verify_audit().await.expect("the log verifies");
    assert!(verified.events > 0);

    // New vaults: an owner wrap alone, at generation 1.
    let travel = w.ana.create_vault("Travel").await.expect("new vault");
    let rows = vault_rows(&mut server).await;
    let (_, key, generation, wrap) = rows
        .iter()
        .find(|(v, ..)| *v == travel.to_string())
        .expect("travel");
    assert_eq!(
        (&key[..2], *generation, wrap.is_none()),
        (&[0x01, 0x09][..], Some(1), true)
    );

    // Nothing is left; running it again changes nothing.
    let status = w.ana.pqc_status().await.expect("status");
    assert!(status.complete, "{status:?}");
    assert!(!status.ready_for_cutover);
    let again = w.ana.pqc_cutover().await.expect("again");
    assert!(again.vaults_rotated.is_empty() && again.projects_rotated == 0);

    // The inventory: what was written before the cutover, grouped; the
    // note written after it is not there.
    let inventory = w.ana.pqc_inventory().await.expect("inventory");
    assert_eq!(inventory.cutover_at, Some(cutover_at));
    let titles = |category: &str| -> Vec<String> {
        inventory
            .groups
            .iter()
            .find(|g| g.category == category)
            .map(|g| g.items.iter().map(|i| i.title.clone()).collect())
            .unwrap_or_default()
    };
    assert_eq!(titles("passwords"), vec!["GitHub".to_owned()]);
    assert_eq!(titles("passkeys"), vec!["Shop".to_owned()]);
    assert_eq!(titles("databases"), vec!["Prod DB".to_owned()]);
    assert_eq!(titles("ssh_keys"), vec!["Deploy key".to_owned()]);
    // Railway got a new item key at the cutover, written before the floor.
    assert_eq!(titles("api_keys"), vec!["Railway".to_owned()]);
    assert!(titles("other").is_empty(), "{inventory:?}");
    assert!(inventory.note.contains("harvest now, decrypt later"));
    let json = serde_json::to_string(&inventory).expect("json");
    assert!(!json.contains("value-of-the-provider") && !json.contains("the-new-one"));

    // A build older than the account's floor is told to update Klav,
    // never left to read the account partially: the floor moved past this
    // build (as it would for an older one).
    with_db(&mut server, |pool| async move {
        sqlx::query("UPDATE accounts SET format_version_floor = 3")
            .execute(&pool)
            .await
            .expect("floor");
    })
    .await;
    let older = w.phone.sync().await.expect_err("refused");
    assert!(
        matches!(older, ClientError::UnsupportedVersion(3)),
        "{older}"
    );
    assert!(older.to_string().contains("Update Klav"), "{older}");
    let fresh = login(
        &Home::at(w.dir.path().join("fresh")),
        LoginRequest {
            server: server.url.clone(),
            email: EMAIL.into(),
            password: MasterPassword::new(PASSWORD),
            secret_key: SecretKey::parse(&w.secret).expect("secret key"),
            device_name: "fresh".into(),
            device_kind: klav_proto::auth::DeviceKind::Cli,
        },
    )
    .await;
    assert!(
        matches!(fresh, Err(ClientError::UnsupportedVersion(3))),
        "{:?}",
        fresh.err()
    );
}

async fn wrapped_key(server: &mut ServerProcess, item: ItemId) -> Vec<u8> {
    with_db(server, |pool| async move {
        sqlx::query_scalar("SELECT wrapped_key FROM items WHERE id = $1")
            .bind(item.to_string())
            .fetch_one(&pool)
            .await
            .expect("item")
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cutover_cut_short_after_the_vaults_resumes_to_the_floor() {
    let mut server = ServerProcess::start(900);
    let mut w = world(&server).await;

    // Stopped after steps 1 and 2: the vaults are rotated, the projects
    // and the floor are not.
    let partial = w.ana.pqc_cutover_until(true).await.expect("vaults");
    assert_eq!(partial.vaults_rotated.len(), 2);
    assert_eq!(floor(&mut server).await.0, 1);
    assert!(w.dir.path().join("laptop").join("pqc-cutover.bin").exists());
    let status = w.ana.pqc_status().await.expect("status");
    assert!(status.vaults_to_rotate.is_empty(), "{status:?}");
    assert!(!status.projects_to_rotate.is_empty(), "{status:?}");
    assert!(status.ready_for_cutover && !status.complete);

    // Rotating a vault again is not what resuming does.
    let resumed = w.ana.pqc_cutover().await.expect("resume");
    assert!(resumed.vaults_rotated.is_empty(), "{resumed:?}");
    assert!(resumed.projects_rotated >= 2, "{resumed:?}");
    assert_eq!(resumed.format_version_floor, 2);
    let rows = vault_rows(&mut server).await;
    assert!(
        rows.iter()
            .all(|(_, key, generation, _)| key[..2] == [0x01, 0x09] && *generation == Some(2))
    );
    for grant in active_grants(&mut server).await {
        assert!(
            keys(&grant).iter().all(|k| k.0 == 0x02),
            "{:?}",
            keys(&grant)
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn another_device_finishes_a_cutover_cut_short() {
    let mut server = ServerProcess::start(900);
    let mut w = world(&server).await;
    w.ana.pqc_cutover_until(true).await.expect("vaults");
    // The phone never saw this device's progress file: every project of a
    // rotated vault is rotated again (a version more, never one left).
    let report = w.phone.pqc_cutover().await.expect("the phone finishes");
    assert!(report.vaults_rotated.is_empty());
    assert!(report.projects_rotated >= 2, "{report:?}");
    assert_eq!(floor(&mut server).await.0, 2);
    // The laptop, behind, catches up and is done too.
    let status = w.ana.pqc_status().await.expect("status");
    assert!(status.complete, "{status:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_forked_history_with_another_wrap_at_a_trusted_generation_is_a_rollback() {
    let mut server = ServerProcess::start(900);
    let mut w = world(&server).await;
    w.phone.sync().await.expect("phone sync");
    server.snapshot("before");
    // The laptop rotates both vaults to generation 2 and pins each wrap.
    w.ana.pqc_cutover_until(true).await.expect("laptop rotates");
    // The server forgets it, and the phone rotates them to generation 2
    // too, each with another key: two validly signed wraps at the same
    // generation, as a server that forks the history would show them.
    server.restore("before");
    w.phone
        .pqc_cutover_until(true)
        .await
        .expect("phone rotates");
    // The forked server serves its vault records again (an operator's
    // bump, so the laptop's next delta brings them).
    with_db(&mut server, |pool| async move {
        sqlx::query("UPDATE vaults SET revision = revision + 1, meta_revision = revision + 1")
            .execute(&pool)
            .await
            .expect("bump");
    })
    .await;
    // The laptop sees another wrap at a generation it already trusted:
    // refused as a rollback, never trusted, and its copy stays.
    let before = w.ana.vaults().len();
    let refused = w.ana.sync().await.expect_err("refused");
    assert!(
        matches!(&refused, ClientError::Rollback(why) if why.contains("not the one this device already trusted")),
        "{refused}"
    );
    assert_eq!(w.ana.vaults().len(), before);
    // Only the person's `--reset-cache` (they trust this server's state
    // again) forgets the pinned wraps; the generations stay.
    w.ana.reset_cache().await.expect("reset");
    assert_eq!(w.ana.vaults().len(), before);
}

// ------------------------------------- writes from a device left behind --
//
// A1 of the layer's review: a device that missed a rotation of the vault
// key used to store what it sealed with the old key (a passkey's `0x15`, a
// project's `0x02`), which no device could open again. Each case below
// lost the passkey or the project before the fix.

/// The person's laptop and phone, both synced and reporting version 2.
async fn laptop_and_phone(server: &ServerProcess) -> (tempfile::TempDir, Unlocked, Unlocked) {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut ana, secret) = account(server, &dir).await;
    let mut phone = device(server, &dir, &secret, "phone").await;
    phone.sync().await.expect("phone sync");
    ana.sync().await.expect("laptop sync");
    assert!(ana.pqc_status().await.expect("status").ready_for_cutover);
    (dir, ana, phone)
}

/// Both devices sync and sign in with the passkey in `item`.
async fn both_sign(ana: &mut Unlocked, phone: &mut Unlocked, item: ItemId) {
    for (name, u) in [("laptop", ana), ("phone", phone)] {
        u.sync().await.expect("sync");
        let assertion = u
            .passkey_get(
                "https://shop.example",
                None,
                &B64.encode(b"get-challenge-0123456789abcdef"),
                &item.to_string(),
                true,
            )
            .unwrap_or_else(|e| panic!("the {name} cannot sign: {e}"));
        assert!(!assertion.signature.is_empty(), "{name}");
    }
}

/// Variant 1: the phone synced before the cutover; the laptop ran all of
/// it; the phone, without syncing, registers a passkey online. The server
/// refuses the write sealed with the old keys; the phone syncs, seals the
/// passkey's key again with the new vault key and the item key with the
/// new project key, and both devices sign with it.
#[tokio::test(flavor = "multi_thread")]
async fn a_passkey_registered_online_by_a_device_left_behind_signs_on_both() {
    let server = ServerProcess::start(900);
    let (_dir, mut ana, mut phone) = laptop_and_phone(&server).await;
    let report = ana.pqc_cutover().await.expect("cutover");
    assert_eq!(report.format_version_floor, 2);
    let created = phone
        .passkey_create(&passkey_request(), true)
        .await
        .expect("the phone registers");
    let PasskeyCreateOutcome::Created(reg) = created else {
        panic!("not created: {created:?}");
    };
    both_sign(&mut ana, &mut phone, reg.item).await;
}

/// Registers a passkey on `phone` without network.
fn queue_passkey(phone: &mut Unlocked) -> ItemId {
    let mut request = passkey_request();
    request.origin = "https://shop.example".into();
    match phone
        .passkey_register_queued(&request)
        .expect("queued registration")
    {
        PasskeyQueuedOutcome::Created(reg) => reg.item,
        other => panic!("not queued: {other:?}"),
    }
}

/// Flushes the phone's outbox and checks every passkey went up.
async fn flush_all(phone: &mut Unlocked) {
    let flushed = phone.flush_passkey_outbox().await.expect("flush");
    assert_eq!(
        (flushed.uploaded, flushed.left, flushed.error.as_deref()),
        (1, 0, None),
        "{flushed:?}"
    );
    assert!(phone.passkey_outbox().expect("outbox").passkeys.is_empty());
}

/// Variant 2: the phone queued a passkey without network; the laptop
/// rotated the vault keys and stopped there (projects not rotated yet);
/// the phone flushes, then the laptop finishes. Both sign with it.
#[tokio::test(flavor = "multi_thread")]
async fn a_queued_passkey_flushed_in_the_middle_of_a_cutover_signs_on_both() {
    let server = ServerProcess::start(900);
    let (_dir, mut ana, mut phone) = laptop_and_phone(&server).await;
    let item = queue_passkey(&mut phone);
    ana.pqc_cutover_until(true)
        .await
        .expect("vault keys rotated");
    flush_all(&mut phone).await;
    let report = ana.pqc_cutover().await.expect("the laptop finishes");
    assert_eq!(report.format_version_floor, 2);
    both_sign(&mut ana, &mut phone, item).await;
}

/// Variant 3: the phone queued a passkey without network; the laptop ran
/// the whole cutover (new vault and project keys); the phone flushes.
/// Before the fix the entry did not even open ("decryption failed"); now
/// it is sealed again with the new keys at the sync, goes up, leaves the
/// queue, and both sign with it.
#[tokio::test(flavor = "multi_thread")]
async fn a_queued_passkey_flushed_after_the_cutover_signs_on_both() {
    let server = ServerProcess::start(900);
    let (_dir, mut ana, mut phone) = laptop_and_phone(&server).await;
    let item = queue_passkey(&mut phone);
    // Usable on the phone at once, before any upload.
    let early = phone.passkey_get(
        "https://shop.example",
        None,
        &B64.encode(b"get-challenge-0123456789abcdef"),
        &item.to_string(),
        true,
    );
    assert!(early.is_ok(), "{:?}", early.err());
    let report = ana.pqc_cutover().await.expect("cutover");
    assert_eq!(report.format_version_floor, 2);
    // A sync alone seals the queued passkey again: it keeps working on the
    // phone before it goes up.
    phone.sync().await.expect("phone sync");
    let again = phone.passkey_get(
        "https://shop.example",
        None,
        &B64.encode(b"get-challenge-0123456789abcdef"),
        &item.to_string(),
        true,
    );
    assert!(again.is_ok(), "{:?}", again.err());
    flush_all(&mut phone).await;
    both_sign(&mut ana, &mut phone, item).await;
}

/// Variant 4: after the laptop rotated the vault key, the phone (behind)
/// links a repository to a project and creates another. Both writes carry
/// a `0x02` sealed with the old vault key: refused, sealed again after a
/// sync, and then the projects open on both devices, also after the
/// cutover ends.
#[tokio::test(flavor = "multi_thread")]
async fn projects_written_by_a_device_left_behind_open_on_both() {
    let server = ServerProcess::start(900);
    let (_dir, mut ana, mut phone) = laptop_and_phone(&server).await;
    let vault = phone.find_vault("Personal").expect("vault");
    let general = phone.find_project(vault, "General").expect("project");
    ana.pqc_cutover_until(true)
        .await
        .expect("vault keys rotated");
    let linked = phone
        .set_project_repos(vault, general, vec!["github.com/ana/app".into()])
        .await
        .expect("repos");
    assert_eq!(linked.repos, vec!["github.com/ana/app".to_owned()]);
    let created = phone
        .create_project(vault, "Behind")
        .await
        .expect("project");
    let check = |u: &Unlocked, name: &str| {
        let listed = u.projects(Some(vault));
        let general = listed
            .iter()
            .find(|p| p.id == general)
            .unwrap_or_else(|| panic!("General does not open on the {name}"));
        assert_eq!(general.repos, vec!["github.com/ana/app".to_owned()]);
        assert!(
            listed.iter().any(|p| p.id == created),
            "the new project does not open on the {name}"
        );
        assert!(u.warnings().is_empty(), "{name}: {:?}", u.warnings());
    };
    ana.sync().await.expect("laptop sync");
    check(&ana, "laptop");
    check(&phone, "phone");
    ana.pqc_cutover().await.expect("the laptop finishes");
    ana.sync().await.expect("laptop sync");
    phone.sync().await.expect("phone sync");
    check(&ana, "laptop");
    check(&phone, "phone");
    // An item in the project the phone created opens on both.
    let mut item = Item::from_template(ItemKind::ApiKey, "Behind key").expect("item");
    item.field_mut("api_key")
        .expect("api_key")
        .set_value("value-of-the-provider")
        .expect("set");
    let loc = phone.add_item(vault, created, &item).await.expect("item");
    ana.sync().await.expect("laptop sync");
    assert_eq!(ana.open_item(loc).expect("opens").title(), "Behind key");
}

/// F1 of the layer's re-check: the phone (behind) moves a login with a
/// passkey, a password history and an attachment to another project after
/// the laptop ran the whole cutover. The copy's first write meets the new
/// keys and is sealed again; the version that then points the copy at its
/// own attachments used to go up from the copy as built before the sync,
/// its passkey and history still sealed with the old vault key, and the
/// server took it: neither device could sign with the passkey or read the
/// history again ("decryption failed").
#[tokio::test(flavor = "multi_thread")]
async fn a_login_moved_by_a_device_left_behind_keeps_its_passkey_and_history() {
    let server = ServerProcess::start(900);
    let (_dir, mut ana, mut phone) = laptop_and_phone(&server).await;
    let vault = phone.find_vault("Personal").expect("vault");
    phone.create_project(vault, "Moved").await.expect("project");
    let created = phone
        .passkey_create(&passkey_request(), true)
        .await
        .expect("the phone registers");
    let PasskeyCreateOutcome::Created(reg) = created else {
        panic!("not created: {created:?}");
    };
    let query = reg.item.to_string();
    let loc = phone.find_item(&query).expect("login");
    // A first password, then two changes: two in the history (`0x16`).
    for password in ["first-one", "second-one", "third-one"] {
        let mut item = phone.open_item(loc).expect("open");
        item.field_mut("password")
            .expect("password")
            .set_value(password)
            .expect("set");
        phone.update_item(loc, &item).await.expect("edit");
    }
    assert_eq!(
        phone.password_history(loc).expect("history").entries.len(),
        2
    );
    phone
        .attach(
            &query,
            "notes",
            "notes.txt",
            Some("text/plain"),
            b"the attached notes",
        )
        .await
        .expect("attach");

    let report = ana.pqc_cutover().await.expect("cutover");
    assert_eq!(report.format_version_floor, 2);
    // The phone, without syncing, moves it: it works the first time.
    let moved = phone
        .move_item(&query, Some("Personal"), Some("Moved"), false)
        .await
        .expect("the phone moves it");
    assert_eq!(moved.project, "Moved");
    for (name, u) in [("laptop", &mut ana), ("phone", &mut phone)] {
        u.sync().await.expect("sync");
        let at = u.find_item(&moved.id.to_string()).expect("moved login");
        let history = u
            .password_history(at)
            .unwrap_or_else(|e| panic!("the {name} cannot read the history: {e}"));
        assert_eq!(history.entries.len(), 2, "{name}");
        let item = u.open_item(at).expect("open");
        let [meta] = item.attachments() else {
            panic!("{name}: {:?}", item.attachments());
        };
        let content = u.download_attachment(at, meta.id).await.expect("download");
        assert_eq!(content.as_slice(), b"the attached notes", "{name}");
        let passkey = item.passkey().expect("passkey");
        let signed = u
            .passkey_assert_hash("shop.example", passkey.credential_id(), &[7; 32])
            .unwrap_or_else(|e| panic!("the {name} cannot sign: {e}"));
        assert_eq!(signed.item, moved.id, "{name}");
        assert!(u.warnings().is_empty(), "{name}: {:?}", u.warnings());
    }
    both_sign(&mut ana, &mut phone, moved.id).await;
}

/// The rule under F1: whatever the caller, no item goes up with a passkey
/// or a history sealed with a vault key the vault no longer has. The phone
/// keeps a login it opened before the cutover, syncs, and writes it back:
/// the server would take it (its version is the synced one), so the client
/// refuses it and nothing changes.
#[tokio::test(flavor = "multi_thread")]
async fn an_item_kept_across_a_rotation_is_refused_not_uploaded() {
    let server = ServerProcess::start(900);
    let (_dir, mut ana, mut phone) = laptop_and_phone(&server).await;
    let created = phone
        .passkey_create(&passkey_request(), true)
        .await
        .expect("the phone registers");
    let PasskeyCreateOutcome::Created(reg) = created else {
        panic!("not created: {created:?}");
    };
    let loc = phone.find_item(&reg.item.to_string()).expect("login");
    let kept = phone.open_item(loc).expect("open");
    ana.pqc_cutover().await.expect("cutover");
    phone.sync().await.expect("phone sync");
    let refused = phone.update_item(loc, &kept).await;
    assert!(
        matches!(&refused, Err(ClientError::Security(why)) if why.contains("no longer has")),
        "{refused:?}"
    );
    both_sign(&mut ana, &mut phone, reg.item).await;
}

/// F3 of the layer's re-check: the laptop rotates the vault keys and stops;
/// the phone links a repository to `General` (an edit of its metadata,
/// which bumps the project's version and sends its key's wrap back as it
/// was); the laptop finishes. It used to take the new version for a
/// rotation and leave `General` under its old project key, with the floor
/// at 2 and the cutover complete all the same. Its key rotates now: the
/// wrap of its item's key changes.
#[tokio::test(flavor = "multi_thread")]
async fn a_project_edited_in_the_middle_of_a_cutover_still_gets_a_new_key() {
    let mut server = ServerProcess::start(900);
    let (dir, mut ana, mut phone) = laptop_and_phone(&server).await;
    let github = add(&mut ana, "Personal", ItemKind::Login, "GitHub", "password").await;
    phone.sync().await.expect("phone sync");
    let vault = phone.find_vault("Personal").expect("vault");
    let general = phone.find_project(vault, "General").expect("project");
    ana.pqc_cutover_until(true)
        .await
        .expect("vault keys rotated");
    let before = wrapped_key(&mut server, github.item).await;
    phone
        .set_project_repos(vault, general, vec!["github.com/ana/app".into()])
        .await
        .expect("repos");
    let report = ana.pqc_cutover().await.expect("the laptop finishes");
    assert_eq!(report.format_version_floor, 2);
    assert!(report.projects_rotated >= 1, "{report:?}");
    assert_ne!(
        wrapped_key(&mut server, github.item).await,
        before,
        "General kept its project key"
    );
    assert!(ana.pqc_status().await.expect("status").complete);
    assert!(!dir.path().join("laptop").join("pqc-cutover.bin").exists());
    for (name, u) in [("laptop", &mut ana), ("phone", &mut phone)] {
        u.sync().await.expect("sync");
        assert_eq!(u.open_item(github).expect("opens").title(), "GitHub");
        let listed = u.projects(Some(vault));
        let general = listed.iter().find(|p| p.id == general).expect("General");
        assert_eq!(
            general.repos,
            vec!["github.com/ana/app".to_owned()],
            "{name}"
        );
    }
}

/// With private bridges (ADR 0058): a paired bridge is an active agent,
/// but its own grant is keyless and the bridge never talks to the server,
/// so it never publishes a version-2 identity. Nothing is sealed to it in
/// either version, so it never holds the cutover back.
#[tokio::test(flavor = "multi_thread")]
async fn a_paired_private_bridge_does_not_hold_the_cutover_back() {
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut ana, _) = account(&server, &dir).await;
    register(&server.url, &dir, "klav-proxy").await;
    let prepared = ana
        .prepare_proxy_use(Some("klav-proxy"))
        .await
        .expect("use");
    ana.commit_proxy_use(prepared).await.expect("use");
    let keys = IdentityKeyPair::generate();
    let pairing = BridgePairing {
        agent_id: AgentId::generate(),
        name: "home-lan".into(),
        public_identity: B64.encode(&keys.public().encode()),
        words: klav_core::crypto::agent::pairing_code(keys.public()),
        targets: Vec::new(),
        label: None,
        proxy_url: Some("tls://proxy.example.net:9443".into()),
    };
    let prepared = ana.prepare_bridge_pair(&pairing).await.expect("preview");
    prepared.require_updated_devices(true).expect("updated");
    ana.commit_bridge_pair(prepared).await.expect("pair");

    let status = ana.pqc_status().await.expect("status");
    assert!(status.agents_to_update.is_empty(), "{status:?}");
    assert!(status.ready_for_cutover, "{status:?}");
    let report = ana.pqc_cutover().await.expect("cutover");
    assert_eq!(report.format_version_floor, 2);
    assert_eq!(floor(&mut server).await.0, 2);
}

/// B3 of the layer's review: a vault deleted before the cutover keeps its
/// projects owed in `pqc-cutover.bin` (the server refuses writes to it);
/// once the server purges it there is nothing left to rotate, so the
/// device drops it and reports the cutover complete instead of never.
#[tokio::test(flavor = "multi_thread")]
async fn a_purged_vault_leaves_the_cutover_complete() {
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut ana, _) = account(&server, &dir).await;
    let temp = ana.create_vault("Temp").await.expect("vault");
    let id = temp.to_string();
    // Deleted now: kept for its retention, not purged yet.
    let deleted = id.clone();
    with_db(&mut server, |pool| async move {
        sqlx::query("UPDATE vaults SET deleted_at = $1, revision = revision + 1 WHERE id = $2")
            .bind(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("clock")
                    .as_millis() as i64,
            )
            .bind(deleted)
            .execute(&pool)
            .await
            .expect("delete");
    })
    .await;
    ana.sync().await.expect("sync");
    let report = ana.pqc_cutover().await.expect("cutover");
    assert_eq!(report.format_version_floor, 2);
    assert!(!report.left.is_empty(), "{report:?}");
    let file = dir.path().join("laptop").join("pqc-cutover.bin");
    assert!(file.exists());
    let status = ana.pqc_status().await.expect("status");
    assert!(!status.complete, "{status:?}");

    // Past its retention: the purge at the server's start takes it.
    with_db(&mut server, |pool| async move {
        sqlx::query("UPDATE vaults SET deleted_at = 1 WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .expect("age");
    })
    .await;
    let mut complete = false;
    for _ in 0..50 {
        let status = ana.pqc_status().await.expect("status");
        if status.complete {
            complete = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(complete, "{:?}", ana.pqc_status().await);
    assert!(!file.exists(), "nothing is owed any more");
}
