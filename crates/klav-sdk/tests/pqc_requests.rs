//! ADR 0057 layer 08 end to end: what an agent seals for the person's
//! devices, a secret-request proposal (`0x25`) and the credential proxy's
//! Postgres statement (`0x29`), against a real server.
//!
//! - While any active device of the account still reads only v1 (a build
//!   before layer 10, which reports `1` or nothing), both go in v1, and the
//!   person's client opens them.
//! - Once every active device reads v2 and the account's v2 identity
//!   verifies with the account key the agent pinned, both go in v2, the
//!   person's client opens them, and a v1-only reader is told to update.
//! - A changed v2 ciphertext is refused as tampering; a newer version is
//!   "update Klav", not tampering.
//! - A server that forges or half-lists the account's v2 identity gets
//!   nothing sealed, in v2 or in v1.
//!
//! - With every device on this build (`CLIENT_FORMAT_VERSION` is `2` from
//!   layer 10), both go in v2 with no edit at all, and nothing starts
//!   stage B.
//!
//! An older device at version 1, and every device on version 2 in the
//! first test, are played by editing the server's SQLite file while it is
//! stopped, as is a malicious server.

#[path = "../../klav-client/tests/common/mod.rs"]
mod common;

use std::future::Future;
use std::time::Duration;

use common::ServerProcess;
use klav_client::item_grants::ItemGrantRequest;
use klav_client::ops::SecretText;
use klav_client::proxy_admin::{SealedProblem, SealedStatement};
use klav_client::secret_requests::FulfillSecretRequest;
use klav_client::{
    ClientError, Home, ItemLocation, LoginRequest, SignupRequest, Unlocked, login, signup,
};
use klav_core::crypto::CryptoError;
use klav_core::crypto::identity::IdentityKeyPair;
use klav_core::crypto::kdf::MasterPassword;
use klav_core::crypto::pg::PgStatement;
use klav_core::crypto::secret_key::SecretKey;
use klav_core::crypto::{agent, v2};
use klav_core::ids::{AgentId, ApprovalId, SecretRequestId};
use klav_core::model::item::{Item, ItemKind};
use klav_core::policy::{DomainPattern, Effect, Permission, Policy, Rule, Scope, SqlClass};
use klav_core::secret_request::SecretRequestMode;
use klav_proto::agent::{PgProfile, PgTls, PgTransport, ProxyProfile};
use klav_sdk::{Agent, KeyStore, Registration, SecretRequestOutcome, SecretRequestSpec, Session};
use reqwest::{Method, StatusCode};
use secrecy::ExposeSecret;
use serde_json::{Value, json};
use sqlx::AnyPool;
use sqlx::any::AnyPoolOptions;

const PASSWORD: &str = "correct horse battery staple";
const EMAIL: &str = "ana@example.com";
const DB: &str = "db.example.com";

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

async fn exec(server: &mut ServerProcess, sql: &'static str, bind: Option<Vec<u8>>, id: String) {
    with_db(server, |pool| async move {
        let query = sqlx::query(sql);
        let query = match bind {
            Some(bytes) => query.bind(bytes).bind(id),
            None => query,
        };
        query.execute(&pool).await.expect(sql);
    })
    .await;
}

/// A second device of the account that stays on a build before layer 10:
/// it signs in once and the server holds `1` for it, as for a device that
/// never reported.
async fn older_device(server: &mut ServerProcess, dir: &tempfile::TempDir, secret_key: SecretKey) {
    login(
        &Home::at(dir.path().join("old-phone")),
        LoginRequest {
            server: server.url.clone(),
            email: EMAIL.into(),
            password: MasterPassword::new(PASSWORD),
            secret_key,
            device_name: "old phone".into(),
            device_kind: klav_proto::auth::DeviceKind::Cli,
        },
    )
    .await
    .expect("the older device logs in");
    exec(
        server,
        "UPDATE devices SET format_version = 1 WHERE name = 'old phone'",
        None,
        String::new(),
    )
    .await;
}

/// Every active device of the account reports format version 2.
async fn every_device_on_v2(server: &mut ServerProcess) {
    exec(
        server,
        "UPDATE devices SET format_version = 2",
        None,
        String::new(),
    )
    .await;
}

async fn proposal_blob(server: &mut ServerProcess, id: SecretRequestId) -> Vec<u8> {
    let id = id.to_string();
    with_db(server, |pool| async move {
        sqlx::query_scalar("SELECT proposal_blob FROM secret_requests WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .expect("request row")
    })
    .await
}

async fn set_proposal_blob(server: &mut ServerProcess, id: SecretRequestId, blob: Vec<u8>) {
    exec(
        server,
        "UPDATE secret_requests SET proposal_blob = $1 WHERE id = $2",
        Some(blob),
        id.to_string(),
    )
    .await;
}

async fn sealed_blob(server: &mut ServerProcess, id: ApprovalId) -> Vec<u8> {
    let id = id.to_string();
    with_db(server, |pool| async move {
        sqlx::query_scalar("SELECT sealed_blob FROM approvals WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .expect("approval row")
    })
    .await
}

async fn set_sealed_blob(server: &mut ServerProcess, id: ApprovalId, blob: Vec<u8>) {
    exec(
        server,
        "UPDATE approvals SET sealed_blob = $1 WHERE id = $2",
        Some(blob),
        id.to_string(),
    )
    .await;
}

/// The account, signed up on the laptop, and its Secret Key, kept in
/// memory for another device's login.
async fn account(server: &ServerProcess, dir: &tempfile::TempDir) -> (Unlocked, SecretKey) {
    let (mut u, kit) = signup(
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
    let secret_key =
        SecretKey::parse(kit.secret_key().to_text().expose_secret()).expect("the kit's key");
    // Publishes the account's v2 identity (layer 06).
    u.sync().await.expect("sync");
    (u, secret_key)
}

fn agent_home(dir: &tempfile::TempDir, name: &str) -> Home {
    Home::at(dir.path().join(format!("agent-{name}")))
}

async fn register(server: &ServerProcess, dir: &tempfile::TempDir, name: &str) -> Agent {
    let (agent, _) = Agent::register(
        &agent_home(dir, name),
        Registration {
            name: name.into(),
            server: server.url.clone(),
            email: EMAIL.into(),
            note: None,
            key_store: KeyStore::File {
                path: dir.path().join(format!("{name}.key")),
            },
        },
    )
    .await
    .expect("register");
    agent
}

/// A fresh session of agent `name`: its `me` reads the formats now.
async fn session(dir: &tempfile::TempDir, name: &str) -> ClientResult<Session> {
    Session::open(Agent::load(&agent_home(dir, name), name)?).await
}

type ClientResult<T> = Result<T, ClientError>;

/// An account's v2 identity and signature as the server stores them.
type Listed = (Option<Vec<u8>>, Option<Vec<u8>>);

fn spec(title: &str) -> SecretRequestSpec {
    SecretRequestSpec {
        mode: SecretRequestMode::Create,
        reason: "deploy needs the key".into(),
        kind: Some(ItemKind::ApiKey),
        title: Some(title.into()),
        project: Some("Personal/General".into()),
        reference: None,
        field: "api_key".into(),
        placeholder: None,
        setup_url: None,
        base_url: None,
        urls: Vec::new(),
        notes: None,
        proxy_proposal: None,
        env_link: None,
        wait: Duration::ZERO,
    }
}

async fn request(session: &mut Session, title: &str) -> ClientResult<SecretRequestId> {
    match session.request_secret(&spec(title), None).await? {
        SecretRequestOutcome::Pending { request_id, .. } => Ok(request_id),
        other => panic!("a new request starts pending: {other:?}"),
    }
}

/// The world: the account (its v2 identity published), an agent with the
/// account's project, and a credential proxy with a Postgres profile that
/// asks for every write.
async fn world(
    server: &ServerProcess,
    dir: &tempfile::TempDir,
) -> (Unlocked, ItemLocation, SecretKey) {
    let (mut ana, secret_key) = account(server, dir).await;
    let vault = ana.find_vault("Personal").expect("vault");
    let project = ana.find_project(vault, "General").expect("project");
    let mut item = Item::from_template(ItemKind::Login, "Postgres").expect("item");
    item.field_mut("username")
        .expect("username")
        .set_value("app")
        .expect("set");
    item.field_mut("password")
        .expect("password")
        .set_value("pg-password")
        .expect("set");
    let loc = ana.add_item(vault, project, &item).await.expect("add item");

    let bot = register(server, dir, "bot").await;
    ana.approve_agent(
        bot.id(),
        klav_client::agents::GrantRequest {
            projects: vec!["Personal/General".into()],
            vaults: Vec::new(),
            policy: Policy::default(),
        },
        &bot.pairing_code(),
    )
    .await
    .expect("approve bot");

    let proxy = register(server, dir, "proxy").await;
    assert!(ana.turn_pg_guard_on().await.expect("switch").pg_guard);
    let scope = |classes| Scope {
        items: vec![loc.item],
        domains: vec![DomainPattern::parse(DB).expect("host")],
        sql_classes: classes,
        ..Scope::default()
    };
    let mut rules = vec![
        Rule {
            scope: scope(vec![SqlClass::Read]),
            ..Rule::new(Permission::Proxy, Effect::Allow)
        },
        Rule {
            scope: scope(vec![SqlClass::Write]),
            ..Rule::new(Permission::Proxy, Effect::Ask)
        },
    ];
    rules.extend(
        [Permission::Reveal, Permission::Inject, Permission::Fill]
            .into_iter()
            .map(|p| Rule::new(p, Effect::Deny)),
    );
    let report = ana
        .grant_items(
            proxy.id(),
            ItemGrantRequest {
                items: vec![loc],
                bridges: Vec::new(),
                profiles: vec![ProxyProfile {
                    name: "postgres".into(),
                    item_id: Some(loc.item),
                    field: None,
                    header: String::new(),
                    prefix: String::new(),
                    upstream: String::new(),
                    rate_per_minute: None,
                    mcp: None,
                    tunnel: None,
                    caller_only: false,
                    oauth: None,
                    auth_none: false,
                    bridge: None,
                    request_timeout_secs: None,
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
                }],
                policy: Policy {
                    rules,
                    expires_at: None,
                },
                issuers: Vec::new(),
                local_clients: Vec::new(),
                callers: Vec::new(),
            },
            &proxy.pairing_code(),
        )
        .await
        .expect("grant proxy");
    assert!(report.complete(), "{report:?}");
    (ana, loc, secret_key)
}

/// The proxy asks for one `DELETE` (pending), and seals it with the
/// session's writer: the approval's ID, the blob and its status upload.
async fn statement(
    proxy: &Session,
    loc: ItemLocation,
    sql: &'static [u8],
) -> ClientResult<(ApprovalId, Vec<u8>)> {
    let statement = PgStatement {
        database: "app",
        statement: sql,
        param_formats: &[],
        params: &[],
    };
    let digest = klav_core::crypto::mcp::digest_text(
        &statement
            .digest(proxy.agent().id(), loc.item)
            .expect("digest"),
    );
    let body = serde_json::to_vec(&json!({
        "item_id": loc.item, "permission": "proxy", "reason": "clean up",
        "claims": {"domain": DB, "pg_database": "app", "pg_class": "write",
                   "pg_verbs": ["DELETE"], "pg_sql": digest},
    }))
    .expect("body");
    let res = proxy
        .agent()
        .send(Method::POST, "/v1/agent/access", Some(&body))
        .await
        .expect("access");
    assert_eq!(res.status(), StatusCode::ACCEPTED);
    let pending: Value = res.json().await.expect("pending");
    let id: ApprovalId = pending["pending_approval_id"]
        .as_str()
        .expect("id")
        .parse()
        .expect("id");
    let blob = proxy.seal_pg_statement(loc.item, &statement)?;
    proxy.put_sealed(id, &blob).await.expect("upload");
    Ok((id, blob))
}

// ----------------------------------------------------------------- tests --

#[tokio::test(flavor = "multi_thread")]
async fn proposals_and_statements_go_in_v2_only_once_every_device_reads_it() {
    // From layer 10 this build reports 2; an older device holds the
    // account at 1.
    assert_eq!(klav_client::CLIENT_FORMAT_VERSION, 2);
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut ana, loc, secret_key) = world(&server, &dir).await;
    older_device(&mut server, &dir, secret_key).await;

    // ---- a device still on v1: everything goes in v1 --------------------
    let mut bot = session(&dir, "bot").await.expect("bot");
    let proxy = session(&dir, "proxy").await.expect("proxy");
    let r1 = request(&mut bot, "Stripe").await.expect("request");
    let (s1, blob) = statement(&proxy, loc, b"DELETE FROM sessions WHERE id = 1")
        .await
        .expect("statement");
    assert_eq!(&blob[..2], &[0x01, 0x29]);
    drop((bot, proxy));
    assert_eq!(&proposal_blob(&mut server, r1).await[..2], &[0x01, 0x25]);
    let cards = ana.secret_requests(false).await.expect("cards");
    let card = cards.iter().find(|c| c.id == r1).expect("card");
    assert!(card.proposal_error.is_none(), "{card:?}");
    assert_eq!(
        card.proposal.as_ref().and_then(|p| p.title.as_deref()),
        Some("Stripe")
    );
    assert!(matches!(
        ana.approval_sealed_statement(s1).await.expect("opens"),
        Some(SealedStatement::Opened(_))
    ));

    // ---- every device on v2: everything goes in v2 ----------------------
    every_device_on_v2(&mut server).await;
    let mut bot = session(&dir, "bot").await.expect("bot");
    let proxy = session(&dir, "proxy").await.expect("proxy");
    let r2 = request(&mut bot, "Railway").await.expect("request");
    let (s2, blob) = statement(&proxy, loc, b"DELETE FROM sessions WHERE id = 2")
        .await
        .expect("statement");
    assert_eq!(&blob[..2], &[0x02, 0x29]);
    // Two more, to tamper with below.
    let (s3, _) = statement(&proxy, loc, b"DELETE FROM sessions WHERE id = 3")
        .await
        .expect("statement");
    let (s4, _) = statement(&proxy, loc, b"DELETE FROM sessions WHERE id = 4")
        .await
        .expect("statement");
    drop((bot, proxy));
    let r2_blob = proposal_blob(&mut server, r2).await;
    assert_eq!(&r2_blob[..2], &[0x02, 0x25]);
    // A reader of v1 only is told to update, before any key is used.
    assert_eq!(
        agent::open_secret_request(
            &IdentityKeyPair::generate(),
            ana.account().account_id,
            AgentId::generate(),
            r2,
            &r2_blob,
        )
        .err(),
        Some(CryptoError::UnsupportedVersion(2))
    );
    // The updated client opens both, checks them, and decides.
    let cards = ana.secret_requests(false).await.expect("cards");
    let card = cards.iter().find(|c| c.id == r2).expect("card");
    assert!(card.proposal_error.is_none(), "{card:?}");
    assert_eq!(
        card.proposal.as_ref().and_then(|p| p.title.as_deref()),
        Some("Railway")
    );
    let view = ana.find_approval(&s2.to_string()).await.expect("listed");
    let pg = view.pg.as_ref().expect("a SQL card");
    assert_eq!(pg.state, klav_client::pg_approval::PgStatementState::Shown);
    assert_eq!(pg.sql.as_deref(), Some("DELETE FROM sessions WHERE id = 2"));
    ana.decide_approval(s2, true, None, &view.request_digest)
        .await
        .expect("approve the v2 statement");

    // ---- a changed v2 ciphertext is tampering; a newer version is not ---
    let mut changed = r2_blob.clone();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    set_proposal_blob(&mut server, r2, changed).await;
    let mut newer = proposal_blob(&mut server, r1).await;
    newer[0] = 3;
    set_proposal_blob(&mut server, r1, newer).await;
    let mut s3_blob = sealed_blob(&mut server, s3).await;
    assert_eq!(s3_blob[0], 2);
    let last = s3_blob.len() - 1;
    s3_blob[last] ^= 1;
    set_sealed_blob(&mut server, s3, s3_blob).await;
    let mut s4_blob = sealed_blob(&mut server, s4).await;
    s4_blob[0] = 3;
    set_sealed_blob(&mut server, s4, s4_blob).await;

    let cards = ana.secret_requests(false).await.expect("cards");
    let tampered = cards.iter().find(|c| c.id == r2).expect("card");
    let why = tampered.proposal_error.as_deref().expect("refused");
    assert!(why.contains("cannot decrypt"), "{why}");
    let updated = cards.iter().find(|c| c.id == r1).expect("card");
    let why = updated.proposal_error.as_deref().expect("refused");
    assert!(why.contains("Update Klav"), "{why}");
    let fulfill = |digest: &str| FulfillSecretRequest {
        digest: digest.into(),
        secret: SecretText::new("sk_live_x"),
        vault: None,
        project: None,
        title: None,
        field: None,
        urls: None,
        notes: None,
        allow_duplicate: false,
        grant_proxy: false,
        proxy_base_version: None,
        every_device_updated: false,
        shown_words: None,
        proxy_credential: None,
        env_link: None,
        proxy_profile: None,
        attach_sandbox: false,
        ..FulfillSecretRequest::default()
    };
    match ana
        .fulfill_secret_request(r1, &fulfill(&updated.proposal_digest))
        .await
    {
        Err(ClientError::UnsupportedVersion(3)) => {}
        other => panic!("a newer proposal: {other:?}"),
    }
    match ana
        .fulfill_secret_request(r2, &fulfill(&tampered.proposal_digest))
        .await
    {
        Err(ClientError::Security(_)) => {}
        other => panic!("a tampered proposal: {other:?}"),
    }
    match ana.approval_sealed_statement(s3).await {
        Err(ClientError::Security(_)) => {}
        other => panic!("a tampered v2 statement: {other:?}"),
    }
    assert_eq!(
        ana.approval_statement_view(s3).await.expect("view").problem,
        Some(SealedProblem::Tampered)
    );
    match ana.approval_sealed_statement(s4).await {
        Err(ClientError::UnsupportedVersion(3)) => {}
        other => panic!("a newer statement: {other:?}"),
    }
    match ana.approval_statement_view(s4).await {
        Err(ClientError::UnsupportedVersion(3)) => {}
        other => panic!("a newer statement's view: {other:?}"),
    }

    // The person's log verifies.
    ana.verify_audit().await.expect("the log verifies");
}

/// ADR 0057 layer 10: every active device of the account runs this build,
/// so each reports format version 2 at its sync, with no edit of the
/// server. The account is ready for stage B, which nothing starts, and the
/// agent and the credential proxy seal proposals and statements in v2.
#[tokio::test(flavor = "multi_thread")]
async fn with_every_device_on_this_build_agents_and_the_proxy_seal_in_v2() {
    let server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut ana, loc, secret_key) = world(&server, &dir).await;
    let mut phone = login(
        &Home::at(dir.path().join("phone")),
        LoginRequest {
            server: server.url.clone(),
            email: EMAIL.into(),
            password: MasterPassword::new(PASSWORD),
            secret_key,
            device_name: "phone".into(),
            device_kind: klav_proto::auth::DeviceKind::Cli,
        },
    )
    .await
    .expect("a second device on this build");
    phone.sync().await.expect("sync");
    ana.sync().await.expect("sync");
    let formats = ana.formats().expect("formats").clone();
    assert_eq!(
        (
            formats.device_format_version,
            formats.oldest_device_format_version,
            formats.devices_to_update
        ),
        (2, 2, 0),
        "every device reads v2"
    );

    let mut bot = session(&dir, "bot").await.expect("bot");
    let proxy = session(&dir, "proxy").await.expect("proxy");
    let r = request(&mut bot, "Fly.io").await.expect("request");
    let (s, blob) = statement(&proxy, loc, b"DELETE FROM sessions WHERE id = 9")
        .await
        .expect("statement");
    drop((bot, proxy));
    assert_eq!(&blob[..2], &[0x02, 0x29]);
    let mut server = server;
    assert_eq!(&proposal_blob(&mut server, r).await[..2], &[0x02, 0x25]);
    // Both devices open them.
    for device in [&mut ana, &mut phone] {
        let cards = device.secret_requests(false).await.expect("cards");
        let card = cards.iter().find(|c| c.id == r).expect("card");
        assert!(card.proposal_error.is_none(), "{card:?}");
        assert!(matches!(
            device.approval_sealed_statement(s).await.expect("opens"),
            Some(SealedStatement::Opened(_))
        ));
    }
    // Ready is not started: the owner's `0x20` is still on the server.
    let vault = ana.find_vault("Personal").expect("vault").to_string();
    let shared: Vec<u8> = with_db(&mut server, |pool| async move {
        sqlx::query_scalar("SELECT shared_key FROM vault_members WHERE vault_id = $1")
            .bind(vault)
            .fetch_one(&pool)
            .await
            .expect("vault row")
    })
    .await;
    assert_eq!(&shared[..2], &[0x01, 0x20]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_forges_the_accounts_v2_identity_gets_nothing_sealed() {
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let (ana, loc, _) = world(&server, &dir).await;
    let account_id = ana.account().account_id;
    let (identity, signature): (Vec<u8>, Vec<u8>) = {
        let id = account_id.to_string();
        with_db(&mut server, |pool| async move {
            let row: (Vec<u8>, Vec<u8>) = sqlx::query_as(
                "SELECT public_identity_v2, public_identity_v2_signature FROM accounts WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .expect("account row");
            row
        })
        .await
    };
    every_device_on_v2(&mut server).await;

    // What a malicious server could list instead: its own identity signed by
    // its own key, the account's with the server's X-Wing half, or a changed
    // signature. (A half-listed identity never reaches an agent: the server
    // serves the pair or nothing, and the agent's refusal of half a pair is
    // a unit test of `ShareRecipient::pinned`.)
    let stranger = IdentityKeyPair::generate();
    let stranger_v2 = stranger.v2();
    let stranger_sig =
        v2::sign_identity_v2(&stranger, account_id.as_bytes(), stranger_v2.public()).expect("sign");
    let mut swapped = identity.clone();
    swapped[2..2 + v2::XWING_PUBLIC_KEY_LEN]
        .copy_from_slice(stranger_v2.public().xwing_public_key());
    let mut bad_sig = signature.clone();
    bad_sig[5] ^= 1;
    let forgeries: Vec<(&str, Listed)> = vec![
        (
            "another key's identity",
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
    ];
    let id = account_id.to_string();
    for (what, (listed, sig)) in forgeries {
        let id = id.clone();
        with_db(&mut server, |pool| async move {
            sqlx::query(
                "UPDATE accounts SET public_identity_v2 = $1, public_identity_v2_signature = $2 \
                 WHERE id = $3",
            )
            .bind(listed)
            .bind(sig)
            .bind(id)
            .execute(&pool)
            .await
            .expect("edit account");
        })
        .await;
        // Every device reads v2, and still: nothing sealed, not even v1.
        let mut bot = session(&dir, "bot").await.expect("bot");
        match request(&mut bot, "Stripe").await {
            Err(ClientError::Security(_)) => {}
            other => panic!("{what}: a proposal was sealed: {other:?}"),
        }
        let proxy = session(&dir, "proxy").await.expect("proxy");
        match proxy.seal_pg_statement(
            loc.item,
            &PgStatement {
                database: "app",
                statement: b"DELETE FROM sessions",
                param_formats: &[],
                params: &[],
            },
        ) {
            Err(ClientError::Security(_)) => {}
            other => panic!("{what}: a statement was sealed: {other:?}"),
        }
    }
    // A server that lists none at all, or that says a device still reads
    // only v1, gets v1 (stage A, residual risk 143): the honest identity is
    // never required while every device cannot read v2.
    let id = account_id.to_string();
    with_db(&mut server, |pool| async move {
        sqlx::query(
            "UPDATE accounts SET public_identity_v2 = NULL, public_identity_v2_signature = NULL \
             WHERE id = $1",
        )
        .bind(id)
        .execute(&pool)
        .await
        .expect("edit account");
    })
    .await;
    let proxy = session(&dir, "proxy").await.expect("proxy");
    let blob = proxy
        .seal_pg_statement(
            loc.item,
            &PgStatement {
                database: "app",
                statement: b"DELETE FROM sessions",
                param_formats: &[],
                params: &[],
            },
        )
        .expect("sealed in v1");
    assert_eq!(&blob[..2], &[0x01, 0x29]);
    drop(signature);
    // No request reached the server.
    let count: i64 = with_db(&mut server, |pool| async move {
        sqlx::query_scalar("SELECT COUNT(*) FROM secret_requests")
            .fetch_one(&pool)
            .await
            .expect("count")
    })
    .await;
    assert_eq!(count, 0);
}
