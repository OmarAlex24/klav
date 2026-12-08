//! ADR 0057 stage A end to end (layer 06): an updated device and an older
//! one share an account. The updated device reports its format version,
//! publishes the account's v2 identity, and writes the owner's `0x09` wrap
//! beside the `0x20` of every vault, new or old; the older device keeps
//! opening every vault through the `0x20`; and once the updated device
//! trusted a wrap, the server cannot take that vault back to the `0x20`
//! alone.
//!
//! The older device is this build behind a forwarder that hides what stage
//! A added to the server's answers (`owner_wrap` and `formats`), so it acts
//! as a build before layer 06: it reads the `0x20` alone, never reports a
//! format and never writes an owner wrap. The server's SQLite file is
//! edited while the server is stopped, as an operator with database access
//! would.

mod common;

use std::future::Future;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::response::Response;
use common::ServerProcess;
use klav_client::{ClientError, Home, LoginRequest, SignupRequest, Unlocked, login, signup};
use klav_core::crypto::identity::PublicIdentity;
use klav_core::crypto::kdf::MasterPassword;
use klav_core::crypto::secret_key::SecretKey;
use klav_core::crypto::sign::Signature;
use klav_core::crypto::v2;
use klav_core::ids::VaultId;
use klav_core::model::item::{Item, ItemKind};
use klav_proto::auth::DeviceKind;
use secrecy::ExposeSecret;
use serde_json::Value;
use sqlx::AnyPool;
use sqlx::Row;
use sqlx::any::AnyPoolOptions;

const PASSWORD: &str = "correct horse battery staple";

struct Older {
    upstream: String,
    http: reqwest::Client,
}

/// Removes what stage A added to an answer, wherever it is.
fn hide_stage_a(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.remove("owner_wrap");
            map.remove("formats");
            map.values_mut().for_each(hide_stage_a);
        }
        Value::Array(list) => list.iter_mut().for_each(hide_stage_a),
        _ => {}
    }
}

async fn forward(State(older): State<Arc<Older>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let body = axum::body::to_bytes(body, 64 * 1024 * 1024)
        .await
        .expect("body");
    let path = parts
        .uri
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_owned();
    let mut out = older
        .http
        .request(parts.method, format!("{}{path}", older.upstream));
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
        Ok(mut json) => {
            hide_stage_a(&mut json);
            serde_json::to_vec(&json).expect("json").into()
        }
        Err(_) => bytes,
    };
    back.body(Body::from(bytes)).expect("response")
}

/// A forwarder in front of `server` for the older device.
async fn older_door(server: &ServerProcess) -> String {
    let older = Arc::new(Older {
        upstream: server.url.trim_end_matches('/').to_owned(),
        http: reqwest::Client::new(),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    let app = Router::new().fallback(forward).with_state(older);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    url
}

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

async fn exec(pool: &AnyPool, sql: &str, vault: VaultId) {
    sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
        .bind(vault.to_string())
        .execute(pool)
        .await
        .expect(sql);
}

/// Bumps the vault revision and re-sends its record, as any change would.
async fn bump(pool: &AnyPool, vault: VaultId) {
    exec(
        pool,
        "UPDATE vaults SET revision = revision + 1, meta_revision = revision + 1 WHERE id = $1",
        vault,
    )
    .await;
}

/// What the server stores for a vault's key: the `0x20` and the owner
/// wrap's blob, generation and signature.
type Stored = (Vec<u8>, Option<Vec<u8>>, Option<i64>, Option<Vec<u8>>);

async fn stored(server: &mut ServerProcess, vault: VaultId) -> Stored {
    with_db(server, |pool| async move {
        let row = sqlx::query(
            "SELECT shared_key, owner_wrap, owner_wrap_generation, owner_wrap_signature \
             FROM vault_members WHERE vault_id = $1",
        )
        .bind(vault.to_string())
        .fetch_one(&pool)
        .await
        .expect("vault row");
        (
            row.get("shared_key"),
            row.get("owner_wrap"),
            row.get("owner_wrap_generation"),
            row.get("owner_wrap_signature"),
        )
    })
    .await
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn mentions(u: &Unlocked, what: &str) -> bool {
    u.warnings().iter().any(|w| w.contains(what))
}

async fn add_login(u: &mut Unlocked, vault: VaultId, title: &str) {
    let project = u.find_project(vault, "General").expect("project");
    let item = Item::from_template(ItemKind::Login, title).expect("item");
    u.add_item(vault, project, &item).await.expect("add");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_updated_and_an_older_device_share_one_account() {
    let mut server = ServerProcess::start(900);
    let older_url = older_door(&server).await;
    let dir = tempfile::tempdir().expect("tempdir");

    // The updated device signs up: its "Personal" vault is created before
    // any sync, so the sync that ends the creation writes its owner wrap.
    let (mut new, kit) = signup(
        &Home::at(dir.path().join("new")),
        SignupRequest {
            server: server.url.clone(),
            email: "ana@example.com".into(),
            password: MasterPassword::new(PASSWORD),
            device_name: "laptop".into(),
            device_kind: DeviceKind::Cli,
            invite: None,
        },
    )
    .await
    .expect("sign-up");
    let secret = kit.secret_key().to_text().expose_secret().to_owned();
    let mut old = login(
        &Home::at(dir.path().join("old")),
        LoginRequest {
            server: older_url,
            email: "ana@example.com".into(),
            password: MasterPassword::new(PASSWORD),
            secret_key: SecretKey::parse(&secret).expect("secret key"),
            device_name: "old phone".into(),
            device_kind: DeviceKind::Cli,
        },
    )
    .await
    .expect("older device logs in");
    let account = new.account().account_id;
    let v1 = PublicIdentity::decode(new.account().public_identity.as_bytes()).expect("identity");

    // Two syncs: the first reports this build's format version and
    // publishes the v2 identity, the second reads them back.
    new.sync().await.expect("sync");
    new.sync().await.expect("sync");
    let formats = new.formats().expect("this server tracks formats").clone();
    assert_eq!(formats.device_format_version, 2);
    assert_eq!(formats.oldest_device_format_version, 1, "the older device");
    assert_eq!(formats.devices_to_update, 1);
    let listed = v2::PublicIdentityV2::decode(
        formats
            .public_identity_v2
            .as_ref()
            .expect("published")
            .as_bytes(),
    )
    .expect("v2 identity");
    let signature: [u8; 64] = formats
        .public_identity_v2_signature
        .as_ref()
        .expect("signed")
        .as_bytes()
        .try_into()
        .expect("64 bytes");
    assert_eq!(
        v2::verify_identity_v2(
            &v1,
            account.as_bytes(),
            &listed,
            &Signature::from_bytes(signature)
        ),
        Ok(())
    );
    let devices = new.devices().await.expect("devices");
    assert_eq!(devices.oldest_format_version, Some(1));
    let mut versions: Vec<(String, u32)> = devices
        .devices
        .iter()
        .map(|d| (d.name.clone(), d.format_version))
        .collect();
    versions.sort();
    assert_eq!(
        versions,
        [("laptop".to_owned(), 2), ("old phone".to_owned(), 1)]
    );
    // The older device never learns any of it.
    old.sync().await.expect("older sync");
    assert!(old.formats().is_none());

    // "Personal" carries both: the `0x20` and the owner wrap at generation 1.
    let personal = new.find_vault("Personal").expect("personal");
    let (shared, wrap, generation, wrap_sig) = stored(&mut server, personal).await;
    assert_eq!((&shared[..2], shared.len()), (&[0x01, 0x20][..], 82));
    let wrap = wrap.expect("owner wrap");
    assert_eq!((&wrap[..2], wrap.len()), (&[0x01, 0x09][..], 74));
    assert_eq!(generation, Some(1));
    let wrap_sig = wrap_sig.expect("signed");

    // The older device opens it through the `0x20` and adds an item; the
    // updated device, through the `0x09`, opens that item: one key.
    old.sync().await.expect("older sync");
    add_login(&mut old, personal, "GitHub").await;
    new.sync().await.expect("sync");
    let github = new.find_item("GitHub").expect("item");
    new.open_item(github)
        .expect("opens with the owner wrap's key");

    // A vault the updated device creates carries both from the start, and
    // the older device opens it.
    let work = new.create_vault("Work").await.expect("work");
    let (_, work_wrap, work_generation, _) = stored(&mut server, work).await;
    assert!(work_wrap.is_some());
    assert_eq!(work_generation, Some(1));
    old.sync().await.expect("older sync");
    old.find_vault("Work").expect("the older device opens it");

    // A vault the older device creates has only its `0x20`; the updated
    // device adds the wrap at its next sync and leaves the `0x20` as is.
    let legacy = old.create_vault("Old").await.expect("old vault");
    let (before, none, _, _) = stored(&mut server, legacy).await;
    assert_eq!(none, None);
    let report = new.sync().await.expect("sync");
    assert_eq!(report.owner_wraps_written, 1);
    let (after, backfilled, backfilled_generation, _) = stored(&mut server, legacy).await;
    assert_eq!(after, before, "the 0x20 is untouched");
    assert!(backfilled.is_some());
    assert_eq!(backfilled_generation, Some(1));
    // Nothing more to write, and the older device still opens it.
    assert_eq!(new.sync().await.expect("sync").owner_wraps_written, 0);
    old.sync().await.expect("older sync");
    old.find_vault("Old").expect("still opens through its 0x20");
    add_login(&mut old, legacy, "Stripe").await;
    new.sync().await.expect("sync");
    new.open_item(new.find_item("Stripe").expect("item"))
        .expect("same key in both");

    // The server takes "Personal" back to its `0x20` alone: the updated
    // device, which trusted generation 1, fails the sync as a rollback and
    // keeps its copy; the older device does not notice.
    with_db(&mut server, |pool| async move {
        exec(
            &pool,
            "UPDATE vault_members SET owner_wrap = NULL, owner_wrap_generation = NULL, \
             owner_wrap_signature = NULL WHERE vault_id = $1",
            personal,
        )
        .await;
        bump(&pool, personal).await;
    })
    .await;
    assert!(matches!(
        new.sync().await,
        Err(ClientError::Rollback(why)) if why.contains("HPKE share")
    ));
    new.find_vault("Personal")
        .expect("still this device's copy");
    old.sync().await.expect("older sync");
    old.find_vault("Personal")
        .expect("the older device is unaffected");

    // Put back, it syncs again. Then the server relabels the wrap as
    // generation 0: the signature no longer holds, the change is dropped
    // and the device keeps its copy.
    let (wrap_hex, sig_hex) = (hex(&wrap), hex(&wrap_sig));
    with_db(&mut server, |pool| async move {
        exec(
            &pool,
            &format!(
                "UPDATE vault_members SET owner_wrap = X'{wrap_hex}', owner_wrap_generation = 1, \
                 owner_wrap_signature = X'{sig_hex}' WHERE vault_id = $1"
            ),
            personal,
        )
        .await;
        bump(&pool, personal).await;
    })
    .await;
    new.sync().await.expect("the wrap is back");
    with_db(&mut server, |pool| async move {
        exec(
            &pool,
            "UPDATE vault_members SET owner_wrap_generation = 0 WHERE vault_id = $1",
            personal,
        )
        .await;
        bump(&pool, personal).await;
    })
    .await;
    new.sync().await.expect("sync");
    assert!(mentions(&new, "keeping this device's copy"));
    new.open_item(new.find_item("GitHub").expect("item"))
        .expect("still opens");

    // A v2 identity the account did not publish is never taken.
    let stranger = klav_core::crypto::identity::IdentityKeyPair::generate();
    let forged = hex(&stranger.v2().public().encode());
    let account_id = account.to_string();
    with_db(&mut server, |pool| async move {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE accounts SET public_identity_v2 = X'{forged}' WHERE id = $1"
        )))
        .bind(account_id)
        .execute(&pool)
        .await
        .expect("swap identity");
    })
    .await;
    new.sync().await.expect("sync");
    assert!(mentions(&new, "did not publish"));
}
