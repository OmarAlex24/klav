//! Temporary items in the client cache and sync (ADR 0056 layer 2): the
//! plaintext server column must match the authenticated expiry exactly, and
//! an expired item is refused from the local cache even with no server.

mod common;

use std::future::Future;

use common::ServerProcess;
use klav_client::{ClientError, Home, ItemFilter, LoginRequest, SignupRequest, login, signup};
use klav_core::crypto::kdf::MasterPassword;
use klav_core::crypto::secret_key::SecretKey;
use klav_core::model::MIN_ITEM_TTL_MS;
use klav_core::model::item::{Item, ItemKind};
use klav_proto::auth::DeviceKind;
use secrecy::ExposeSecret;
use sqlx::AnyPool;
use sqlx::any::AnyPoolOptions;

const PASSWORD: &str = "correct horse battery staple";

fn now_ms() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_millis(),
    )
    .expect("clock")
}

fn item(title: &str, expires_at: Option<i64>) -> Item {
    let mut item = Item::from_template(ItemKind::Login, title).expect("template");
    item.field_mut("username")
        .expect("username")
        .set_value("ana")
        .expect("set");
    item.field_mut("password")
        .expect("password")
        .set_value("secret")
        .expect("set");
    item.set_expires_at_ms(expires_at);
    item
}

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

/// Makes the server report `expiry` for `item` and publishes the change in
/// a new vault revision, as a malicious/compromised server database would.
async fn tamper(
    pool: &AnyPool,
    item: klav_core::ids::ItemId,
    vault: klav_core::ids::VaultId,
    expiry: Option<i64>,
) {
    sqlx::query("UPDATE items SET expires_at = $1, revision = revision + 1 WHERE id = $2")
        .bind(expiry)
        .bind(item.to_string())
        .execute(pool)
        .await
        .expect("tamper item");
    sqlx::query("UPDATE vaults SET revision = revision + 1 WHERE id = $1")
        .bind(vault.to_string())
        .execute(pool)
        .await
        .expect("bump vault");
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_fails_closed_when_the_server_expiry_is_stripped_extended_or_forged() {
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let home = Home::at(dir.path().join("laptop"));
    let (mut a, kit) = signup(
        &home,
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
    let vault = a.find_vault("personal").expect("vault");
    let project = a.find_project(vault, "general").expect("project");
    let expires_at = now_ms() + MIN_ITEM_TTL_MS + 30_000;
    let temporary = item("Temporary", Some(expires_at));
    let loc = a.add_item(vault, project, &temporary).await.expect("add");
    assert!(a.open_item(loc).is_ok());

    // Stripped: SQL NULL where the authenticated item says temporary.
    with_db(&mut server, |db| async move {
        tamper(&db, loc.item, vault, None).await;
    })
    .await;
    a.sync()
        .await
        .expect("sync itself completes with a fail-closed warning");
    assert!(
        a.warnings().iter().any(|w| w.contains("do not decrypt")),
        "{:?}",
        a.warnings()
    );
    assert!(a.open_item(loc).is_ok(), "the prior good copy is kept");

    // Extended: the server tries to make the item live longer.
    with_db(&mut server, |db| async move {
        tamper(&db, loc.item, vault, Some(expires_at + 1)).await;
    })
    .await;
    a.sync()
        .await
        .expect("sync itself completes with a fail-closed warning");
    assert!(
        a.warnings().iter().any(|w| w.contains("do not decrypt")),
        "{:?}",
        a.warnings()
    );
    assert!(
        a.open_item(loc).is_ok(),
        "the prior good copy is still kept"
    );

    // A device that first sees either lie never opens the item.
    let other_home = Home::at(dir.path().join("phone"));
    let b = login(
        &other_home,
        LoginRequest {
            server: server.url.clone(),
            email: "ana@example.com".into(),
            password: MasterPassword::new(PASSWORD),
            secret_key: SecretKey::parse(kit.secret_key().to_text().expose_secret()).expect("key"),
            device_name: "phone".into(),
            device_kind: DeviceKind::Cli,
        },
    )
    .await
    .expect("login");
    assert!(
        b.list_items(&ItemFilter::default())
            .expect("list")
            .is_empty()
    );
    assert!(matches!(b.open_item(loc), Err(ClientError::Security(_))));

    // Restore the honest value so the vault can move forward again.
    with_db(&mut server, |db| async move {
        tamper(&db, loc.item, vault, Some(expires_at)).await;
    })
    .await;
    a.sync().await.expect("honest expiry syncs again");
    assert!(a.open_item(loc).is_ok());

    // Forged on a permanent item: a server-created expiry where the
    // authenticated item has none is rejected the same way.
    let permanent = item("Permanent", None);
    let permanent_loc = a
        .add_item(vault, project, &permanent)
        .await
        .expect("add permanent");
    with_db(&mut server, |db| async move {
        tamper(
            &db,
            permanent_loc.item,
            vault,
            Some(now_ms() + MIN_ITEM_TTL_MS + 30_000),
        )
        .await;
    })
    .await;
    a.sync()
        .await
        .expect("sync itself completes with a fail-closed warning");
    assert!(
        a.warnings().iter().any(|w| w.contains("do not decrypt")),
        "{:?}",
        a.warnings()
    );
    assert!(
        a.open_item(permanent_loc).is_ok(),
        "the prior permanent copy is kept"
    );
}
