//! Moving an item between projects and vaults against the real server:
//! the destination is a new item encrypted under its own project, with its
//! fields, notes, URLs, tags, password history and attachments; the source
//! enters the trash only then, and the unsafe cases are refused.

mod common;

use common::ServerProcess;
use klav_client::passkeys::{PasskeyCreateOutcome, PasskeyCreateRequest};
use klav_client::{ClientError, Home, ItemFilter, SignupRequest, signup};
use klav_core::crypto::kdf::MasterPassword;
use klav_core::model::item::{Item, ItemKind};
use klav_proto::auth::DeviceKind;

const PASSWORD: &str = "correct horse battery staple";
const FIRST: &str = "MARKER-first-password";
const SECOND: &str = "MARKER-second-password";
const FILE: &[u8] = b"MARKER attachment bytes";

async fn account(server: &ServerProcess, dir: &tempfile::TempDir) -> klav_client::Unlocked {
    signup(
        &Home::at(dir.path().join("laptop")),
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
    .expect("sign-up")
    .0
}

#[tokio::test(flavor = "multi_thread")]
async fn moving_an_item_copies_everything_and_trashes_the_source() {
    let server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut u = account(&server, &dir).await;
    let personal = u.find_vault("Personal").expect("vault");
    let general = u.find_project(personal, "General").expect("project");
    let archive = u
        .create_project(personal, "Archive")
        .await
        .expect("archive");
    let work = u.create_vault("Work").await.expect("work vault");
    let infra = u.create_project(work, "Infra").await.expect("infra");

    let mut item = Item::from_template(ItemKind::Login, "Move me").expect("item");
    item.field_mut("username")
        .expect("username")
        .set_value("ana")
        .expect("username");
    item.field_mut("password")
        .expect("password")
        .set_value(FIRST)
        .expect("password");
    item.add_url("https://example.com/login").expect("url");
    item.add_tag("moving").expect("tag");
    item.set_notes(Some("notes that must cross"));
    let source = u.add_item(personal, general, &item).await.expect("add");
    u.attach(
        "Move me",
        "receipt",
        "receipt.txt",
        Some("text/plain"),
        FILE,
    )
    .await
    .expect("attach");
    let before = u.open_item(source).expect("open before");
    let source_attachment = before.attachments()[0].id;
    assert_eq!(
        before
            .fields()
            .iter()
            .find(|f| f.name() == "receipt")
            .and_then(|f| match f.value() {
                klav_core::model::item::FieldValue::File(id) => Some(*id),
                _ => None,
            }),
        Some(source_attachment)
    );
    // A first edit gives the item a sealed password record to carry.
    let mut edited = before.clone();
    edited
        .field_mut("password")
        .expect("password")
        .set_value(SECOND)
        .expect("edit");
    u.update_item(source, &edited).await.expect("edit");

    let moved = u
        .move_item("Move me", Some("Personal"), Some("Archive"), false)
        .await
        .expect("move across projects");
    assert_ne!(moved.id, source.item);
    assert_eq!((moved.vault_id, moved.project_id), (personal, archive));
    assert!(!moved.trashed);
    assert!(u.item_summary(source).expect("source summary").trashed);
    assert!(
        u.list_items(&ItemFilter {
            vault: Some(personal.to_string()),
            project: Some(general.to_string()),
            ..ItemFilter::default()
        })
        .expect("source project")
        .is_empty()
    );

    let copy = u.find_item("Move me").expect("copy is the live title");
    assert_eq!(copy.item, moved.id);
    let opened = u.open_item(copy).expect("open copy");
    assert_eq!(opened.id(), moved.id);
    assert_eq!(opened.title(), "Move me");
    assert_eq!(opened.urls(), &["https://example.com/login"]);
    assert_eq!(opened.tags(), &["moving"]);
    assert_eq!(
        opened.notes().expect("notes").expose(),
        "notes that must cross"
    );
    let klav_core::model::item::FieldValue::Secret(password) =
        opened.field("password").expect("password").value()
    else {
        panic!("password is secret");
    };
    assert_eq!(password.expose(), SECOND);
    assert_eq!(opened.attachments().len(), 1);
    let copied_attachment = opened.attachments()[0].id;
    assert_ne!(copied_attachment, source_attachment);
    assert_eq!(
        opened
            .fields()
            .iter()
            .find(|f| f.name() == "receipt")
            .and_then(|f| match f.value() {
                klav_core::model::item::FieldValue::File(id) => Some(*id),
                _ => None,
            }),
        Some(copied_attachment)
    );
    let bytes = u
        .download_attachment(copy, copied_attachment)
        .await
        .expect("download copied attachment");
    assert_eq!(bytes.as_slice(), FILE);
    assert_eq!(
        u.previous_password(copy, 0)
            .expect("previous password")
            .expose(),
        FIRST
    );

    // Across a vault boundary the same copy is complete again, and the
    // intermediate item is the one that enters the trash.
    let moved_again = u
        .move_item(&moved.id.to_string(), Some("Work"), Some("Infra"), false)
        .await
        .expect("move across vaults");
    assert_ne!(moved_again.id, moved.id);
    assert_eq!(
        (moved_again.vault_id, moved_again.project_id),
        (work, infra)
    );
    assert!(u.item_summary(copy).expect("intermediate").trashed);
    let final_copy = u.find_item("Move me").expect("final copy");
    assert_eq!(final_copy.item, moved_again.id);
    let opened = u.open_item(final_copy).expect("open final copy");
    assert_eq!(opened.attachments().len(), 1);
    let final_attachment = opened.attachments()[0].id;
    assert_ne!(final_attachment, copied_attachment);
    let bytes = u
        .download_attachment(final_copy, final_attachment)
        .await
        .expect("download final attachment");
    assert_eq!(bytes.as_slice(), FILE);
    assert_eq!(
        u.previous_password(final_copy, 0)
            .expect("previous password after crossing vaults")
            .expose(),
        FIRST
    );

    // A passkey is sealed for its vault and item, not for the project:
    // moving it across vaults re-seals its private key, and it still signs.
    let b64 = |bytes: &[u8]| data_encoding::BASE64URL_NOPAD.encode(bytes);
    let create = PasskeyCreateRequest {
        origin: "https://login.shop.example".into(),
        rp_id: Some("shop.example".into()),
        rp_name: Some("Shop".into()),
        user_id: b64(b"user-ana"),
        user_name: "ana".into(),
        user_display_name: Some("Ana".into()),
        challenge: b64(b"create-challenge-0123456789"),
        ..PasskeyCreateRequest::default()
    };
    let PasskeyCreateOutcome::Created(registration) = u
        .passkey_create(&create, true)
        .await
        .expect("create passkey")
    else {
        panic!("passkey not created");
    };
    let moved_passkey = u
        .move_item(
            &registration.item.to_string(),
            Some("Work"),
            Some("Infra"),
            false,
        )
        .await
        .expect("move passkey across vaults");
    let challenge = b64(b"get-challenge-0123456789abcdef");
    let assertion = u
        .passkey_get(
            "https://shop.example",
            None,
            &challenge,
            &moved_passkey.id.to_string(),
            true,
        )
        .expect("sign with the moved passkey");
    assert_eq!(assertion.credential_id, registration.credential_id);

    // Every move created a new row and re-wrapped the item key for its
    // destination project; the two old rows remain as trash tombstones.
    let db = format!("sqlite://{}", server.dir.path().join("klav.db").display());
    let pool = sqlx::SqlitePool::connect(&db).await.expect("sqlite");
    let key_of = |id| {
        let db = pool.clone();
        async move {
            sqlx::query_scalar::<_, Vec<u8>>("SELECT wrapped_key FROM items WHERE id = ?")
                .bind(id)
                .fetch_one(&db)
                .await
                .expect("wrapped key")
        }
    };
    let keys = [
        key_of(source.item.to_string()).await,
        key_of(moved.id.to_string()).await,
        key_of(moved_again.id.to_string()).await,
    ];
    assert_ne!(keys[0], keys[1]);
    assert_ne!(keys[1], keys[2]);
    assert_ne!(keys[0], keys[2]);
}

#[tokio::test(flavor = "multi_thread")]
async fn moving_refuses_unsafe_or_ambiguous_items() {
    let server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut u = account(&server, &dir).await;
    let vault = u.find_vault("Personal").expect("vault");
    let general = u.find_project(vault, "General").expect("general");
    let archive = u.create_project(vault, "Archive").await.expect("archive");
    let login = |title| Item::from_template(ItemKind::Login, title).expect("item");

    let same = u
        .add_item(vault, general, &login("Same project"))
        .await
        .expect("add");
    let err = u
        .move_item("Same project", Some("Personal"), Some("General"), false)
        .await
        .expect_err("same project");
    assert!(matches!(err, ClientError::Invalid(_)), "{err}");
    assert!(!u.item_summary(same).expect("same stays").trashed);

    u.add_item(vault, archive, &login("Duplicate"))
        .await
        .expect("duplicate");
    let source = u
        .add_item(vault, general, &login("Duplicate"))
        .await
        .expect("source");
    let err = u
        .move_item(
            &source.item.to_string(),
            Some("Personal"),
            Some("Archive"),
            false,
        )
        .await
        .expect_err("duplicate title");
    assert!(matches!(err, ClientError::Invalid(_)), "{err}");
    assert!(err.to_string().contains("already"), "{err}");
    assert!(!u.item_summary(source).expect("duplicate source").trashed);

    let trashed = u
        .add_item(vault, general, &login("Trashed"))
        .await
        .expect("trashed item");
    u.trash(&trashed.item.to_string()).await.expect("trash");
    let err = u
        .move_item(
            &trashed.item.to_string(),
            Some("Personal"),
            Some("Archive"),
            false,
        )
        .await
        .expect_err("trashed source");
    assert!(matches!(err, ClientError::Invalid(_)), "{err}");
    assert!(err.to_string().contains("trash"), "{err}");

    let environment = Item::new(ItemKind::Environment, "development").expect("environment");
    let env_loc = u
        .add_item(vault, general, &environment)
        .await
        .expect("add environment");
    let err = u
        .move_item(
            &env_loc.item.to_string(),
            Some("Personal"),
            Some("Archive"),
            false,
        )
        .await
        .expect_err("environment");
    assert!(matches!(err, ClientError::Invalid(_)), "{err}");
    assert!(err.to_string().contains("environment"), "{err}");
    assert!(!u.item_summary(env_loc).expect("environment stays").trashed);
}
