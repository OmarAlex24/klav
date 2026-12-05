//! Browser autofill of standalone one-time code items against the real
//! server: the live code is fillable where the item's evidence names the
//! page, pinned sites govern exactly as a login's do, an agent-added site
//! waits for the person, and the seed never leaves the item.

mod common;

use common::ServerProcess;
use klav_client::fill::{AutofillValues, FillPart};
use klav_client::{ClientError, Home, ItemLocation, SignupRequest, Unlocked, signup};
use klav_core::crypto::kdf::MasterPassword;
use klav_core::ids::AgentId;
use klav_core::model::item::{Field, FieldKind, Item, ItemKind};
use klav_proto::auth::DeviceKind;
use sqlx::any::AnyPoolOptions;

const PASSWORD: &str = "correct horse battery staple";
const SEED: &str = "JBSWY3DPEHPK3PXP";

async fn account(server: &ServerProcess, dir: &tempfile::TempDir) -> Unlocked {
    let (unlocked, _) = signup(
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
    .expect("sign-up");
    unlocked
}

fn code(title: &str, value: &str) -> Item {
    let mut item = Item::from_template(ItemKind::Totp, title).expect("totp item");
    if !value.is_empty() {
        item.field_mut("totp")
            .expect("totp field")
            .set_value(value)
            .expect("set totp");
    }
    item
}

async fn add(ana: &mut Unlocked, item: &Item) -> ItemLocation {
    let vault = ana.find_vault("Personal").expect("vault");
    let project = ana.find_project(vault, "General").expect("project");
    ana.add_item(vault, project, item).await.expect("add item")
}

fn assert_live_code(values: &AutofillValues, title: &str) {
    assert_eq!(values.kind, ItemKind::Totp);
    assert_eq!(values.title, title);
    assert_eq!(values.fields.len(), 1, "{:?}", values.fields);
    let field = &values.fields[0];
    assert_eq!(field.name, "totp");
    assert_eq!(field.kind, FieldKind::Totp);
    let code = field.value.expose();
    assert!(
        code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()),
        "not a six-digit code"
    );
    assert!(!code.contains("otpauth"));
    let wire = serde_json::to_string(values).expect("serialize");
    assert!(!wire.contains(SEED));
    assert!(!wire.contains("otpauth"));
}

fn assert_denied(result: Result<AutofillValues, ClientError>, needle: &str) {
    let err = result.expect_err("autofill must be refused");
    assert!(
        matches!(&err, ClientError::Denied(message) if message.contains(needle) && message.contains("phishing protection")),
        "{err:?}"
    );
}

/// Marks the current version of `loc` as written by `agent`, with the
/// server stopped, without changing its encrypted bytes. The previous
/// version stays the person's, so sites added in the current one become
/// pending on the next sync (ADR 0030 §7).
async fn written_by_agent(server: &mut ServerProcess, loc: ItemLocation, agent: AgentId) {
    server.stop();
    sqlx::any::install_default_drivers();
    let url = format!("sqlite://{}", server.dir.path().join("klav.db").display());
    let pool = AnyPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .expect("open server db");
    for (sql, binds) in [
        (
            "UPDATE items SET author_agent_id = $1, \
             revision = (SELECT revision + 1 FROM vaults WHERE id = $2) WHERE id = $3",
            vec![
                agent.to_string(),
                loc.vault.to_string(),
                loc.item.to_string(),
            ],
        ),
        (
            "UPDATE vaults SET revision = revision + 1 WHERE id = $1",
            vec![loc.vault.to_string()],
        ),
    ] {
        let mut q = sqlx::query(sql);
        for bind in binds {
            q = q.bind(bind);
        }
        q.execute(&pool).await.expect(sql);
    }
    pool.close().await;
    server.restart();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_standalone_code_fills_where_its_title_names_the_page() {
    let server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut ana = account(&server, &dir).await;

    // A Google Authenticator-style standalone code whose title names the
    // site fills both as the item's whole fill and as only its code.
    let northflank = add(&mut ana, &code("Northflank", SEED)).await;
    let northflank_id = northflank.item.to_string();
    for part in [FillPart::All, FillPart::Totp] {
        let values = ana
            .autofill(
                &northflank_id,
                "https://app.northflank.com/login",
                part,
                false,
            )
            .expect("title match fills");
        assert_live_code(&values, "Northflank");
    }
    let err = ana
        .autofill(
            &northflank_id,
            "https://app.northflank.com/login",
            FillPart::Pending,
            false,
        )
        .expect_err("a standalone code has no pending password");
    assert!(matches!(err, ClientError::NotFound(_)), "{err:?}");

    // An empty code field is not a fillable value, whichever part was
    // asked, even when another plain field could fill.
    let mut empty_item = code("Empty", "");
    empty_item
        .add_field(Field::new("account", "", FieldKind::Text, "ana").expect("field"))
        .expect("add field");
    let empty = add(&mut ana, &empty_item).await;
    let empty_id = empty.item.to_string();
    for part in [FillPart::All, FillPart::Totp] {
        let err = ana
            .autofill(&empty_id, "https://empty.example/", part, true)
            .expect_err("empty code");
        assert!(
            matches!(&err, ClientError::NotFound(message) if message.contains("a one-time password")),
            "{err:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_standalone_code_fills_where_its_issuer_names_the_page() {
    let server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut ana = account(&server, &dir).await;

    // With no pinned site, the issuer of an otpauth link is evidence too;
    // look-alike and unrelated hosts are refused.
    let issuer_link = format!("otpauth://totp/ana?secret={SEED}&issuer=Acme");
    let issuer = add(&mut ana, &code("Second factor", &issuer_link)).await;
    let issuer_id = issuer.item.to_string();
    let values = ana
        .autofill(&issuer_id, "https://acme.example/", FillPart::All, false)
        .expect("issuer match fills");
    assert_live_code(&values, "Second factor");
    for url in ["https://acme.evil.example/", "https://other.example/"] {
        assert_denied(
            ana.autofill(&issuer_id, url, FillPart::All, false),
            "does not match the one-time code",
        );
    }

    // The person's explicit pick is the other path on a fillable page, but
    // never turns a non-fillable page into one.
    let values = ana
        .autofill(&issuer_id, "https://other.example/", FillPart::Totp, true)
        .expect("explicitly chosen fills on a fillable page");
    assert_live_code(&values, "Second factor");
    for url in ["http://example.com/", "file:///tmp/login.html"] {
        let err = ana
            .autofill(&issuer_id, url, FillPart::Totp, true)
            .expect_err("non-fillable page");
        assert!(
            matches!(&err, ClientError::Denied(message) if message.contains("cannot fill into")),
            "{err:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn pinned_sites_of_a_standalone_code_govern_like_a_logins() {
    let server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut ana = account(&server, &dir).await;

    // Once the person pinned sites, they govern exactly as a login's:
    // exact and subdomain fill, the parent needs the explicit pick, and
    // even a matching title cannot widen them.
    let mut pinned_item = code("Northflank", SEED);
    pinned_item
        .add_url("https://login.acme.example")
        .expect("pinned url");
    let pinned = add(&mut ana, &pinned_item).await;
    let pinned_id = pinned.item.to_string();
    for url in [
        "https://login.acme.example/",
        "https://app.login.acme.example/",
    ] {
        let values = ana
            .autofill(&pinned_id, url, FillPart::All, false)
            .expect("pinned site fills");
        assert_live_code(&values, "Northflank");
    }
    assert_denied(
        ana.autofill(&pinned_id, "https://acme.example/", FillPart::All, false),
        "not one of the addresses",
    );
    let values = ana
        .autofill(&pinned_id, "https://acme.example/", FillPart::All, true)
        .expect("parent fills when chosen");
    assert_live_code(&values, "Northflank");
    for chosen in [false, true] {
        assert_denied(
            ana.autofill(
                &pinned_id,
                "https://northflank.example/",
                FillPart::All,
                chosen,
            ),
            "not one of the addresses",
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_added_code_site_waits_for_the_person() {
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut ana = account(&server, &dir).await;

    // A site added by an agent to a code with no confirmed sites is pending:
    // the refusal says to confirm it first instead of the generic phishing one.
    let pending_loc = add(&mut ana, &code("Second factor", SEED)).await;
    let mut pending_item = ana.open_item(pending_loc).expect("open pending item");
    pending_item
        .add_url("https://agent-added.example")
        .expect("agent url");
    ana.update_item(pending_loc, &pending_item)
        .await
        .expect("add url");
    let agent = AgentId::generate();
    written_by_agent(&mut server, pending_loc, agent).await;
    ana.sync().await.expect("sync");
    let summary = ana.item_summary(pending_loc).expect("summary");
    assert_eq!(summary.author_agent_id, Some(agent));
    assert!(summary.confirmed_urls.is_empty());
    assert_eq!(summary.pending_urls, ["https://agent-added.example"]);
    let err = ana
        .autofill(
            &pending_loc.item.to_string(),
            "https://agent-added.example/",
            FillPart::All,
            false,
        )
        .expect_err("pending site");
    assert!(
        matches!(&err, ClientError::Denied(message)
            if message.contains("added to Second factor by an agent")
                && message.contains("confirm it on the item first")),
        "{err:?}"
    );
}
