//! Temporary items against the real server (ADR 0056 layer 2): plaintext
//! expiry is validated, enforced inclusively before the sweep, omitted for
//! permanent items, and hard-purged with every recoverable ciphertext.

mod common;

use common::TestServer;
use common::agent::{TestAgent, now_ms};
use common::client::Session;
use common::vault::{TestProject, TestVault, login_item};
use klav_core::ids::ItemId;
use klav_core::model::item::Item;
use klav_core::model::{MAX_ITEM_TTL_MS, MIN_ITEM_TTL_MS};
use klav_core::policy::{
    DomainPattern, Effect, HttpMethod, PathPrefix, Permission, Policy, Rule, Scope,
};
use klav_proto::agent::ProxyProfile;
use klav_proto::sync::Changes;
use klav_proto::vault::{Item as WireItem, ItemList};
use reqwest::{Method, StatusCode};
use serde_json::json;

async fn account(server: &TestServer) -> (Session, TestVault, TestProject) {
    let ana = server
        .login(&server.signup("ana@example.com", "pw").await, "laptop")
        .await;
    let vault = server.create_vault(&ana).await;
    let project = server.create_project(&ana, &vault).await;
    (ana, vault, project)
}

fn temporary(title: &str, expires_at: i64) -> Item {
    let mut item = login_item(title, "ana", "temporary-secret");
    item.set_expires_at_ms(Some(expires_at));
    item
}

async fn get_item(
    server: &TestServer,
    ana: &Session,
    vault: &TestVault,
    item: &Item,
) -> StatusCode {
    server
        .get_auth(ana, &format!("/v1/vaults/{}/items/{}", vault.id, item.id()))
        .send()
        .await
        .expect("request")
        .status()
}

async fn set_expiry(server: &TestServer, item: &Item, expires_at: Option<i64>) {
    let db = server.raw_db().await;
    sqlx::query("UPDATE items SET expires_at = $1 WHERE id = $2")
        .bind(expires_at)
        .bind(item.id().to_string())
        .execute(&db)
        .await
        .expect("update expiry");
}

#[tokio::test]
async fn create_update_and_permanent_again_validate_and_round_trip_expiry() {
    let server = TestServer::start().await;
    let (ana, vault, project) = account(&server).await;

    let health: serde_json::Value = server
        .http
        .get(server.url("/v1/health"))
        .send()
        .await
        .expect("health")
        .json()
        .await
        .expect("health json");
    assert_eq!(health["temporary_items"], true);

    // Permanent items keep NULL and omit the field in JSON.
    let permanent = login_item("Permanent", "ana", "pw");
    let (_, wire) = server.create_item(&ana, &vault, &project, &permanent).await;
    assert_eq!(wire.expires_at, None);
    assert!(
        serde_json::to_value(&wire)
            .expect("json")
            .get("expires_at")
            .is_none()
    );
    let db = server.raw_db().await;
    let stored: Option<i64> = sqlx::query_scalar("SELECT expires_at FROM items WHERE id = $1")
        .bind(permanent.id().to_string())
        .fetch_one(&db)
        .await
        .expect("expiry column");
    assert_eq!(stored, None);

    // Already expired, too short and too far out are all refused before write.
    let future = now_ms() + MIN_ITEM_TTL_MS + 5_000;
    for bad in [
        now_ms(),
        now_ms() + MIN_ITEM_TTL_MS - 1,
        now_ms() + MAX_ITEM_TTL_MS + 60_000,
    ] {
        let item = temporary("Bad", bad);
        let (_, mut body) = server.create_item_body(&ana, &vault, &project, &item).await;
        body.expires_at = Some(bad);
        let res = server
            .post_auth(&ana, &format!("/v1/vaults/{}/items", vault.id))
            .json(&body)
            .send()
            .await
            .expect("request");
        assert_eq!(res.status(), StatusCode::BAD_REQUEST, "expires_at {bad}");
    }

    // A valid temporary item round-trips the plaintext copy exactly.
    let mut item = temporary("Temporary", future);
    let (key, wire) = server.create_item(&ana, &vault, &project, &item).await;
    assert_eq!(wire.expires_at, Some(future));

    // Updating it makes it permanent again when the field is absent/NULL;
    // a later update can make it temporary again under ordinary versioning.
    item.set_expires_at_ms(None);
    let res = server
        .put_item(&ana, &vault, &project, &item, &key, 2)
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let wire: WireItem = res.json().await.expect("updated item");
    assert_eq!(wire.expires_at, None);
    let stored: Option<i64> = sqlx::query_scalar("SELECT expires_at FROM items WHERE id = $1")
        .bind(item.id().to_string())
        .fetch_one(&db)
        .await
        .expect("expiry column");
    assert_eq!(stored, None);

    item.set_expires_at_ms(Some(future));
    let res = server
        .put_item(&ana, &vault, &project, &item, &key, 3)
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let wire: WireItem = res.json().await.expect("updated item");
    assert_eq!(wire.expires_at, Some(future));
}

async fn access(
    server: &TestServer,
    agent: &TestAgent,
    item: ItemId,
    permission: &str,
) -> reqwest::Response {
    let claims = if permission == "proxy" {
        json!({"domain": "example.com", "method": "GET", "path": "/"})
    } else {
        json!({"domain": "example.com"})
    };
    let body = json!({
        "item_id": item,
        "permission": permission,
        "reason": "use the credential",
        "claims": claims,
    });
    server
        .agent_call(agent, Method::POST, "/v1/agent/access", Some(&body))
        .await
}

#[tokio::test]
async fn expiry_is_inclusive_for_human_agent_proxy_and_attachment_reads() {
    let server = TestServer::start().await;
    let (ana, vault, project) = account(&server).await;
    let expires_at = now_ms() + MIN_ITEM_TTL_MS + 5_000;
    let item = temporary("Expiring", expires_at);
    let (item_key, _) = server.create_item(&ana, &vault, &project, &item).await;
    let attachment = server
        .upload_attachment(&ana, &vault, &project, item.id(), b"file", true)
        .await;

    // A project grant allows an ordinary agent read (`fill`); a per-item
    // version-2 grant allows a proxy read (`proxy`). Both are live before
    // expiry, so the refusal below is expiry rather than policy.
    let agent = TestAgent::new();
    server
        .register_agent_ok(&agent, "ana@example.com", "agent")
        .await;
    let policy = Policy {
        rules: vec![Rule::new(Permission::Fill, Effect::Allow)],
        expires_at: None,
    };
    let grant = TestServer::build_grant(&ana, &agent, 1, policy, &[(&vault, &project)]);
    assert_eq!(
        server.post_grant(&ana, &agent, &grant).await.status(),
        StatusCode::OK
    );

    let proxy = TestAgent::new();
    server
        .register_agent_ok(&proxy, "ana@example.com", "proxy")
        .await;
    let mut proxy_rule = Rule::new(Permission::Proxy, Effect::Allow);
    proxy_rule.scope = Scope {
        items: vec![item.id()],
        domains: vec![DomainPattern::parse("example.com").expect("domain")],
        methods: vec![HttpMethod::parse("GET").expect("method")],
        path_prefixes: vec![PathPrefix::parse("/").expect("path")],
        ..Scope::default()
    };
    let mut proxy_rules = vec![proxy_rule];
    proxy_rules.extend(
        [Permission::Reveal, Permission::Inject, Permission::Fill]
            .into_iter()
            .map(|permission| Rule::new(permission, Effect::Deny)),
    );
    let proxy_policy = Policy {
        rules: proxy_rules,
        expires_at: None,
    };
    let profile = ProxyProfile {
        name: "example".into(),
        item_id: Some(item.id()),
        field: None,
        header: "authorization".into(),
        prefix: "Bearer ".into(),
        upstream: "https://example.com".into(),
        rate_per_minute: None,
        mcp: None,
        tunnel: None,
        pg: None,
        oauth: None,
        caller_only: false,
        auth_none: false,
        bridge: None,
        request_timeout_secs: None,
    };
    let proxy_grant = TestServer::build_item_grant(
        &ana,
        &proxy,
        1,
        proxy_policy,
        &[(&vault, &project, item.id(), &item_key)],
        vec![profile],
    );
    let res = server.post_grant(&ana, &proxy, &proxy_grant).await;
    let status = res.status();
    let body = res.text().await.unwrap_or_default();
    assert_eq!(status, StatusCode::OK, "{body}");

    let res = access(&server, &agent, item.id(), "fill").await;
    let status = res.status();
    let body = res.text().await.unwrap_or_default();
    assert_eq!(status, StatusCode::OK, "fill: {body}");
    let res = access(&server, &proxy, item.id(), "proxy").await;
    let status = res.status();
    let body = res.text().await.unwrap_or_default();
    assert_eq!(status, StatusCode::OK, "proxy: {body}");

    // Expiry is inclusive: exactly expires_at is already expired.
    set_expiry(&server, &item, Some(now_ms())).await;
    assert_eq!(
        get_item(&server, &ana, &vault, &item).await,
        StatusCode::NOT_FOUND
    );
    let list: ItemList = server
        .get_auth(&ana, &format!("/v1/vaults/{}/items", vault.id))
        .send()
        .await
        .expect("request")
        .json()
        .await
        .expect("list");
    assert!(list.items.iter().all(|i| i.id != item.id()));

    // The attachment is not a back door around the item's expiry.
    for suffix in ["", "/content?offset=0"] {
        let res = server
            .get_auth(
                &ana,
                &format!("/v1/vaults/{}/attachments/{attachment}{suffix}", vault.id),
            )
            .send()
            .await
            .expect("request");
        assert_eq!(res.status(), StatusCode::NOT_FOUND, "{suffix}");
    }

    // Agent item listings omit it, and both agent and proxy access fail closed.
    let items: klav_proto::agent::AgentItems = server
        .agent_call(&agent, Method::GET, "/v1/agent/items", None)
        .await
        .json()
        .await
        .expect("agent items");
    assert!(
        items
            .projects
            .iter()
            .all(|p| p.items.iter().all(|i| i.id != item.id()))
    );
    assert_eq!(
        access(&server, &agent, item.id(), "fill").await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        access(&server, &proxy, item.id(), "proxy").await.status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn the_purge_hard_deletes_ciphertext_history_and_attachments() {
    let server = TestServer::start().await;
    let (ana, vault, project) = account(&server).await;
    let expires_at = now_ms() + MIN_ITEM_TTL_MS + 5_000;
    let mut item = temporary("Purge me", expires_at);
    let (key, _) = server.create_item(&ana, &vault, &project, &item).await;
    item.set_expires_at_ms(Some(expires_at + 1_000));
    assert_eq!(
        server
            .put_item(&ana, &vault, &project, &item, &key, 2)
            .await
            .status(),
        StatusCode::OK
    );
    let attachment = server
        .upload_attachment(
            &ana,
            &vault,
            &project,
            item.id(),
            b"attachment ciphertext",
            true,
        )
        .await;
    let file = server
        .data_dir
        .path()
        .join("data/attachments")
        .join(vault.id.to_string())
        .join(attachment.to_string());
    assert!(file.exists());

    // Before expiry the deterministic sweep leaves it alone; once due it is
    // a hard purge, not a move to Trash.
    let report = server
        .server_handle()
        .purge_expired(now_ms())
        .await
        .expect("purge");
    assert_eq!(report.temporary_items, 0);
    set_expiry(&server, &item, Some(now_ms())).await;
    let report = server
        .server_handle()
        .purge_expired(now_ms())
        .await
        .expect("purge");
    assert_eq!(report.temporary_items, 1);

    let db = server.raw_db().await;
    type ItemPurgeRow = (
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<i64>,
        Option<i64>,
        Option<i64>,
    );
    let row: ItemPurgeRow = sqlx::query_as(
        "SELECT wrapped_key, overview, details, expires_at, trashed_at, purged_at FROM items WHERE id = $1",
    )
    .bind(item.id().to_string())
    .fetch_one(&db)
    .await
    .expect("item row");
    assert_eq!(row.0, None, "item key ciphertext gone");
    assert_eq!(row.1, None, "overview ciphertext gone");
    assert_eq!(row.2, None, "details ciphertext gone");
    assert_eq!(row.3, None, "plaintext expiry cleared in the tombstone");
    assert_eq!(row.4, None, "hard purge never goes through Trash");
    assert!(row.5.is_some(), "purge tombstone remains for sync");
    let versions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM item_versions WHERE item_id = $1")
        .bind(item.id().to_string())
        .fetch_one(&db)
        .await
        .expect("versions");
    assert_eq!(versions, 0, "historical ciphertext gone");
    let attachment_row: (Option<Vec<u8>>, Option<i64>) =
        sqlx::query_as("SELECT wrapped_key, deleted_at FROM attachments WHERE id = $1")
            .bind(attachment.to_string())
            .fetch_one(&db)
            .await
            .expect("attachment row");
    assert_eq!(attachment_row.0, None);
    assert!(attachment_row.1.is_some());
    assert!(!file.exists(), "attachment bytes removed from disk");

    // The next delta carries the ordinary hard-purge tombstone, not ciphertext.
    let changes: Changes = server
        .get_auth(&ana, &format!("/v1/vaults/{}/changes?since=0", vault.id))
        .send()
        .await
        .expect("request")
        .json()
        .await
        .expect("changes");
    let tombstone = changes
        .items
        .iter()
        .find(|i| i.id == item.id())
        .expect("tombstone");
    assert!(tombstone.purged_at.is_some());
    assert!(tombstone.overview.is_none() && tombstone.details.is_none());
}
