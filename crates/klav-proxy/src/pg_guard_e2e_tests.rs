//! The sealed statement end to end (ADR 0052 §9.6, §10; layer 14): a real
//! `klav-server` with the account's `pg_guard` switch turned on by the
//! person's client, a `v: 5` grant with a Postgres profile, the proxy's
//! access for one `DELETE` with its `pg_sql` digest, the statement sealed to
//! the account (kind `0x29`) and uploaded with the SDK, the person's client
//! that sees the approval only then, reads the blob, and approves it, and
//! `klav log verify` over the whole chain. The Postgres wire is layer 12's.

use klav_client::item_grants::ItemGrantRequest;
use klav_client::proxy_admin::SealedStatement;
use klav_core::crypto::identity::PublicIdentity;
use klav_core::crypto::pg::{PgStatement, seal_pg_statement};
use klav_core::ids::ApprovalId;
use klav_core::policy::{DomainPattern, Effect, Permission, Policy, Rule, Scope, SqlClass};
use klav_proto::agent::{PgProfile, PgTls, PgTransport, ProxyProfile};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

use crate::e2e_tests::common::ServerProcess;
use crate::sandbox_e2e_tests::{account, register_with_code};

const DB: &str = "db.example.com";

#[tokio::test]
async fn a_sealed_statement_reaches_the_person_and_the_log_verifies() {
    let server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut ana = account(&server, &dir).await;
    let (proxy, pairing) = register_with_code(&server, &dir, "klav-proxy").await;
    assert_eq!(ana.pg_guard_state().await.expect("switch"), Some(false));
    assert!(ana.turn_pg_guard_on().await.expect("switch").pg_guard);
    assert!(ana.pg_guard_switch().await.expect("switch"));
    let loc = ana.find_item("Northflank").expect("item");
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
            scope: scope(vec![SqlClass::Write, SqlClass::Admin]),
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
            },
            &pairing,
        )
        .await
        .expect("grant");
    assert!(report.complete());
    let mut proxy = proxy;
    let me = proxy.me().await.expect("me");
    assert_eq!(me.pg_guard, Some(true));
    let account_identity =
        PublicIdentity::decode(me.account_public_identity.as_bytes()).expect("identity");

    let access = |claims: Value, approval: Option<ApprovalId>| {
        let mut body = json!({
            "item_id": loc.item, "permission": "proxy", "reason": "clean up a row",
            "claims": claims,
        });
        if let Some(id) = approval {
            body["approval_id"] = id.to_string().into();
        }
        serde_json::to_vec(&body).expect("body")
    };
    // The session: a read, allowed.
    let res = proxy
        .send(
            Method::POST,
            "/v1/agent/access",
            Some(&access(json!({"domain": DB, "pg_database": "app"}), None)),
        )
        .await
        .expect("access");
    assert_eq!(res.status(), StatusCode::OK);

    // One `DELETE` with a parameter: its digest in the claims, its SQL
    // sealed to the account.
    let params: [Option<&[u8]>; 1] = [Some(b"42")];
    let statement = PgStatement {
        database: "app",
        statement: b"DELETE FROM sessions WHERE id = $1",
        param_formats: &[],
        params: &params,
    };
    let digest = klav_core::crypto::mcp::digest_text(
        &statement.digest(proxy.id(), loc.item).expect("digest"),
    );
    let claims = json!({"domain": DB, "pg_database": "app", "pg_class": "write",
                        "pg_verbs": ["DELETE"], "pg_sql": digest});
    let res = proxy
        .send(
            Method::POST,
            "/v1/agent/access",
            Some(&access(claims.clone(), None)),
        )
        .await
        .expect("access");
    assert_eq!(res.status(), StatusCode::ACCEPTED);
    let pending: Value = res.json().await.expect("pending");
    let id: ApprovalId = pending["pending_approval_id"]
        .as_str()
        .expect("id")
        .parse()
        .expect("id");
    // Hidden from the person until the sealed SQL arrives.
    assert!(
        ana.approvals(true)
            .await
            .expect("approvals")
            .iter()
            .all(|a| a.id != id)
    );
    let blob = seal_pg_statement(
        &account_identity,
        me.account_id,
        proxy.id(),
        loc.item,
        &statement,
    )
    .expect("seal");
    proxy.upload_sealed(id, &blob).await.expect("upload");
    match proxy.upload_sealed(id, &blob).await {
        Err(klav_client::ClientError::Api { status: 409, .. }) => {}
        other => panic!("a second upload: {other:?}"),
    }
    // Now the person sees it, and the blob the device opens.
    let view = ana.find_approval(&id.to_string()).await.expect("listed");
    assert_eq!(
        ana.approval_sealed_blob(id).await.expect("blob"),
        Some(blob.clone())
    );
    // The device opens it and checks it against the digest it signs.
    match ana.approval_sealed_statement(id).await.expect("opened") {
        Some(SealedStatement::Opened(opened)) => {
            assert_eq!(opened.database(), "app");
            assert_eq!(opened.statement(), b"DELETE FROM sessions WHERE id = $1");
            assert_eq!(opened.params(), vec![Some(&b"42"[..])]);
        }
        other => panic!("the sealed statement: {other:?}"),
    }
    ana.decide_approval(id, true, None, &view.request_digest)
        .await
        .expect("approve");
    // Decided: the server no longer holds the SQL.
    assert_eq!(ana.approval_sealed_blob(id).await.expect("blob"), None);
    let res = proxy
        .send(
            Method::POST,
            "/v1/agent/access",
            Some(&access(claims, Some(id))),
        )
        .await
        .expect("access");
    assert_eq!(res.status(), StatusCode::OK);

    // Another `DELETE`, approved for a while: a third with other SQL
    // passes under the lease. A statement sealed for another approval's
    // digest is a security error on the device.
    let ask = |sql: &'static [u8]| {
        let statement = PgStatement {
            database: "app",
            statement: sql,
            param_formats: &[],
            params: &[],
        };
        let digest = klav_core::crypto::mcp::digest_text(
            &statement.digest(proxy.id(), loc.item).expect("digest"),
        );
        let blob = seal_pg_statement(
            &account_identity,
            me.account_id,
            proxy.id(),
            loc.item,
            &statement,
        )
        .expect("seal");
        (digest, blob)
    };
    let pending_for = |res: reqwest::Response| async move {
        assert_eq!(res.status(), StatusCode::ACCEPTED);
        let v: Value = res.json().await.expect("pending");
        v["pending_approval_id"]
            .as_str()
            .expect("id")
            .parse::<ApprovalId>()
            .expect("id")
    };
    let verb = |verb: &str, digest: &str| {
        json!({"domain": DB, "pg_database": "app", "pg_class": "write",
               "pg_verbs": [verb], "pg_sql": digest})
    };
    let (digest, right_blob) = ask(b"DELETE FROM sessions WHERE expired");
    let (_, wrong_blob) = ask(b"DROP TABLE sessions");
    // A statement sealed for another approval's digest: a security error
    // on the device, shown as tampered on the card (T292), and the decision
    // that signs refuses to approve it; it can still be denied.
    let (swapped_digest, _) = ask(b"DELETE FROM sessions WHERE swapped");
    let swapped = pending_for(
        proxy
            .send(
                Method::POST,
                "/v1/agent/access",
                Some(&access(verb("DELETE", &swapped_digest), None)),
            )
            .await
            .expect("access"),
    )
    .await;
    proxy
        .upload_sealed(swapped, &wrong_blob)
        .await
        .expect("upload");
    match ana.approval_sealed_statement(swapped).await {
        Err(klav_client::ClientError::Security(_)) => {}
        other => panic!("a swapped statement: {other:?}"),
    }
    let view = ana
        .find_approval(&swapped.to_string())
        .await
        .expect("listed");
    assert_eq!(
        view.pg.as_ref().map(|p| p.state),
        Some(klav_client::pg_approval::PgStatementState::Tampered)
    );
    match ana
        .decide_approval(swapped, true, None, &view.request_digest)
        .await
    {
        Err(klav_client::ClientError::Security(_)) => {}
        other => panic!("approving a swapped statement: {other:?}"),
    }
    assert_eq!(
        ana.approval_statement_view(swapped)
            .await
            .expect("view")
            .problem,
        Some(klav_client::proxy_admin::SealedProblem::Tampered)
    );
    ana.decide_approval(swapped, false, None, &view.request_digest)
        .await
        .expect("deny the swapped statement");
    // The right statement, shown and checked, is approved for a while.
    let leased = pending_for(
        proxy
            .send(
                Method::POST,
                "/v1/agent/access",
                Some(&access(verb("DELETE", &digest), None)),
            )
            .await
            .expect("access"),
    )
    .await;
    proxy
        .upload_sealed(leased, &right_blob)
        .await
        .expect("upload");
    let view = ana
        .find_approval(&leased.to_string())
        .await
        .expect("listed");
    let pg = view.pg.as_ref().expect("a SQL card");
    assert_eq!(pg.state, klav_client::pg_approval::PgStatementState::Shown);
    assert_eq!(
        pg.sql.as_deref(),
        Some("DELETE FROM sessions WHERE expired")
    );
    assert!(pg.can_lease);
    ana.decide_approval(
        leased,
        true,
        Some(std::time::Duration::from_secs(600)),
        &view.request_digest,
    )
    .await
    .expect("approve for a while");
    let (other, _) = ask(b"DELETE FROM sessions WHERE id = 7");
    let res = proxy
        .send(
            Method::POST,
            "/v1/agent/access",
            Some(&access(verb("DELETE", &other), None)),
        )
        .await
        .expect("access");
    assert_eq!(
        res.status(),
        StatusCode::OK,
        "the lease covers another DELETE"
    );
    // An `UPDATE` asks, too large to show, and is denied.
    let (update, _) = ask(b"UPDATE sessions SET expired = true");
    let denied = pending_for(
        proxy
            .send(
                Method::POST,
                "/v1/agent/access",
                Some(&access(verb("UPDATE", &update), None)),
            )
            .await
            .expect("access"),
    )
    .await;
    proxy
        .upload_sealed(denied, &klav_proto::agent::SEALED_TOO_LARGE)
        .await
        .expect("upload");
    assert!(matches!(
        ana.approval_sealed_statement(denied).await.expect("marker"),
        Some(SealedStatement::TooLarge)
    ));
    let view = ana
        .find_approval(&denied.to_string())
        .await
        .expect("listed");
    // Too large to show: approving it is refused, only "Deny" works.
    match ana
        .decide_approval(denied, true, None, &view.request_digest)
        .await
    {
        Err(klav_client::ClientError::Invalid(m)) => assert!(m.contains("only be denied"), "{m}"),
        other => panic!("approving a statement too large to show: {other:?}"),
    }
    assert_eq!(
        ana.approval_statement_view(denied)
            .await
            .expect("view")
            .problem,
        Some(klav_client::proxy_admin::SealedProblem::TooLarge)
    );
    ana.decide_approval(denied, false, None, &view.request_digest)
        .await
        .expect("deny");
    assert_eq!(ana.approval_sealed_blob(denied).await.expect("blob"), None);

    // An admin statement is approved once or not at all: never for a while
    // (ADR 0052 §13 #11), whatever the server would take.
    let grant_sql: &'static [u8] = b"GRANT ALL ON sessions TO PUBLIC";
    let statement = PgStatement {
        database: "app",
        statement: grant_sql,
        param_formats: &[],
        params: &[],
    };
    let admin_digest = klav_core::crypto::mcp::digest_text(
        &statement.digest(proxy.id(), loc.item).expect("digest"),
    );
    let admin_blob = seal_pg_statement(
        &account_identity,
        me.account_id,
        proxy.id(),
        loc.item,
        &statement,
    )
    .expect("seal");
    let admin = proxy
        .send(
            Method::POST,
            "/v1/agent/access",
            Some(&access(
                json!({"domain": DB, "pg_database": "app", "pg_class": "admin",
                       "pg_verbs": ["GRANT"], "pg_sql": admin_digest}),
                None,
            )),
        )
        .await
        .expect("access");
    let admin = pending_for(admin).await;
    proxy
        .upload_sealed(admin, &admin_blob)
        .await
        .expect("upload");
    let view = ana.find_approval(&admin.to_string()).await.expect("listed");
    match ana
        .decide_approval(
            admin,
            true,
            Some(std::time::Duration::from_secs(600)),
            &view.request_digest,
        )
        .await
    {
        Err(klav_client::ClientError::Invalid(m)) => {
            assert!(m.contains("never covers admin"), "{m}")
        }
        other => panic!("a lease on an admin statement: {other:?}"),
    }
    ana.decide_approval(admin, false, None, &view.request_digest)
        .await
        .expect("deny");

    // The person's log verifies, Postgres claims and all.
    ana.verify_audit().await.expect("the chain verifies");
}
