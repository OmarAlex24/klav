//! The Postgres listener end to end (ADR 0052 layer 15, §6, §9.6, §15): a
//! real `klav-server` with the account's `pg_guard` switch turned on by the
//! person's grant, two Postgres profiles granted with the client's own
//! `--preset postgres` spec (one asking for writes, one `--read-only`), an
//! issuer starting a sandbox with both, the forwarder's own code
//! (`klav_forward::pg`) listening on loopback, and real `psql` against a
//! real PostgreSQL through the proxy's wire (layer 12).
//!
//! What it checks:
//! - `psql` connects with `sslmode=disable` and with libpq's default, with
//!   no password at all (`-w`): the proxy answers `AuthenticationOk` at
//!   once (§15);
//! - a `SELECT` runs; a `DELETE` asks, the person's client opens the
//!   sealed statement (`0x29`) from the server, sees the exact SQL, approves
//!   it once, and the `DELETE` runs;
//! - the `--read-only` profile refuses the same `DELETE` with `42501`;
//! - the proxy reports what it found of `dblink` and `postgres_fdw`;
//! - once the sandbox is stopped, `psql` reads the proxy's refusal.
//!
//! The database is the CI's (`test (postgres)`, `KLAV_TEST_DATABASE_URL`),
//! behind layer 12's TLS shim for `upstream.test`. Without it, or without
//! `psql`, the test says so and passes, unless `KLAV_PG_PROXY_REQUIRE_POSTGRES=1`
//! (both are then required).

use std::sync::Arc;
use std::sync::atomic::AtomicI64;
use std::time::Duration;

use klav_client::issuers::IssuerSpec;
use klav_client::proxy_admin::{PairingCheck, PgSpec, ProxyCredentialSpec, SealedStatement};
use klav_core::crypto::channel::TlsSigner;
use klav_core::crypto::sandbox::decode_package;
use klav_core::model::item::{Item, ItemKind};
use klav_forward::forward::Proxy;
use klav_proto::agent::{PgTls, PgTransport};
use klav_sdk::sandbox as issuer_api;

use crate::channel::ChannelLimits;
use crate::channel_e2e_tests::{serve_limited, upstream_client};
use crate::e2e_tests::common::ServerProcess;
use crate::pg::e2e_tests::{Db, direct_upstream, tls_shim};
use crate::sandbox_e2e_tests::{Manual, URL, account, real_now, register, request};

/// `psql`, if this machine has it: `KLAV_PSQL`, else the first in `PATH`.
#[allow(clippy::print_stderr)]
fn psql() -> Option<std::path::PathBuf> {
    let required = std::env::var("KLAV_PG_PROXY_REQUIRE_POSTGRES").as_deref() == Ok("1");
    let found = std::env::var_os("KLAV_PSQL")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("PATH").and_then(|path| {
                std::env::split_paths(&path)
                    .map(|d| d.join("psql"))
                    .find(|p| p.is_file())
            })
        });
    if found.is_none() {
        assert!(
            !required,
            "KLAV_PG_PROXY_REQUIRE_POSTGRES=1 but psql is not installed"
        );
        eprintln!("psql is not installed: the Postgres listener's end-to-end test skips");
    }
    found
}

/// What `psql` printed and whether it succeeded.
struct Ran {
    ok: bool,
    stdout: String,
    stderr: String,
}

/// Runs `psql URL -c SQL` with nothing of this machine's environment: no
/// password file, no `PGPASSWORD`, `-w` (never ask for one) and `-X` (no
/// `.psqlrc`). A password request fails it, so success means the proxy
/// answered `AuthenticationOk` without one.
async fn run_psql(psql: &std::path::Path, url: &str, sql: &str) -> Ran {
    let mut cmd = tokio::process::Command::new(psql);
    cmd.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("PGPASSFILE", "/nonexistent/klav-no-pgpass")
        .env("PGCONNECT_TIMEOUT", "20")
        .args([
            "-X",
            "-w",
            "-A",
            "-t",
            "-v",
            "ON_ERROR_STOP=1",
            "-v",
            "VERBOSITY=verbose",
        ])
        .arg(url)
        .arg("-c")
        .arg(sql)
        .kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_secs(180), cmd.output())
        .await
        .expect("psql finishes")
        .expect("psql runs");
    Ran {
        ok: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).trim().to_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).trim().to_owned(),
    }
}

/// A login item with `role` in `username` and `password` as its main
/// secret.
async fn db_item(ana: &mut klav_client::Unlocked, title: &str, role: &str, password: &str) {
    let vault = ana.find_vault("Personal").expect("vault");
    let project = ana.find_project(vault, "General").expect("project");
    let mut item = Item::from_template(ItemKind::Login, title).expect("item");
    item.field_mut("username")
        .expect("username")
        .set_value(role)
        .expect("set");
    item.field_mut("password")
        .expect("password")
        .set_value(password)
        .expect("set");
    ana.add_item(vault, project, &item).await.expect("add item");
}

/// What `--preset postgres --pg-direct upstream.test:PORT --pg-database DB`
/// makes, with `--read-only` when `read_only`.
fn pg_spec(profile: &str, port: u16, database: &str, read_only: bool) -> ProxyCredentialSpec {
    ProxyCredentialSpec {
        profile: profile.into(),
        pg: Some(PgSpec {
            transport: PgTransport::Direct {
                host: "upstream.test".into(),
                port,
            },
            databases: vec![database.into()],
            user_field: "username".into(),
            tls: PgTls::VerifyFull,
            write_item: None,
            allow_cleartext: false,
            read_only,
        }),
        ..ProxyCredentialSpec::default()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn psql_reads_a_delete_asks_with_its_exact_sql_and_a_read_only_profile_refuses_it() {
    let Some(mut db) = Db::new().await else {
        return;
    };
    let Some(psql) = psql() else {
        db.drop_all().await;
        return;
    };
    let shim = tls_shim(db.admin.addr).await;
    let server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut ana = account(&server, &dir).await;
    db_item(&mut ana, "App DB", &db.owner, &db.owner_pw).await;
    db_item(&mut ana, "App DB reader", &db.reader, &db.reader_pw).await;
    let proxy = register(&server, &dir, "klav-proxy").await;
    let prepared = ana
        .prepare_proxy_use(Some("klav-proxy"))
        .await
        .expect("use");
    ana.commit_proxy_use(prepared).await.expect("use");

    // The first Postgres profile turns the account's `pg_guard` on.
    assert_eq!(ana.pg_guard_state().await.expect("switch"), Some(false));
    for (item, spec) in [
        ("App DB", pg_spec("app", shim, &db.name, false)),
        ("App DB reader", pg_spec("ro", shim, &db.name, true)),
    ] {
        let prepared = ana
            .prepare_proxy_grant(item, &spec, PairingCheck::InPrompt)
            .await
            .expect("grant");
        let view = prepared.view().clone();
        assert!(
            view.warnings
                .iter()
                .any(|w| w.contains("reads every row the item's database role can read")),
            "{:?}",
            view.warnings
        );
        prepared.require_updated_devices(true).expect("ack");
        assert!(
            ana.commit_proxy_change(prepared)
                .await
                .expect("grant")
                .complete()
        );
    }
    assert_eq!(ana.pg_guard_state().await.expect("switch"), Some(true));
    let mut t3 = register(&server, &dir, "t3-code").await;
    let prepared = ana
        .prepare_issuer_add(
            "t3-code",
            &IssuerSpec {
                profiles: vec!["app".into(), "ro".into()],
                url: URL.into(),
                max_live: Some(2),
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
    let (state, port, addr, _stop) = serve_limited(
        proxy,
        clock,
        dir.path().join("proxy.sandbox-store"),
        upstream_client(),
        ChannelLimits::default(),
        None,
    )
    .await;
    state.pg().set_upstream(direct_upstream());
    state.refresh().await.expect("refresh");
    assert!(
        state.pg().guard_on(),
        "the proxy reads pg_guard from the server"
    );

    // The sandbox, with both profiles; its forwarder learns them at the claim.
    let started = issuer_api::start(&mut t3, port, &request("chat-pg", &["app", "ro"]))
        .await
        .expect("start");
    let package = decode_package(&started.package).expect("package");
    // The issuer learns which profiles are Postgres ones (`klav sandbox
    // start` names their variables).
    let kinds = issuer_api::profile_kinds_at(&t3, &issuer_api::ProxyRoute::Local { port })
        .await
        .expect("kinds");
    let pg_names: Vec<&str> = kinds.pg.iter().map(|l| l.profile.as_str()).collect();
    assert_eq!(pg_names, ["app", "ro"]);
    let forwarder = Arc::new(
        Proxy::new(
            &format!("tls://{addr}"),
            package.proxy_pin,
            TlsSigner::channel_key(),
        )
        .expect("proxy"),
    );
    let bound = forwarder.claim(&package).await.expect("claimed");
    let listed = bound.pg.clone().expect("the proxy lists Postgres profiles");
    let names: Vec<&str> = listed.iter().map(|l| l.profile.as_str()).collect();
    assert_eq!(names, ["app", "ro"]);
    assert!(listed.iter().all(|l| l.databases == [db.name.clone()]));
    assert!(bound.http_profiles().is_empty());

    let probe = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let base = probe.local_addr().expect("addr").port();
    drop(probe);
    let slots = Arc::new(tokio::sync::Semaphore::new(klav_forward::pg::MAX_SESSIONS));
    let mut listeners = Vec::new();
    for (listener, tcp) in klav_forward::pg::bind(base, &listed).await {
        let tcp = tcp.unwrap_or_else(|| panic!("{} listens: {:?}", listener.profile, listener.off));
        tokio::spawn(klav_forward::pg::serve(
            tcp,
            listener.profile.clone(),
            Arc::clone(&forwarder),
            Arc::clone(&slots),
        ));
        listeners.push(listener);
    }
    let app = listeners[0].url(&db.name).expect("app url");
    let ro = listeners[1].url(&db.name).expect("ro url");
    assert!(app.ends_with("?sslmode=disable"), "{app}");
    assert!(!app.contains(&db.owner_pw) && !app.contains(&db.owner));
    let env = klav_forward::pg::env_lines(&listeners);
    assert!(
        env.contains("export KLAV_FORWARD_APP_DATABASE_URL="),
        "{env}"
    );
    assert!(!env.contains(&db.owner_pw) && !env.contains(&db.reader_pw));

    // A read, with `sslmode=disable` and with libpq's default (`prefer`,
    // which the proxy answers `N`): no password asked either way.
    let read = run_psql(&psql, &app, "SELECT count(*) FROM t").await;
    assert!(read.ok, "{}", read.stderr);
    assert_eq!(read.stdout, "3");
    let prefer = app.trim_end_matches("?sslmode=disable");
    let read = run_psql(&psql, prefer, "SELECT v FROM t WHERE id = 2").await;
    assert!(read.ok, "{}", read.stderr);
    assert_eq!(read.stdout, "b");

    // A write asks: the person sees the exact SQL from the sealed
    // statement, approves it once, and the held DELETE runs.
    let deleting = {
        let (psql, app) = (psql.clone(), app.clone());
        tokio::spawn(async move { run_psql(&psql, &app, "DELETE FROM t WHERE id = 1").await })
    };
    let pending = {
        let mut found = None;
        for _ in 0..120 {
            if let Some(a) = ana
                .approvals(false)
                .await
                .expect("approvals")
                .into_iter()
                .next()
            {
                found = Some(a);
                break;
            }
            if deleting.is_finished() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        match found {
            Some(a) => a,
            None if deleting.is_finished() => {
                let ran = deleting.await.expect("psql");
                panic!(
                    "the DELETE ended before its approval reached the person: {} {}",
                    ran.stdout, ran.stderr
                );
            }
            None => panic!("the DELETE's approval never reached the person"),
        }
    };
    let pg = pending.pg.clone().expect("a SQL statement's approval");
    assert_eq!(pg.class, Some(klav_core::policy::SqlClass::Write));
    assert_eq!(pg.verbs, ["DELETE"]);
    assert_eq!(pg.database, db.name);
    match ana
        .approval_sealed_statement(pending.id)
        .await
        .expect("sealed statement")
    {
        Some(SealedStatement::Opened(s)) => {
            assert_eq!(s.statement(), b"DELETE FROM t WHERE id = 1");
            assert_eq!(s.database(), db.name);
        }
        other => panic!("the exact statement: {}", other.is_some()),
    }
    ana.decide_approval(pending.id, true, None, &pending.request_digest)
        .await
        .expect("approve once");
    let deleted = deleting.await.expect("psql");
    assert!(deleted.ok, "{}", deleted.stderr);
    assert_eq!(db.count().await, 2);

    // The read-only profile refuses it outright, with SQLSTATE 42501.
    let refused = run_psql(&psql, &ro, "DELETE FROM t WHERE id = 2").await;
    assert!(!refused.ok);
    assert!(refused.stderr.contains("42501"), "{}", refused.stderr);
    assert_eq!(db.count().await, 2);
    // Reads still work there.
    let read = run_psql(&psql, &ro, "SELECT count(*) FROM t").await;
    assert!(read.ok, "{}", read.stderr);
    assert_eq!(read.stdout, "2");

    // What the proxy found of dblink and postgres_fdw: nothing, checked.
    let live = forwarder.status().await.expect("live");
    let app_listed = live
        .pg
        .expect("listed")
        .into_iter()
        .find(|l| l.profile == "app")
        .expect("app");
    assert_eq!(app_listed.extensions.get(&db.name), Some(&Vec::new()));

    // The issuer stops the sandbox: the proxy refuses the upgrade, and
    // `psql` reads why (the forwarder's one ErrorResponse), whether it
    // starts with an SSLRequest or not.
    issuer_api::stop(&t3, port, package.sandbox_id)
        .await
        .expect("stop");
    for url in [app.as_str(), prefer] {
        let refused = run_psql(&psql, url, "SELECT 1").await;
        assert!(!refused.ok);
        assert!(
            refused.stderr.contains("FATAL:  Klav:") && refused.stderr.contains("HINT:"),
            "{}",
            refused.stderr
        );
        assert!(
            refused.stderr.contains("klav_sandbox_revoked"),
            "{}",
            refused.stderr
        );
    }
    db.drop_all().await;
}
