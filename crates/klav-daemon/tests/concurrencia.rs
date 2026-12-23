//! `klavd` against a server that hangs or lies: `status` and `lock` never
//! wait for a request stuck on the network, locking cancels it, and a
//! rollback is a warning that keeps the local copy (ADR 0030, layer 10).

mod common;

use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use common::ServerProcess;
use klav_client::ops::{ItemView, SecretText};
use klav_client::{Home, ItemFilter, ItemSummary, SignupRequest, SyncReport, VaultSummary, signup};
use klav_core::crypto::kdf::MasterPassword;
use klav_core::model::item::{Item, ItemKind};
use klav_daemon::client::DaemonClient;
use klav_daemon::protocol::{DaemonStatus, ErrorCode, Request};
use klav_daemon::{Config, serve};

const PASSWORD: &str = "correct horse battery staple";
const SECRET: &str = "MARKER-concurrency-github-password";

async fn account(server: &ServerProcess, home: &Home) -> klav_client::Unlocked {
    let (unlocked, _kit) = signup(
        home,
        SignupRequest {
            server: server.url.clone(),
            email: "ana@example.com".into(),
            password: MasterPassword::new(PASSWORD),
            device_name: "laptop".into(),
            device_kind: klav_proto::auth::DeviceKind::Cli,
            invite: None,
        },
    )
    .await
    .expect("sign-up");
    unlocked
}

async fn daemon(home: &Home) -> tokio::sync::oneshot::Sender<()> {
    daemon_syncing_after(home, klav_daemon::SYNC_AFTER).await
}

async fn daemon_syncing_after(
    home: &Home,
    sync_after: Duration,
) -> tokio::sync::oneshot::Sender<()> {
    let config = Config {
        home: home.clone(),
        idle_lock: Duration::from_secs(600),
        touch_id: false,
        sync_after,
        build: None,
    };
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let daemon = tokio::spawn(serve(config, async {
        let _ = stopped.await;
    }));
    wait_until_listening(home, &daemon).await;
    stop
}

/// Waits until the in-process `klavd` answers on its socket. A fixed few
/// seconds of polling for the socket file were not enough on a loaded
/// machine: the loop gave up without a word and the next connection failed.
/// The bound is generous, and a `klavd` that stopped first fails at once.
async fn wait_until_listening(home: &Home, daemon: &tokio::task::JoinHandle<Result<(), String>>) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while DaemonClient::connect(home).await.is_none() {
        assert!(!daemon.is_finished(), "klavd stopped before it listened");
        assert!(
            tokio::time::Instant::now() < deadline,
            "klavd did not listen on {} within 60 s",
            home.socket_path().display()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn client(home: &Home) -> DaemonClient {
    DaemonClient::connect(home).await.expect("klavd")
}

async fn unlock(home: &Home) -> (DaemonStatus, Vec<String>) {
    client(home)
        .await
        .call::<DaemonStatus>(Request::Unlock {
            password: Some(SecretText::new(PASSWORD)),
            passkey_flow: false,
        })
        .await
        .expect("unlock")
}

/// Keep the connections in the listen queue without replying. The test
/// can accept them to observe when each request reaches the network.
async fn hang(server: &mut ServerProcess) -> TcpListener {
    let port: u16 = server
        .url
        .rsplit(':')
        .next()
        .and_then(|p| p.parse().ok())
        .expect("port");
    server.stop();
    TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("same port")
}

async fn quick<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(3), f)
        .await
        .expect("answered without waiting for the stuck request")
}

#[tokio::test(flavor = "multi_thread")]
async fn status_and_lock_do_not_wait_for_a_server_that_hangs() {
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let home = Home::at(dir.path().join("home"));
    drop(account(&server, &home).await);
    let _stop = daemon(&home).await;
    let (status, _) = unlock(&home).await;
    assert!(status.unlocked);

    let _listener = hang(&mut server).await;

    let stuck_home = home.clone();
    let stuck = tokio::spawn(async move {
        client(&stuck_home)
            .await
            .call::<SyncReport>(Request::Sync)
            .await
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!stuck.is_finished(), "the sync waits on the server");

    // Neither the status nor the lock queue behind it.
    let (status, _) = quick(client(&home).await.call::<DaemonStatus>(Request::Status))
        .await
        .expect("status");
    assert!(status.unlocked);
    let (status, _) = quick(client(&home).await.call::<DaemonStatus>(Request::Lock))
        .await
        .expect("lock");
    assert!(!status.unlocked);
    // The stuck request is cancelled, not answered with its result.
    let err = quick(stuck).await.expect("join").expect_err("cancelled");
    assert_eq!(err.code, ErrorCode::Locked);
    let (status, _) = quick(client(&home).await.call::<DaemonStatus>(Request::Status))
        .await
        .expect("status");
    assert!(!status.unlocked);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rollback_is_a_warning_and_reset_cache_starts_over() {
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let home = Home::at(dir.path().join("home"));
    let mut a = account(&server, &home).await;
    server.snapshot("before");
    a.sync().await.expect("sync after restart");
    let vault = a.vaults()[0].id;
    let project = a.projects(Some(vault))[0].id;
    let item = Item::from_template(ItemKind::Login, "GitHub").expect("template");
    a.add_item(vault, project, &item).await.expect("add");
    drop(a);
    server.restore("before");

    let _stop = daemon(&home).await;
    // Unlocking works, with the rollback as a warning.
    let (status, warnings) = unlock(&home).await;
    assert!(status.unlocked);
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("SECURITY") && w.contains("reset-cache")),
        "{warnings:?}"
    );
    // With klavd unlocked, a wrong password is still refused.
    let err = client(&home)
        .await
        .call::<DaemonStatus>(Request::Unlock {
            password: Some(SecretText::new("not the password")),
            passkey_flow: false,
        })
        .await
        .expect_err("wrong password");
    assert_eq!(err.code, ErrorCode::WrongCredentials);
    // Reads keep working on the verified local copy, and keep saying why
    // (ADR 0030, layer 10, amending ADR 0026 §3).
    let (vaults, warnings) = client(&home)
        .await
        .call::<Vec<VaultSummary>>(Request::Vaults)
        .await
        .expect("vaults");
    assert_eq!(vaults.len(), 1);
    assert!(
        warnings.iter().any(|w| w.contains("reset-cache")),
        "{warnings:?}"
    );
    // An explicit sync still says what happened.
    let err = client(&home)
        .await
        .call::<SyncReport>(Request::Sync)
        .await
        .expect_err("rollback");
    assert_eq!(err.code, ErrorCode::Rollback);
    // Starting over accepts the server as it is now.
    let (_, warnings) = client(&home)
        .await
        .call::<SyncReport>(Request::ResetCache)
        .await
        .expect("reset");
    assert!(
        !warnings.iter().any(|w| w.contains("SECURITY")),
        "{warnings:?}"
    );
    client(&home)
        .await
        .call::<SyncReport>(Request::Sync)
        .await
        .expect("in sync again");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_network_read_stuck_on_the_network_holds_up_no_local_reads() {
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let home = Home::at(dir.path().join("home"));
    drop(account(&server, &home).await);
    let _stop = daemon(&home).await;
    let (status, _) = unlock(&home).await;
    assert!(status.unlocked);

    let _listener = hang(&mut server).await;
    let stuck_home = home.clone();
    let stuck = tokio::spawn(async move {
        client(&stuck_home)
            .await
            .call::<serde_json::Value>(Request::Devices)
            .await
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!stuck.is_finished(), "the device list waits on the server");

    for _ in 0..3 {
        let started = Instant::now();
        let (vaults, _) = tokio::time::timeout(
            Duration::from_millis(100),
            client(&home)
                .await
                .call::<Vec<VaultSummary>>(Request::Vaults),
        )
        .await
        .expect("vaults answered while the network read was in flight")
        .expect("vaults");
        assert_eq!(vaults.len(), 1);
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "vaults took {:?}",
            started.elapsed()
        );
        assert!(!stuck.is_finished(), "the network read is still in flight");
    }

    // Locking still cancels the request in flight.
    let (status, _) = quick(client(&home).await.call::<DaemonStatus>(Request::Lock))
        .await
        .expect("lock");
    assert!(!status.unlocked);
    let err = quick(stuck).await.expect("join").expect_err("cancelled");
    assert_eq!(err.code, ErrorCode::Locked);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_writer_waiting_behind_a_network_read_holds_up_no_local_reads() {
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let home = Home::at(dir.path().join("home"));
    drop(account(&server, &home).await);
    let _stop = daemon(&home).await;
    let (status, _) = unlock(&home).await;
    assert!(status.unlocked);

    let listener = hang(&mut server).await;
    let stuck_home = home.clone();
    let stuck = tokio::spawn(async move {
        client(&stuck_home)
            .await
            .call::<serde_json::Value>(Request::Devices)
            .await
    });
    let (_first, _) = quick(listener.accept()).await.expect("first network read");
    assert!(!stuck.is_finished(), "the device list waits on the server");

    // A writer queues behind the shared network read. Local reads bypass
    // it, but another poll of Requests must not extend its wait.
    let writer_home = home.clone();
    let writer = tokio::spawn(async move {
        client(&writer_home)
            .await
            .call::<serde_json::Value>(Request::DecideTask {
                task: "0a0b0c".into(),
                approve: true,
                digest: "00".repeat(32),
                choice: Default::default(),
                password: None,
            })
            .await
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !writer.is_finished(),
        "the writer waits for the network read"
    );

    let poll_home = home.clone();
    let poll = tokio::spawn(async move {
        client(&poll_home)
            .await
            .call::<serde_json::Value>(Request::SecretRequests { all: false })
            .await
    });
    assert!(
        tokio::time::timeout(Duration::from_millis(250), listener.accept())
            .await
            .is_err(),
        "a new poll reached the server ahead of a waiting writer"
    );

    for _ in 0..3 {
        let started = Instant::now();
        let (vaults, _) = tokio::time::timeout(
            Duration::from_millis(100),
            client(&home)
                .await
                .call::<Vec<VaultSummary>>(Request::Vaults),
        )
        .await
        .expect("vaults answered while a writer waited")
        .expect("vaults");
        assert_eq!(vaults.len(), 1);
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "vaults took {:?}",
            started.elapsed()
        );
        assert!(!stuck.is_finished(), "the network read is still in flight");
        assert!(!writer.is_finished(), "the writer is still waiting");
    }

    let (status, _) = quick(client(&home).await.call::<DaemonStatus>(Request::Lock))
        .await
        .expect("lock");
    assert!(!status.unlocked);
    let err = quick(stuck).await.expect("join").expect_err("cancelled");
    assert_eq!(err.code, ErrorCode::Locked);
    let err = quick(writer).await.expect("join").expect_err("cancelled");
    assert_eq!(err.code, ErrorCode::Locked);
    let err = quick(poll).await.expect("join").expect_err("cancelled");
    assert_eq!(err.code, ErrorCode::Locked);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_background_sync_stuck_on_the_network_holds_up_nothing_and_locking_stops_it() {
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let home = Home::at(dir.path().join("home"));
    drop(account(&server, &home).await);
    let _stop = daemon_syncing_after(&home, Duration::from_millis(300)).await;
    let (status, _) = unlock(&home).await;
    assert!(status.unlocked && !status.syncing);

    let _listener = hang(&mut server).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    // The copy is stale: the read answers from it and starts a sync in the
    // background (ADR 0026), which then waits on the server.
    let (vaults, _) = quick(
        client(&home)
            .await
            .call::<Vec<VaultSummary>>(Request::Vaults),
    )
    .await
    .expect("vaults");
    assert_eq!(vaults.len(), 1);
    let (status, _) = quick(client(&home).await.call::<DaemonStatus>(Request::Status))
        .await
        .expect("status");
    assert!(status.syncing, "the background sync is in flight");
    // Reads do not queue behind it: it holds the account only to plan and
    // to apply.
    for _ in 0..3 {
        quick(
            client(&home)
                .await
                .call::<Vec<VaultSummary>>(Request::Vaults),
        )
        .await
        .expect("vaults while syncing");
    }
    // Locking does not wait for it either, and stops it.
    let (status, _) = quick(client(&home).await.call::<DaemonStatus>(Request::Lock))
        .await
        .expect("lock");
    assert!(!status.unlocked && !status.syncing);
    let err = quick(
        client(&home)
            .await
            .call::<Vec<VaultSummary>>(Request::Vaults),
    )
    .await
    .expect_err("locked");
    assert_eq!(err.code, ErrorCode::Locked);
}

/// The account with one login, `GitHub`, whose password is [`SECRET`].
async fn account_with_github(server: &ServerProcess, home: &Home) {
    let mut a = account(server, home).await;
    let vault = a.vaults()[0].id;
    let project = a.projects(Some(vault))[0].id;
    let mut item = Item::from_template(ItemKind::Login, "GitHub").expect("template");
    item.field_mut("password")
        .expect("password field")
        .set_value(SECRET)
        .expect("password");
    a.add_item(vault, project, &item).await.expect("add");
}

/// Accepts connections on the hung server until one asks for a path that
/// starts with `path`, and keeps every connection it accepted open (none is
/// answered): the request that sent it reached the network.
async fn reaches(listener: &TcpListener, held: &mut Vec<BufReader<TcpStream>>, path: &str) -> bool {
    let wanted = async {
        loop {
            let (stream, _) = listener.accept().await.expect("accept");
            let mut stream = BufReader::new(stream);
            let mut line = String::new();
            let _ = stream.read_line(&mut line).await;
            held.push(stream);
            if line
                .split_whitespace()
                .nth(1)
                .is_some_and(|p| p.starts_with(path))
            {
                return;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(5), wanted)
        .await
        .is_ok()
}

/// Searching (`list`) and copying or showing a password (`view` with
/// `reveal`) answer from the local copy while `stuck` waits on a server
/// that hangs, and the Requests poll (`approvals`) still reaches the
/// server: a slow audit log, item activity or sync never freezes the vault
/// (the slow-network regression of 2026-12-18).
async fn stuck_on_the_network_holds_up_no_reads_and_no_polls(
    stuck: Request,
    path: &str,
    sync_after: Duration,
) {
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let home = Home::at(dir.path().join("home"));
    account_with_github(&server, &home).await;
    let _stop = daemon_syncing_after(&home, sync_after).await;
    let (status, _) = unlock(&home).await;
    assert!(status.unlocked);
    // The app's connection: the person answered the presence ask with the
    // master password once, and its window covers the reveals below (ADR
    // 0041 §3.2).
    let mut app = client(&home).await;
    let reveal = |password: Option<&str>| Request::View {
        query: "GitHub".into(),
        reveal: true,
        password: password.map(SecretText::new),
    };
    let ask = app
        .call::<ItemView>(reveal(None))
        .await
        .expect_err("asks for presence");
    assert_eq!(ask.code, ErrorCode::PresenceRequired);
    app.call::<ItemView>(reveal(Some(PASSWORD)))
        .await
        .expect("first reveal");
    if sync_after < SHORT {
        // The copy is stale before `stuck` starts.
        tokio::time::sleep(sync_after * 2).await;
    }

    let listener = hang(&mut server).await;
    let mut held = Vec::new();
    let stuck_home = home.clone();
    let audit = matches!(
        stuck,
        Request::AuditLog { .. }
            | Request::ItemActivity { .. }
            | Request::VerifyAudit
            | Request::SandboxListChecked
            | Request::TaskLog { .. }
            | Request::AgentExposure { .. }
            | Request::SecretRequests { .. }
            | Request::Agents
            | Request::Approvals { .. }
            | Request::Tasks { .. }
    );
    let what = format!("{stuck:?}");
    let stuck = tokio::spawn(async move {
        client(&stuck_home)
            .await
            .call::<serde_json::Value>(stuck)
            .await
    });
    assert!(
        reaches(&listener, &mut held, path).await,
        "{what} reached the server"
    );
    assert!(!stuck.is_finished(), "{what} waits on the server");

    for _ in 0..3 {
        // The search box.
        let started = Instant::now();
        let (items, _) = quick(app.call::<Vec<ItemSummary>>(Request::List {
            filter: ItemFilter {
                query: Some("git".into()),
                ..ItemFilter::default()
            },
        }))
        .await
        .unwrap_or_else(|e| panic!("list while {what} waits: {e:?}"));
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].title, "GitHub");
        // Copy and show.
        let (view, _) = quick(app.call::<ItemView>(reveal(None)))
            .await
            .unwrap_or_else(|e| panic!("view while {what} waits: {e:?}"));
        let password = view
            .fields
            .iter()
            .find(|f| f.name == "password")
            .and_then(|f| f.value.as_ref())
            .expect("revealed password");
        assert_eq!(password.expose(), SECRET);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "search and reveal took {:?} while {what} waited",
            started.elapsed()
        );
        assert!(!stuck.is_finished(), "{what} is still in flight");
    }

    // AuditReset takes the person's exclusive hold and needs no network.
    // It must finish even while the audit or sandbox request is stalled.
    if audit {
        quick(app.call::<Vec<String>>(Request::AuditReset))
            .await
            .expect("reset while downloading");
        assert!(!stuck.is_finished(), "{what} is still in flight");
    }

    // The Requests tab's poll does not queue behind it either.
    let poll_home = home.clone();
    let poll = tokio::spawn(async move {
        client(&poll_home)
            .await
            .call::<serde_json::Value>(Request::Approvals { all: false })
            .await
    });
    assert!(
        reaches(&listener, &mut held, "/v1/approvals").await,
        "the approvals poll reached the server while {what} waited"
    );

    // Locking still cancels both.
    let (status, _) = quick(client(&home).await.call::<DaemonStatus>(Request::Lock))
        .await
        .expect("lock");
    assert!(!status.unlocked);
    let err = quick(stuck).await.expect("join").expect_err("cancelled");
    assert_eq!(err.code, ErrorCode::Locked);
    let err = quick(poll).await.expect("join").expect_err("cancelled");
    assert_eq!(err.code, ErrorCode::Locked);
}

/// Below this, [`stuck_on_the_network_holds_up_no_reads_and_no_polls`]
/// waits for the copy to go stale first.
const SHORT: Duration = Duration::from_secs(1);

#[tokio::test(flavor = "multi_thread")]
async fn sandbox_list_stuck_on_the_network_holds_up_no_writes() {
    stuck_on_the_network_holds_up_no_reads_and_no_polls(
        Request::SandboxListChecked,
        "/v1/sync",
        klav_daemon::SYNC_AFTER,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_applies_while_audit_verification_is_waiting_for_a_page() {
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().unwrap();
    let home = Home::at(dir.path().join("home"));
    drop(account(&server, &home).await);
    let _stop = daemon(&home).await;
    assert!(unlock(&home).await.0.unlocked);

    let listener = hang(&mut server).await;
    let mut held = Vec::new();
    let mut verifier = client(&home).await;
    let stuck = tokio::spawn(async move {
        verifier
            .call::<serde_json::Value>(Request::VerifyAudit)
            .await
    });
    assert!(reaches(&listener, &mut held, "/v1/audit").await);

    // Keep the accepted connection stalled. The real server now takes
    // new connections on the same port, so sync can fetch and apply.
    drop(listener);
    server.restart();
    quick(client(&home).await.call::<SyncReport>(Request::Sync))
        .await
        .expect("sync");
    assert!(!stuck.is_finished());
    quick(client(&home).await.call::<DaemonStatus>(Request::Lock))
        .await
        .unwrap();
    let error = quick(stuck).await.unwrap().expect_err("cancelled");
    assert_eq!(error.code, ErrorCode::Locked);
}

#[tokio::test(flavor = "multi_thread")]
async fn other_audit_reads_stuck_on_the_network_hold_up_no_writes() {
    for (request, path) in [
        (
            Request::TaskLog {
                task: "abcdef".into(),
            },
            "/v1/audit",
        ),
        (
            Request::AgentExposure {
                agent: klav_core::ids::AgentId::generate(),
            },
            "/v1/agents/",
        ),
        (
            Request::SecretRequests { all: false },
            "/v1/secret-requests",
        ),
    ] {
        stuck_on_the_network_holds_up_no_reads_and_no_polls(request, path, klav_daemon::SYNC_AFTER)
            .await;
    }
}

/// The lists the Mac app reads again and again while a request is on
/// screen: «Approve» never waits for one of them.
#[tokio::test(flavor = "multi_thread")]
async fn the_lists_of_requests_stuck_on_the_network_hold_up_no_writes() {
    for (request, path) in [
        (Request::Approvals { all: false }, "/v1/approvals"),
        (Request::Tasks { all: false }, "/v1/tasks"),
        (Request::Agents, "/v1/agents"),
    ] {
        stuck_on_the_network_holds_up_no_reads_and_no_polls(request, path, klav_daemon::SYNC_AFTER)
            .await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn item_activity_stuck_on_the_network_holds_up_no_reads_and_no_polls() {
    stuck_on_the_network_holds_up_no_reads_and_no_polls(
        Request::ItemActivity {
            item: "GitHub".into(),
        },
        "/v1/audit",
        klav_daemon::SYNC_AFTER,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_audit_log_stuck_on_the_network_holds_up_no_reads_and_no_polls() {
    stuck_on_the_network_holds_up_no_reads_and_no_polls(
        Request::AuditLog {
            filter: Default::default(),
        },
        "/v1/audit",
        klav_daemon::SYNC_AFTER,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn verifying_the_log_stuck_on_the_network_holds_up_no_reads_and_no_polls() {
    stuck_on_the_network_holds_up_no_reads_and_no_polls(
        Request::VerifyAudit,
        "/v1/audit",
        klav_daemon::SYNC_AFTER,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_explicit_sync_stuck_on_the_network_holds_up_no_reads_and_no_polls() {
    stuck_on_the_network_holds_up_no_reads_and_no_polls(
        Request::Sync,
        "/v1/sync",
        klav_daemon::SYNC_AFTER,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn vault_health_syncing_a_stale_copy_holds_up_no_reads_and_no_polls() {
    stuck_on_the_network_holds_up_no_reads_and_no_polls(
        Request::VaultHealth,
        "/v1/sync",
        Duration::from_millis(300),
    )
    .await;
}
