//! OAuth profiles end to end: a real `klav-server`, the person's client,
//! the proxy, and a fake HTTPS provider that is both API and OAuth token
//! endpoint (ADR 0059 §4).

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use klav_client::item_grants::ItemGrantRequest;
use klav_client::{Home, SignupRequest, Unlocked, signup};
use klav_core::crypto::kdf::MasterPassword;
use klav_core::ids::ItemId;
use klav_core::model::item::{Item, ItemKind};
use klav_core::model::oauth::{OAuthGrantType, OAuthTokenAuthMethod};
use klav_core::policy::{
    DomainPattern, Effect, HttpMethod, PathPrefix, Permission, Policy, Rule, Scope,
};
use klav_proto::agent::{OAuthProfile, ProxyProfile};
use klav_sdk::KeyStoreChoice;
use reqwest::StatusCode;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::app::{InitOptions, StartEnv, init, load};
use crate::e2e_tests::common::ServerProcess;
use crate::net::tests::FakeLookup;
use crate::proxy::{ProxyState, router};

const EMAIL: &str = "oauth-e2e@example.com";
pub(crate) const EPOCH: &str = "0123456789abcdef0123456789abcdef";

#[derive(Clone, Debug)]
pub(crate) struct Seen {
    pub(crate) target: String,
    pub(crate) authorization: Option<String>,
    pub(crate) body: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TokenMode {
    Normal,
    Oversized,
    Redirect,
    Stall,
    StringExpires,
    CloseAfterRead,
    CloseMidBody,
    Status400,
    Status500,
}

#[derive(Clone)]
struct Behavior {
    rotating: bool,
    invalid_from: usize,
    token_delay_ms: u64,
    token_ttl_secs: u64,
    token_mode: TokenMode,
    token_gate: Option<tokio::sync::watch::Sender<bool>>,
}

pub(crate) struct Provider {
    port: u16,
    seen: Arc<Mutex<Vec<Seen>>>,
    behavior: Arc<Mutex<Behavior>>,
    stop: tokio::sync::watch::Sender<bool>,
    stopped: Arc<tokio::sync::Notify>,
}

impl Provider {
    pub(crate) async fn start(rotating: bool) -> Self {
        let cert = CertificateDer::from(include_bytes!("../tests/fixtures/leaf.der").to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            include_bytes!("../tests/fixtures/leaf.key.der").to_vec(),
        ));
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("fixture cert");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let behavior = Arc::new(Mutex::new(Behavior {
            rotating,
            invalid_from: 0,
            token_delay_ms: 0,
            token_ttl_secs: 300,
            token_mode: TokenMode::Normal,
            token_gate: None,
        }));
        let log = Arc::clone(&seen);
        let state = Arc::clone(&behavior);
        let (stop, mut stopping) = tokio::sync::watch::channel(false);
        let stopped = Arc::new(tokio::sync::Notify::new());
        let stopped_task = Arc::clone(&stopped);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let Ok((tcp, _)) = accepted else {
                            break;
                        };
                        let acceptor = acceptor.clone();
                        let log = Arc::clone(&log);
                        let state = Arc::clone(&state);
                        tokio::spawn(async move {
                            if let Ok(tls) = acceptor.accept(tcp).await {
                                let _ = serve(tls, log, state).await;
                            }
                        });
                    }
                    changed = stopping.changed() => {
                        if changed.is_ok() {
                            break;
                        }
                    }
                }
            }
            drop(listener);
            stopped_task.notify_one();
        });
        Self {
            port,
            seen,
            behavior,
            stop,
            stopped,
        }
    }

    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    pub(crate) fn seen(&self) -> Vec<Seen> {
        self.seen.lock().expect("lock").clone()
    }

    pub(crate) fn token_requests(&self) -> Vec<Seen> {
        self.seen()
            .into_iter()
            .filter(|r| is_token_target(&r.target))
            .collect()
    }

    pub(crate) fn invalidate_from(&self, count: usize) {
        self.behavior.lock().expect("lock").invalid_from = count;
    }

    pub(crate) fn delay_token_answers(&self, millis: u64) {
        self.behavior.lock().expect("lock").token_delay_ms = millis;
    }

    /// Holds token answers after their requests were read until the test
    /// opens the returned gate. Unlike a fixed delay, this proves ordering
    /// without depending on how loaded the test machine is.
    pub(crate) fn gate_token_answers(&self) -> tokio::sync::watch::Sender<bool> {
        let (gate, _) = tokio::sync::watch::channel(false);
        self.behavior.lock().expect("lock").token_gate = Some(gate.clone());
        gate
    }

    pub(crate) fn set_token_mode(&self, mode: TokenMode) {
        self.behavior.lock().expect("lock").token_mode = mode;
    }

    pub(crate) fn set_token_ttl(&self, secs: u64) {
        self.behavior.lock().expect("lock").token_ttl_secs = secs;
    }

    /// Stops accepting connections and waits until the listener is closed.
    pub(crate) async fn stop(&self) {
        let _ = self.stop.send(true);
        self.stopped.notified().await;
    }
}

fn is_token_target(target: &str) -> bool {
    matches!(target, "/oauth/token" | "/tunnel/oauth/token")
}

async fn serve<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut io: S,
    log: Arc<Mutex<Vec<Seen>>>,
    behavior: Arc<Mutex<Behavior>>,
) -> std::io::Result<()> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if io.read(&mut byte).await? == 0 {
            return Ok(());
        }
        head.push(byte[0]);
        if head.len() > 16 * 1024 {
            return Ok(());
        }
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut lines = text.split("\r\n");
    let target = lines
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .unwrap_or_default()
        .to_owned();
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    let len: usize = headers
        .iter()
        .find(|(n, _)| n == "content-length")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; len.min(64 * 1024)];
    io.read_exact(&mut body).await?;
    let body = String::from_utf8_lossy(&body).into_owned();
    let authorization = headers
        .iter()
        .find(|(n, _)| n == "authorization")
        .map(|(_, v)| v.clone());
    log.lock().expect("lock").push(Seen {
        target: target.clone(),
        authorization: authorization.clone(),
        body: body.clone(),
    });

    let token_behavior = behavior.lock().expect("lock").clone();
    if is_token_target(&target) && token_behavior.token_mode == TokenMode::CloseAfterRead {
        // The request line, headers and body were read (and logged) in full;
        // closing now is an in-flight cut after the token endpoint consumed
        // the rotating refresh token, never a pre-send connect failure.
        let _ = io.shutdown().await;
        return Ok(());
    }
    let (status, response) = if is_token_target(&target) {
        let count = log
            .lock()
            .expect("lock")
            .iter()
            .filter(|r| is_token_target(&r.target))
            .count();
        match token_behavior.token_mode {
            TokenMode::Redirect => (302, String::new()),
            TokenMode::Oversized => (
                200,
                format!(
                    "{{\"access_token\":\"access-oversized\",\"expires_in\":300,\"padding\":\"{}\"}}",
                    "a".repeat(70 * 1024)
                ),
            ),
            TokenMode::StringExpires => (
                200,
                "{\"access_token\":\"access-string-ttl\",\"expires_in\":\"300\"}".to_owned(),
            ),
            TokenMode::Status400 => (400, "{\"error\":\"invalid_request\"}".to_owned()),
            TokenMode::Status500 => (500, "{\"error\":\"server\"}".to_owned()),
            TokenMode::Stall
            | TokenMode::Normal
            | TokenMode::CloseAfterRead
            | TokenMode::CloseMidBody
                if token_behavior.invalid_from != 0 && count >= token_behavior.invalid_from =>
            {
                (400, "{\"error\":\"invalid_grant\"}".to_owned())
            }
            TokenMode::Stall
            | TokenMode::Normal
            | TokenMode::CloseAfterRead
            | TokenMode::CloseMidBody => {
                let refresh = token_behavior
                    .rotating
                    .then(|| format!(",\"refresh_token\":\"rt-{}\"", count + 1));
                (
                    200,
                    format!(
                        "{{\"access_token\":\"access-{count}\",\"token_type\":\"Bearer\",\"expires_in\":{}{}}}",
                        token_behavior.token_ttl_secs,
                        refresh.unwrap_or_default()
                    ),
                )
            }
        }
    } else if target == "/v1/fail-all"
        || ((target == "/v1/fail-first-token" || target == "/v1/fail-first-token-late")
            && authorization.as_deref() == Some("Bearer access-1"))
    {
        (401, "{\"error\":\"expired\"}".to_owned())
    } else {
        let token = authorization
            .as_deref()
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or("missing");
        (200, format!("{{\"token\":\"{token}\",\"ok\":true}}"))
    };
    if is_token_target(&target)
        && let Some(gate) = &token_behavior.token_gate
    {
        let mut open = gate.subscribe();
        let _ = open.wait_for(|open| *open).await;
    }
    if is_token_target(&target) && token_behavior.token_delay_ms != 0 {
        tokio::time::sleep(Duration::from_millis(token_behavior.token_delay_ms)).await;
    }
    if target == "/v1/fail-first-token" {
        // Concurrent idempotent callers must all have time to earn their
        // first 401 with the same token generation.
        tokio::time::sleep(Duration::from_millis(75)).await;
    }
    if target == "/v1/fail-first-token-late" && authorization.as_deref() == Some("Bearer access-1")
    {
        // A generation-1 rejection is truly stale only once another caller's
        // replay with generation 2 reached this provider (which means the
        // proxy installed that generation before sending it). Wait for that
        // ordering instead of a fixed wall-clock delay.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            let replayed = log.lock().expect("lock").iter().any(|request| {
                request.target == "/v1/fail-first-token"
                    && request.authorization.as_deref() == Some("Bearer access-2")
            });
            if replayed {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    if is_token_target(&target) && token_behavior.token_mode == TokenMode::Stall {
        // A token endpoint that never answers. The exchange deadline, not
        // this fixture, ends the test.
        tokio::time::sleep(Duration::from_secs(3600)).await;
        return Ok(());
    }
    let reason = match status {
        200 => "OK",
        302 => "Found",
        _ => "ERROR",
    };
    let mut extra = if target.starts_with("/v1/") {
        "set-cookie: oauth_session=secret\r\nwww-authenticate: Bearer realm=\"provider\"\r\n"
            .to_owned()
    } else {
        String::new()
    };
    if status == 302 {
        extra.push_str("location: https://upstream.test/steal\r\n");
    }
    if is_token_target(&target) && token_behavior.token_mode == TokenMode::CloseMidBody {
        io.write_all(
            format!(
                "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n{extra}connection: close\r\n\r\n",
                response.len()
            )
            .as_bytes(),
        )
        .await?;
        io.write_all(&response.as_bytes()[..response.len().min(8)])
            .await?;
        io.flush().await?;
        let _ = io.shutdown().await;
        return Ok(());
    }
    if is_token_target(&target) && token_behavior.token_mode == TokenMode::Oversized {
        io.write_all(
            format!(
                "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n{extra}connection: close\r\n\r\n",
                response.len()
            )
            .as_bytes(),
        )
        .await?;
        for piece in response.as_bytes().chunks(8 * 1024) {
            io.write_all(piece).await?;
            io.flush().await?;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    } else {
        io.write_all(
            format!(
                "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n{extra}connection: close\r\n\r\n{response}",
                response.len()
            )
            .as_bytes(),
        )
        .await?;
    }
    io.flush().await?;
    let _ = io.shutdown().await;
    Ok(())
}

pub(crate) fn oauth_item(auth_method: &str) -> Item {
    oauth_item_kind(auth_method, OAuthGrantType::RefreshToken)
}

fn oauth_item_kind(auth_method: &str, grant_type: OAuthGrantType) -> Item {
    let mut item = Item::from_template(ItemKind::OAuth, "Provider OAuth").expect("template");
    for (name, value) in [
        ("provider", "provider"),
        ("grant_type", grant_type.as_str()),
        ("token_url", ""),
        ("authorize_url", "https://upstream.test/oauth/authorize"),
        ("client_id", "client"),
        ("client_secret", "client-secret"),
        ("refresh_token", "rt-1"),
        ("oauth_epoch", EPOCH),
        ("token_auth_method", auth_method),
    ] {
        let client_credentials_only = matches!(name, "refresh_token" | "oauth_epoch")
            && grant_type == OAuthGrantType::ClientCredentials;
        if name != "token_url" && !client_credentials_only {
            item.field_mut(name)
                .expect("field")
                .set_value(value)
                .expect("set");
        }
    }
    item
}

fn rule(item: ItemId, methods: &[&str], prefixes: &[&str]) -> Rule {
    Rule {
        scope: Scope {
            items: vec![item],
            domains: vec![DomainPattern::parse("upstream.test").expect("host")],
            methods: methods
                .iter()
                .map(|m| HttpMethod::parse(m).expect("method"))
                .collect(),
            path_prefixes: prefixes
                .iter()
                .map(|p| PathPrefix::parse(p).expect("prefix"))
                .collect(),
            ..Scope::default()
        },
        ..Rule::new(Permission::Proxy, Effect::Allow)
    }
}

struct World {
    #[allow(dead_code)]
    server: ServerProcess,
    #[allow(dead_code)]
    dir: tempfile::TempDir,
    ana: Unlocked,
    home: Home,
    item: klav_client::ItemLocation,
    provider: Provider,
    proxy: Running,
    state: Arc<ProxyState>,
    proxy_id: klav_core::ids::AgentId,
    request: ItemGrantRequest,
}

#[derive(Clone)]
struct Running {
    base: String,
    caller: reqwest::Client,
}

impl Running {
    async fn get(&self, path: &str) -> reqwest::Response {
        self.caller
            .get(format!("{}{path}", self.base))
            .send()
            .await
            .expect("proxy answers")
    }

    async fn post(&self, path: &str, body: &'static str) -> reqwest::Response {
        self.caller
            .post(format!("{}{path}", self.base))
            .body(body)
            .send()
            .await
            .expect("proxy answers")
    }
}

async fn start_proxy(home: &Home) -> (Running, Arc<ProxyState>) {
    let agent = load(home, "klav-proxy", &StartEnv::default()).expect("load proxy");
    let session = klav_sdk::Session::open(agent).await.expect("session");
    let lookup = FakeLookup::new(&[(
        "upstream.test",
        &["127.0.0.1".parse::<IpAddr>().expect("ip")],
    )]);
    let client = crate::net::test_client(
        lookup,
        vec!["127.0.0.1".parse().expect("ip")],
        include_bytes!("../tests/fixtures/ca.der"),
    )
    .expect("client");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let state = ProxyState::new(session, client, addr.port()).into_arc();
    let served = Arc::clone(&state);
    tokio::spawn(async move {
        let listener = crate::listener::Limited::new(listener, crate::proxy::MAX_CONNECTIONS);
        let _ = axum::serve(listener, router(served)).await;
    });
    (
        Running {
            base: format!("http://{addr}"),
            caller: reqwest::Client::builder()
                .no_proxy()
                .build()
                .expect("caller"),
        },
        state,
    )
}

async fn world(rotating: bool, item_auth_method: &str) -> World {
    world_with(rotating, item_auth_method, OAuthGrantType::RefreshToken).await
}

async fn world_with(rotating: bool, item_auth_method: &str, grant_type: OAuthGrantType) -> World {
    let server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let provider = Provider::start(rotating).await;
    let (mut ana, _) = signup(
        &Home::at(dir.path().join("laptop")),
        SignupRequest {
            server: server.url.clone(),
            email: EMAIL.into(),
            password: MasterPassword::new("correct horse battery staple"),
            device_name: "laptop".into(),
            device_kind: klav_proto::auth::DeviceKind::Cli,
            invite: None,
        },
    )
    .await
    .expect("sign-up");
    ana.turn_oauth_profiles_on().await.expect("oauth switch");
    let vault = ana.find_vault("Personal").expect("vault");
    let project = ana.find_project(vault, "General").expect("project");
    let token_url = format!("https://upstream.test:{}/oauth/token", provider.port);
    let mut item = oauth_item_kind(item_auth_method, grant_type);
    item.field_mut("token_url")
        .expect("token_url")
        .set_value(&token_url)
        .expect("set");
    let loc = ana.add_item(vault, project, &item).await.expect("add item");

    let home = Home::at(dir.path().join("proxy"));
    let report = init(InitOptions {
        home: home.clone(),
        name: "klav-proxy".into(),
        server: server.url.clone(),
        email: EMAIL.into(),
        key_store: KeyStoreChoice::File,
        key_file: None,
        env: StartEnv::default(),
    })
    .await
    .expect("init");
    let proxy_id = report.agent_id.parse().expect("agent id");
    let mut rules = vec![
        rule(loc.item, &["GET"], &["/v1"]),
        rule(loc.item, &["POST"], &["/v1"]),
        // The direct refresh authorization uses POST here. GET is granted
        // too deliberately: the isolation E2E is vacuous if klav-server
        // would refuse the API-shaped call anyway; it must be klav-proxy's
        // own token-endpoint check that stops it.
        rule(loc.item, &["POST"], &["/oauth/token"]),
        rule(loc.item, &["GET"], &["/oauth/token"]),
    ];
    rules.extend(
        [Permission::Reveal, Permission::Inject, Permission::Fill]
            .into_iter()
            .map(|p| Rule {
                scope: Scope::default(),
                ..Rule::new(p, Effect::Deny)
            }),
    );
    let signed = ItemGrantRequest {
        items: vec![loc],
        profiles: vec![ProxyProfile {
            name: "oauth".into(),
            item_id: Some(loc.item),
            field: None,
            header: "authorization".into(),
            prefix: "Bearer ".into(),
            upstream: format!("https://upstream.test:{}", provider.port),
            rate_per_minute: None,
            mcp: None,
            tunnel: None,
            pg: None,
            caller_only: false,
            oauth: Some(OAuthProfile {
                grant_type,
                token_url,
                token_bridge: None,
                token_auth_method: OAuthTokenAuthMethod::ClientSecretBasic,
                rotating_refresh: rotating && grant_type == OAuthGrantType::RefreshToken,
                extra_params: Default::default(),
                min_ttl_secs: 60,
                max_ttl_secs: 3600,
            }),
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
    };
    ana.grant_items(proxy_id, signed.clone(), &report.pairing_code)
        .await
        .expect("grant");
    let (proxy, state) = start_proxy(&home).await;
    World {
        server,
        dir,
        ana,
        home,
        item: loc,
        provider,
        proxy,
        state,
        proxy_id,
        request: signed,
    }
}

async fn error(res: reqwest::Response) -> (StatusCode, String) {
    let status = res.status();
    let code = res
        .headers()
        .get("klav-error")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    (status, code)
}

fn oauth_row(world: &World) -> Option<(u64, String)> {
    oauth_row_in(&world.server, world.item.item)
}

const SQL_QUERY_PY: &str = concat!(
    "import sqlite3,sys\n",
    "con=sqlite3.connect(sys.argv[1])\n",
    "try:\n",
    "    rows=con.execute(sys.argv[2]).fetchall()\n",
    "finally:\n",
    "    con.close()\n",
    "for row in rows:\n",
    "    print('|'.join('' if v is None else str(v) for v in row))"
);
const SQL_WRITE_PY: &str = concat!(
    "import sqlite3,sys\n",
    "con=sqlite3.connect(sys.argv[1])\n",
    "try:\n",
    "    con.executescript(sys.argv[2])\n",
    "    con.commit()\n",
    "finally:\n",
    "    con.close()"
);

fn sql_query_output(db: &std::path::Path, sql: &str) -> std::process::Output {
    std::process::Command::new("python3")
        .arg("-I")
        .arg("-c")
        .arg(SQL_QUERY_PY)
        .arg(db)
        .arg(sql)
        .output()
        .expect("python3")
}

fn sql_write_output(db: &std::path::Path, sql: &str) -> std::process::Output {
    std::process::Command::new("python3")
        .arg("-I")
        .arg("-c")
        .arg(SQL_WRITE_PY)
        .arg(db)
        .arg(sql)
        .output()
        .expect("python3")
}

pub(crate) fn oauth_row_in(
    server: &ServerProcess,
    item: klav_core::ids::ItemId,
) -> Option<(u64, String)> {
    let db = server.dir.path().join("klav.db");
    let sql = format!(
        "SELECT seq, lease_state FROM item_oauth_state WHERE item_id = '{}'",
        item
    );
    let out = sql_query_output(&db, &sql);
    assert!(
        out.status.success(),
        "sqlite query: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).expect("utf-8");
    let line = text.lines().next()?;
    let (seq, state) = line.split_once('|')?;
    Some((seq.parse().expect("seq"), state.to_owned()))
}

/// Rows of one audit action already written in the server's SQLite store.
/// This is the non-vacuous ordering assertion for refusals that must happen
/// before the proxy even asks `/v1/agent/access`.
pub(crate) fn audit_action_count(server: &ServerProcess, action: &str) -> usize {
    let db = server.dir.path().join("klav.db");
    let sql = format!(
        "SELECT COUNT(*) FROM audit_events WHERE action = '{}'",
        action.replace('\'', "''")
    );
    let out = sql_query_output(&db, &sql);
    assert!(out.status.success());
    String::from_utf8(out.stdout)
        .expect("utf-8")
        .trim()
        .parse()
        .expect("count")
}

pub(crate) fn agent_access_count(server: &ServerProcess) -> usize {
    audit_action_count(server, "agent.access")
}

/// Direct SQLite manipulation for server-state fault injection. Tests use it
/// only for opaque metadata and ciphertext bytes, never to learn a secret.
fn sql_write(server: &ServerProcess, sql: String) {
    let db = server.dir.path().join("klav.db");
    let out = sql_write_output(&db, &sql);
    assert!(
        out.status.success(),
        "sqlite write: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Reconnects an OAuth item for these proxy tests. The server's atomic
/// reconnect write is covered in `klav-server`'s own protocol tests; this
/// helper uses the public item write for the encrypted item and then puts
/// the test server's companion row in exactly the resulting state. Keeping
/// it here avoids exposing a test-only OAuth reconnect as Layer-5 client
/// API while Layer 3 is being built.
pub(crate) async fn reconnect_oauth_item(
    ana: &mut Unlocked,
    server: &ServerProcess,
    loc: klav_client::ItemLocation,
    item: &Item,
) -> Result<(), String> {
    let epoch = item
        .field("oauth_epoch")
        .and_then(|field| match field.value() {
            klav_core::model::item::FieldValue::Plain(text) if !text.is_empty() => {
                Some(text.clone())
            }
            _ => None,
        })
        .unwrap_or_default();
    if !klav_core::crypto::oauth::oauth_epoch_ok(&epoch) {
        return Err("oauth_epoch must be 32 lowercase hexadecimal characters".into());
    }
    ana.update_item(loc, item)
        .await
        .map_err(|e| format!("update item: {e}"))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_millis() as i64;
    let item_id = loc.item.to_string();
    sql_write(
        server,
        format!(
            "DELETE FROM item_oauth_state WHERE item_id = '{item_id}';              INSERT INTO item_oauth_state (item_id, account_id, oauth_epoch, seq, ciphertext,              updated_at, updated_by_agent_id, lease_state, lease_id, lease_holder_agent_id,              lease_expires_at, indeterminate_since, last_access_expires_at, recovery_used,              reauth_required_at)              SELECT '{item_id}', v.owner_account_id, '{epoch}', 0, NULL, {now}, NULL, 'idle',              NULL, NULL, NULL, NULL, NULL, 0, NULL              FROM items i JOIN vaults v ON v.id = i.vault_id WHERE i.id = '{item_id}';              UPDATE items SET oauth_epoch = '{epoch}' WHERE id = '{item_id}'"
        ),
    );
    Ok(())
}

fn oauth_reauth_marked(world: &World) -> bool {
    let db = world.server.dir.path().join("klav.db");
    let sql = format!(
        "SELECT reauth_required_at IS NOT NULL FROM item_oauth_state WHERE item_id = '{}'",
        world.item.item
    );
    let out = sql_query_output(&db, &sql);
    assert!(out.status.success());
    String::from_utf8(out.stdout).expect("utf-8").trim() == "1"
}

async fn wait_for(mut ready: impl FnMut() -> bool, what: &str) {
    for _ in 0..120 {
        if ready() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

impl World {
    /// The person signs the same grant again, changed by `change`, and the
    /// proxy reloads it. This is the grant-change path that must never drop
    /// a sealed OAuth commit still waiting in RAM.
    async fn regrant(&mut self, change: impl FnOnce(&mut ItemGrantRequest)) {
        let proxy = self
            .ana
            .agent(&self.proxy_id.to_string())
            .await
            .expect("the proxy");
        let mut request = self.request.clone();
        request.issuers = proxy.grant.map(|g| g.issuers).unwrap_or_default();
        change(&mut request);
        let report = self
            .ana
            .grant_items(self.proxy_id, request.clone(), &proxy.pairing_code)
            .await
            .expect("the grant again");
        assert!(report.complete());
        request.issuers.clear();
        self.request = request;
        self.state.refresh().await.expect("refresh");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rotating_refresh_single_flights_redacts_and_refreshes_proactively() {
    let world = world(true, "client_secret_basic").await;
    let (a, b, c, d, e, f, g, h) = tokio::join!(
        world.proxy.get("/oauth/v1/data"),
        world.proxy.get("/oauth/v1/data"),
        world.proxy.get("/oauth/v1/data"),
        world.proxy.get("/oauth/v1/data"),
        world.proxy.get("/oauth/v1/data"),
        world.proxy.get("/oauth/v1/data"),
        world.proxy.get("/oauth/v1/data"),
        world.proxy.get("/oauth/v1/data"),
    );
    for res in [a, b, c, d, e, f, g, h] {
        assert_eq!(res.status(), StatusCode::OK);
        assert!(res.headers().get("set-cookie").is_none());
        assert!(res.headers().get("www-authenticate").is_none());
        let body = res.text().await.expect("body");
        assert!(!body.contains("access-1"), "{body}");
        assert!(body.contains(klav_sdk::actions::REDACTED), "{body}");
    }
    let token_calls = world.provider.token_requests();
    assert_eq!(
        token_calls.len(),
        1,
        "eight concurrent calls share one exchange"
    );
    assert!(token_calls[0].body.contains("refresh_token=rt-1"));
    assert!(!token_calls[0].body.contains("client_secret"));
    assert!(
        token_calls[0]
            .authorization
            .as_deref()
            .is_some_and(|v| v.starts_with("Basic "))
    );

    assert!(
        world
            .state
            .oauth_cache
            .age_cached_for_test(world.item.item, 241_000)
    );
    let res = world.proxy.get("/oauth/v1/data").await;
    assert_eq!(res.status(), StatusCode::OK);
    let token_calls = world.provider.token_requests();
    assert_eq!(
        token_calls.len(),
        2,
        "an 80%-old token refreshes proactively"
    );
    assert!(token_calls[1].body.contains("refresh_token=rt-2"));
    let api: Vec<_> = world
        .provider
        .seen()
        .into_iter()
        .filter(|r| r.target == "/v1/data")
        .collect();
    assert!(
        api.iter()
            .any(|r| r.authorization.as_deref() == Some("Bearer access-2"))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn rotating_refresh_state_survives_a_proxy_restart() {
    let world = world(true, "client_secret_basic").await;
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    assert_eq!(world.provider.token_requests().len(), 1);

    // A fresh proxy state from the same home is a restart for this RAM-only
    // cache. It must open the committed 0x17 state rather than rewinding to
    // the item's original refresh token.
    let (restarted, _) = start_proxy(&world.home).await;
    assert_eq!(
        restarted.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    let token_calls = world.provider.token_requests();
    assert_eq!(token_calls.len(), 2);
    assert!(token_calls[1].body.contains("refresh_token=rt-2"));
    assert!(!token_calls[1].body.contains("refresh_token=rt-1"));
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_grant_latches_reauth_and_stops_exchanges() {
    let world = world(true, "client_secret_basic").await;
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    world.provider.invalidate_from(2);
    assert!(
        world
            .state
            .oauth_cache
            .age_cached_for_test(world.item.item, 241_000)
    );
    let (status, code) = error(world.proxy.get("/oauth/v1/data").await).await;
    assert_eq!(
        (status, code.as_str()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "klav_oauth_reauth_required"
        )
    );
    assert_eq!(
        oauth_row(&world).map(|(_, state)| state),
        Some("idle".to_owned()),
        "invalid_grant is a definite provider answer: the lease was released"
    );
    assert!(
        oauth_reauth_marked(&world),
        "the proxy told the server, so the person gets the reauth event"
    );
    let count = world.provider.token_requests().len();
    assert_eq!(count, 2);
    let (status, code) = error(world.proxy.get("/oauth/v1/data").await).await;
    assert_eq!(
        (status, code.as_str()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "klav_oauth_reauth_required"
        )
    );
    assert_eq!(
        world.provider.token_requests().len(),
        count,
        "the latch stops further exchanges"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upstream_401_forces_one_refresh_and_replays_an_idempotent_call() {
    let world = world(true, "client_secret_basic").await;
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    assert_eq!(world.provider.token_requests().len(), 1);
    // The 60 s floor is measured from this initial refresh. Age that
    // success, so this test exercises the forced path rather than the floor.
    world
        .state
        .oauth_cache
        .age_refresh_for_test(world.item.item, 61_000);
    let res = world.proxy.get("/oauth/v1/fail-first-token").await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(world.provider.token_requests().len(), 2);
    let api: Vec<_> = world
        .provider
        .seen()
        .into_iter()
        .filter(|r| r.target == "/v1/fail-first-token")
        .collect();
    assert_eq!(api.len(), 2);
    assert_eq!(api[0].authorization.as_deref(), Some("Bearer access-1"));
    assert_eq!(api[1].authorization.as_deref(), Some("Bearer access-2"));
}

#[tokio::test(flavor = "multi_thread")]
async fn token_endpoint_is_isolated_and_config_mismatch_is_refused() {
    let world = world(true, "client_secret_basic").await;
    let before = world.provider.seen().len();
    let accesses = agent_access_count(&world.server);
    let (status, code) = error(world.proxy.get("/oauth/oauth/token").await).await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::FORBIDDEN, "klav_not_allowed")
    );
    let (status, code) = error(
        world
            .proxy
            .post("/oauth/oauth/token", "grant_type=refresh_token")
            .await,
    )
    .await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::FORBIDDEN, "klav_not_allowed")
    );
    assert_eq!(
        world.provider.seen().len(),
        before,
        "the token endpoint never receives a caller's API call"
    );
    assert_eq!(
        agent_access_count(&world.server),
        accesses,
        "both token-endpoint calls were refused before /v1/agent/access"
    );

    let mismatched = self::world(true, "client_secret_post").await;
    let (status, code) = error(mismatched.proxy.get("/oauth/v1/data").await).await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::FORBIDDEN, "klav_oauth_config_mismatch")
    );
    assert!(mismatched.provider.token_requests().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_3600_second_token_stays_cached_at_five_seconds_and_refreshes_at_eighty_percent() {
    let world = world(false, "client_secret_basic").await;
    world.provider.set_token_ttl(3600);
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    assert_eq!(world.provider.token_requests().len(), 1);

    // Five elapsed seconds are 5_000 ms, not five percent of a lifetime
    // measured in seconds. The old unit mismatch refreshed here.
    assert!(
        world
            .state
            .oauth_cache
            .age_cached_for_test(world.item.item, 5_000)
    );
    for _ in 0..5 {
        assert_eq!(
            world.proxy.get("/oauth/v1/data").await.status(),
            StatusCode::OK
        );
    }
    assert_eq!(
        world.provider.token_requests().len(),
        1,
        "five seconds into 3600 s is still the same token across calls"
    );

    assert!(
        world
            .state
            .oauth_cache
            .age_cached_for_test(world.item.item, 2_875_000)
    );
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    assert_eq!(
        world.provider.token_requests().len(),
        2,
        "exactly 80% of the lifetime refreshes proactively"
    );

    assert!(
        world
            .state
            .oauth_cache
            .age_cached_for_test(world.item.item, 3_541_000)
    );
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    assert_eq!(
        world.provider.token_requests().len(),
        3,
        "under sixty seconds left also refreshes proactively"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_non_rotating_provider_refreshes_without_the_lease_machine() {
    let world = world(false, "client_secret_basic").await;
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    assert!(
        world
            .state
            .oauth_cache
            .age_cached_for_test(world.item.item, 241_000)
    );
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    let calls = world.provider.token_requests();
    assert_eq!(calls.len(), 2);
    for call in &calls {
        assert!(
            call.body.contains("grant_type=refresh_token"),
            "{}",
            call.body
        );
        assert!(call.body.contains("refresh_token=rt-1"), "{}", call.body);
        assert!(
            !call.body.contains("scope="),
            "empty scopes are omitted: {}",
            call.body
        );
    }
    assert!(
        oauth_row(&world).is_none(),
        "a non-rotating provider has no 0x17 lease state"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn client_credentials_mints_without_a_refresh_token_or_lease() {
    let world = world_with(
        false,
        "client_secret_basic",
        OAuthGrantType::ClientCredentials,
    )
    .await;
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    assert!(
        world
            .state
            .oauth_cache
            .age_cached_for_test(world.item.item, 241_000)
    );
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    let calls = world.provider.token_requests();
    assert_eq!(calls.len(), 2);
    for call in &calls {
        assert!(
            call.body.contains("grant_type=client_credentials"),
            "{}",
            call.body
        );
        assert!(!call.body.contains("refresh_token"), "{}", call.body);
        assert!(!call.body.contains("scope="), "{}", call.body);
    }
    assert!(oauth_row(&world).is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn malformed_oversized_redirected_and_stalled_token_answers_are_refused() {
    for mode in [
        TokenMode::StringExpires,
        TokenMode::Oversized,
        TokenMode::Redirect,
    ] {
        let world = world(true, "client_secret_basic").await;
        world.provider.set_token_mode(mode);
        let (status, code) = error(world.proxy.get("/oauth/v1/data").await).await;
        assert_eq!(
            (status, code.as_str()),
            (StatusCode::BAD_GATEWAY, "klav_upstream_blocked"),
            "{mode:?}"
        );
        assert!(!world.state.oauth_cache.has_cached_for_test(world.item.item));
        assert_eq!(
            oauth_row(&world),
            Some((0, "idle".to_owned())),
            "a definite token-endpoint answer releases its lease: {mode:?}"
        );
    }

    let world = world(true, "client_secret_basic").await;
    world.provider.set_token_mode(TokenMode::Stall);
    world
        .state
        .set_oauth_exchange_deadline(Duration::from_millis(200));
    let started = std::time::Instant::now();
    let (status, code) = error(world.proxy.get("/oauth/v1/data").await).await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::BAD_GATEWAY, "klav_upstream_blocked")
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the exchange deadline did not fire: {:?}",
        started.elapsed()
    );
    assert_eq!(
        oauth_row(&world),
        Some((0, "leased".to_owned())),
        "a post-send stall is genuinely ambiguous, so the lease is not released"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upstream_401_inside_the_sixty_second_floor_is_returned_without_a_refresh() {
    let world = world(true, "client_secret_basic").await;
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    assert_eq!(world.provider.token_requests().len(), 1);
    let accesses = agent_access_count(&world.server);
    let res = world.proxy.get("/oauth/v1/fail-first-token").await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        world.provider.token_requests().len(),
        1,
        "the floor is measured from the initial refresh"
    );
    assert_eq!(
        agent_access_count(&world.server),
        accesses + 1,
        "a forced refresh the cooldown refuses locally never writes a second access audit row"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_upstream_401s_coalesce_into_one_forced_exchange() {
    let world = world(true, "client_secret_basic").await;
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    world
        .state
        .oauth_cache
        .age_refresh_for_test(world.item.item, 61_000);
    let (a, b, c, d) = tokio::join!(
        world.proxy.get("/oauth/v1/fail-first-token"),
        world.proxy.get("/oauth/v1/fail-first-token"),
        world.proxy.get("/oauth/v1/fail-first-token"),
        world.proxy.get("/oauth/v1/fail-first-token"),
    );
    let statuses = [a, b, c, d].map(|res| res.status().as_u16());
    let api_auth: Vec<&'static str> = world
        .provider
        .seen()
        .into_iter()
        .filter(|request| request.target == "/v1/fail-first-token")
        .map(|request| match request.authorization.as_deref() {
            Some("Bearer access-1") => "access-1",
            Some("Bearer access-2") => "access-2",
            Some(_) => "other-access",
            None => "none",
        })
        .collect();
    assert!(
        statuses.iter().all(|status| *status == 200),
        "statuses {statuses:?}, upstream authorization sequence {api_auth:?}"
    );
    assert_eq!(
        world.provider.token_requests().len(),
        2,
        "one forced exchange serves every concurrent 401"
    );
}

/// A call whose stale token was rejected while another caller's refresh was
/// in flight replays with the newer cached token directly. It does not make
/// a second `/v1/agent/access` (with its audit row and possible ask card)
/// for a token the proxy already has.
#[tokio::test(flavor = "multi_thread")]
async fn an_upstream_401_reuses_a_newer_cached_token_without_a_second_access() {
    let world = world(true, "client_secret_basic").await;
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    world
        .state
        .oauth_cache
        .age_refresh_for_test(world.item.item, 61_000);
    let accesses = agent_access_count(&world.server);

    // The delayed endpoint answers a generation-1 request only after the
    // ordinary endpoint's replay with generation 2 reached the provider.
    // The delayed caller's rejection is therefore truly stale.
    let delayed_proxy = world.proxy.clone();
    let delayed = tokio::spawn(async move {
        delayed_proxy
            .get("/oauth/v1/fail-first-token-late")
            .await
            .status()
    });
    assert_eq!(
        world.proxy.get("/oauth/v1/fail-first-token").await.status(),
        StatusCode::OK
    );
    assert_eq!(delayed.await.expect("delayed call"), StatusCode::OK);
    assert_eq!(world.provider.token_requests().len(), 2);
    assert_eq!(
        agent_access_count(&world.server),
        accesses + 4,
        "each rejected call has one first access; only the refreshing caller re-authorizes and takes the refresh access"
    );

    let late: Vec<_> = world
        .provider
        .seen()
        .into_iter()
        .filter(|request| request.target == "/v1/fail-first-token-late")
        .collect();
    assert_eq!(late.len(), 2, "the stale 401 was replayed upstream");
    assert_eq!(late[0].authorization.as_deref(), Some("Bearer access-1"));
    assert_eq!(late[1].authorization.as_deref(), Some("Bearer access-2"));
}

#[tokio::test(flavor = "multi_thread")]
async fn forced_refresh_backoff_and_the_ten_per_hour_cap_are_enforced() {
    let world = world(true, "client_secret_basic").await;
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    assert_eq!(world.provider.token_requests().len(), 1);

    world
        .state
        .oauth_cache
        .age_refresh_for_test(world.item.item, 61_000);
    assert_eq!(
        world.proxy.get("/oauth/v1/fail-all").await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(world.provider.token_requests().len(), 2);
    assert_eq!(
        world
            .state
            .oauth_cache
            .forced_state_for_test(world.item.item)
            .1,
        120_000,
        "the first forced refresh escalates the cooldown to two minutes"
    );

    // Sixty-one seconds is past the floor but not past the two-minute
    // backoff: no exchange. Sixty more seconds crosses it.
    world
        .state
        .oauth_cache
        .age_refresh_for_test(world.item.item, 61_000);
    assert_eq!(
        world.proxy.get("/oauth/v1/fail-all").await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(world.provider.token_requests().len(), 2);
    world
        .state
        .oauth_cache
        .age_refresh_for_test(world.item.item, 60_000);
    assert_eq!(
        world.proxy.get("/oauth/v1/fail-all").await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(world.provider.token_requests().len(), 3);
    assert_eq!(
        world
            .state
            .oauth_cache
            .forced_state_for_test(world.item.item)
            .1,
        300_000
    );

    // A healthy non-forced refresh cycle decays the escalation to its floor.
    assert!(
        world
            .state
            .oauth_cache
            .age_cached_for_test(world.item.item, 241_000)
    );
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    assert_eq!(
        world
            .state
            .oauth_cache
            .forced_state_for_test(world.item.item)
            .1,
        60_000
    );

    while world
        .state
        .oauth_cache
        .forced_state_for_test(world.item.item)
        .2
        < 10
    {
        world
            .state
            .oauth_cache
            .age_refresh_for_test(world.item.item, 301_000);
        assert_eq!(
            world.proxy.get("/oauth/v1/fail-all").await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
    let at_cap = world.provider.token_requests().len();
    assert_eq!(
        at_cap, 12,
        "the initial and proactive refreshes plus ten forced refreshes"
    );
    assert_eq!(
        world.proxy.get("/oauth/v1/fail-all").await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        world.provider.token_requests().len(),
        at_cap,
        "the eleventh forced refresh inside the hour is refused locally"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn pause_and_trash_zeroize_the_items_ram_cache() {
    let paused = world(true, "client_secret_basic").await;
    assert_eq!(
        paused.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    assert!(
        paused
            .state
            .oauth_cache
            .has_cached_for_test(paused.item.item)
    );
    let mut ana = paused.ana;
    ana.pause_agents(None, 0).await.expect("pause");
    let (status, code) = error(paused.proxy.get("/oauth/v1/data").await).await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::LOCKED, "klav_agents_paused")
    );
    assert!(
        !paused
            .state
            .oauth_cache
            .has_cached_for_test(paused.item.item)
    );

    let trashed = world(true, "client_secret_basic").await;
    trashed
        .state
        .oauth_cache
        .set_retry_backoff_ms_for_test(&[60_000]);
    assert_eq!(
        trashed.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    assert!(
        trashed
            .state
            .oauth_cache
            .has_cached_for_test(trashed.item.item)
    );
    assert!(
        trashed
            .state
            .oauth_cache
            .age_cached_for_test(trashed.item.item, 301_000)
    );
    trashed.provider.delay_token_answers(1_000);
    let running = trashed.proxy.clone();
    let request = tokio::spawn(async move { running.get("/oauth/v1/data").await });
    wait_for(
        || trashed.provider.token_requests().len() == 2,
        "the rotating token exchange",
    )
    .await;
    let frozen = trashed.server.freeze();
    assert_eq!(
        request.await.expect("the proxy task finishes").status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        trashed
            .state
            .oauth_cache
            .pending_count_for_test(trashed.item.item),
        1,
        "the trash test starts with a live sealed sync_pending commit"
    );
    drop(frozen);

    let mut ana = trashed.ana;
    ana.trash_item(trashed.item).await.expect("trash");
    let (status, code) = error(trashed.proxy.get("/oauth/v1/data").await).await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::FORBIDDEN, "klav_not_allowed")
    );
    assert!(
        !trashed
            .state
            .oauth_cache
            .has_cached_for_test(trashed.item.item)
    );
    assert_eq!(
        trashed
            .state
            .oauth_cache
            .pending_count_for_test(trashed.item.item),
        0,
        "trashing the item also drops the sealed commit it can never use"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_transient_proactive_refresh_failure_serves_the_still_valid_cached_token() {
    let world = world(true, "client_secret_basic").await;
    world
        .state
        .oauth_cache
        .set_retry_backoff_ms_for_test(&[200, 200, 200]);
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    // 241 seconds into a 300 second token: proactive refresh is due, but the
    // current access token remains valid for almost another minute.
    assert!(
        world
            .state
            .oauth_cache
            .age_cached_for_test(world.item.item, 241_000)
    );
    world.provider.delay_token_answers(1_000);
    let running = world.proxy.clone();
    let request = tokio::spawn(async move { running.get("/oauth/v1/data").await });
    wait_for(
        || world.provider.token_requests().len() == 2,
        "the proactive token exchange",
    )
    .await;
    let frozen = world.server.freeze();
    let res = request.await.expect("the proxy task finishes");
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.text().await.expect("body");
    assert!(
        !body.contains("access-1"),
        "even the fallback token is redacted from the echoed answer: {body}"
    );
    let api = world
        .provider
        .seen()
        .into_iter()
        .filter(|r| r.target == "/v1/data")
        .collect::<Vec<_>>();
    assert_eq!(
        api.last().and_then(|r| r.authorization.as_deref()),
        Some("Bearer access-1"),
        "the unexpired cached token answers while recovery is indeterminate"
    );
    assert_eq!(
        world
            .state
            .oauth_cache
            .pending_count_for_test(world.item.item),
        1
    );
    drop(frozen);
    wait_for(
        || oauth_row(&world).is_some_and(|(seq, state)| seq == 2 && state == "idle"),
        "the background commit",
    )
    .await;
    assert_eq!(world.provider.token_requests().len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_slow_commit_recovers_in_the_background_without_a_second_exchange() {
    let world = world(true, "client_secret_basic").await;
    world
        .state
        .oauth_cache
        .set_retry_backoff_ms_for_test(&[200, 200, 200]);
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    assert_eq!(oauth_row(&world).map(|(seq, _)| seq), Some(1));
    assert!(
        world
            .state
            .oauth_cache
            .age_cached_for_test(world.item.item, 301_000)
    );
    world.provider.delay_token_answers(1_000);
    let running = world.proxy.clone();
    let request = tokio::spawn(async move { running.get("/oauth/v1/data").await });
    wait_for(
        || world.provider.token_requests().len() == 2,
        "the second token exchange",
    )
    .await;
    let frozen = world.server.freeze();
    let res = request.await.expect("the proxy task finishes");
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        world
            .state
            .oauth_cache
            .pending_count_for_test(world.item.item),
        1,
        "the timed-out commit is sealed in sync_pending"
    );
    drop(frozen);
    wait_for(
        || oauth_row(&world).is_some_and(|(seq, state)| seq == 2 && state == "idle"),
        "the background commit",
    )
    .await;
    assert_eq!(
        world.provider.token_requests().len(),
        2,
        "recovery committed the sealed RT; it never minted another token"
    );
    assert_eq!(
        world
            .state
            .oauth_cache
            .pending_count_for_test(world.item.item),
        0
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_caller_disconnect_mid_exchange_still_preserves_the_rotated_refresh_token() {
    let world = world(true, "client_secret_basic").await;
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    assert!(
        world
            .state
            .oauth_cache
            .age_cached_for_test(world.item.item, 241_000)
    );
    world.provider.delay_token_answers(1_000);
    let running = world.proxy.clone();
    let request = tokio::spawn(async move { running.get("/oauth/v1/data").await });
    wait_for(
        || world.provider.token_requests().len() == 2,
        "the second token exchange",
    )
    .await;
    request.abort();
    wait_for(
        || oauth_row(&world).is_some_and(|(seq, state)| seq == 2 && state == "idle"),
        "the detached exchange's commit",
    )
    .await;
    assert_eq!(world.provider.token_requests().len(), 2);

    // The detached task also installed its fresh access token in RAM: the
    // next caller uses it directly instead of paying for another exchange.
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    assert_eq!(world.provider.token_requests().len(), 2);
    let api = world
        .provider
        .seen()
        .into_iter()
        .filter(|r| r.target == "/v1/data")
        .collect::<Vec<_>>();
    assert_eq!(
        api.last().and_then(|r| r.authorization.as_deref()),
        Some("Bearer access-2")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_grant_change_preserves_sync_pending_until_the_background_commit() {
    let mut world = world(true, "client_secret_basic").await;
    world
        .state
        .oauth_cache
        .set_retry_backoff_ms_for_test(&[3_000, 3_000, 3_000]);
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    assert!(
        world
            .state
            .oauth_cache
            .age_cached_for_test(world.item.item, 301_000)
    );
    world.provider.delay_token_answers(1_000);
    let running = world.proxy.clone();
    let request = tokio::spawn(async move { running.get("/oauth/v1/data").await });
    wait_for(
        || world.provider.token_requests().len() == 2,
        "the second token exchange",
    )
    .await;
    let frozen = world.server.freeze();
    let res = request.await.expect("the proxy task finishes");
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        world
            .state
            .oauth_cache
            .pending_count_for_test(world.item.item),
        1
    );
    drop(frozen);

    world
        .regrant(|request| request.profiles[0].rate_per_minute = Some(999))
        .await;
    assert_eq!(
        world
            .state
            .oauth_cache
            .pending_count_for_test(world.item.item),
        1,
        "a grant reload zeroes RAM access tokens but never the sealed commit"
    );
    wait_for(
        || oauth_row(&world).is_some_and(|(seq, state)| seq == 2 && state == "idle"),
        "the preserved background commit",
    )
    .await;
    assert_eq!(world.provider.token_requests().len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rolled_back_token_state_is_refused_before_any_exchange() {
    let mut world = world(true, "client_secret_basic").await;
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    assert_eq!(oauth_row(&world).map(|(seq, _)| seq), Some(1));
    world.server.snapshot("seq1");
    assert!(
        world
            .state
            .oauth_cache
            .age_cached_for_test(world.item.item, 241_000)
    );
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    assert_eq!(world.provider.token_requests().len(), 2);
    assert_eq!(oauth_row(&world).map(|(seq, _)| seq), Some(2));

    world.server.restore("seq1");
    assert_eq!(oauth_row(&world).map(|(seq, _)| seq), Some(1));
    assert!(
        world
            .state
            .oauth_cache
            .age_cached_for_test(world.item.item, 241_000)
    );
    let (status, code) = error(world.proxy.get("/oauth/v1/data").await).await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::FORBIDDEN, "klav_not_allowed")
    );
    assert_eq!(
        world.provider.token_requests().len(),
        2,
        "the rolled-back 0x17 never reaches the provider"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn renaming_the_item_preserves_the_committed_rotating_refresh_token() {
    let mut world = world(true, "client_secret_basic").await;
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    assert_eq!(world.provider.token_requests().len(), 1);
    let mut item = world.ana.open_item(world.item).expect("open item");
    item.set_title("Provider OAuth renamed").expect("rename");
    world
        .ana
        .update_item(world.item, &item)
        .await
        .expect("rename syncs");

    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    let calls = world.provider.token_requests();
    assert_eq!(calls.len(), 2);
    assert!(calls[1].body.contains("refresh_token=rt-2"));
    assert!(
        !calls[1].body.contains("refresh_token=rt-1"),
        "{}",
        calls[1].body
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn reconnecting_the_item_resets_the_oauth_epoch_and_sequence() {
    let mut world = world(true, "client_secret_basic").await;
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    assert_eq!(oauth_row(&world).map(|(seq, _)| seq), Some(1));
    let mut item = world.ana.open_item(world.item).expect("open item");
    item.field_mut("oauth_epoch")
        .expect("epoch")
        .set_value("fedcba9876543210fedcba9876543210")
        .expect("set epoch");
    item.field_mut("refresh_token")
        .expect("refresh token")
        .set_value("rt-reset")
        .expect("set refresh token");
    reconnect_oauth_item(&mut world.ana, &world.server, world.item, &item)
        .await
        .expect("reconnect");
    assert_eq!(oauth_row(&world).map(|(seq, _)| seq), Some(0));

    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    let calls = world.provider.token_requests();
    assert_eq!(calls.len(), 2);
    assert!(
        calls[1].body.contains("refresh_token=rt-reset"),
        "{}",
        calls[1].body
    );
    assert!(
        !calls[1].body.contains("refresh_token=rt-2"),
        "{}",
        calls[1].body
    );
    assert_eq!(oauth_row(&world).map(|(seq, _)| seq), Some(1));
}

#[tokio::test(flavor = "multi_thread")]
async fn short_lived_tokens_are_fresh_when_minted_and_exchange_once_for_five_calls() {
    for ttl in [60, 1] {
        let world = world(true, "client_secret_basic").await;
        world.provider.set_token_ttl(ttl);
        for _ in 0..5 {
            assert_eq!(
                world.proxy.get("/oauth/v1/data").await.status(),
                StatusCode::OK,
                "expires_in={ttl}"
            );
        }
        assert_eq!(
            world.provider.token_requests().len(),
            1,
            "expires_in={ttl}: a freshly minted clamped 60 s token is fresh at t=0"
        );
        assert_eq!(
            oauth_row(&world),
            Some((1, "idle".to_owned())),
            "expires_in={ttl}: exactly one rotating token-state commit"
        );
        assert_eq!(
            audit_action_count(&world.server, "oauth.committed"),
            1,
            "expires_in={ttl}: exactly one oauth.committed audit event"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_endpoint_cut_after_reading_the_request_leaves_the_lease_indeterminate() {
    let world = world(true, "client_secret_basic").await;
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    assert_eq!(world.provider.token_requests().len(), 1);
    assert!(
        world
            .state
            .oauth_cache
            .age_cached_for_test(world.item.item, 241_000)
    );
    world.provider.set_token_mode(TokenMode::CloseAfterRead);

    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK,
        "the ambiguous proactive failure still serves the unexpired cached access token"
    );
    assert_eq!(
        oauth_row(&world).map(|(_, state)| state),
        Some("leased".to_owned()),
        "the provider read rt-2 before the cut: the lease must not go back to idle"
    );
    let calls = world.provider.token_requests();
    assert_eq!(calls.len(), 2);
    assert!(calls[1].body.contains("refresh_token=rt-2"));

    // Leave the short proactive-failure backoff behind while the 30 s lease
    // is still live. The next call therefore proves the lease machine itself,
    // not the backoff, is what stops an immediate replay of rt-2.
    world
        .state
        .oauth_cache
        .age_proactive_failure_for_test(world.item.item, 16_000);
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    let calls = world.provider.token_requests();
    assert_eq!(
        calls.len(),
        2,
        "the live lease stops an immediate replay of rt-2"
    );
    assert_eq!(
        oauth_row(&world).map(|(_, state)| state),
        Some("leased".to_owned())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_endpoint_cut_mid_response_leaves_the_lease_indeterminate() {
    let world = world(true, "client_secret_basic").await;
    world.provider.set_token_mode(TokenMode::CloseMidBody);
    let (status, code) = error(world.proxy.get("/oauth/v1/data").await).await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::BAD_GATEWAY, "klav_upstream_blocked")
    );
    assert_eq!(world.provider.token_requests().len(), 1);
    assert_eq!(
        oauth_row(&world),
        Some((0, "leased".to_owned())),
        "a response-body cut is still post-send: the lease is left for recovery"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_grant_on_a_non_rotating_refresh_token_latches_and_notifies_reauth() {
    let world = world(false, "client_secret_basic").await;
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    world.provider.invalidate_from(2);
    assert!(
        world
            .state
            .oauth_cache
            .age_cached_for_test(world.item.item, 241_000)
    );

    for call in 1..=4 {
        let (status, code) = error(world.proxy.get("/oauth/v1/data").await).await;
        assert_eq!(
            (status, code.as_str()),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "klav_oauth_reauth_required"
            ),
            "call {call}"
        );
    }
    assert_eq!(
        world.provider.token_requests().len(),
        2,
        "only the first failing call reached the provider; the latch stopped calls 2-4"
    );
    assert!(oauth_reauth_marked(&world));
    assert_eq!(
        audit_action_count(&world.server, "oauth.reauth_required"),
        1,
        "the non-rotating invalid_grant was pushed to the person's audit log"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_forged_high_sequence_is_not_authenticated_and_does_not_poison_the_watermark() {
    let mut world = world(true, "client_secret_basic").await;
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    assert_eq!(oauth_row(&world).map(|(seq, _)| seq), Some(1));
    world.server.snapshot("honest-seq1");
    sql_write(
        &world.server,
        format!(
            "UPDATE item_oauth_state SET seq = 1000000 WHERE item_id = '{}'",
            world.item.item
        ),
    );
    assert!(
        world
            .state
            .oauth_cache
            .age_cached_for_test(world.item.item, 241_000)
    );

    let (status, code) = error(world.proxy.get("/oauth/v1/data").await).await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::FORBIDDEN, "klav_not_allowed"),
        "the seq was raised without resealing the 0x17 ciphertext, so AEAD must refuse it"
    );
    assert_eq!(world.provider.token_requests().len(), 1);

    world.server.restore("honest-seq1");
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK,
        "the unauthenticated high seq must not poison the watermark: honest seq=1 still opens"
    );
    let calls = world.provider.token_requests();
    assert_eq!(calls.len(), 2);
    assert!(calls[1].body.contains("refresh_token=rt-2"));
}

#[tokio::test(flavor = "multi_thread")]
async fn background_commit_retry_continues_past_four_transient_server_failures() {
    let world = world(true, "client_secret_basic").await;
    // The first exchange commits with the default server-write bound: the
    // tightened one below is for the frozen retry loop, and applying it to
    // this write would make a slow machine fail the call it sets up.
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    assert_eq!(oauth_row(&world).map(|(seq, _)| seq), Some(1));
    world
        .state
        .oauth_cache
        .set_retry_backoff_ms_for_test(&[20, 20, 20, 20]);
    world
        .state
        .set_oauth_server_write_wait(Duration::from_millis(30));
    assert!(
        world
            .state
            .oauth_cache
            .age_cached_for_test(world.item.item, 301_000)
    );
    world.provider.delay_token_answers(100);
    let running = world.proxy.clone();
    let request = tokio::spawn(async move { running.get("/oauth/v1/data").await });
    wait_for(
        || world.provider.token_requests().len() == 2,
        "the second token exchange",
    )
    .await;
    let frozen = world.server.freeze();
    let res = request.await.expect("the proxy task finishes");
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        world
            .state
            .oauth_cache
            .pending_count_for_test(world.item.item),
        1
    );

    // Each transient pass costs the 30 ms bounded server write plus the 20 ms
    // retry step. The old four-attempt loop has therefore ended well before
    // these 450 ms; a correct loop is still retrying when the server returns.
    tokio::time::sleep(Duration::from_millis(450)).await;
    assert_eq!(
        oauth_row(&world).map(|(seq, _)| seq),
        Some(1),
        "the server is still frozen"
    );
    drop(frozen);
    wait_for(
        || oauth_row(&world).is_some_and(|(seq, state)| seq == 2 && state == "idle"),
        "the background commit after more than four transient failures",
    )
    .await;
    assert_eq!(
        world.provider.token_requests().len(),
        2,
        "recovery committed the sealed token without another caller or token exchange"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn transient_proactive_failures_back_off_while_serving_the_valid_cached_token() {
    let world = world(true, "client_secret_basic").await;
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    assert!(
        world
            .state
            .oauth_cache
            .age_cached_for_test(world.item.item, 241_000)
    );
    world.provider.set_token_mode(TokenMode::Status500);
    for _ in 0..5 {
        assert_eq!(
            world.proxy.get("/oauth/v1/data").await.status(),
            StatusCode::OK,
            "the still-valid cached token is served"
        );
    }
    assert_eq!(
        world.provider.token_requests().len(),
        2,
        "one transient proactive failure suppresses four more immediate exchanges"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn definite_token_endpoint_failures_release_the_refresh_lease() {
    let five_hundred = world(true, "client_secret_basic").await;
    five_hundred.provider.set_token_mode(TokenMode::Status500);
    let (status, code) = error(five_hundred.proxy.get("/oauth/v1/data").await).await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::BAD_GATEWAY, "klav_upstream_blocked")
    );
    assert_eq!(
        oauth_row(&five_hundred),
        Some((0, "idle".to_owned())),
        "a 5xx response is a definite provider outcome"
    );

    let four_hundred = world(true, "client_secret_basic").await;
    four_hundred.provider.set_token_mode(TokenMode::Status400);
    let (status, code) = error(four_hundred.proxy.get("/oauth/v1/data").await).await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::BAD_GATEWAY, "klav_upstream_blocked")
    );
    assert_eq!(
        oauth_row(&four_hundred),
        Some((0, "idle".to_owned())),
        "a non-invalid_grant 4xx response is a definite provider outcome"
    );

    let invalid_grant = world(true, "client_secret_basic").await;
    invalid_grant.provider.invalidate_from(1);
    let (status, code) = error(invalid_grant.proxy.get("/oauth/v1/data").await).await;
    assert_eq!(
        (status, code.as_str()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "klav_oauth_reauth_required"
        )
    );
    assert_eq!(
        oauth_row(&invalid_grant),
        Some((0, "idle".to_owned())),
        "a 4xx invalid_grant response is a definite provider outcome"
    );

    let connect = world(true, "client_secret_basic").await;
    connect.provider.stop().await;
    let (status, code) = error(connect.proxy.get("/oauth/v1/data").await).await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::BAD_GATEWAY, "klav_upstream_blocked")
    );
    assert_eq!(
        oauth_row(&connect),
        Some((0, "idle".to_owned())),
        "a pre-send connect error definitely never consumed the refresh token"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_post_401_starts_a_non_blocking_background_refresh() {
    let world = world(true, "client_secret_basic").await;
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    world
        .state
        .oauth_cache
        .age_refresh_for_test(world.item.item, 61_000);
    let gate = world.provider.gate_token_answers();

    let request = world.proxy.post("/oauth/v1/fail-all", "not replayable");
    let res = tokio::time::timeout(Duration::from_secs(10), request)
        .await
        .expect("the non-replayable call did not wait for the token exchange");
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    wait_for(
        || world.provider.token_requests().len() == 2,
        "the asynchronous background refresh",
    )
    .await;
    gate.send(true).expect("open the token answer gate");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_oauth_reauth_conflict_is_notified_and_latched() {
    let world = world(true, "client_secret_basic").await;
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    assert!(
        world
            .state
            .oauth_cache
            .age_cached_for_test(world.item.item, 241_000)
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_millis() as i64;
    sql_write(
        &world.server,
        format!(
            "UPDATE item_oauth_state SET lease_state = 'indeterminate', indeterminate_since = {}, last_access_expires_at = {}, recovery_used = 1 WHERE item_id = '{}'",
            now - 120_000,
            now - 120_000,
            world.item.item
        ),
    );

    let (status, code) = error(world.proxy.get("/oauth/v1/data").await).await;
    assert_eq!(
        (status, code.as_str()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "klav_oauth_reauth_required"
        )
    );
    assert_eq!(
        audit_action_count(&world.server, "oauth.reauth_required"),
        1,
        "the proxy notified the server's 409 oauth_reauth_required for the person's log"
    );
    assert_eq!(
        world.provider.token_requests().len(),
        1,
        "the server-side reauth refusal happened before any second token exchange"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn proactive_refresh_with_valid_cached_token_fails_fast_on_locked_lease() {
    let world = world(true, "client_secret_basic").await;
    world.provider.set_token_ttl(3_600);
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    assert!(
        world
            .state
            .oauth_cache
            .age_cached_for_test(world.item.item, 2_881_000)
    );
    // An in-flight cut leaves the lease `leased`, while the 3,600 s cached
    // token still has ~719 s of valid life in RAM.
    world.provider.set_token_mode(TokenMode::CloseAfterRead);
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    assert_eq!(
        oauth_row(&world).map(|(_, state)| state),
        Some("leased".to_owned())
    );
    // Expire the short proactive-failure backoff so the next call re-enters
    // the lease machine against the locked row: it must fail fast on the
    // first 423 and serve the still-valid cached token instead of stalling
    // for 8–40 s.
    world
        .state
        .oauth_cache
        .age_proactive_failure_for_test(world.item.item, 16_000);
    let started = std::time::Instant::now();
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "proactive refresh against a leased row stalled for {:?}",
        started.elapsed()
    );

    // Same when the row has transitioned to `indeterminate`: still fast.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_millis() as i64;
    sql_write(
        &world.server,
        format!(
            "UPDATE item_oauth_state SET lease_state = 'indeterminate', indeterminate_since = {}, last_access_expires_at = {} WHERE item_id = '{}'",
            now - 1_000,
            now + 600_000,
            world.item.item
        ),
    );
    world
        .state
        .oauth_cache
        .age_proactive_failure_for_test(world.item.item, 16_000);
    let started = std::time::Instant::now();
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "proactive refresh against an indeterminate row stalled for {:?}",
        started.elapsed()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reauth_notice_lost_to_a_server_blip_is_retried_on_the_next_call() {
    let world = world(false, "client_secret_basic").await;
    assert_eq!(
        world.proxy.get("/oauth/v1/data").await.status(),
        StatusCode::OK
    );
    assert!(
        world
            .state
            .oauth_cache
            .age_cached_for_test(world.item.item, 301_000)
    );
    world.provider.invalidate_from(2);
    let gate = world.provider.gate_token_answers();
    let running = world.proxy.clone();
    let req = tokio::spawn(async move { running.get("/oauth/v1/data").await });
    wait_for(
        || world.provider.token_requests().len() == 2,
        "the invalid_grant exchange",
    )
    .await;
    // Freeze the server while the proxy receives `invalid_grant` and tries
    // to call `/reauth-required`.
    let frozen = world.server.freeze();
    gate.send(true).expect("open token gate");
    let (status, code) = error(req.await.expect("req")).await;
    assert_eq!(
        (status, code.as_str()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "klav_oauth_reauth_required"
        )
    );
    drop(frozen);
    assert_eq!(
        audit_action_count(&world.server, "oauth.reauth_required"),
        0,
        "the notice was lost while the server was frozen"
    );

    // Once the server is reachable again, the next call delivers the
    // pending reauth notice without contacting the OAuth provider again.
    let (status, code) = error(world.proxy.get("/oauth/v1/data").await).await;
    assert_eq!(
        (status, code.as_str()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "klav_oauth_reauth_required"
        )
    );
    assert_eq!(
        audit_action_count(&world.server, "oauth.reauth_required"),
        1,
        "the proxy retried the lost reauth notice once the server recovered"
    );
    assert_eq!(
        world.provider.token_requests().len(),
        2,
        "the local reauth latch still prevented another provider exchange"
    );
}

/// ADR 0059 §9 T356 / the lease machine of layer 3: a fresh replica with
/// no cached token, finding the refresh lease held by another replica,
/// waits it out — never fails fast — and, once the holder commits and
/// releases, resynchronizes the newer sealed generation through the
/// conflict answer and exchanges it. Guards `fail_fast_on_lock`: it must
/// stay `true` only when an unexpired cached token can still serve.
#[tokio::test(flavor = "multi_thread")]
async fn a_replica_without_a_cached_token_waits_out_the_lease_and_resyncs() {
    let mut world = world(true, "client_secret_basic").await;

    // Replica B: a second proxy of the same account, granted the same item.
    let home_b = Home::at(world.dir.path().join("proxy-b"));
    let report_b = init(InitOptions {
        home: home_b.clone(),
        name: "klav-proxy".into(),
        server: world.server.url.clone(),
        email: EMAIL.into(),
        key_store: KeyStoreChoice::File,
        key_file: None,
        env: StartEnv::default(),
    })
    .await
    .expect("init replica");
    let replica_id: klav_core::ids::AgentId = report_b.agent_id.parse().expect("agent id");
    world
        .ana
        .grant_items(replica_id, world.request.clone(), &report_b.pairing_code)
        .await
        .expect("grant replica");
    let (replica, _state_b) = start_proxy(&home_b).await;

    // The token endpoint holds its answers at the gate. Replica A starts
    // its first exchange: it takes the lease and stalls inside it.
    let gate = world.provider.gate_token_answers();
    let a = world.proxy.clone();
    let a_call = tokio::spawn(async move { a.get("/oauth/v1/data").await });
    wait_for(
        || world.provider.token_requests().len() == 1,
        "replica A's exchange inside the lease",
    )
    .await;

    // Replica B calls with nothing cached: the lease answer is `423
    // Locked`. It must wait, not fail.
    let b = replica.clone();
    let b_call = tokio::spawn(async move { b.get("/oauth/v1/data").await });
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(
        world.provider.token_requests().len() == 1,
        "the waiting replica never exchanges behind the lease"
    );
    gate.send(true).expect("open the token answer gate");

    // A finishes and releases; B's retry resynchronizes the committed
    // generation and exchanges it — both calls succeed.
    let res_a = tokio::time::timeout(Duration::from_secs(15), a_call)
        .await
        .expect("replica A answered")
        .expect("join");
    assert_eq!(res_a.status(), StatusCode::OK, "replica A");
    let res_b = tokio::time::timeout(Duration::from_secs(15), b_call)
        .await
        .expect("replica B answered")
        .expect("join");
    assert_eq!(
        res_b.status(),
        StatusCode::OK,
        "replica B waited and succeeded"
    );
    let token_requests = world.provider.token_requests();
    assert_eq!(token_requests.len(), 2, "{token_requests:?}");
    assert!(
        token_requests[1].body.contains("refresh_token=rt-2"),
        "replica B resynchronized the committed generation: {:?}",
        token_requests[1].body
    );
}
