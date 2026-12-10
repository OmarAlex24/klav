//! OAuth profiles end to end: a real `klav-server`, the person's client,
//! the proxy, and a fake HTTPS provider that is both API and OAuth token
//! endpoint (ADR 0059 §4).

use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use klav_client::item_grants::ItemGrantRequest;
use klav_client::{Home, SignupRequest, signup};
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
const EPOCH: &str = "0123456789abcdef0123456789abcdef";

#[derive(Clone, Debug)]
struct Seen {
    target: String,
    authorization: Option<String>,
    body: String,
}

struct Behavior {
    rotating: bool,
    invalid_from: usize,
}

struct Provider {
    port: u16,
    seen: Arc<Mutex<Vec<Seen>>>,
    behavior: Arc<Mutex<Behavior>>,
}

impl Provider {
    async fn start(rotating: bool) -> Self {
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
        }));
        let log = Arc::clone(&seen);
        let state = Arc::clone(&behavior);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let log = Arc::clone(&log);
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(tcp).await {
                        let _ = serve(tls, log, state).await;
                    }
                });
            }
        });
        Self {
            port,
            seen,
            behavior,
        }
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().expect("lock").clone()
    }

    fn token_requests(&self) -> Vec<Seen> {
        self.seen()
            .into_iter()
            .filter(|r| r.target == "/oauth/token")
            .collect()
    }

    fn invalidate_from(&self, count: usize) {
        self.behavior.lock().expect("lock").invalid_from = count;
    }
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

    let (status, response) = if target == "/oauth/token" {
        let count = log
            .lock()
            .expect("lock")
            .iter()
            .filter(|r| r.target == "/oauth/token")
            .count();
        let behavior = behavior.lock().expect("lock");
        if behavior.invalid_from != 0 && count >= behavior.invalid_from {
            (400, "{\"error\":\"invalid_grant\"}".to_owned())
        } else {
            let refresh = behavior
                .rotating
                .then(|| format!(",\"refresh_token\":\"rt-{}\"", count + 1));
            (
                200,
                format!(
                    "{{\"access_token\":\"access-{count}\",\"token_type\":\"Bearer\",\"expires_in\":300{}}}",
                    refresh.unwrap_or_default()
                ),
            )
        }
    } else if target == "/v1/fail-first-token"
        && authorization.as_deref() == Some("Bearer access-1")
    {
        (401, "{\"error\":\"expired\"}".to_owned())
    } else {
        let token = authorization
            .as_deref()
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or("missing");
        (200, format!("{{\"token\":\"{token}\",\"ok\":true}}"))
    };
    let reason = if status == 200 { "OK" } else { "ERROR" };
    let extra = if target.starts_with("/v1/") {
        "set-cookie: oauth_session=secret\r\nwww-authenticate: Bearer realm=\"provider\"\r\n"
    } else {
        ""
    };
    io.write_all(
        format!(
            "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n{extra}connection: close\r\n\r\n{response}",
            response.len()
        )
        .as_bytes(),
    )
    .await?;
    io.flush().await?;
    let _ = io.shutdown().await;
    Ok(())
}

fn oauth_item(auth_method: &str) -> Item {
    let mut item = Item::from_template(ItemKind::OAuth, "Provider OAuth").expect("template");
    for (name, value) in [
        ("provider", "provider"),
        ("grant_type", "refresh_token"),
        ("token_url", ""),
        ("authorize_url", "https://upstream.test/oauth/authorize"),
        ("client_id", "client"),
        ("client_secret", "client-secret"),
        ("refresh_token", "rt-1"),
        ("oauth_epoch", EPOCH),
        ("token_auth_method", auth_method),
    ] {
        if name != "token_url" {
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
    home: Home,
    item: klav_client::ItemLocation,
    provider: Provider,
    proxy: Running,
    state: Arc<ProxyState>,
}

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
    let state = Arc::new(ProxyState::new(session, client, addr.port()));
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
    let mut item = oauth_item(item_auth_method);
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
        rule(loc.item, &["POST"], &["/oauth/token"]),
    ];
    rules.extend(
        [Permission::Reveal, Permission::Inject, Permission::Fill]
            .into_iter()
            .map(|p| Rule {
                scope: Scope::default(),
                ..Rule::new(p, Effect::Deny)
            }),
    );
    ana.grant_items(
        proxy_id,
        ItemGrantRequest {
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
                    grant_type: OAuthGrantType::RefreshToken,
                    token_url,
                    token_bridge: None,
                    token_auth_method: OAuthTokenAuthMethod::ClientSecretBasic,
                    rotating_refresh: rotating,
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
        },
        &report.pairing_code,
    )
    .await
    .expect("grant");
    let (proxy, state) = start_proxy(&home).await;
    World {
        server,
        dir,
        home,
        item: loc,
        provider,
        proxy,
        state,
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
    let (status, code) = error(world.proxy.get("/oauth/oauth/token").await).await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::FORBIDDEN, "klav_not_allowed")
    );
    assert_eq!(
        world.provider.seen().len(),
        before,
        "the token endpoint never receives a caller's API call"
    );

    let mismatched = self::world(true, "client_secret_post").await;
    let (status, code) = error(mismatched.proxy.get("/oauth/v1/data").await).await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::FORBIDDEN, "klav_oauth_config_mismatch")
    );
    assert!(mismatched.provider.token_requests().is_empty());
}
