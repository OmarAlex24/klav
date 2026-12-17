//! Mode (b) and WebSocket tunnels end to end (ADR 0052 §1–§4; layer 5): a
//! real `klav-server` with the account's `proxy_tunnels` switch on, a `v: 5`
//! grant whose profile has a tunnel host, a claimed sandbox, and a tool
//! that talks to the proxy as `klav-forward` relays it: `CONNECT` on the
//! pinned channel, then plain HTTP/1.1 (the forwarder opens the tool's TLS
//! itself) and a WebSocket. The provider is a fake HTTPS and WebSocket
//! server for the fixture's two names: `upstream.test` is the API host and
//! `metadata.test` the tunnel host.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use klav_client::Unlocked;
use klav_client::issuers::IssuerSpec;
use klav_client::item_grants::ItemGrantRequest;
use klav_client::proxy_admin::PairingCheck;
use klav_core::crypto::sandbox::{SandboxPackage, decode_package};
use klav_core::policy::{
    DomainPattern, Effect, HttpMethod, PathPrefix, Permission, Policy, Rule, Scope, SqlClass,
    Upgrade,
};
use klav_proto::agent::{OAuthProfile, ProxyProfile, TunnelProfile};
use klav_sdk::Agent;
use klav_sdk::sandbox as issuer_api;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role};
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

use crate::channel::ChannelLimits;
use crate::channel_e2e_tests::{Raw, claim_request, global_log, key, serve_layered};
use crate::e2e_tests::common::ServerProcess;
use crate::oauth_e2e_tests::{self, Provider as OAuthTokenProvider};
use crate::proxy::ProxyState;
use crate::sandbox_e2e_tests::{
    Manual, URL, account, real_now, register, register_with_code, request,
};

/// The item's value (`sandbox_e2e_tests::account`).
pub(crate) const TOKEN: &str = "token-0123456789";
pub(crate) const TUNNEL_HOST: &str = "metadata.test";
/// A tunnel host the person signed that resolves to the cloud metadata
/// address: the proxy's network checks refuse it all the same.
const IMDS_HOST: &str = "imds.test";
const SECOND: Duration = Duration::from_secs(1);

pub(crate) type Io = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;
pub(crate) type Ws = WebSocketStream<Io>;

/// One request as the fake provider saw it.
#[derive(Debug, Clone)]
pub(crate) struct Seen {
    pub(crate) target: String,
    headers: Vec<(String, String)>,
}

impl Seen {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// A fake provider on 127.0.0.1 for both of the fixture's names: plain
/// HTTPS answers echo the `Authorization` they got, and a WebSocket
/// handshake under `/tunnel` opens an echo server with a few commands.
pub(crate) struct Provider {
    pub(crate) port: u16,
    seen: Arc<Mutex<Vec<Seen>>>,
    pings: Arc<AtomicUsize>,
    /// What it plays of Northflank's port forwarding (layer 13).
    pub(crate) nf: Arc<Mutex<NfFake>>,
}

/// Northflank's side of the `northflank-addon` transport: the info call's
/// `targetDomain`, and the addon a tunnel under `/tunnel/projects/` is
/// bridged to (bytes untouched, as Northflank's tunnel host does).
#[derive(Default)]
pub(crate) struct NfFake {
    pub(crate) domain: String,
    pub(crate) addon: Option<SocketAddr>,
    /// Tunnels to the addon that ended.
    pub(crate) closed: Arc<AtomicUsize>,
}

impl Provider {
    pub(crate) async fn start() -> Self {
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
        let pings = Arc::new(AtomicUsize::new(0));
        let nf = Arc::new(Mutex::new(NfFake {
            domain: TUNNEL_HOST.into(),
            ..NfFake::default()
        }));
        let (log, counted, played) = (Arc::clone(&seen), Arc::clone(&pings), Arc::clone(&nf));
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let log = Arc::clone(&log);
                let counted = Arc::clone(&counted);
                let played = Arc::clone(&played);
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(tcp).await {
                        let _ = serve_one(tls, log, counted, played).await;
                    }
                });
            }
        });
        Self {
            port,
            seen,
            pings,
            nf,
        }
    }

    pub(crate) fn requests(&self) -> Vec<Seen> {
        self.seen.lock().expect("lock").clone()
    }
}

async fn read_head<S: AsyncRead + Unpin>(io: &mut S) -> std::io::Result<Option<Vec<u8>>> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if io.read(&mut byte).await? == 0 {
            return Ok(None);
        }
        buf.push(byte[0]);
    }
    Ok(Some(buf))
}

async fn serve_one<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut io: S,
    log: Arc<Mutex<Vec<Seen>>>,
    pings: Arc<AtomicUsize>,
    nf: Arc<Mutex<NfFake>>,
) -> std::io::Result<()> {
    loop {
        let Some(head) = read_head(&mut io).await? else {
            return Ok(());
        };
        let head = String::from_utf8_lossy(&head).into_owned();
        let mut lines = head.split("\r\n");
        let target = lines
            .next()
            .unwrap_or_default()
            .split(' ')
            .nth(1)
            .unwrap_or_default()
            .to_owned();
        let headers: Vec<(String, String)> = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_owned()))
            .collect();
        let seen = Seen { target, headers };
        log.lock().expect("lock").push(seen.clone());
        let auth = seen.header("authorization").unwrap_or_default().to_owned();
        if seen.target.starts_with("/v1/port-forwarding/info/") {
            // The shape `@northflank/js-client` reads; never the token.
            let domain = nf.lock().expect("lock").domain.clone();
            let body = serde_json::json!({
                "targetDomain": domain,
                "namespace": "ns-horizon-stack",
                "instances": [
                    {"podName": "postgres-1", "internalHostname": "h1",
                     "ports": [{"internalPort": 5432, "name": "postgres"}]},
                    {"podName": "postgres-0", "internalHostname": "h0",
                     "ports": [{"internalPort": 5432, "name": "postgres"}]},
                ],
            })
            .to_string();
            io.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await?;
            continue;
        }
        if seen.header("upgrade") != Some("websocket") {
            let body = format!("{{\"auth\":\"{auth}\"}}");
            io.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await?;
            continue;
        }
        if seen.target.starts_with("/tunnel/deny") {
            let body = format!("no tunnel for {auth}");
            io.write_all(
                format!(
                    "HTTP/1.1 403 Forbidden\r\nset-cookie: session=s1\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await?;
            return Ok(());
        }
        let accept = derive_accept_key(seen.header("sec-websocket-key").unwrap_or("").as_bytes());
        let extensions = if seen.target.starts_with("/tunnel/ext") {
            "sec-websocket-extensions: permessage-deflate\r\n"
        } else {
            ""
        };
        io.write_all(
            format!(
                "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: {accept}\r\nset-cookie: session=s1\r\nx-vendor: v\r\n{extensions}\r\n"
            )
            .as_bytes(),
        )
        .await?;
        let mut ws = WebSocketStream::from_raw_socket(io, Role::Server, None).await;
        // A Northflank addon, once a test set one: bridged. Every other
        // tunnel is the echo server below.
        let (addon, closed) = {
            let nf = nf.lock().expect("lock");
            (nf.addon, Arc::clone(&nf.closed))
        };
        if let Some(addon) = addon.filter(|_| seen.target.starts_with("/tunnel/projects/")) {
            crate::pg::e2e_tests::bridge(ws, addon, closed).await;
            return Ok(());
        }
        while let Some(Ok(m)) = ws.next().await {
            let reply = match m {
                Message::Text(t) if t.as_str() == "leak" => vec![Message::text(TOKEN)],
                Message::Text(t) if t.as_str() == "leak-split" => vec![
                    Message::binary(TOKEN.as_bytes()[..7].to_vec()),
                    Message::binary(TOKEN.as_bytes()[7..].to_vec()),
                ],
                Message::Text(t) if t.as_str() == "close-leak" => {
                    vec![Message::Close(Some(CloseFrame {
                        code: CloseCode::Normal,
                        reason: TOKEN.into(),
                    }))]
                }
                Message::Text(_) | Message::Binary(_) => vec![m],
                Message::Ping(_) => {
                    pings.fetch_add(1, Ordering::SeqCst);
                    Vec::new()
                }
                Message::Close(_) => break,
                _ => Vec::new(),
            };
            for r in reply {
                if ws.send(r).await.is_err() {
                    return Ok(());
                }
            }
        }
        return Ok(());
    }
}

/// The proxy reaches its API and OAuth token names on loopback.
fn upstream_client() -> reqwest::Client {
    crate::net::test_client(lookup(), vec![loopback()], ca()).expect("client")
}

/// The proxy reaches both names on loopback, HTTP/1.1 only.
pub(crate) fn tunnel_client() -> reqwest::Client {
    crate::net::test_tunnel_client(lookup(), vec![loopback()], ca()).expect("client")
}

fn loopback() -> IpAddr {
    "127.0.0.1".parse().expect("ip")
}

fn ca() -> &'static [u8] {
    include_bytes!("../tests/fixtures/ca.der")
}

fn lookup() -> Arc<crate::net::tests::FakeLookup> {
    crate::net::tests::FakeLookup::new(&[
        ("upstream.test", &[loopback()]),
        (TUNNEL_HOST, &[loopback()]),
        (IMDS_HOST, &["169.254.169.254".parse().expect("ip")]),
    ])
}

fn proxy_rule(effect: Effect, scope: Scope) -> Rule {
    Rule {
        scope,
        ..Rule::new(Permission::Proxy, effect)
    }
}

fn get_on(item: klav_core::ids::ItemId, host: &str, prefix: &str) -> Scope {
    Scope {
        items: vec![item],
        domains: vec![DomainPattern::parse(host).expect("host")],
        methods: vec![HttpMethod::parse("GET").expect("method")],
        path_prefixes: vec![PathPrefix::parse(prefix).expect("prefix")],
        ..Scope::default()
    }
}

/// How a world's grant and proxy are made.
pub(crate) struct Setup {
    /// Whether the world claims the sandbox itself (else a test's
    /// forwarder does, with `World::package`).
    pub(crate) claim: bool,
    /// What the tunnel's rule says of a handshake.
    handshake: Effect,
    /// The tunnel's idle limit.
    idle_secs: Option<u32>,
    /// The proxy's tunnel client ([`tunnel_client`] by default).
    tunnels: Option<reqwest::Client>,
    /// The proxy's client for calls (the channel tests' by default).
    upstream: Option<reqwest::Client>,
    /// A signed `northflank_addon` Postgres profile `postgres` (layer 13),
    /// with the `pg_guard` switch on and an item holding this role and
    /// password, for this database; the sandbox gets both profiles.
    pg: Option<(String, String, String)>,
    /// The provider, when the test started it first.
    provider: Option<Provider>,
    /// A second, rotating OAuth profile (`oauth-tunnel`) whose API is on
    /// another loopback port and which owns this world's tunnel hosts.
    oauth: bool,
    /// Klav Cloud's quotas, enforced as the enclave does.
    #[cfg(feature = "enclave")]
    cloud: Option<Arc<crate::enclave::quota::Quotas>>,
}

impl Setup {
    /// The default world, left unclaimed for a test's own forwarder.
    pub(crate) fn unclaimed() -> Self {
        Self {
            claim: false,
            ..Self::default()
        }
    }
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            claim: true,
            handshake: Effect::Allow,
            idle_secs: None,
            tunnels: None,
            upstream: None,
            pg: None,
            provider: None,
            oauth: false,
            #[cfg(feature = "enclave")]
            cloud: None,
        }
    }
}

/// A claimed sandbox whose `northflank` profile has the API host
/// `upstream.test` and the tunnel host `metadata.test`.
pub(crate) struct World {
    _server: ServerProcess,
    _dir: tempfile::TempDir,
    ana: Unlocked,
    t3: Agent,
    state: Arc<ProxyState>,
    port: u16,
    pub(crate) addr: SocketAddr,
    pub(crate) provider: Provider,
    /// The OAuth profile's API provider and its token endpoint provider.
    oauth_api: Option<Provider>,
    oauth_tokens: Option<OAuthTokenProvider>,
    pub(crate) package: SandboxPackage,
    key: Arc<rustls::ClientConfig>,
    /// The answer to the claim.
    claimed: serde_json::Value,
}

pub(crate) async fn world(setup: Setup) -> World {
    let server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let provider = match setup.provider {
        Some(p) => p,
        None => Provider::start().await,
    };
    let oauth_api = if setup.oauth {
        Some(Provider::start().await)
    } else {
        None
    };
    let oauth_tokens = if setup.oauth {
        Some(OAuthTokenProvider::start(true).await)
    } else {
        None
    };
    let mut ana = account(&server, &dir).await;
    let (proxy, pairing) = register_with_code(&server, &dir, "klav-proxy").await;
    let prepared = ana
        .prepare_proxy_use(Some("klav-proxy"))
        .await
        .expect("use");
    ana.commit_proxy_use(prepared).await.expect("use");
    // The switch first: the server takes no `v: 5` grant without it.
    assert!(
        ana.turn_proxy_tunnels_on()
            .await
            .expect("switch")
            .proxy_tunnels
    );
    if setup.oauth {
        assert!(
            ana.turn_oauth_profiles_on()
                .await
                .expect("oauth switch")
                .oauth_profiles
        );
    }
    let loc = ana.find_item("Northflank").expect("item");
    let pg_loc = match &setup.pg {
        None => None,
        Some((role, password, _)) => {
            assert!(ana.turn_pg_guard_on().await.expect("switch").pg_guard);
            let vault = ana.find_vault("Personal").expect("vault");
            let project = ana.find_project(vault, "General").expect("project");
            let mut item = klav_core::model::Item::from_template(
                klav_core::model::ItemKind::Login,
                "Postgres",
            )
            .expect("item");
            item.field_mut("username")
                .expect("username")
                .set_value(role)
                .expect("set");
            item.field_mut("password")
                .expect("password")
                .set_value(password)
                .expect("set");
            ana.add_item(vault, project, &item).await.expect("add item");
            Some(ana.find_item("Postgres").expect("item"))
        }
    };
    let oauth_loc = if setup.oauth {
        let vault = ana.find_vault("Personal").expect("vault");
        let project = ana.find_project(vault, "General").expect("project");
        let token_port = oauth_tokens.as_ref().expect("oauth token provider").port();
        let mut item = oauth_e2e_tests::oauth_item("client_secret_basic");
        item.field_mut("token_url")
            .expect("token_url")
            .set_value(&format!(
                "https://{TUNNEL_HOST}:{token_port}/tunnel/oauth/token"
            ))
            .expect("set token url");
        Some(
            ana.add_item(vault, project, &item)
                .await
                .expect("oauth item"),
        )
    } else {
        None
    };
    let mut handshake = get_on(loc.item, TUNNEL_HOST, "/tunnel");
    handshake.upgrades = vec![Upgrade::Websocket];
    handshake
        .domains
        .push(DomainPattern::parse(IMDS_HOST).expect("host"));
    let mut rules = vec![proxy_rule(
        Effect::Allow,
        get_on(loc.item, "upstream.test", "/v1"),
    )];
    if !setup.oauth {
        rules.push(proxy_rule(setup.handshake, handshake));
    }
    if let Some(oauth) = oauth_loc {
        rules.push(proxy_rule(
            Effect::Allow,
            get_on(oauth.item, "upstream.test", "/v1"),
        ));
        let mut oauth_handshake = get_on(oauth.item, TUNNEL_HOST, "/tunnel");
        oauth_handshake
            .domains
            .push(DomainPattern::parse(IMDS_HOST).expect("host"));
        oauth_handshake.upgrades = vec![Upgrade::Websocket];
        rules.push(proxy_rule(setup.handshake, oauth_handshake));
    }
    if let Some(pg) = pg_loc {
        // The session's access names the tunnel host (ADR 0052 §9.2), so
        // the grant needs a read rule for each of the Northflank profile's
        // tunnel hosts: reads allowed, writes asked.
        let scope = |classes| Scope {
            items: vec![pg.item],
            domains: [TUNNEL_HOST, IMDS_HOST]
                .iter()
                .map(|h| DomainPattern::parse(h).expect("host"))
                .collect(),
            sql_classes: classes,
            ..Scope::default()
        };
        rules.push(proxy_rule(Effect::Allow, scope(vec![SqlClass::Read])));
        rules.push(proxy_rule(
            Effect::Ask,
            scope(vec![
                SqlClass::Write,
                SqlClass::Ddl,
                SqlClass::Admin,
                SqlClass::Unknown,
            ]),
        ));
    }
    rules.extend(
        [Permission::Reveal, Permission::Inject, Permission::Fill]
            .into_iter()
            .map(|p| Rule::new(p, Effect::Deny)),
    );
    let mut items = vec![loc];
    let mut profiles = vec![ProxyProfile {
        name: "northflank".into(),
        item_id: Some(loc.item),
        field: None,
        header: "authorization".into(),
        prefix: "Bearer ".into(),
        upstream: format!("https://upstream.test:{}", provider.port),
        rate_per_minute: Some(1000),
        mcp: None,
        tunnel: if setup.oauth {
            None
        } else {
            Some(TunnelProfile {
                hosts: vec![
                    TUNNEL_HOST.parse().expect("tunnel host"),
                    IMDS_HOST.parse().expect("tunnel host"),
                ],
                path_prefix: "/tunnel".parse().expect("prefix"),
                idle_secs: setup.idle_secs,
                max_secs: None,
            })
        },
        pg: None,
        caller_only: false,
        oauth: None,
        auth_none: false,
        bridge: None,
        request_timeout_secs: None,
    }];
    let mut sandbox_profiles = vec!["northflank"];
    if let Some(oauth) = oauth_loc {
        items.push(oauth);
        let api_port = oauth_api.as_ref().expect("oauth api").port;
        let token_port = oauth_tokens.as_ref().expect("oauth token provider").port();
        profiles.push(ProxyProfile {
            name: "oauth-tunnel".into(),
            item_id: Some(oauth.item),
            field: None,
            header: "authorization".into(),
            prefix: "Bearer ".into(),
            upstream: format!("https://upstream.test:{api_port}"),
            rate_per_minute: Some(1000),
            mcp: None,
            tunnel: Some(TunnelProfile {
                hosts: vec![
                    TUNNEL_HOST.parse().expect("tunnel host"),
                    IMDS_HOST.parse().expect("tunnel host"),
                ],
                path_prefix: "/tunnel".parse().expect("prefix"),
                idle_secs: setup.idle_secs,
                max_secs: None,
            }),
            pg: None,
            caller_only: false,
            oauth: Some(OAuthProfile {
                grant_type: klav_core::model::oauth::OAuthGrantType::RefreshToken,
                token_url: format!("https://{TUNNEL_HOST}:{token_port}/tunnel/oauth/token"),
                token_bridge: None,
                token_auth_method: klav_core::model::oauth::OAuthTokenAuthMethod::ClientSecretBasic,
                rotating_refresh: true,
                extra_params: Default::default(),
                min_ttl_secs: 60,
                max_ttl_secs: 3600,
            }),
            auth_none: false,
            bridge: None,
            request_timeout_secs: None,
        });
        sandbox_profiles.push("oauth-tunnel");
    }
    if let Some(pg) = pg_loc {
        items.push(pg);
        profiles.push(ProxyProfile {
            name: "postgres".into(),
            item_id: Some(pg.item),
            field: None,
            header: String::new(),
            prefix: String::new(),
            upstream: String::new(),
            rate_per_minute: None,
            mcp: None,
            tunnel: None,
            pg: Some(klav_proto::agent::PgProfile {
                transport: klav_proto::agent::PgTransport::NorthflankAddon {
                    profile: "northflank".into(),
                    project: "horizon-stack".into(),
                    addon: "postgres".into(),
                    team: None,
                    port: 5432,
                },
                databases: vec![setup.pg.as_ref().map_or_else(String::new, |p| p.2.clone())],
                user_field: "username".into(),
                tls: klav_proto::agent::PgTls::Off,
                write_item_id: None,
                allow_cleartext_over_tls: false,
            }),
            caller_only: false,
            oauth: None,
            auth_none: false,
            bridge: None,
            request_timeout_secs: None,
        });
        sandbox_profiles.push("postgres");
    }
    let report = ana
        .grant_items(
            proxy.id(),
            ItemGrantRequest {
                items,
                profiles,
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
    let mut t3 = register(&server, &dir, "t3-code").await;
    let prepared = ana
        .prepare_issuer_add(
            "t3-code",
            &IssuerSpec {
                profiles: sandbox_profiles.iter().map(|p| (*p).to_owned()).collect(),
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
    let tunnels = setup.tunnels.unwrap_or_else(tunnel_client);
    #[cfg(feature = "enclave")]
    let (cloud, layered) = (setup.cloud.clone(), setup.cloud);
    #[cfg(not(feature = "enclave"))]
    let (cloud, layered): (Option<()>, Option<()>) = (None, None);
    let (state, port, addr, _) = serve_layered(
        proxy,
        clock,
        dir.path().join("proxy.sandbox-store"),
        setup.upstream.clone().unwrap_or_else(upstream_client),
        ChannelLimits::default(),
        None,
        move |s| {
            let s = s.with_tunnel_client(tunnels);
            match cloud {
                #[cfg(feature = "enclave")]
                Some(q) => s
                    .with_long_lived_cap(q.limits().tunnels)
                    .with_tunnel_bytes(Arc::new(move |n| q.count_egress(n))),
                _ => s,
            }
        },
        // With the state, as the enclave's engine wires it: a call to a
        // profile signed to wait long is admitted as a stream.
        move |routes, _state| match layered {
            #[cfg(feature = "enclave")]
            Some(q) => routes.layer(axum::middleware::from_fn_with_state(
                crate::enclave::quota::Gate::new(q).with_state(Arc::clone(_state)),
                crate::enclave::quota::enforce,
            )),
            _ => routes,
        },
    )
    .await;
    state.set_tunnel_port(provider.port);
    // Reads the switch, as the proxy's refresh every 30 s does.
    state.refresh().await.expect("refresh");
    let started = issuer_api::start(&mut t3, port, &request("chat-1", &sandbox_profiles))
        .await
        .expect("start");
    let package = decode_package(&started.package).expect("package");
    let key = key(package.proxy_pin);
    let claimed = if setup.claim {
        let mut claimer = Raw::with(&key, addr).await;
        claimer.send(&claim_request(&package)).await.expect("send");
        let (status, body) = claimer.answer(5 * SECOND).await.expect("claim answer");
        assert_eq!(status, 200, "{body}");
        serde_json::from_str(&body).expect("json")
    } else {
        serde_json::Value::Null
    };
    World {
        _server: server,
        _dir: dir,
        ana,
        t3,
        state,
        port,
        addr,
        provider,
        oauth_api,
        oauth_tokens,
        package,
        key,
        claimed,
    }
}

/// A whole answer on `io`: the status, the lowercased head and the body
/// (`content-length` or chunked).
pub(crate) async fn answer<S: AsyncRead + Unpin>(io: &mut S) -> (u16, String, String) {
    let read = async {
        let head = read_head(io).await.expect("read").expect("an answer");
        let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
        let status: u16 = head[9..12].parse().expect("status");
        let mut body = Vec::new();
        if head.contains("transfer-encoding: chunked") {
            loop {
                let mut line = Vec::new();
                while !line.ends_with(b"\r\n") {
                    line.push(io.read_u8().await.expect("chunk size"));
                }
                let size =
                    usize::from_str_radix(std::str::from_utf8(&line).expect("size").trim(), 16)
                        .expect("size");
                let mut chunk = vec![0u8; size + 2];
                io.read_exact(&mut chunk).await.expect("chunk");
                if size == 0 {
                    break;
                }
                body.extend_from_slice(&chunk[..size]);
            }
        } else {
            let len: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .map_or(0, |v| v.trim().parse().expect("length"));
            body = vec![0u8; len];
            io.read_exact(&mut body).await.expect("body");
        }
        (status, head, String::from_utf8_lossy(&body).into_owned())
    };
    tokio::time::timeout(10 * SECOND, read)
        .await
        .expect("an answer in time")
}

impl World {
    /// A mode (b) connection to `target` (`host:port`): the stream after
    /// the proxy's `200`, or its refusal `(status, head and body)`.
    async fn open(&self, target: &str) -> Result<Io, (u16, String)> {
        let mut io = Raw::with(&self.key, self.addr).await.into_io();
        io.write_all(format!("CONNECT {target} HTTP/1.1\r\nhost: {target}\r\n\r\n").as_bytes())
            .await
            .expect("write");
        io.flush().await.expect("flush");
        let (status, head, body) = answer(&mut io).await;
        if status == 200 {
            Ok(io)
        } else {
            Err((status, format!("{head}{body}")))
        }
    }

    pub(crate) fn api(&self) -> String {
        format!("upstream.test:{}", self.provider.port)
    }

    fn oauth_api(&self) -> String {
        format!(
            "upstream.test:{}",
            self.oauth_api.as_ref().expect("oauth api").port
        )
    }

    /// A WebSocket to the tunnel host at `path`, as the tool opens it: with
    /// the placeholder token and an extension it offers.
    async fn tunnel(&self, path: &str) -> Result<(Ws, reqwest::header::HeaderMap), WsError> {
        self.tunnel_to(TUNNEL_HOST, path).await
    }

    async fn tunnel_to(
        &self,
        host: &str,
        path: &str,
    ) -> Result<(Ws, reqwest::header::HeaderMap), WsError> {
        let io = self.open(&format!("{host}:443")).await.expect("connect");
        handshake_on(io, host, path).await
    }
}

pub(crate) async fn handshake_on(
    io: Io,
    host: &str,
    path: &str,
) -> Result<(Ws, reqwest::header::HeaderMap), WsError> {
    let mut req = format!("wss://{host}{path}")
        .into_client_request()
        .expect("request");
    let h = req.headers_mut();
    h.insert(
        "authorization",
        "Bearer klav-placeholder".parse().expect("value"),
    );
    h.insert(
        "sec-websocket-extensions",
        "permessage-deflate; client_max_window_bits"
            .parse()
            .expect("value"),
    );
    tokio_tungstenite::client_async(req, io)
        .await
        .map(|(ws, res)| (ws, res.headers().clone()))
}

/// The status and body of a refused handshake.
fn refused(e: WsError) -> (u16, String, String) {
    match e {
        WsError::Http(res) => (
            res.status().as_u16(),
            res.headers()
                .get("klav-error")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_owned(),
            String::from_utf8_lossy(res.body().as_deref().unwrap_or_default()).into_owned(),
        ),
        other => panic!("not an HTTP refusal: {other}"),
    }
}

/// The next data or close message, skipping pings and pongs.
pub(crate) async fn next_data(ws: &mut Ws) -> Option<Message> {
    tokio::time::timeout(5 * SECOND, async {
        loop {
            match ws.next().await {
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                Some(Ok(m)) => return Some(m),
                _ => return None,
            }
        }
    })
    .await
    .expect("a message in time")
}

/// The close a tunnel ended with: its code and reason.
pub(crate) fn close_of(m: Option<Message>) -> (u16, String) {
    match m {
        Some(Message::Close(Some(f))) => (u16::from(f.code), f.reason.as_str().to_owned()),
        other => panic!("not a close: {other:?}"),
    }
}

/// Mode (b) carries a sandbox's calls and tunnels with the real token:
/// the provider gets it, the tool never does. The claim names the hosts,
/// the API host takes calls, and the tunnel host a WebSocket whose
/// frames go both ways, text and binary, with no extension and none of
/// the provider's headers.
#[tokio::test(flavor = "multi_thread")]
async fn mode_b_calls_and_tunnels_carry_the_real_token_and_never_return_it() {
    let log = global_log();
    let w = world(Setup::default()).await;
    // The claim names the sandbox's mode (b) hosts, for its forwarder.
    assert_eq!(
        w.claimed["hosts"],
        serde_json::json!([IMDS_HOST, TUNNEL_HOST, w.api()]),
        "{}",
        w.claimed
    );

    // A call to the API host, chosen by the `CONNECT`.
    let mut io = w.open(&w.api()).await.expect("connect");
    io.write_all(
        format!(
            "GET /v1/echo HTTP/1.1\r\nhost: {}\r\nauthorization: Bearer klav-placeholder\r\n\r\n",
            w.api()
        )
        .as_bytes(),
    )
    .await
    .expect("write");
    let (status, head, body) = answer(&mut io).await;
    assert_eq!(status, 200, "{head}{body}");
    assert!(!body.contains(TOKEN), "{body}");
    let seen = w.provider.requests();
    assert_eq!(seen.last().expect("a call").target, "/v1/echo");
    assert_eq!(
        seen.last().expect("a call").header("authorization"),
        Some(format!("Bearer {TOKEN}").as_str())
    );
    // The same connection, another `Host`: `421`, nothing sent.
    io.write_all(b"GET /v1/echo HTTP/1.1\r\nhost: elsewhere.test\r\n\r\n")
        .await
        .expect("write");
    let (status, head, _) = answer(&mut io).await;
    assert_eq!(status, 421, "{head}");
    assert!(head.contains("klav-error: klav_not_allowed"), "{head}");
    assert_eq!(w.provider.requests().len(), seen.len());

    // A tunnel: the provider's handshake has the real token, its own key,
    // and no extension; the tool's `101` has none of the provider's
    // headers.
    let (mut ws, headers) = w
        .tunnel("/tunnel/projects/p/addons/a/instance/i/port/5432")
        .await
        .expect("101");
    assert!(headers.get("set-cookie").is_none(), "{headers:?}");
    assert!(headers.get("x-vendor").is_none(), "{headers:?}");
    assert!(headers.get("sec-websocket-extensions").is_none());
    let hs = w.provider.requests().last().cloned().expect("handshake");
    assert_eq!(
        hs.target,
        "/tunnel/projects/p/addons/a/instance/i/port/5432"
    );
    assert_eq!(
        hs.header("authorization"),
        Some(format!("Bearer {TOKEN}").as_str())
    );
    assert!(hs.header("sec-websocket-extensions").is_none(), "{hs:?}");
    assert_eq!(hs.header("sec-websocket-version"), Some("13"));

    // Frames both ways, text and binary, a large one too.
    ws.send(Message::text("hello")).await.expect("send");
    assert_eq!(next_data(&mut ws).await, Some(Message::text("hello")));
    let binary = vec![0u8, 1, 2, 0xff, b'R', 0, 0, 0, 8];
    ws.send(Message::binary(binary.clone()))
        .await
        .expect("send");
    assert_eq!(next_data(&mut ws).await, Some(Message::binary(binary)));
    let large = vec![7u8; 1024 * 1024];
    ws.send(Message::binary(large.clone())).await.expect("send");
    assert_eq!(next_data(&mut ws).await, Some(Message::binary(large)));
    // The tool closes; its code reaches the provider and back.
    ws.close(None).await.expect("close");
    drop(ws);

    // The person's log has the accesses and verifies; the proxy's log
    // never has the token.
    let mut ana = w.ana;
    ana.verify_audit().await.expect("the chain verifies");
    let accesses = ana
        .audit_log(&klav_client::audit::LogFilter::default())
        .await
        .expect("log")
        .into_iter()
        .filter(|l| l.action == "agent.access")
        .count();
    assert_eq!(accesses, 2, "one call and one handshake");
    assert!(!log.text().contains(TOKEN));
}

/// What mode (b) refuses: a host that is none of the sandbox's, a port
/// other than its own, a tunnel host while tunnels are off, a plain call
/// or a path outside the prefix on the tunnel host, an `Upgrade` on the
/// API host, a provider's `101` with an extension; a provider's refusal of
/// the handshake comes back redacted, without its cookie.
#[tokio::test(flavor = "multi_thread")]
async fn mode_b_refuses_what_is_not_a_signed_host_or_a_handshake() {
    let w = world(Setup::default()).await;
    for target in [
        "evil.test:443",
        "metadata.test:8443",
        "upstream.test:443",
        "127.0.0.1:443",
    ] {
        let (status, text) = w.open(target).await.expect_err("refused");
        assert_eq!(status, 403, "{target}: {text}");
        assert!(text.contains("klav_not_allowed"), "{text}");
    }
    // Tunnels off (the switch, or a proxy without a client for them).
    w.state.set_proxy_tunnels(false);
    let (status, text) = w
        .open(&format!("{TUNNEL_HOST}:443"))
        .await
        .expect_err("off");
    assert_eq!(status, 403);
    assert!(text.contains("WebSocket tunnels are off"), "{text}");
    w.state.set_proxy_tunnels(true);

    // The tunnel host takes nothing but a handshake under its prefix.
    let mut io = w
        .open(&format!("{TUNNEL_HOST}:443"))
        .await
        .expect("connect");
    io.write_all(format!("GET /tunnel/x HTTP/1.1\r\nhost: {TUNNEL_HOST}\r\n\r\n").as_bytes())
        .await
        .expect("write");
    let (status, _, body) = answer(&mut io).await;
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("WebSocket tunnel host"), "{body}");
    let (status, _, _) = refused(
        handshake_on(io, TUNNEL_HOST, "/other/x")
            .await
            .expect_err("outside the prefix"),
    );
    assert_eq!(status, 403);
    // On the tunnel connection, another `Host`.
    let io = w
        .open(&format!("{TUNNEL_HOST}:443"))
        .await
        .expect("connect");
    let (status, code, _) = refused(
        handshake_on(io, "elsewhere.test", "/tunnel/x")
            .await
            .expect_err("misdirected"),
    );
    assert_eq!((status, code.as_str()), (421, "klav_not_allowed"));
    // The API host takes no WebSocket.
    let io = w.open(&w.api()).await.expect("connect");
    let (status, code, body) = refused(
        handshake_on(io, &w.api(), "/v1/socket")
            .await
            .expect_err("upgrade on an API host"),
    );
    assert_eq!((status, code.as_str()), (403, "klav_not_allowed"), "{body}");
    // The provider refuses: its answer, redacted, without its cookie.
    let (status, code, body) = refused(w.tunnel("/tunnel/deny").await.expect_err("403"));
    assert_eq!((status, code.as_str()), (403, ""), "{body}");
    assert!(!body.contains(TOKEN), "{body}");
    // A signed tunnel host that resolves to the metadata address: the
    // proxy's network checks block it, and nothing is sent.
    let before = w.provider.requests().len();
    let io = w.open(&format!("{IMDS_HOST}:443")).await.expect("connect");
    let (status, code, body) = refused(
        handshake_on(io, IMDS_HOST, "/tunnel/x")
            .await
            .expect_err("blocked"),
    );
    assert_eq!((status, code.as_str()), (502, "klav_upstream_blocked"));
    // The address check refused it, not a failed connection.
    assert!(body.contains("cloud metadata address"), "{body}");
    assert_eq!(w.provider.requests().len(), before);
    // A `101` with an extension the proxy never offered.
    let (status, code, _) = refused(w.tunnel("/tunnel/ext").await.expect_err("extension"));
    assert_eq!((status, code.as_str()), (502, "klav_upstream_blocked"));
    // No extension, cookie or refused path ever reached the provider with
    // anything but the real token.
    for seen in w.provider.requests() {
        assert!(seen.header("sec-websocket-extensions").is_none());
        assert_eq!(
            seen.header("authorization"),
            Some(format!("Bearer {TOKEN}").as_str())
        );
    }
}

/// A sandbox holds at most 8 tunnels at once; the ninth is refused with
/// `429 klav_rate_limited`, and a closed one frees its place.
#[tokio::test(flavor = "multi_thread")]
async fn a_sandbox_holds_at_most_eight_tunnels() {
    let w = world(Setup::default()).await;
    let mut open = Vec::new();
    for i in 0..crate::tunnel::SANDBOX_LONG_LIVED {
        open.push(w.tunnel(&format!("/tunnel/{i}")).await.expect("a tunnel").0);
    }
    let (status, code, body) = refused(w.tunnel("/tunnel/9").await.expect_err("full"));
    assert_eq!(
        (status, code.as_str()),
        (429, "klav_rate_limited"),
        "{body}"
    );
    let mut first = open.remove(0);
    first.close(None).await.expect("close");
    while first.next().await.is_some() {}
    drop(first);
    // The place comes back once the relay ends.
    let mut again = None;
    for _ in 0..50 {
        if let Ok((ws, _)) = w.tunnel("/tunnel/again").await {
            again = Some(ws);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(again.is_some(), "a closed tunnel frees its place");
}

/// The provider sends the token back inside the tunnel: the frame that
/// completes it never reaches the tool, both sides close with `1008`, and
/// the proxy counts it. Split over two frames, only the first piece (less
/// than the whole value) can reach the tool (risk 115); a close reason
/// that carries it is a cut too.
#[tokio::test(flavor = "multi_thread")]
async fn a_tunnel_is_cut_when_the_provider_echoes_the_token_even_split() {
    let log = global_log();
    let w = world(Setup::default()).await;
    for (command, pieces_allowed) in [("leak", 0), ("leak-split", 1), ("close-leak", 0)] {
        let (mut ws, _) = w.tunnel("/tunnel/x").await.expect("101");
        ws.send(Message::text(command)).await.expect("send");
        let mut got = Vec::new();
        let mut pieces = 0;
        let close = loop {
            match next_data(&mut ws).await {
                Some(Message::Binary(b)) => {
                    pieces += 1;
                    got.extend_from_slice(&b);
                }
                Some(Message::Text(t)) => got.extend_from_slice(t.as_bytes()),
                other => break other,
            }
        };
        assert_eq!(
            close_of(close),
            (1008, "klav_redacted_cut".to_owned()),
            "{command}"
        );
        assert_eq!(pieces, pieces_allowed, "{command}");
        assert!(
            !got.windows(TOKEN.len()).any(|w| w == TOKEN.as_bytes()),
            "{command}: the whole value reached the tool"
        );
        assert!(got.len() < TOKEN.len());
    }
    // Eventually counted (the relay counts as it ends).
    for _ in 0..50 {
        if w.state.redactions("northflank") >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(w.state.redactions("northflank"), 3);
    let text = log.text();
    assert!(text.contains("klav_redacted_cut"));
    assert!(!text.contains(TOKEN));
}

/// A live tunnel ends at once when the person pauses the agents (seen on
/// the proxy's next refresh), when its sandbox is stopped (T295), and when
/// the person revokes it (seen on the next sweep); an ended sandbox opens
/// no other.
#[tokio::test(flavor = "multi_thread")]
async fn a_tunnel_is_cut_at_once_when_the_agents_pause_or_its_sandbox_ends() {
    let mut w = world(Setup::default()).await;
    let (mut paused, _) = w.tunnel("/tunnel/a").await.expect("101");
    paused.send(Message::text("hi")).await.expect("send");
    assert_eq!(next_data(&mut paused).await, Some(Message::text("hi")));
    // The person pauses; the proxy's refresh (every 30 s) sees it.
    w.ana.pause_agents(None, 0).await.expect("pause");
    assert!(w.state.refresh().await.is_err(), "the server refuses it");
    assert_eq!(
        close_of(next_data(&mut paused).await),
        (1008, "klav_agents_paused".to_owned())
    );
    w.ana.resume_agents(None).await.expect("resume");
    w.state.refresh().await.expect("refresh");

    let (mut live, _) = w.tunnel("/tunnel/b").await.expect("101");
    live.send(Message::text("hi")).await.expect("send");
    assert_eq!(next_data(&mut live).await, Some(Message::text("hi")));
    assert!(
        issuer_api::stop(&w.t3, w.port, w.package.sandbox_id)
            .await
            .expect("stop")
    );
    let stopped_at = std::time::Instant::now();
    assert_eq!(
        close_of(next_data(&mut live).await),
        (1008, "klav_sandbox_revoked".to_owned())
    );
    assert!(stopped_at.elapsed() < 2 * SECOND, "cut at once");
    let (status, text) = w
        .open(&format!("{TUNNEL_HOST}:443"))
        .await
        .expect_err("ended");
    assert_eq!(status, 401, "{text}");
}

/// The person revokes a sandbox from their device: the proxy's next sweep
/// ends it, and its live tunnel with it.
#[tokio::test(flavor = "multi_thread")]
async fn a_tunnel_is_cut_when_the_person_revokes_its_sandbox() {
    let mut w = world(Setup::default()).await;
    let (mut ws, _) = w.tunnel("/tunnel/a").await.expect("101");
    ws.send(Message::text("hi")).await.expect("send");
    assert_eq!(next_data(&mut ws).await, Some(Message::text("hi")));
    let proxy = w.state.proxy_id().await;
    w.ana
        .revoke_sandboxes(
            proxy,
            klav_proto::sandbox::RevokeTarget::One(w.package.sandbox_id),
        )
        .await
        .expect("revoke");
    assert_eq!(crate::sandboxes::sweep(&w.state).await, 1);
    assert_eq!(
        close_of(next_data(&mut ws).await),
        (1008, "klav_sandbox_revoked".to_owned())
    );
}

/// What the relay refuses from the tool: an unmasked frame, and a message
/// over 16 MiB, each closing the tunnel with `1002`.
#[tokio::test(flavor = "multi_thread")]
async fn a_tunnel_closes_on_an_unmasked_frame_or_an_oversized_message() {
    let w = world(Setup::default()).await;
    // An unmasked text frame, written by hand after the handshake.
    let (ws, _) = w.tunnel("/tunnel/a").await.expect("101");
    let mut io = ws.into_inner();
    io.write_all(&[0x81, 0x02, b'h', b'i'])
        .await
        .expect("write");
    io.flush().await.expect("flush");
    let mut ws = WebSocketStream::from_raw_socket(io, Role::Client, None).await;
    assert_eq!(close_of(next_data(&mut ws).await).0, 1002);

    // One message over the cap (the tool's library allows 64 MiB).
    let (ws, _) = w.tunnel("/tunnel/b").await.expect("101");
    let (mut sink, mut stream) = ws.split();
    let over = vec![b'a'; crate::tunnel::MAX_MESSAGE + 1];
    // Written while the close is read: the proxy may close before the
    // whole message is written.
    let writer = tokio::spawn(async move {
        let _ = sink.send(Message::binary(over)).await;
        sink
    });
    let close = tokio::time::timeout(10 * SECOND, async {
        loop {
            match stream.next().await {
                Some(Ok(Message::Close(f))) => return f.map(|f| u16::from(f.code)),
                Some(Ok(_)) => {}
                _ => return None,
            }
        }
    })
    .await
    .expect("closed in time");
    assert_eq!(close, Some(1002));
    writer.abort();
}

/// A handshake under an `ask` rule waits for the person: `409` with its
/// approval, the same approval on a retry, then the tunnel once approved.
#[tokio::test(flavor = "multi_thread")]
async fn a_tunnel_in_ask_waits_for_its_approval() {
    let mut w = world(Setup {
        handshake: Effect::Ask,
        ..Setup::default()
    })
    .await;
    let (status, code, body) = refused(w.tunnel("/tunnel/x").await.expect_err("pending"));
    assert_eq!(
        (status, code.as_str()),
        (409, "klav_approval_pending"),
        "{body}"
    );
    let pending: serde_json::Value = serde_json::from_str(&body).expect("json");
    let id = pending["approval_id"].as_str().expect("id").to_owned();
    let (_, _, body) = refused(w.tunnel("/tunnel/x").await.expect_err("still pending"));
    let again: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(again["approval_id"], id.as_str());
    assert!(
        !w.provider
            .requests()
            .iter()
            .any(|s| s.target.starts_with("/tunnel")),
        "nothing reaches the provider before the approval"
    );
    let view = w
        .ana
        .approvals(false)
        .await
        .expect("approvals")
        .into_iter()
        .find(|v| v.id.to_string() == id)
        .expect("the approval");
    w.ana
        .decide_approval(view.id, true, None, &view.request_digest)
        .await
        .expect("approve");
    let (mut ws, _) = w.tunnel("/tunnel/x").await.expect("101 once approved");
    ws.send(Message::text("hi")).await.expect("send");
    assert_eq!(next_data(&mut ws).await, Some(Message::text("hi")));
}

/// The proxy pings both sides, and the pongs do not keep an idle tunnel
/// open: it closes `1000 klav_tunnel_idle` after the tunnel's idle limit.
#[tokio::test(flavor = "multi_thread")]
async fn a_tunnel_pings_both_ways_and_closes_when_idle() {
    let w = world(Setup {
        idle_secs: Some(2),
        ..Setup::default()
    })
    .await;
    w.state.set_tunnel_ping(Duration::from_millis(300));
    let (mut ws, _) = w.tunnel("/tunnel/x").await.expect("101");
    let opened = std::time::Instant::now();
    let mut pings = 0;
    let close = tokio::time::timeout(5 * SECOND, async {
        loop {
            match ws.next().await {
                Some(Ok(Message::Ping(_))) => pings += 1,
                Some(Ok(m @ Message::Close(_))) => return Some(m),
                Some(Ok(_)) => {}
                _ => return None,
            }
        }
    })
    .await
    .expect("closed in time");
    assert_eq!(close_of(close), (1000, "klav_tunnel_idle".to_owned()));
    let lasted = opened.elapsed();
    assert!(
        lasted >= Duration::from_millis(1500) && lasted < 4 * SECOND,
        "{lasted:?}"
    );
    assert!(pings >= 2, "the tool was pinged ({pings})");
    assert!(
        w.provider.pings.load(Ordering::SeqCst) >= 2,
        "the provider was pinged"
    );
}

/// In Klav Cloud the account's quotas apply: a tunnel's handshake passes
/// the quota middleware, its frames count as egress both ways, and the
/// account's tunnel cap (2 here) wins over the sandbox's 8.
#[cfg(feature = "enclave")]
#[tokio::test(flavor = "multi_thread")]
async fn in_klav_cloud_tunnels_count_egress_and_hold_the_account_cap() {
    let quotas = Arc::new(crate::enclave::quota::Quotas::new(
        crate::enclave::quota::QuotaLimits {
            tunnels: 2,
            ..crate::enclave::quota::QuotaLimits::default()
        },
    ));
    let w = world(Setup {
        cloud: Some(Arc::clone(&quotas)),
        ..Setup::default()
    })
    .await;
    let before = quotas.egress_today();
    let (mut one, _) = w.tunnel("/tunnel/1").await.expect("101");
    let payload = vec![9u8; 64 * 1024];
    one.send(Message::binary(payload.clone()))
        .await
        .expect("send");
    assert_eq!(next_data(&mut one).await, Some(Message::binary(payload)));
    let counted = quotas.egress_today() - before;
    assert_eq!(counted, 2 * 64 * 1024, "each direction counts once");
    let (_two, _) = w.tunnel("/tunnel/2").await.expect("101");
    let (status, code, body) = refused(w.tunnel("/tunnel/3").await.expect_err("cap"));
    assert_eq!(
        (status, code.as_str()),
        (429, "klav_rate_limited"),
        "{body}"
    );
}

/// Review of layer 4, A1: Klav Cloud admits a call to a profile signed to
/// wait long (300 s) as a stream before its provider is called, in mode
/// (a) and in mode (b) alike (mode (b)'s router sees `/`, so the profile
/// is the one its `CONNECT` chose), with no `Accept` asking for a stream.
/// With the account's one stream slot taken, both are refused with `429
/// klav_rate_limited` and the provider sees neither; with the slot free,
/// the same calls go through.
#[cfg(feature = "enclave")]
#[tokio::test(flavor = "multi_thread")]
async fn in_klav_cloud_a_long_profile_is_admitted_before_its_provider_in_both_modes() {
    let quotas = Arc::new(crate::enclave::quota::Quotas::new(
        crate::enclave::quota::QuotaLimits {
            sse_streams: 1,
            ..crate::enclave::quota::QuotaLimits::default()
        },
    ));
    let w = world(Setup {
        cloud: Some(Arc::clone(&quotas)),
        ..Setup::default()
    })
    .await;
    w.state
        .set_profile_request_timeout("northflank", Some(Duration::from_secs(300)));
    assert!(w.state.waits_long("northflank"));
    let mode_a = || async {
        let mut raw = Raw::with(&w.key, w.addr).await;
        raw.send(
            b"GET /northflank/v1/echo HTTP/1.1\r\nhost: 127.0.0.1:8790\r\nauthorization: Bearer klav-placeholder\r\n\r\n",
        )
        .await
        .expect("send");
        let (status, head, body) = raw.whole(10 * SECOND).await.expect("an answer");
        (status, format!("{head}{body}"))
    };
    let mode_b = || async {
        let mut io = w.open(&w.api()).await.expect("connect");
        io.write_all(
            format!(
                "GET /v1/echo HTTP/1.1\r\nhost: {}\r\nauthorization: Bearer klav-placeholder\r\n\r\n",
                w.api()
            )
            .as_bytes(),
        )
        .await
        .expect("write");
        let (status, head, body) = answer(&mut io).await;
        (status, format!("{head}{body}"))
    };

    // The account's one slot, taken as by a stream open elsewhere.
    let held = quotas.take_stream().expect("the slot");
    let before = w.provider.requests().len();
    for (mode, (status, answer)) in [("a", mode_a().await), ("b", mode_b().await)] {
        assert_eq!(status, 429, "mode ({mode}): {answer}");
        assert!(
            answer.contains("klav-error: klav_rate_limited"),
            "mode ({mode}): {answer}"
        );
    }
    assert_eq!(w.provider.requests().len(), before, "no provider call");
    assert_eq!(quotas.open_streams(), 1);

    // The slot free: both reach the provider, and give it back at their
    // headers (not a stream).
    drop(held);
    for (mode, (status, answer)) in [("a", mode_a().await), ("b", mode_b().await)] {
        assert_eq!(status, 200, "mode ({mode}): {answer}");
    }
    assert_eq!(w.provider.requests().len(), before + 2);
    assert_eq!(quotas.open_streams(), 0);
}

/// A resolver for the parent that names the tunnel host on loopback.
#[cfg(feature = "nitro-parent")]
pub(crate) struct ParentLookup;

#[cfg(feature = "nitro-parent")]
impl crate::parent::Resolve for ParentLookup {
    fn lookup<'a>(
        &'a self,
        host: &'a str,
    ) -> futures_util::future::BoxFuture<'a, std::io::Result<Vec<IpAddr>>> {
        Box::pin(async move {
            Ok(if host == TUNNEL_HOST || host == "upstream.test" {
                vec![loopback()]
            } else {
                Vec::new()
            })
        })
    }
}

/// Klav Cloud's path (ADR 0052 §4): the tunnel reaches the provider through
/// `klav-nitro-parent`'s egress `CONNECT`, which resolves the name, keeps
/// its address checks, and relays bytes it cannot read; the real token
/// still goes only to the provider, and frames pass both ways.
#[cfg(feature = "nitro-parent")]
#[tokio::test(flavor = "multi_thread")]
async fn a_tunnel_reaches_its_provider_through_the_nitro_parent() {
    use crate::parent::{EgressPolicy, serve_egress};
    use crate::transport::TcpAcceptor;
    // The provider first, so the parent may list its port.
    let provider = Provider::start().await;
    let listener = TcpAcceptor(
        tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind"),
    );
    let egress = listener.local_addr().expect("addr");
    tokio::spawn(serve_egress(
        Box::new(listener),
        Arc::new(EgressPolicy::with_ports(&[provider.port]).exempting(&[loopback()])),
        Arc::new(ParentLookup),
    ));
    let through = crate::net::test_tunnel_client_through(
        reqwest::Url::parse(&format!("http://{egress}")).expect("url"),
        ca(),
    )
    .expect("client");
    let w = world(Setup {
        tunnels: Some(through),
        provider: Some(provider),
        ..Setup::default()
    })
    .await;
    let (mut ws, _) = w.tunnel("/tunnel/x").await.expect("101 through the parent");
    ws.send(Message::binary(vec![1u8, 2, 3]))
        .await
        .expect("send");
    assert_eq!(
        next_data(&mut ws).await,
        Some(Message::binary(vec![1u8, 2, 3]))
    );
    ws.send(Message::text("leak")).await.expect("send");
    assert_eq!(
        close_of(next_data(&mut ws).await),
        (1008, "klav_redacted_cut".to_owned())
    );
    let hs = w.provider.requests().last().cloned().expect("handshake");
    assert_eq!(
        hs.header("authorization"),
        Some(format!("Bearer {TOKEN}").as_str())
    );
}

async fn serve_direct(w: &World) {
    use crate::pg::e2e_tests::{Fake, PG16, direct_upstream, scripted};
    let db = scripted(PG16, "on").await;
    let item = w.ana.find_item("Northflank").expect("item").item;
    w.state.pg().set_test_profile(crate::pg::PgTarget {
        name: "northflank".into(),
        item,
        pg: klav_proto::agent::PgProfile {
            transport: klav_proto::agent::PgTransport::Direct {
                host: "upstream.test".into(),
                port: db,
            },
            databases: vec!["app".into()],
            user_field: "username".into(),
            tls: klav_proto::agent::PgTls::VerifyFull,
            write_item_id: None,
            allow_cleartext_over_tls: false,
        },
    });
    w.state.pg().set_upstream(direct_upstream());
    w.state
        .pg()
        .set_access(Fake::new(Effect::Allow, ("role", "pw-not-sent")));
}

fn pg_upgrade(profile: &str) -> String {
    format!(
        "POST /_klav/pg/{profile} HTTP/1.1\r\nhost: klav-proxy\r\nconnection: upgrade\r\nupgrade: klav-pg/1\r\ncontent-length: 0\r\n\r\n"
    )
}

/// The Postgres upgrade on the channel (ADR 0052 §6, §10; layer 12): off
/// while the account's `pg_guard` switch is off; on, `POST
/// /_klav/pg/<profile>` with `Upgrade: klav-pg/1` answers `101` and the
/// session speaks protocol 3.0 on that stream, in the connection's task;
/// stopping the sandbox cuts it at once. The database is scripted here
/// (`pg::e2e_tests` runs the real one), and decisions come from a table:
/// the server takes Postgres grants only from layer 14 on.
#[tokio::test(flavor = "multi_thread")]
async fn a_postgres_session_runs_on_the_channel_until_its_sandbox_ends() {
    use crate::pg::wire;
    let w = world(Setup::default()).await;
    serve_direct(&w).await;
    // The switch is off: refused, with nothing opened.
    let mut raw = Raw::with(&w.key, w.addr).await;
    raw.send(pg_upgrade("northflank").as_bytes())
        .await
        .expect("send");
    let (status, body) = raw.answer(5 * SECOND).await.expect("answer");
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("Postgres sessions are off"), "{body}");
    w.state.pg().set_guard(true);
    // Not one of the sandbox's profiles.
    let mut raw = Raw::with(&w.key, w.addr).await;
    raw.send(pg_upgrade("other").as_bytes())
        .await
        .expect("send");
    assert_eq!(raw.answer(5 * SECOND).await.expect("answer").0, 403);
    // Not an upgrade.
    let mut raw = Raw::with(&w.key, w.addr).await;
    raw.send(
        b"POST /_klav/pg/northflank HTTP/1.1\r\nhost: klav-proxy\r\ncontent-length: 0\r\n\r\n",
    )
    .await
    .expect("send");
    assert_eq!(raw.answer(5 * SECOND).await.expect("answer").0, 403);
    // A key bound to no sandbox.
    let mut stranger = Raw::connect(w.package.proxy_pin, w.addr).await;
    stranger
        .send(pg_upgrade("northflank").as_bytes())
        .await
        .expect("send");
    assert_eq!(stranger.answer(5 * SECOND).await.expect("answer").0, 401);

    let mut raw = Raw::with(&w.key, w.addr).await;
    raw.send(pg_upgrade("northflank").as_bytes())
        .await
        .expect("send");
    let (status, head, _) = raw.whole(5 * SECOND).await.expect("answer");
    assert_eq!(status, 101);
    assert!(head.contains("upgrade: klav-pg/1"), "{head}");
    let mut io = raw.into_io();
    io.write_all(&wire::startup_message(&[
        ("user", "x"),
        ("database", "app"),
    ]))
    .await
    .expect("startup");
    let mut seen = Vec::new();
    loop {
        let m = wire::read_msg(&mut io, wire::MAX_MESSAGE)
            .await
            .expect("message");
        seen.push(m.tag);
        if m.tag == b'Z' {
            break;
        }
    }
    assert_eq!(seen.first(), Some(&b'R'));
    assert!(seen.contains(&b'K'));
    io.write_all(&wire::query("SELECT 1").encode())
        .await
        .expect("query");
    loop {
        let m = wire::read_msg(&mut io, wire::MAX_MESSAGE)
            .await
            .expect("message");
        assert_ne!(m.tag, b'E');
        if m.tag == b'Z' {
            break;
        }
    }
    assert!(
        issuer_api::stop(&w.t3, w.port, w.package.sandbox_id)
            .await
            .expect("stop")
    );
    let stopped_at = std::time::Instant::now();
    let m = wire::read_msg(&mut io, wire::MAX_MESSAGE)
        .await
        .expect("a FATAL");
    assert_eq!(m.tag, b'E');
    assert!(
        String::from_utf8_lossy(&m.body).contains("57P01"),
        "{}",
        String::from_utf8_lossy(&m.body)
    );
    assert!(stopped_at.elapsed() < 2 * SECOND, "cut at once");
}

#[cfg(feature = "enclave")]
async fn cloud_direct(limit: u64) -> (World, Arc<crate::enclave::quota::Quotas>) {
    use crate::enclave::quota::{QuotaLimits, Quotas};
    let quotas = Arc::new(Quotas::new(QuotaLimits {
        egress_bytes_per_day: limit,
        ..QuotaLimits::default()
    }));
    let w = world(Setup {
        cloud: Some(Arc::clone(&quotas)),
        ..Setup::default()
    })
    .await;
    serve_direct(&w).await;
    w.state.pg().set_guard(true);
    (w, quotas)
}

#[cfg(feature = "enclave")]
async fn start_pg(w: &World) -> (Io, usize) {
    let mut io = pg_connect(w).await;
    let mut bytes = Vec::new();
    let got = pg_startup(&mut io, &mut bytes).await;
    assert_eq!(pg_error(&got), None);
    assert_eq!(got.first().map(|m| m.tag), Some(b'R'));
    assert_eq!(got.last().map(|m| m.tag), Some(b'Z'));
    (io, bytes.len())
}

#[cfg(feature = "enclave")]
async fn select_one(io: &mut Io) -> usize {
    let mut bytes = Vec::new();
    let got = pg_query(io, "SELECT 1", &mut bytes).await;
    assert_eq!(pg_error(&got), None);
    assert!(got.iter().any(|m| m.tag == b'C'));
    assert_eq!(got.last().map(|m| m.tag), Some(b'Z'));
    bytes.len()
}

#[cfg(feature = "enclave")]
#[tokio::test(flavor = "multi_thread")]
async fn direct_postgres_counts_both_directions_before_close() {
    use crate::pg::wire;
    let (w, quotas) = cloud_direct(1_000_000).await;
    let before = quotas.egress_today();
    let (mut io, received) = start_pg(&w).await;
    let sent = wire::startup_message(&[("user", "whoever"), ("database", "app")]).len();
    let started = quotas.egress_today();
    assert_eq!(started - before, (sent + received) as u64);
    let received = select_one(&mut io).await;
    let sent = wire::query("SELECT 1").encode().len();
    assert_eq!(quotas.egress_today() - started, (sent + received) as u64);
}

#[cfg(feature = "enclave")]
#[tokio::test(flavor = "multi_thread")]
async fn direct_postgres_spends_the_day_and_blocks_the_next_upgrade() {
    let (w, _quotas) = cloud_direct(1).await;
    let (mut io, _) = start_pg(&w).await;
    select_one(&mut io).await;

    let mut raw = Raw::with(&w.key, w.addr).await;
    raw.send(pg_upgrade("northflank").as_bytes())
        .await
        .expect("send");
    let (status, head, body) = raw.whole(5 * SECOND).await.expect("answer");
    assert_eq!(status, 429);
    assert!(head.contains("klav-error: klav_rate_limited"));
    let body: serde_json::Value = serde_json::from_str(&body).expect("refusal");
    assert_eq!(body["error"], "klav_rate_limited");
    let retry = body["retry_after"].as_u64().expect("retry_after");
    assert!((1..=86400).contains(&retry));
    assert!(head.contains(&format!("retry-after: {retry}")));
    // Only admission checks the day's remaining traffic (ADR 0063 §3).
    select_one(&mut io).await;
}

#[cfg(feature = "enclave")]
#[tokio::test(flavor = "multi_thread")]
async fn unlimited_direct_postgres_still_counts() {
    use klav_proto::hosted_traffic::HostedTrafficLimit;
    let (w, quotas) = cloud_direct(1).await;
    quotas.set_daily_traffic(Some(HostedTrafficLimit::Unlimited));
    let used = || quotas.traffic(std::time::Instant::now()).used;
    let before = used();
    let (mut io, _) = start_pg(&w).await;
    select_one(&mut io).await;
    let after = used();
    assert!(after > before + 1);
    let (_second, _) = start_pg(&w).await;
    assert!(used() > after);
}

// --- The northflank-addon transport (ADR 0052 §8; layer 13) -------------------

/// The Postgres password the fake access hands the session.
const PG_PASSWORD: &str = "pw-0123456789abcdef";

/// Serves a `northflank-addon` Postgres profile to the world's sandbox,
/// opened with the grant's Northflank profile (its real token, its signed
/// tunnel host `metadata.test`). The server takes Postgres grants only from
/// layer 14 on, so the profile is the test's own, under the sandbox's one
/// profile name; a real grant never names itself (`ProxyProfile::check`).
/// The Postgres decisions come from a table; the info call and the tunnel
/// handshake are real accesses on the Northflank profile.
fn serve_addon(w: &World, access: Arc<crate::pg::e2e_tests::Fake>) {
    let item = w.ana.find_item("Northflank").expect("item").item;
    w.state.pg().set_test_profile(crate::pg::PgTarget {
        name: "northflank".into(),
        item,
        pg: klav_proto::agent::PgProfile {
            transport: klav_proto::agent::PgTransport::NorthflankAddon {
                profile: "northflank".into(),
                project: "horizon-stack".into(),
                addon: "postgres".into(),
                team: None,
                port: 5432,
            },
            databases: vec!["app".into()],
            user_field: "username".into(),
            tls: klav_proto::agent::PgTls::Off,
            write_item_id: None,
            allow_cleartext_over_tls: false,
        },
    });
    w.state.pg().set_access(access);
    w.state.pg().set_guard(true);
}

/// The sandbox's Postgres connection: the channel's upgrade, then
/// protocol 3.0, as `klav-forward` relays `psql`.
async fn pg_connect(w: &World) -> Io {
    pg_connect_to(w, "northflank").await
}

async fn pg_connect_to(w: &World, profile: &str) -> Io {
    let mut raw = Raw::with(&w.key, w.addr).await;
    raw.send(pg_upgrade(profile).as_bytes())
        .await
        .expect("send");
    let (status, head, _) = raw.whole(5 * SECOND).await.expect("answer");
    assert_eq!(status, 101, "{head}");
    raw.into_io()
}

/// Messages up to `ReadyForQuery` (or the end), and every byte read.
pub(crate) async fn pg_until_ready(io: &mut Io, bytes: &mut Vec<u8>) -> Vec<crate::pg::wire::Msg> {
    use crate::pg::wire;
    let mut got = Vec::new();
    while let Ok(Ok(m)) =
        tokio::time::timeout(10 * SECOND, wire::read_msg(io, wire::MAX_MESSAGE)).await
    {
        bytes.extend(m.encode());
        let tag = m.tag;
        got.push(m);
        if tag == b'Z' {
            break;
        }
    }
    got
}

pub(crate) fn pg_error(msgs: &[crate::pg::wire::Msg]) -> Option<String> {
    msgs.iter()
        .find(|m| m.tag == b'E')
        .map(|m| String::from_utf8_lossy(&m.body).into_owned())
}

async fn pg_startup(io: &mut Io, bytes: &mut Vec<u8>) -> Vec<crate::pg::wire::Msg> {
    pg_startup_on(io, "app", bytes).await
}

pub(crate) async fn pg_startup_on(
    io: &mut Io,
    database: &str,
    bytes: &mut Vec<u8>,
) -> Vec<crate::pg::wire::Msg> {
    io.write_all(&crate::pg::wire::startup_message(&[
        ("user", "whoever"),
        ("database", database),
    ]))
    .await
    .expect("startup");
    pg_until_ready(io, bytes).await
}

pub(crate) async fn pg_query(
    io: &mut Io,
    sql: &str,
    bytes: &mut Vec<u8>,
) -> Vec<crate::pg::wire::Msg> {
    io.write_all(&crate::pg::wire::query(sql).encode())
        .await
        .expect("query");
    pg_until_ready(io, bytes).await
}

const INFO_PATH: &str = "/v1/port-forwarding/info/projects/horizon-stack/addons/postgres";
const TUNNEL_PATH: &str =
    "/tunnel/projects/horizon-stack/addons/postgres/instance/postgres-0/port/5432";

/// The happy path through a real `klav-server`: the info call and the
/// tunnel handshake carry the Northflank profile's real token and are one
/// signed access each; the session speaks Postgres inside the tunnel; a
/// `SELECT` passes and a `DELETE` waits for the person; neither the token
/// nor the password reaches the sandbox or the proxy's log.
#[tokio::test(flavor = "multi_thread")]
async fn a_postgres_session_reaches_a_northflank_addon_through_its_tunnel() {
    use crate::pg::e2e_tests::{Fake, PG16, scripted_plain};
    let log = global_log();
    let w = world(Setup::default()).await;
    let addon = scripted_plain(PG16, "on").await;
    w.provider.nf.lock().expect("lock").addon = Some(SocketAddr::from(([127, 0, 0, 1], addon)));
    let fake = Fake::new(Effect::Ask, ("role", PG_PASSWORD));
    serve_addon(&w, fake);
    let mut io = pg_connect(&w).await;
    let mut bytes = Vec::new();
    let got = pg_startup(&mut io, &mut bytes).await;
    assert_eq!(pg_error(&got), None);
    assert_eq!(got.first().map(|m| m.tag), Some(b'R'));
    let got = pg_query(&mut io, "SELECT 1", &mut bytes).await;
    assert_eq!(pg_error(&got), None);
    let got = pg_query(&mut io, "DELETE FROM t", &mut bytes).await;
    let e = pg_error(&got).expect("held");
    assert!(e.contains("42501") && e.contains("waiting"), "{e}");

    let reqs = w.provider.requests();
    let info = reqs
        .iter()
        .find(|r| r.target == INFO_PATH)
        .expect("the info call");
    assert_eq!(
        info.header("authorization"),
        Some(format!("Bearer {TOKEN}").as_str())
    );
    let hs = reqs
        .iter()
        .find(|r| r.target == TUNNEL_PATH)
        .expect("the tunnel to postgres-0, the signed port");
    assert_eq!(
        hs.header("authorization"),
        Some(format!("Bearer {TOKEN}").as_str())
    );
    assert_eq!(hs.header("upgrade"), Some("websocket"));
    assert_eq!(hs.header("sec-websocket-extensions"), None);
    assert_eq!(hs.header("sec-websocket-protocol"), None);
    let seen = String::from_utf8_lossy(&bytes);
    assert!(!seen.contains(TOKEN) && !seen.contains(PG_PASSWORD));
    assert!(!log.text().contains(TOKEN) && !log.text().contains(PG_PASSWORD));
    drop(io);

    // The person's log: the info call and the handshake, one access each.
    let mut ana = w.ana;
    ana.verify_audit().await.expect("the chain verifies");
    let accesses = ana
        .audit_log(&klav_client::audit::LogFilter::default())
        .await
        .expect("log")
        .into_iter()
        .filter(|l| l.action == "agent.access")
        .count();
    assert_eq!(accesses, 2, "the info call and the tunnel handshake");
}

/// The Northflank WebSocket already counts the upstream Postgres wire.
/// The upgraded channel must not add the sandbox's copy of those bytes.
#[cfg(feature = "enclave")]
#[tokio::test(flavor = "multi_thread")]
async fn northflank_postgres_counts_only_the_tunnel_bytes() {
    use crate::bridge_e2e_tests::{local, tap_in_front};
    use crate::enclave::quota::{QuotaLimits, Quotas};
    use crate::pg::e2e_tests::{Fake, PG16, scripted_plain};

    let quotas = Arc::new(Quotas::new(QuotaLimits::default()));
    let w = world(Setup {
        cloud: Some(Arc::clone(&quotas)),
        ..Setup::default()
    })
    .await;
    let tap = Arc::new(Mutex::new(Vec::new()));
    let addon = local(scripted_plain(PG16, "on").await);
    let addr = tap_in_front(addon, Arc::clone(&tap)).await;
    w.provider.nf.lock().expect("lock").addon = Some(addr);
    serve_addon(&w, Fake::new(Effect::Allow, ("role", PG_PASSWORD)));
    let (mut io, _) = start_pg(&w).await;
    select_one(&mut io).await;
    let relayed = tap.lock().expect("lock").len();
    assert!(relayed > 0);
    assert_eq!(quotas.egress_today(), relayed as u64);
}

/// T286: the info call names a tunnel host the Northflank profile did not
/// sign. The session is refused and no handshake goes anywhere.
#[tokio::test(flavor = "multi_thread")]
async fn an_unsigned_tunnel_host_from_the_info_call_is_refused_before_any_tunnel() {
    use crate::pg::e2e_tests::{Fake, PG16, scripted_plain};
    let w = world(Setup::default()).await;
    let addon = scripted_plain(PG16, "on").await;
    {
        let mut nf = w.provider.nf.lock().expect("lock");
        nf.addon = Some(SocketAddr::from(([127, 0, 0, 1], addon)));
        nf.domain = "evil.test".into();
    }
    serve_addon(&w, Fake::new(Effect::Allow, ("role", PG_PASSWORD)));
    let mut io = pg_connect(&w).await;
    let mut bytes = Vec::new();
    let got = pg_startup(&mut io, &mut bytes).await;
    let e = pg_error(&got).expect("refused");
    assert!(
        e.contains("08001") && e.contains("signed tunnel hosts"),
        "{e}"
    );
    let reqs = w.provider.requests();
    assert!(reqs.iter().any(|r| r.target == INFO_PATH));
    assert!(
        reqs.iter().all(|r| r.header("upgrade").is_none()),
        "no handshake was sent"
    );
    assert_eq!(
        w.provider
            .nf
            .lock()
            .expect("lock")
            .closed
            .load(Ordering::SeqCst),
        0
    );
}

/// T295: revoking the sandbox cuts the session and the tunnel under it at
/// once.
#[tokio::test(flavor = "multi_thread")]
async fn revoking_the_sandbox_cuts_a_session_and_its_northflank_tunnel() {
    use crate::pg::e2e_tests::{Fake, PG16, scripted_plain};
    let mut w = world(Setup::default()).await;
    let addon = scripted_plain(PG16, "on").await;
    w.provider.nf.lock().expect("lock").addon = Some(SocketAddr::from(([127, 0, 0, 1], addon)));
    serve_addon(&w, Fake::new(Effect::Allow, ("role", PG_PASSWORD)));
    let mut io = pg_connect(&w).await;
    let mut bytes = Vec::new();
    assert_eq!(pg_error(&pg_startup(&mut io, &mut bytes).await), None);
    assert_eq!(
        pg_error(&pg_query(&mut io, "SELECT 1", &mut bytes).await),
        None
    );
    let closed = Arc::clone(&w.provider.nf.lock().expect("lock").closed);
    assert_eq!(closed.load(Ordering::SeqCst), 0);
    let proxy = w.state.proxy_id().await;
    w.ana
        .revoke_sandboxes(
            proxy,
            klav_proto::sandbox::RevokeTarget::One(w.package.sandbox_id),
        )
        .await
        .expect("revoke");
    let revoked_at = std::time::Instant::now();
    assert_eq!(crate::sandboxes::sweep(&w.state).await, 1);
    let got = pg_until_ready(&mut io, &mut bytes).await;
    let e = pg_error(&got).expect("a FATAL");
    assert!(e.contains("57P01"), "{e}");
    while closed.load(Ordering::SeqCst) == 0 {
        assert!(
            revoked_at.elapsed() < 5 * SECOND,
            "the tunnel closes at once"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Klav Cloud's path: the info call and the tunnel both leave through
/// `klav-nitro-parent`'s egress on 443's stand-in, unchanged (ADR 0052 §8).
#[cfg(feature = "nitro-parent")]
#[tokio::test(flavor = "multi_thread")]
async fn a_northflank_addon_is_reached_through_the_nitro_parent() {
    use crate::parent::{EgressPolicy, serve_egress};
    use crate::pg::e2e_tests::{Fake, PG16, scripted_plain};
    use crate::transport::TcpAcceptor;
    let provider = Provider::start().await;
    let listener = TcpAcceptor(
        tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind"),
    );
    let egress = listener.local_addr().expect("addr");
    tokio::spawn(serve_egress(
        Box::new(listener),
        Arc::new(EgressPolicy::with_ports(&[provider.port]).exempting(&[loopback()])),
        Arc::new(ParentLookup),
    ));
    let parent = reqwest::Url::parse(&format!("http://{egress}")).expect("url");
    let w = world(Setup {
        tunnels: Some(
            crate::net::test_tunnel_client_through(parent.clone(), ca()).expect("client"),
        ),
        upstream: Some(crate::net::test_client_through(parent, ca()).expect("client")),
        provider: Some(provider),
        ..Setup::default()
    })
    .await;
    let addon = scripted_plain(PG16, "on").await;
    w.provider.nf.lock().expect("lock").addon = Some(SocketAddr::from(([127, 0, 0, 1], addon)));
    serve_addon(&w, Fake::new(Effect::Allow, ("role", PG_PASSWORD)));
    let mut io = pg_connect(&w).await;
    let mut bytes = Vec::new();
    assert_eq!(pg_error(&pg_startup(&mut io, &mut bytes).await), None);
    assert_eq!(
        pg_error(&pg_query(&mut io, "SELECT 1", &mut bytes).await),
        None
    );
    let reqs = w.provider.requests();
    assert!(reqs.iter().any(|r| r.target == INFO_PATH));
    assert!(reqs.iter().any(|r| r.target == TUNNEL_PATH));
}

/// The person's pending approval, once it shows (the server hides it until
/// the sealed statement arrives).
async fn pending_approval(ana: &mut Unlocked) -> klav_core::ids::ApprovalId {
    let started = std::time::Instant::now();
    loop {
        let pending = ana.approvals(false).await.expect("approvals");
        if let Some(a) = pending.first() {
            return a.id;
        }
        assert!(started.elapsed() < 30 * SECOND, "the approval never showed");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The real `klav-server` decides a Postgres session reached through a
/// Northflank tunnel (ADR 0052 §9.2, §9.6; layers 13 and 14): a signed
/// `v: 5` grant with the Northflank profile and a `northflank_addon`
/// Postgres profile, the `pg_guard` switch read by the proxy's refresh,
/// the session's access with the tunnel host as its domain, reads allowed,
/// and a `DELETE` held while the proxy seals the exact SQL (`0x29`) and
/// uploads it; the person opens it, checks it, and approves it once; the
/// proxy runs that one write; the same statement asks again, and the person
/// denies it. Against real PostgreSQL when `KLAV_TEST_DATABASE_URL` is set
/// (SCRAM inside the tunnel, the row really gone), a scripted addon else.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_delete_through_a_northflank_tunnel_is_approved_on_the_real_server() {
    use crate::pg::e2e_tests::{Db, PG16, scripted_plain};
    use klav_client::proxy_admin::SealedStatement;
    let log = global_log();
    let mut db = Db::new().await;
    let (addon, role, password, database) = match &db {
        Some(d) => (
            d.admin.addr,
            d.owner.clone(),
            d.owner_pw.clone(),
            d.name.clone(),
        ),
        None => (
            SocketAddr::from(([127, 0, 0, 1], scripted_plain(PG16, "on").await)),
            "app_user".to_owned(),
            PG_PASSWORD.to_owned(),
            "app".to_owned(),
        ),
    };
    let mut w = world(Setup {
        pg: Some((role, password.clone(), database.clone())),
        ..Setup::default()
    })
    .await;
    w.provider.nf.lock().expect("lock").addon = Some(addon);
    assert!(
        w.state.pg().guard_on(),
        "the refresh read the pg_guard switch"
    );
    let mut io = pg_connect_to(&w, "postgres").await;
    let mut bytes = Vec::new();
    let got = pg_startup_on(&mut io, &database, &mut bytes).await;
    assert_eq!(pg_error(&got), None);
    let got = pg_query(&mut io, "SELECT 1", &mut bytes).await;
    assert_eq!(pg_error(&got), None, "a read rides on the session's access");

    let delete = "DELETE FROM t WHERE id = 1";
    let held = tokio::spawn(async move {
        let mut bytes = Vec::new();
        let got = pg_query(&mut io, delete, &mut bytes).await;
        (io, got, bytes)
    });
    let id = pending_approval(&mut w.ana).await;
    match w.ana.approval_sealed_statement(id).await.expect("opened") {
        Some(SealedStatement::Opened(opened)) => {
            assert_eq!(opened.database(), database);
            assert_eq!(opened.statement(), delete.as_bytes());
        }
        other => panic!("the sealed statement: {other:?}"),
    }
    let view = w.ana.find_approval(&id.to_string()).await.expect("listed");
    w.ana
        .decide_approval(id, true, None, &view.request_digest)
        .await
        .expect("approve");
    let (mut io, got, more) = held.await.expect("the held statement");
    bytes.extend(more);
    assert_eq!(pg_error(&got), None, "the approved DELETE ran");
    if let Some(d) = &db {
        assert_eq!(d.count().await, 2, "one row gone, once");
    }

    // Once: the same statement asks again; the person denies it.
    let held = tokio::spawn(async move {
        let mut bytes = Vec::new();
        let got = pg_query(&mut io, delete, &mut bytes).await;
        (io, got, bytes)
    });
    let id = pending_approval(&mut w.ana).await;
    let view = w.ana.find_approval(&id.to_string()).await.expect("listed");
    w.ana
        .decide_approval(id, false, None, &view.request_digest)
        .await
        .expect("deny");
    let (io, got, more) = held.await.expect("the held statement");
    bytes.extend(more);
    let e = pg_error(&got).expect("denied");
    assert!(e.contains("42501"), "{e}");
    drop(io);
    if let Some(d) = &db {
        assert_eq!(d.count().await, 2);
    }

    let seen = String::from_utf8_lossy(&bytes);
    assert!(!seen.contains(TOKEN) && !seen.contains(&password));
    assert!(!log.text().contains(TOKEN) && !log.text().contains(&password));
    let mut ana = w.ana;
    ana.verify_audit()
        .await
        .expect("the chain verifies, Postgres claims and all");
    if let Some(d) = db.as_mut() {
        d.drop_all().await;
    }
}

/// ADR 0059 with ADR 0052 mode (b): an OAuth profile injects its minted
/// bearer both into an ordinary mode-(b) API call and into a WebSocket
/// tunnel handshake. The caller only ever sends `klav-placeholder`.
#[tokio::test(flavor = "multi_thread")]
async fn mode_b_calls_and_websocket_tunnels_can_use_an_oauth_profile() {
    let w = world(Setup {
        oauth: true,
        ..Setup::default()
    })
    .await;

    let target = w.oauth_api();
    let mut io = w.open(&target).await.expect("connect");
    io.write_all(
        format!(
            "GET /v1/echo HTTP/1.1\r\nhost: {target}\r\nauthorization: Bearer klav-placeholder\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .expect("write");
    let (status, head, body) = answer(&mut io).await;
    assert_eq!(status, 200, "{head}{body}");
    let api = w.oauth_api.as_ref().expect("oauth api").requests();
    assert_eq!(
        api.last().and_then(|seen| seen.header("authorization")),
        Some("Bearer access-1")
    );
    assert_eq!(
        w.oauth_tokens
            .as_ref()
            .expect("oauth tokens")
            .token_requests()
            .len(),
        1
    );

    let (mut ws, _) = w.tunnel("/tunnel/oauth").await.expect("101");
    let hs = w.provider.requests().last().cloned().expect("handshake");
    assert_eq!(hs.target, "/tunnel/oauth");
    assert_eq!(
        hs.header("authorization"),
        Some("Bearer access-1"),
        "the same cached OAuth access token enters the tunnel handshake"
    );
    ws.send(Message::text("oauth tunnel")).await.expect("send");
    assert_eq!(
        next_data(&mut ws).await,
        Some(Message::text("oauth tunnel"))
    );
    ws.close(None).await.expect("close");
    assert_eq!(
        w.oauth_tokens
            .as_ref()
            .expect("oauth tokens")
            .token_requests()
            .len(),
        1,
        "the tunnel reuse did not mint a second token"
    );
}

/// ADR 0059 §2: a WebSocket handshake aimed at the OAuth token endpoint is
/// refused in the proxy before it becomes a server access. The signed policy
/// deliberately allows that host/path/upgrade, so this assertion is not
/// vacuous: if endpoint matching were disabled, `/v1/agent/access` would
/// gain a row and the fake token endpoint would see the handshake.
#[tokio::test(flavor = "multi_thread")]
async fn websocket_calls_to_the_oauth_token_endpoint_are_refused_before_access() {
    let w = world(Setup {
        oauth: true,
        ..Setup::default()
    })
    .await;
    let token_port = w.oauth_tokens.as_ref().expect("oauth tokens").port();
    w.state.set_tunnel_port(token_port);
    let accesses = oauth_e2e_tests::agent_access_count(&w._server);
    let handshakes = w.oauth_tokens.as_ref().expect("oauth tokens").seen().len();

    let err = w
        .tunnel_to(TUNNEL_HOST, "/tunnel/oauth/token")
        .await
        .expect_err("the token endpoint is never a tunnel destination");
    let (status, code, body) = refused(err);
    assert_eq!(status, 403, "{body}");
    assert_eq!(code, "klav_not_allowed", "{body}");
    assert_eq!(
        oauth_e2e_tests::agent_access_count(&w._server),
        accesses,
        "the WebSocket token-endpoint call was refused before /v1/agent/access"
    );
    assert_eq!(
        w.oauth_tokens.as_ref().expect("oauth tokens").seen().len(),
        handshakes,
        "the fake token endpoint never saw the handshake"
    );
}
