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
    DomainPattern, Effect, HttpMethod, PathPrefix, Permission, Policy, Rule, Scope, Upgrade,
};
use klav_proto::agent::{ProxyProfile, TunnelProfile};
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

type Io = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;
type Ws = WebSocketStream<Io>;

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
}

impl Provider {
    async fn start() -> Self {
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
        let (log, counted) = (Arc::clone(&seen), Arc::clone(&pings));
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let log = Arc::clone(&log);
                let counted = Arc::clone(&counted);
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(tcp).await {
                        let _ = serve_one(tls, log, counted).await;
                    }
                });
            }
        });
        Self { port, seen, pings }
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

async fn serve_one<S: AsyncRead + AsyncWrite + Unpin>(
    mut io: S,
    log: Arc<Mutex<Vec<Seen>>>,
    pings: Arc<AtomicUsize>,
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
    /// The provider, when the test started it first.
    provider: Option<Provider>,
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
            provider: None,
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
    let loc = ana.find_item("Northflank").expect("item");
    let mut handshake = get_on(loc.item, TUNNEL_HOST, "/tunnel");
    handshake.upgrades = vec![Upgrade::Websocket];
    handshake
        .domains
        .push(DomainPattern::parse(IMDS_HOST).expect("host"));
    let mut rules = vec![
        proxy_rule(Effect::Allow, get_on(loc.item, "upstream.test", "/v1")),
        proxy_rule(setup.handshake, handshake),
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
                    name: "northflank".into(),
                    item_id: loc.item,
                    field: None,
                    header: "authorization".into(),
                    prefix: "Bearer ".into(),
                    upstream: format!("https://upstream.test:{}", provider.port),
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
                }],
                policy: Policy {
                    rules,
                    expires_at: None,
                },
                issuers: Vec::new(),
                local_clients: Vec::new(),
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
                profiles: vec!["northflank".into()],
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
        crate::channel_e2e_tests::upstream_client(),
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
        move |routes| match layered {
            #[cfg(feature = "enclave")]
            Some(q) => routes.layer(axum::middleware::from_fn_with_state(
                q,
                crate::enclave::quota::enforce,
            )),
            _ => routes,
        },
    )
    .await;
    state.set_tunnel_port(provider.port);
    // Reads the switch, as the proxy's refresh every 30 s does.
    state.refresh().await.expect("refresh");
    let started = issuer_api::start(&mut t3, port, &request("chat-1", &["northflank"]))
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
        package,
        key,
        claimed,
    }
}

/// A whole answer on `io`: the status, the lowercased head and the body
/// (`content-length` or chunked).
async fn answer<S: AsyncRead + Unpin>(io: &mut S) -> (u16, String, String) {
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

    /// A WebSocket to the tunnel host at `path`, as the tool opens it: with
    /// the placeholder token and an extension it offers.
    async fn tunnel(&self, path: &str) -> Result<(Ws, reqwest::header::HeaderMap), WsError> {
        let io = self
            .open(&format!("{TUNNEL_HOST}:443"))
            .await
            .expect("connect");
        handshake_on(io, TUNNEL_HOST, path).await
    }
}

async fn handshake_on(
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
async fn next_data(ws: &mut Ws) -> Option<Message> {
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
fn close_of(m: Option<Message>) -> (u16, String) {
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
    assert!(counted >= 2 * 64 * 1024, "both ways are counted: {counted}");
    let (_two, _) = w.tunnel("/tunnel/2").await.expect("101");
    let (status, code, body) = refused(w.tunnel("/tunnel/3").await.expect_err("cap"));
    assert_eq!(
        (status, code.as_str()),
        (429, "klav_rate_limited"),
        "{body}"
    );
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

/// The Postgres upgrade on the channel (ADR 0052 §6, §10; layer 12): off
/// while the account's `pg_guard` switch is off; on, `POST
/// /_klav/pg/<profile>` with `Upgrade: klav-pg/1` answers `101` and the
/// session speaks protocol 3.0 on that stream, in the connection's task;
/// stopping the sandbox cuts it at once. The database is scripted here
/// (`pg::e2e_tests` runs the real one), and decisions come from a table:
/// the server takes Postgres grants only from layer 14 on.
#[tokio::test(flavor = "multi_thread")]
async fn a_postgres_session_runs_on_the_channel_until_its_sandbox_ends() {
    use crate::pg::e2e_tests::{Fake, PG16, direct_upstream, scripted};
    use crate::pg::wire;
    let w = world(Setup::default()).await;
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
    let upgrade = |profile: &str| {
        format!(
            "POST /_klav/pg/{profile} HTTP/1.1\r\nhost: klav-proxy\r\nconnection: upgrade\r\nupgrade: klav-pg/1\r\ncontent-length: 0\r\n\r\n"
        )
    };
    // The switch is off: refused, with nothing opened.
    let mut raw = Raw::with(&w.key, w.addr).await;
    raw.send(upgrade("northflank").as_bytes())
        .await
        .expect("send");
    let (status, body) = raw.answer(5 * SECOND).await.expect("answer");
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("Postgres sessions are off"), "{body}");
    w.state.pg().set_guard(true);
    // Not one of the sandbox's profiles.
    let mut raw = Raw::with(&w.key, w.addr).await;
    raw.send(upgrade("other").as_bytes()).await.expect("send");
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
        .send(upgrade("northflank").as_bytes())
        .await
        .expect("send");
    assert_eq!(stranger.answer(5 * SECOND).await.expect("answer").0, 401);

    let mut raw = Raw::with(&w.key, w.addr).await;
    raw.send(upgrade("northflank").as_bytes())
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
