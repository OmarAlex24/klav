//! `klav-bridge` end to end (ADR 0058 §2, §3; layer 6), with every piece
//! real: a `klav-server` (its binary), the person's client approving the
//! bridge and signing the proxy's grant `v: 7`, a self-hosted `klav-proxy`
//! (`app::bind`, what `klav-proxy serve --channel` runs), a sandbox claimed
//! by a `klav-forward` relay, and the **`klav-bridge` binary** made with
//! `init`, `pair` and `expose`, serving with `serve`.
//!
//! The LAN services are local: a plaintext model server (`auth_none`), a
//! TLS API with the fixture certificate (`pinned-spki`, a credential
//! injected inside TLS the proxy terminates). A byte tap sits between the
//! bridge and each service: what a compromised bridge host sees.
//!
//! Run `cargo build -p klav-server` first (`cargo test --workspace` does).

#[path = "../../klav-client/tests/common/mod.rs"]
mod common;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::ServerProcess;
use klav_client::issuers::IssuerSpec;
use klav_client::item_grants::ItemGrantRequest;
use klav_client::proxy_admin::PairingCheck;
use klav_client::{Home, SignupRequest, Unlocked, signup};
use klav_core::bridge::{BridgeTargetRef, BridgeTls};
use klav_core::crypto::bridge::BridgeDescriptor;
use klav_core::crypto::channel::TlsSigner;
use klav_core::crypto::identity::{IdentityKeyPair, PublicIdentity};
use klav_core::crypto::kdf::MasterPassword;
use klav_core::crypto::sandbox::{SandboxPackage, decode_package};
use klav_core::ids::{AgentId, BridgeInstanceId};
use klav_core::model::item::{Item, ItemKind};
use klav_core::policy::{
    DomainPattern, Effect, HttpMethod, PathPrefix, Permission, Policy, Rule, Scope,
};
use klav_proto::Blob;
use klav_proto::agent::{BridgeGrant, BridgeProfileTarget, ProxyProfile};
use klav_sdk::sandbox::StartRequest;
use klav_sdk::{Agent, KeyStore, Registration};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const EMAIL: &str = "ana@example.com";
const SECOND: Duration = Duration::from_secs(1);
/// The model server's nominal host (`auth_none`, never resolved).
const QWEN: &str = "qwen4.lan.test";
/// The pinned LAN API's nominal host and SNI.
const API: &str = "api.lan.test";
/// The LAN API's credential, injected by the proxy.
const LAN_TOKEN: &str = "lan_tok_bridge_e2e_9f8e7d6c5b4a3210fedcba";
/// The profiles the sandbox gets.
const PROFILES: [&str; 2] = ["lan-pinned", "qwen4"];

fn bridge_bin() -> &'static str {
    env!("CARGO_BIN_EXE_klav-bridge")
}

// --- The LAN ----------------------------------------------------------------

/// A LAN service: one request per connection, answered with `Connection:
/// close`; it records every request head.
struct Lan {
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Lan {
    async fn plain(sse_pause: Duration) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                tokio::spawn(answer(tcp, Arc::clone(&log), sse_pause));
            }
        });
        Self { port, seen }
    }

    async fn tls() -> Self {
        let cert = CertificateDer::from(
            include_bytes!("../../klav-proxy/tests/fixtures/leaf.der").to_vec(),
        );
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            include_bytes!("../../klav-proxy/tests/fixtures/leaf.key.der").to_vec(),
        ));
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("fixture cert");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let log = Arc::clone(&log);
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(tcp).await {
                        answer(tls, log, SECOND).await;
                    }
                });
            }
        });
        Self { port, seen }
    }

    fn seen(&self) -> Vec<String> {
        self.seen.lock().expect("lock").clone()
    }
}

/// `SHA-256` of the fixture leaf's SPKI: the LAN API's pin.
fn fixture_pin() -> [u8; 32] {
    let cert =
        CertificateDer::from(include_bytes!("../../klav-proxy/tests/fixtures/leaf.der").to_vec());
    let parsed = rustls::server::ParsedCertificate::try_from(&cert).expect("leaf");
    let sha256 = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .expect("TLS 1.3 suite")
        .common
        .hash_provider;
    sha256
        .hash(parsed.subject_public_key_info().as_ref())
        .as_ref()
        .try_into()
        .expect("32 bytes")
}

async fn answer<S: AsyncRead + AsyncWrite + Unpin>(
    mut io: S,
    seen: Arc<Mutex<Vec<String>>>,
    sse_pause: Duration,
) {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match io.read(&mut byte).await {
            Ok(1) => head.push(byte[0]),
            _ => return,
        }
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let path = head.split(' ').nth(1).unwrap_or_default().to_owned();
    seen.lock().expect("lock").push(head);
    let json = |body: &str| {
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    match path.as_str() {
        "/v1/models" => {
            let _ = io
                .write_all(json(r#"{"data":[{"id":"qwen4"}]}"#).as_bytes())
                .await;
        }
        "/v1/echo" => {
            let _ = io.write_all(json(r#"{"ok":true}"#).as_bytes()).await;
        }
        "/v1/sse" => {
            let _ = io
                .write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncache-control: no-cache\r\nconnection: close\r\n\r\nevent: message\ndata: {\"n\":1}\n\n",
                )
                .await;
            let _ = io.flush().await;
            tokio::time::sleep(sse_pause).await;
            let _ = io.write_all(b"data: two\n\n").await;
        }
        _ => {
            let _ = io
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                )
                .await;
        }
    }
    let _ = io.flush().await;
    let _ = io.shutdown().await;
}

/// A byte tap in front of `to`: what the bridge host sees on the LAN hop.
struct Tap {
    port: u16,
    bytes: Arc<Mutex<Vec<u8>>>,
}

async fn pump<R, W>(mut from: R, mut to: W, bytes: Arc<Mutex<Vec<u8>>>)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        match from.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                bytes.lock().expect("lock").extend_from_slice(&buf[..n]);
                if to.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        }
    }
    let _ = to.shutdown().await;
}

impl Tap {
    async fn start(to: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&bytes);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let Ok(up) = TcpStream::connect(("127.0.0.1", to)).await else {
                    continue;
                };
                let (r1, w1) = tcp.into_split();
                let (r2, w2) = up.into_split();
                tokio::spawn(pump(r1, w2, Arc::clone(&log)));
                tokio::spawn(pump(r2, w1, Arc::clone(&log)));
            }
        });
        Self { port, bytes }
    }

    fn bytes(&self) -> Vec<u8> {
        self.bytes.lock().expect("lock").clone()
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

// --- The proxy ------------------------------------------------------------------

/// A real self-hosted proxy, as `klav-proxy serve --channel 127.0.0.1:0`.
struct RunningProxy {
    state: Arc<klav_proxy::proxy::ProxyState>,
    port: u16,
    channel: SocketAddr,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
}

impl RunningProxy {
    async fn start(home: &Path) -> Self {
        let bound = klav_proxy::app::bind(klav_proxy::app::ServeOptions {
            home: Home::at(home),
            name: "klav-proxy".into(),
            port: 0,
            channel: Some("127.0.0.1:0".parse().expect("addr")),
            channel_kx: klav_forward::channel::ChannelKxPolicy::PreferHybrid,
            max_body: klav_proxy::proxy::DEFAULT_MAX_BODY,
            request_timeout: klav_proxy::proxy::DEFAULT_REQUEST_TIMEOUT,
            no_local_calls: false,
            control_socket: klav_proxy::app::ControlSocket::Off,
            env: klav_proxy::app::StartEnv::default(),
        })
        .await
        .expect("the proxy binds");
        let state = bound.state();
        let port = bound.port();
        let channel = bound.channel_addr().expect("a channel");
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(bound.run(async move {
            let _ = stopped.await;
        }));
        Self {
            state,
            port,
            channel,
            stop: Some(stop),
        }
    }
}

impl Drop for RunningProxy {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}

// --- The bridge binary -----------------------------------------------------------

/// `klav-bridge <args>`: its exit code, standard output and error.
fn bridge_cli(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(bridge_bin())
        .args(args)
        .env_remove("KLAV_BRIDGE_STATE_DIR")
        .env_remove("KLAV_BRIDGE_TARGETS")
        .output()
        .expect("run klav-bridge");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn bridge_ok(args: &[&str]) -> String {
    let (code, out, err) = bridge_cli(args);
    assert_eq!(code, 0, "klav-bridge {args:?}: {err}");
    out
}

/// A running `klav-bridge serve`; killed if the test ends first.
struct Serving {
    child: Child,
    log: PathBuf,
    state_dir: PathBuf,
}

impl Serving {
    fn start(state_dir: &Path, targets: &Path, extra: &[&str]) -> Self {
        let log = state_dir.with_extension("log");
        let file = std::fs::File::create(&log).expect("log");
        let child = Command::new(bridge_bin())
            .arg("serve")
            .arg("--state-dir")
            .arg(state_dir)
            .arg("--targets")
            .arg(targets)
            .arg("--allow-user-config")
            .args(extra)
            .env("KLAV_BRIDGE_LOG", "info")
            .stdout(Stdio::null())
            .stderr(file)
            .spawn()
            .expect("spawn klav-bridge serve");
        Self {
            child,
            log,
            state_dir: state_dir.to_owned(),
        }
    }

    fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    fn status(&self) -> serde_json::Value {
        let out = bridge_ok(&[
            "status",
            "--json",
            "--state-dir",
            self.state_dir.to_str().expect("utf-8"),
            "--targets",
            "/nonexistent/targets.json",
        ]);
        serde_json::from_str(&out).expect("status JSON")
    }

    /// Waits until `serve`'s recorded state is `state`.
    async fn wait_state(&self, state: &str, within: Duration) -> serde_json::Value {
        self.wait_for(state, within, |_| true).await
    }

    /// Waits until `serve`'s recorded state is `state` and `also` holds.
    async fn wait_for(
        &self,
        state: &str,
        within: Duration,
        also: impl Fn(&serde_json::Value) -> bool,
    ) -> serde_json::Value {
        let until = Instant::now() + within;
        loop {
            let status = self.status();
            if status["serve"]["state"] == state && also(&status["serve"]) {
                return status;
            }
            assert!(
                Instant::now() < until,
                "klav-bridge never got to {state}: {status}\n{}",
                self.log()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Its exit code, once it exits within `within`.
    async fn exit_within(&mut self, within: Duration) -> Option<i32> {
        let until = Instant::now() + within;
        loop {
            if let Some(status) = self.child.try_wait().expect("wait") {
                return status.code();
            }
            if Instant::now() >= until {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    fn terminate(&self) {
        let _ = Command::new("kill")
            .arg("-TERM")
            .arg(self.child.id().to_string())
            .status();
    }
}

impl Drop for Serving {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// --- The world ------------------------------------------------------------------

fn proxy_rule(effect: Effect, scope: Scope) -> Rule {
    Rule {
        scope,
        ..Rule::new(Permission::Proxy, effect)
    }
}

fn scope(hosts: &[&str], methods: &[&str], prefix: &str) -> Scope {
    Scope {
        domains: hosts
            .iter()
            .map(|h| DomainPattern::parse(h).expect("host"))
            .collect(),
        methods: methods
            .iter()
            .map(|m| HttpMethod::parse(m).expect("method"))
            .collect(),
        path_prefixes: vec![PathPrefix::parse(prefix).expect("prefix")],
        ..Scope::default()
    }
}

fn bridge_profile(
    name: &str,
    item: Option<klav_core::ids::ItemId>,
    host: &str,
    bridge: AgentId,
    tls: BridgeTls,
) -> ProxyProfile {
    ProxyProfile {
        name: name.into(),
        item_id: item,
        field: None,
        header: if item.is_some() {
            "authorization".into()
        } else {
            String::new()
        },
        prefix: if item.is_some() {
            "Bearer ".into()
        } else {
            String::new()
        },
        upstream: format!("https://{host}"),
        rate_per_minute: Some(1000),
        mcp: None,
        tunnel: None,
        pg: None,
        caller_only: false,
        oauth: None,
        auth_none: item.is_none(),
        bridge: Some(BridgeProfileTarget {
            bridge_agent_id: bridge,
            target: name.into(),
            tls,
        }),
        request_timeout_secs: item.is_none().then_some(300),
    }
}

async fn register(server: &ServerProcess, dir: &Path, name: &str) -> (Agent, String) {
    let (agent, registered) = Agent::register(
        &Home::at(dir.join(format!("agent-{name}"))),
        Registration {
            name: name.into(),
            server: server.url.clone(),
            email: EMAIL.into(),
            note: None,
            key_store: KeyStore::File {
                path: dir.join(format!("{name}.key")),
            },
        },
    )
    .await
    .expect("register");
    (agent, registered.pairing_code)
}

/// The bridge the binary made, as the person approves it.
struct BridgeIdentity {
    id: AgentId,
    public: Vec<u8>,
}

/// `klav-bridge init`, then the person's side of pairing (layer 7's `klav
/// bridge pair`, played here): the bridge registered as an agent and
/// approved with the 6 words `init` printed.
async fn init_and_approve(
    server: &ServerProcess,
    ana: &mut Unlocked,
    proxy: AgentId,
    state_dir: &Path,
) -> BridgeIdentity {
    let out = bridge_ok(&[
        "init",
        "--name",
        "home-lan",
        "--json",
        "--state-dir",
        state_dir.to_str().expect("utf-8"),
    ]);
    let made: serde_json::Value = serde_json::from_str(&out).expect("init JSON");
    let id: AgentId = made["bridge_agent_id"]
        .as_str()
        .expect("id")
        .parse()
        .expect("agent id");
    let public = data_encoding::BASE64URL_NOPAD
        .decode(
            made["public_identity"]
                .as_str()
                .expect("identity")
                .as_bytes(),
        )
        .expect("base64url");
    let words: Vec<&str> = made["words"]
        .as_array()
        .expect("words")
        .iter()
        .map(|w| w.as_str().expect("word"))
        .collect();
    assert_eq!(words.len(), 6);
    let identity = PublicIdentity::decode(&public).expect("0x05");
    assert_eq!(
        klav_core::crypto::agent::pairing_code(&identity),
        words.join(" "),
        "the 6 words are the bridge identity's"
    );
    let res = reqwest::Client::new()
        .post(format!("{}/v1/agents/register", server.url))
        .json(&klav_proto::agent::RegisterAgent {
            id,
            email: EMAIL.into(),
            name: "home-lan".into(),
            public_identity: Blob::new(public.clone()),
            note: None,
        })
        .send()
        .await
        .expect("register");
    assert!(res.status().is_success(), "{}", res.status());
    ana.approve_bridge(id, Some(proxy), &words.join(" "))
        .await
        .expect("approve the bridge");
    BridgeIdentity { id, public }
}

/// The person's client, a real self-hosted proxy with a `v: 7` grant for
/// the bridge, a claimed sandbox behind a real forwarder, the bridge's
/// state (`init` and `pair` done), and its targets behind taps.
struct World {
    _server: ServerProcess,
    dir: tempfile::TempDir,
    ana: Unlocked,
    proxy_id: AgentId,
    proxy: RunningProxy,
    bridge: BridgeIdentity,
    package: SandboxPackage,
    /// The sandbox's forwarder on 127.0.0.1.
    fwd_port: u16,
    state_dir: PathBuf,
    targets: PathBuf,
    plain: Lan,
    tls: Lan,
    plain_tap: Tap,
    tls_tap: Tap,
}

async fn world(sse_pause: Duration) -> World {
    let server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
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
    let (proxy_agent, pairing) = register(&server, dir.path(), "klav-proxy").await;
    let proxy_id = proxy_agent.id();
    drop(proxy_agent);
    let proxy_home = dir.path().join("agent-klav-proxy");
    let prepared = ana
        .prepare_proxy_use(Some("klav-proxy"))
        .await
        .expect("use");
    ana.commit_proxy_use(prepared).await.expect("use");
    assert!(
        ana.turn_private_bridges_on()
            .await
            .expect("switch")
            .private_bridges
    );
    let state_dir = dir.path().join("bridge-state");
    let bridge = init_and_approve(&server, &mut ana, proxy_id, &state_dir).await;

    // The proxy's grant v: 7: the bridge, a credential-less model server
    // and a pinned LAN API with a credential.
    let vault = ana.find_vault("Personal").expect("vault");
    let project = ana.find_project(vault, "General").expect("project");
    let mut item = Item::from_template(ItemKind::Login, "LAN API").expect("item");
    item.field_mut("password")
        .expect("password")
        .set_value(LAN_TOKEN)
        .expect("set");
    let lan_item = ana.add_item(vault, project, &item).await.expect("add item");
    let mut auth_none = scope(&[QWEN], &["GET", "POST"], "/v1");
    auth_none.bridge_targets = vec![BridgeTargetRef::new(bridge.id, "qwen4").expect("target")];
    let rules = vec![
        proxy_rule(Effect::Allow, auth_none),
        proxy_rule(
            Effect::Allow,
            Scope {
                items: vec![lan_item.item],
                ..scope(&[API], &["GET"], "/v1")
            },
        ),
        Rule::new(Permission::Reveal, Effect::Deny),
        Rule::new(Permission::Inject, Effect::Deny),
        Rule::new(Permission::Fill, Effect::Deny),
    ];
    let profiles = vec![
        bridge_profile("qwen4", None, QWEN, bridge.id, BridgeTls::Off),
        bridge_profile(
            "lan-pinned",
            Some(lan_item.item),
            API,
            bridge.id,
            BridgeTls::PinnedSpki {
                sni: API.into(),
                spki_sha256: fixture_pin(),
            },
        ),
    ];
    let report = ana
        .grant_items(
            proxy_id,
            ItemGrantRequest {
                items: vec![lan_item],
                profiles,
                policy: Policy {
                    rules,
                    expires_at: None,
                },
                issuers: Vec::new(),
                local_clients: Vec::new(),
                bridges: vec![BridgeGrant {
                    agent_id: bridge.id,
                    public_identity: Blob::new(bridge.public.clone()),
                    label: "home-lan".into(),
                    targets: vec!["lan-pinned".into(), "qwen4".into()],
                    max_streams: None,
                }],
                callers: Vec::new(),
            },
            &pairing,
        )
        .await
        .expect("grant v: 7");
    assert!(report.complete());

    // The proxy, then an issuer naming its channel, then a sandbox.
    let proxy = RunningProxy::start(&proxy_home).await;
    let url = format!("tls://localhost:{}", proxy.channel.port());
    let (mut t3, _) = register(&server, dir.path(), "t3-code").await;
    let prepared = ana
        .prepare_issuer_add(
            "t3-code",
            &IssuerSpec {
                profiles: PROFILES.iter().map(|p| (*p).to_owned()).collect(),
                url: url.clone(),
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
    proxy.state.refresh().await.expect("refresh");
    let started = klav_sdk::sandbox::start(
        &mut t3,
        proxy.port,
        &StartRequest {
            label: "chat-1".into(),
            profiles: PROFILES.iter().map(|p| (*p).to_owned()).collect(),
            ttl_secs: None,
        },
    )
    .await
    .unwrap_or_else(|e| panic!("start: {} {e}", e.code()));
    let package = decode_package(&started.package).expect("package");
    let fwd = Arc::new(
        klav_forward::forward::Proxy::new(
            &package.url,
            package.proxy_pin,
            TlsSigner::channel_key(),
        )
        .expect("forwarder"),
    );
    fwd.claim(&package).await.expect("claim");
    let local = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let fwd_port = local.local_addr().expect("addr").port();
    tokio::spawn(klav_forward::forward::serve(local, fwd));

    // The bridge's side: the descriptor `klav bridge pair` would give,
    // and its targets behind taps.
    let descriptor = BridgeDescriptor {
        account: ana.account().account_id,
        proxy: proxy_id,
        bridge: bridge.id,
        proxy_pin: package.proxy_pin,
        proxy_url: url,
    };
    let text = descriptor.encode().expect("descriptor");
    let paired: serde_json::Value = serde_json::from_str(&bridge_ok(&[
        "pair",
        "--descriptor",
        &text,
        "--json",
        "--state-dir",
        state_dir.to_str().expect("utf-8"),
    ]))
    .expect("pair JSON");
    assert_eq!(paired["channel"], "localhost");
    let plain = Lan::plain(sse_pause).await;
    let tls = Lan::tls().await;
    let plain_tap = Tap::start(plain.port).await;
    let tls_tap = Tap::start(tls.port).await;
    let targets = dir.path().join("etc").join("targets.json");
    let t = targets.to_str().expect("utf-8");
    bridge_ok(&[
        "expose",
        "qwen4",
        &format!("http://127.0.0.1:{}", plain_tap.port),
        "--targets",
        t,
    ]);
    bridge_ok(&[
        "expose",
        "lan-pinned",
        &format!("http://127.0.0.1:{}", tls_tap.port),
        "--max-streams",
        "8",
        "--targets",
        t,
    ]);
    World {
        _server: server,
        dir,
        ana,
        proxy_id,
        proxy,
        bridge,
        package,
        fwd_port,
        state_dir,
        targets,
        plain,
        tls,
        plain_tap,
        tls_tap,
    }
}

impl World {
    fn serve(&self, extra: &[&str]) -> Serving {
        Serving::start(&self.state_dir, &self.targets, extra)
    }

    /// A call from the sandbox, through its forwarder: status and body.
    async fn get(&self, path: &str) -> (u16, String) {
        let res = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client")
            .get(format!("http://127.0.0.1:{}{path}", self.fwd_port))
            .send()
            .await
            .expect("call");
        let status = res.status().as_u16();
        (status, res.text().await.unwrap_or_default())
    }

    /// Waits until a call to the bridge's `qwen4` goes through.
    async fn wait_served(&self, serving: &Serving) {
        let until = Instant::now() + 20 * SECOND;
        loop {
            let (status, body) = self.get("/qwen4/v1/models").await;
            if status == 200 {
                assert!(body.contains("qwen4"), "{body}");
                return;
            }
            assert!(
                Instant::now() < until,
                "the bridge never served: {status} {body}\n{}",
                serving.log()
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// The account's `bridge.connected` events, after the chain verifies.
    async fn connected(&mut self) -> usize {
        self.ana.verify_audit().await.expect("the chain verifies");
        self.ana
            .audit_log(&klav_client::audit::LogFilter::default())
            .await
            .expect("log")
            .iter()
            .filter(|l| l.action == "bridge.connected")
            .count()
    }
}

fn error_of(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v["error"].as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// Waits until a sandbox call to `qwen4` gets `503 klav_bridge_offline`.
async fn wait_offline(w: &World) {
    let until = Instant::now() + 10 * SECOND;
    loop {
        let (status, body) = w.get("/qwen4/v1/models").await;
        if (status, error_of(&body).as_str()) == (503, "klav_bridge_offline") {
            return;
        }
        assert!(Instant::now() < until, "still served: {status} {body}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

// --- The tests --------------------------------------------------------------------

/// ADR 0058 §2–§3, §4, T346: sandbox → forwarder → proxy → the real
/// `klav-bridge` → LAN. A credential-less SSE stream gets its keepalive
/// between events after 30 s of silence, whole; the pinned API gets its
/// credential inside TLS the proxy terminates, so the bridge host sees
/// only ciphertext (no token, header or path); the proxy's log holds one
/// `bridge.connected`, both signatures checked; `SIGTERM` drains and exits 0,
/// after which the proxy answers `503 klav_bridge_offline`.
#[tokio::test(flavor = "multi_thread")]
async fn the_real_bridge_carries_sse_and_pinned_tls_and_sees_only_ciphertext() {
    let mut w = world(Duration::from_millis(31_500)).await;
    // Before `serve`: the proxy has no bridge.
    let (status, body) = w.get("/qwen4/v1/models").await;
    assert_eq!(
        (status, error_of(&body).as_str()),
        (503, "klav_bridge_offline"),
        "{body}"
    );
    let mut serving = w.serve(&[]);
    w.wait_served(&serving).await;
    let attached = serving.wait_state("attached", 10 * SECOND).await;
    assert_eq!(attached["serve"]["conn_seq"], 1, "{attached}");
    assert_eq!(attached["serve"]["channel"], "localhost");
    assert_eq!(
        attached["serve"]["targets"],
        serde_json::json!(["lan-pinned", "qwen4"])
    );
    let boot = attached["serve"]["boot"]
        .as_str()
        .expect("a boot ID")
        .to_owned();
    assert_eq!(boot.len(), 32, "{boot}");

    // A stream that stays silent past the keepalive, in the background.
    let fwd_port = w.fwd_port;
    let sse = tokio::spawn(async move {
        let res = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client")
            .get(format!("http://127.0.0.1:{fwd_port}/qwen4/v1/sse"))
            .header("accept", "text/event-stream")
            .send()
            .await
            .expect("sse call");
        let status = res.status().as_u16();
        let ct = res
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        (status, ct, res.text().await.unwrap_or_default())
    });

    // The pinned API: the credential reaches it, the bridge host sees only
    // TLS records.
    let (status, body) = w.get("/lan-pinned/v1/echo").await;
    assert_eq!(status, 200, "{body}");
    let heads = w.tls.seen();
    let echo = heads
        .iter()
        .find(|h| h.starts_with("GET /v1/echo"))
        .expect("the API saw the call");
    assert!(
        echo.to_ascii_lowercase().contains(&format!(
            "authorization: bearer {}",
            LAN_TOKEN.to_ascii_lowercase()
        )),
        "{echo}"
    );
    let wire = w.tls_tap.bytes();
    assert!(wire.len() > 512, "the tap saw the TLS connection");
    for clear in [
        LAN_TOKEN.as_bytes(),
        b"authorization".as_slice(),
        b"Authorization",
        b"/v1/echo",
        b"Bearer",
    ] {
        assert!(
            !contains(&wire, clear),
            "{} crossed the bridge host in clear",
            String::from_utf8_lossy(clear)
        );
    }
    // The credential-less target crosses in clear (risk 148), and never
    // carries a credential.
    let plain = w.plain_tap.bytes();
    assert!(contains(&plain, b"GET /v1/models"));
    assert!(!contains(&plain, LAN_TOKEN.as_bytes()));
    assert!(
        w.plain
            .seen()
            .iter()
            .all(|h| !h.to_ascii_lowercase().contains("authorization")),
        "no credential on an auth_none call"
    );

    // The keepalive, between whole events.
    let (status, ct, body) = tokio::time::timeout(60 * SECOND, sse)
        .await
        .expect("the stream ends")
        .expect("task");
    assert_eq!(status, 200, "{body}");
    assert!(ct.starts_with("text/event-stream"), "{ct}");
    assert!(
        body.contains("event: message\ndata: {\"n\":1}\n\n: \n\n"),
        "a keepalive right after a whole event: {body:?}"
    );
    assert!(body.ends_with("data: two\n\n"), "{body:?}");

    // One attach, logged with both signatures (`klav log verify`).
    assert_eq!(w.connected().await, 1);
    // No re-attach happened meanwhile.
    let still = serving.status();
    assert_eq!(still["serve"]["conn_seq"], 1);
    assert_eq!(still["serve"]["boot"], boot.as_str());

    // SIGTERM: a drain, exit 0, and the proxy has no bridge any more.
    serving.terminate();
    assert_eq!(
        serving.exit_within(20 * SECOND).await,
        Some(0),
        "{}",
        serving.log()
    );
    assert_eq!(serving.status()["serve"]["state"], "stopped");
    wait_offline(&w).await;
}

/// ADR 0058 §2.5, audit A15, T349: paused, the bridge's reconnects get
/// `423 klav_agents_paused` and it waits (the proxy's `Retry-After`, here
/// clamped to 1 s) without ever stopping; resumed, it attaches again on its
/// own. Revoked, the next attach gets `403 klav_bridge_revoked` and
/// `serve` exits with code 5, for good.
#[tokio::test(flavor = "multi_thread")]
async fn a_paused_bridge_waits_and_a_revoked_one_stops_for_good() {
    let mut w = world(SECOND).await;
    let mut serving = w.serve(&[
        "--backoff-floor-ms",
        "200",
        "--backoff-cap-ms",
        "1000",
        "--retry-after-max-ms",
        "1000",
    ]);
    w.wait_served(&serving).await;
    serving.wait_state("attached", 10 * SECOND).await;

    // Paused: the proxy's refresh closes the bridge; its reconnects wait.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_millis();
    let until = i64::try_from(now).expect("ms") + 3_600_000;
    w.ana
        .pause_agents(Some(w.bridge.id), until)
        .await
        .expect("pause the bridge");
    w.proxy.state.refresh().await.expect("refresh");
    serving
        .wait_for("waiting", 15 * SECOND, |s| {
            let why = s["last_error"].as_str().unwrap_or_default();
            why.contains("423") && why.contains("klav_agents_paused")
        })
        .await;
    tokio::time::sleep(3 * SECOND).await;
    assert!(
        serving.exit_within(Duration::ZERO).await.is_none(),
        "a pause never stops the bridge"
    );
    let (status, body) = w.get("/qwen4/v1/models").await;
    assert_eq!(
        (status, error_of(&body).as_str()),
        (423, "klav_agents_paused"),
        "{body}"
    );
    assert!(
        serving.log().matches("klav_agents_paused").count() >= 2,
        "it kept trying, spaced: {}",
        serving.log()
    );

    // Resumed: it attaches again by itself.
    w.ana
        .resume_agents(Some(w.bridge.id))
        .await
        .expect("resume");
    w.proxy.state.refresh().await.expect("refresh");
    w.wait_served(&serving).await;
    let back = serving.wait_state("attached", 10 * SECOND).await;
    assert!(back["serve"]["conn_seq"].as_u64() > Some(1), "{back}");

    // Revoked: the call learns it, the bridge is cut, its reconnect gets
    // `403 klav_bridge_revoked`, and `serve` exits 5 for good.
    w.ana
        .revoke_agent(w.bridge.id, false)
        .await
        .expect("revoke the bridge");
    let (status, body) = w.get("/qwen4/v1/models").await;
    assert_eq!(
        (status, error_of(&body).as_str()),
        (403, "klav_bridge_revoked"),
        "{body}"
    );
    assert_eq!(
        serving.exit_within(20 * SECOND).await,
        Some(5),
        "{}",
        serving.log()
    );
    let stopped = serving.status();
    assert_eq!(stopped["serve"]["state"], "revoked", "{stopped}");
    let attempts = serving.log().matches("klav_bridge_revoked").count();
    tokio::time::sleep(2 * SECOND).await;
    assert_eq!(
        serving.log().matches("klav_bridge_revoked").count(),
        attempts,
        "no retry after a revocation"
    );
    assert!(w.connected().await >= 2);
}

// --- Failover: two real proxies behind a switchable front -------------------------

/// One connection through the front.
#[derive(Clone, Debug)]
struct Through {
    backend: SocketAddr,
    opened: Instant,
    closed: Option<Instant>,
    bytes: usize,
}

/// A TCP front with one backend at a time, as an NLB that moves new
/// connections to the other zone; it records each connection.
struct Front {
    port: u16,
    backend: Arc<Mutex<SocketAddr>>,
    log: Arc<Mutex<Vec<Through>>>,
}

impl Front {
    async fn start(backend: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let current = Arc::new(Mutex::new(backend));
        let log = Arc::new(Mutex::new(Vec::<Through>::new()));
        let (to, records) = (Arc::clone(&current), Arc::clone(&log));
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let backend = *to.lock().expect("lock");
                let Ok(up) = TcpStream::connect(backend).await else {
                    continue;
                };
                let index = {
                    let mut l = records.lock().expect("lock");
                    l.push(Through {
                        backend,
                        opened: Instant::now(),
                        closed: None,
                        bytes: 0,
                    });
                    l.len() - 1
                };
                let records = Arc::clone(&records);
                tokio::spawn(async move {
                    let count = Arc::new(Mutex::new(Vec::new()));
                    let (r1, w1) = tcp.into_split();
                    let (r2, w2) = up.into_split();
                    tokio::join!(
                        pump(r1, w2, Arc::clone(&count)),
                        pump(r2, w1, Arc::clone(&count))
                    );
                    let mut l = records.lock().expect("lock");
                    l[index].closed = Some(Instant::now());
                    l[index].bytes = count.lock().expect("lock").len();
                });
            }
        });
        Self {
            port,
            backend: current,
            log,
        }
    }

    fn switch(&self, to: SocketAddr) {
        *self.backend.lock().expect("lock") = to;
    }

    fn log(&self) -> Vec<Through> {
        self.log.lock().expect("lock").clone()
    }
}

/// Copies a directory tree (the proxy's home: its registration).
fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("mkdir");
    for entry in std::fs::read_dir(from).expect("read dir") {
        let entry = entry.expect("entry");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("type").is_dir() {
            copy_dir(&entry.path(), &target);
        } else if entry.file_type().expect("type").is_file() {
            std::fs::copy(entry.path(), &target).expect("copy");
        }
    }
}

/// ADR 0058 §2.5 step 3, audit A6: two real proxies of one agent (two
/// enclave zones) behind one front. While the front sends new connections
/// to the same proxy, the boot probe (every 500 ms here) sees the same boot
/// ID and leaves the live connection alone: no second attach. Once the
/// front moves to the other proxy, the probe sees its boot ID: the bridge
/// attaches there first (`conn_seq` 2), then drains its old connection.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_boot_id_moves_the_bridge_make_before_break() {
    let mut w = world(SECOND).await;
    // Zone B: the same agent, its registration copied, its own boot.
    let home_b = w.dir.path().join("agent-klav-proxy-b");
    copy_dir(&w.dir.path().join("agent-klav-proxy"), &home_b);
    let zone_b = RunningProxy::start(&home_b).await;
    let zone_a = w.proxy.channel;
    let front = Front::start(zone_a).await;
    // The bridge dials the front, by name.
    let descriptor = BridgeDescriptor {
        account: w.ana.account().account_id,
        proxy: w.proxy_id,
        bridge: w.bridge.id,
        proxy_pin: w.package.proxy_pin,
        proxy_url: format!("tls://localhost:{}", front.port),
    };
    bridge_ok(&[
        "pair",
        "--descriptor",
        &descriptor.encode().expect("descriptor"),
        "--state-dir",
        w.state_dir.to_str().expect("utf-8"),
    ]);
    let serving = w.serve(&["--probe-every-ms", "500", "--drain-grace-ms", "2000"]);
    w.wait_served(&serving).await;
    let first = serving.wait_state("attached", 10 * SECOND).await;
    let boot_a = first["serve"]["boot"].as_str().expect("boot").to_owned();

    // Same boot: probes come and go, the live connection stays.
    tokio::time::sleep(3 * SECOND).await;
    let same = serving.status();
    assert_eq!(same["serve"]["conn_seq"], 1, "{same}\n{}", serving.log());
    assert_eq!(same["serve"]["boot"], boot_a.as_str());
    let log = front.log();
    let live_a = log
        .iter()
        .filter(|t| t.backend == zone_a && t.closed.is_none())
        .count();
    assert_eq!(live_a, 1, "one live connection to zone A: {log:?}");
    assert!(
        log.iter().filter(|t| t.closed.is_some()).count() >= 3,
        "the probes connected and closed: {log:?}"
    );
    assert_eq!(w.connected().await, 1, "no second attach on the same boot");
    let (status, _) = w.get("/qwen4/v1/models").await;
    assert_eq!(status, 200);

    // The front moves to zone B: attach there, then leave zone A.
    front.switch(zone_b.channel);
    let until = Instant::now() + 15 * SECOND;
    let moved = loop {
        let s = serving.status();
        if s["serve"]["state"] == "attached" && s["serve"]["boot"] != boot_a.as_str() {
            break s;
        }
        assert!(
            Instant::now() < until,
            "never moved: {s}\n{}",
            serving.log()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(moved["serve"]["conn_seq"], 2, "{moved}");
    // The old connection is drained after the new one is up.
    let until = Instant::now() + 10 * SECOND;
    let (old, new) = loop {
        let log = front.log();
        let old = log
            .iter()
            .filter(|t| t.backend == zone_a)
            .min_by_key(|t| t.opened)
            .cloned()
            .expect("zone A's first connection");
        // Pick the earliest still-open zone B connection: a later 500 ms boot
        // probe can also be in flight (closed.is_none()) after zone A closes.
        let new = log
            .iter()
            .filter(|t| t.backend == zone_b.channel && t.closed.is_none())
            .min_by_key(|t| t.opened)
            .cloned();
        if let Some(new) = new
            && old.closed.is_some()
        {
            break (old, new);
        }
        assert!(Instant::now() < until, "zone A was never left: {log:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(old.bytes > 4096, "the attached connection: {old:?}");
    assert!(
        new.opened < old.closed.expect("closed"),
        "make before break: zone B's connection opened before zone A's closed"
    );
    assert_eq!(w.connected().await, 2);
    // The sandbox's proxy (zone A) no longer has the bridge.
    wait_offline(&w).await;
    drop(serving);
}

// --- A classical proxy -------------------------------------------------------------

/// A proxy with a pinned key that offers only classical X25519 (or, as a
/// control, the hybrid group): counts the connections it gets and every
/// byte of application data it reads.
struct FakeProxy {
    addr: SocketAddr,
    pin: [u8; 32],
    connections: Arc<Mutex<usize>>,
    app_bytes: Arc<Mutex<Vec<u8>>>,
}

impl FakeProxy {
    async fn start(hybrid: bool) -> Self {
        Self::start_with(hybrid, false).await
    }

    /// A hybrid proxy that answers every attach `101` and closes the
    /// connection right after.
    async fn attach_then_cut() -> Self {
        Self::start_with(true, true).await
    }

    async fn start_with(hybrid: bool, cut_after_101: bool) -> Self {
        let identity = IdentityKeyPair::generate();
        let pin = klav_core::crypto::sandbox::proxy_pin(identity.public());
        let built =
            klav_forward::channel::server_config(TlsSigner::server(&identity)).expect("config");
        let config = if hybrid {
            built
        } else {
            let provider = Arc::new(rustls::crypto::CryptoProvider {
                kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
                ..rustls::crypto::aws_lc_rs::default_provider()
            });
            let mut config = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("versions")
                .with_client_cert_verifier(Arc::new(
                    klav_forward::channel::AnyChannelKey::with_algorithms(
                        provider.signature_verification_algorithms,
                    ),
                ))
                .with_cert_resolver(Arc::clone(&built.cert_resolver));
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
            Arc::new(config)
        };
        let acceptor = tokio_rustls::TlsAcceptor::from(config);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let connections = Arc::new(Mutex::new(0));
        let app_bytes = Arc::new(Mutex::new(Vec::new()));
        let (count, bytes) = (Arc::clone(&connections), Arc::clone(&app_bytes));
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                *count.lock().expect("lock") += 1;
                let acceptor = acceptor.clone();
                let bytes = Arc::clone(&bytes);
                tokio::spawn(async move {
                    if let Ok(mut tls) = acceptor.accept(tcp).await {
                        if cut_after_101 {
                            let _ = upgrade_and_cut(&mut tls).await;
                            return;
                        }
                        let mut buf = [0u8; 4096];
                        while let Ok(Ok(n)) =
                            tokio::time::timeout(2 * SECOND, tls.read(&mut buf)).await
                        {
                            if n == 0 {
                                break;
                            }
                            bytes.lock().expect("lock").extend_from_slice(&buf[..n]);
                        }
                    }
                });
            }
        });
        Self {
            addr,
            pin,
            connections,
            app_bytes,
        }
    }

    fn descriptor(&self, bridge: AgentId) -> BridgeDescriptor {
        BridgeDescriptor {
            account: klav_core::ids::AccountId::generate(),
            proxy: AgentId::generate(),
            bridge,
            proxy_pin: self.pin,
            proxy_url: format!("tls://localhost:{}", self.addr.port()),
        }
    }
}

/// Reads the attach (its head and its body), answers `101`, and closes.
async fn upgrade_and_cut<S: AsyncRead + AsyncWrite + Unpin>(io: &mut S) -> std::io::Result<()> {
    let mut seen = Vec::new();
    let mut buf = [0u8; 4096];
    let body_end = loop {
        let n = tokio::time::timeout(2 * SECOND, io.read(&mut buf))
            .await
            .map_err(|_| std::io::ErrorKind::TimedOut)??;
        if n == 0 {
            return Ok(());
        }
        seen.extend_from_slice(&buf[..n]);
        if let Some(head) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
            let text = String::from_utf8_lossy(&seen[..head]).to_ascii_lowercase();
            let length: usize = text
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0);
            let end = head + 4 + length;
            if seen.len() >= end {
                break end;
            }
        }
    };
    assert_eq!(seen.len(), body_end, "nothing after the attach");
    io.write_all(
        b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: klav-bridge/1\r\nX-Klav-Enclave-Boot: 0123456789abcdef0123456789abcdef\r\n\r\n",
    )
    .await?;
    io.flush().await?;
    io.shutdown().await
}

/// Review F-2: an attach that the proxy cuts right after its `101` is not a
/// connection that served. `serve` must back off from it as from a failed
/// attach, the ceiling growing from the floor, not dial again at the floor
/// forever.
#[tokio::test(flavor = "multi_thread")]
async fn attach_then_cut_grows_the_backoff() {
    const FLOOR_MS: u64 = 200;
    const CAP_MS: u64 = 1000;
    let cutting = FakeProxy::attach_then_cut().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let state = dir.path().join("state");
    let made: serde_json::Value = serde_json::from_str(&bridge_ok(&[
        "init",
        "--json",
        "--state-dir",
        state.to_str().expect("utf-8"),
    ]))
    .expect("init");
    let id: AgentId = made["bridge_agent_id"]
        .as_str()
        .expect("id")
        .parse()
        .expect("id");
    bridge_ok(&[
        "pair",
        "--descriptor",
        &cutting.descriptor(id).encode().expect("descriptor"),
        "--state-dir",
        state.to_str().expect("utf-8"),
    ]);
    let targets = dir.path().join("targets.json");
    bridge_ok(&[
        "expose",
        "qwen4",
        "http://127.0.0.1:8012",
        "--targets",
        targets.to_str().expect("utf-8"),
    ]);
    let serving = Serving::start(
        &state,
        &targets,
        &[
            "--backoff-floor-ms",
            &FLOOR_MS.to_string(),
            "--backoff-cap-ms",
            &CAP_MS.to_string(),
        ],
    );
    const CYCLES: usize = 6;
    let waits = |log: &str| -> Vec<u64> {
        log.lines()
            .filter(|l| l.contains("dialing the proxy again later"))
            .filter_map(|l| l.split("wait_ms=").nth(1))
            .filter_map(|v| v.split_whitespace().next()?.parse().ok())
            .collect()
    };
    let until = Instant::now() + 30 * SECOND;
    let log = loop {
        let log = serving.log();
        if waits(&log).len() >= CYCLES {
            break log;
        }
        assert!(Instant::now() < until, "too few cycles:\n{log}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let waits = waits(&log)[..CYCLES].to_vec();
    assert!(
        log.matches("attached: serving the proxy's streams").count() >= CYCLES,
        "every cycle attached:\n{log}"
    );
    // The ceiling of the n-th wait in a row: floor × (1, 2, 4, 12), capped.
    for (n, wait) in waits.iter().enumerate() {
        let ceiling = (FLOOR_MS * [1, 2, 4, 12][n.min(3)]).min(CAP_MS);
        assert!(
            (FLOOR_MS..=ceiling).contains(wait),
            "wait {n} is {wait} ms, outside {FLOOR_MS}..={ceiling}: {waits:?}"
        );
    }
    // Before the fix every wait was the floor exactly (the attempt started
    // over at each `101`). Full jitter over growing ceilings makes that
    // all-floor run vanishingly unlikely now.
    assert!(
        waits[1..].iter().any(|w| *w > FLOOR_MS),
        "the backoff never grew past the floor: {waits:?}"
    );
    assert!(*cutting.connections.lock().expect("lock") >= CYCLES);
}

/// ADR 0058 §2.2, T348: a proxy that cannot negotiate `X25519MLKEM768` never
/// gets a byte of the attach or the probe, from the library or from `serve`
/// (which keeps backing off and never sends one); the same proxy with the
/// hybrid group gets the signed attach (the check is not vacuous).
#[tokio::test(flavor = "multi_thread")]
async fn a_classical_proxy_never_gets_an_attach() {
    let keys = IdentityKeyPair::generate();
    let bridge = AgentId::generate();
    let classical = FakeProxy::start(false).await;
    let proxy = klav_bridge::tunnel::Proxy::new(classical.descriptor(bridge)).expect("proxy");
    let refused = proxy
        .attach(
            &keys,
            BridgeInstanceId::generate(),
            1,
            &["qwen4".to_owned()],
        )
        .await
        .err()
        .expect("refused");
    assert!(
        matches!(refused, klav_bridge::tunnel::Failure::PqRequired(_)),
        "{refused:?}"
    );
    assert!(matches!(
        proxy.probe().await,
        Err(klav_bridge::tunnel::Failure::PqRequired(_))
    ));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(*classical.connections.lock().expect("lock"), 2);
    assert!(classical.app_bytes.lock().expect("lock").is_empty());

    let hybrid = FakeProxy::start(true).await;
    let proxy = klav_bridge::tunnel::Proxy::new(hybrid.descriptor(bridge)).expect("proxy");
    let _ = tokio::time::timeout(
        3 * SECOND,
        proxy.attach(
            &keys,
            BridgeInstanceId::generate(),
            1,
            &["qwen4".to_owned()],
        ),
    )
    .await;
    let seen = String::from_utf8_lossy(&hybrid.app_bytes.lock().expect("lock")).into_owned();
    assert!(
        seen.starts_with("POST /_klav/bridge/attach?channel=localhost HTTP/1.1\r\n"),
        "{seen}"
    );
    assert!(seen.contains("Upgrade: klav-bridge/1\r\n"), "{seen}");

    // `serve` against a classical proxy: it backs off, and never sends.
    let dir = tempfile::tempdir().expect("tempdir");
    let state = dir.path().join("state");
    let made: serde_json::Value = serde_json::from_str(&bridge_ok(&[
        "init",
        "--json",
        "--state-dir",
        state.to_str().expect("utf-8"),
    ]))
    .expect("init");
    let id: AgentId = made["bridge_agent_id"]
        .as_str()
        .expect("id")
        .parse()
        .expect("id");
    let fresh = FakeProxy::start(false).await;
    bridge_ok(&[
        "pair",
        "--descriptor",
        &fresh.descriptor(id).encode().expect("descriptor"),
        "--state-dir",
        state.to_str().expect("utf-8"),
    ]);
    let targets = dir.path().join("targets.json");
    bridge_ok(&[
        "expose",
        "qwen4",
        "http://127.0.0.1:8012",
        "--targets",
        targets.to_str().expect("utf-8"),
    ]);
    let mut serving = Serving::start(
        &state,
        &targets,
        &["--backoff-floor-ms", "200", "--backoff-cap-ms", "400"],
    );
    let waiting = serving.wait_state("waiting", 10 * SECOND).await;
    assert!(
        waiting["serve"]["last_error"]
            .as_str()
            .unwrap_or_default()
            .contains("X25519MLKEM768"),
        "{waiting}"
    );
    tokio::time::sleep(2 * SECOND).await;
    assert!(serving.exit_within(Duration::ZERO).await.is_none());
    assert!(*fresh.connections.lock().expect("lock") >= 2, "it retried");
    assert!(
        fresh.app_bytes.lock().expect("lock").is_empty(),
        "never a byte of HTTP to a classical proxy"
    );
}

// --- The command line ---------------------------------------------------------------

/// ADR 0058 §3.2, §5.1: `init`, `pair`, `expose`, `unexpose`, `ls` and
/// `status` round trip through the binary; refusals exit non-zero with
/// their reason, and `serve` refuses (exit 78) a targets file its own user
/// owns, a world-readable or group-writable one, a symlink, and a file
/// whose MAC no longer matches.
#[test]
fn the_command_line_round_trips_and_refuses_what_it_must() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let dir = tempfile::tempdir().expect("tempdir");
    let state = dir.path().join("state");
    let s = state.to_str().expect("utf-8");
    let targets = dir.path().join("targets.json");
    let t = targets.to_str().expect("utf-8");
    let made: serde_json::Value = serde_json::from_str(&bridge_ok(&[
        "init",
        "--name",
        "lab",
        "--json",
        "--state-dir",
        s,
    ]))
    .expect("init JSON");
    assert_eq!(made["name"], "lab");
    assert_eq!(made["words"].as_array().expect("words").len(), 6);
    let key = state.join("bridge.key");
    assert_eq!(std::fs::metadata(&key).expect("key").mode() & 0o777, 0o600);
    assert_eq!(
        std::fs::metadata(&state).expect("dir").mode() & 0o777,
        0o700
    );
    // Never overwritten without --force.
    let (code, _, err) = bridge_cli(&["init", "--state-dir", s]);
    assert_ne!(code, 0);
    assert!(err.contains("--force"), "{err}");
    // `status` before `pair`.
    let status: serde_json::Value = serde_json::from_str(&bridge_ok(&[
        "status",
        "--json",
        "--state-dir",
        s,
        "--targets",
        t,
    ]))
    .expect("status");
    assert_eq!(status["paired"], false);
    assert_eq!(status["bridge_agent_id"], made["bridge_agent_id"]);
    assert_eq!(status["words"], made["words"]);
    // `pair`: only this bridge's descriptor, naming its proxy by host.
    let id: AgentId = made["bridge_agent_id"]
        .as_str()
        .expect("id")
        .parse()
        .expect("id");
    let pin = [3u8; 32];
    let good = BridgeDescriptor {
        account: klav_core::ids::AccountId::generate(),
        proxy: AgentId::generate(),
        bridge: id,
        proxy_pin: pin,
        proxy_url: "tls://a0123.proxy.klav.dev:443".into(),
    };
    let other = BridgeDescriptor {
        bridge: AgentId::generate(),
        ..good.clone()
    };
    let ip = BridgeDescriptor {
        proxy_url: "tls://10.0.0.1:443".into(),
        ..good.clone()
    };
    for refused in [
        other.encode().expect("encode"),
        ip.encode().expect("encode"),
        "kbr1_nope".to_owned(),
    ] {
        let (code, _, err) = bridge_cli(&["pair", "--descriptor", &refused, "--state-dir", s]);
        assert_eq!(code, 78, "{err}");
    }
    bridge_ok(&[
        "pair",
        "--descriptor",
        &good.encode().expect("encode"),
        "--state-dir",
        s,
    ]);
    // `expose`: IP literals, kinds and caps, and the deny-list.
    bridge_ok(&[
        "expose",
        "qwen4",
        "http://192.168.1.211:8012",
        "--targets",
        t,
    ]);
    bridge_ok(&[
        "expose",
        "pg-lan",
        "pg://[fd12::50]:5432",
        "--max-streams",
        "8",
        "--targets",
        t,
    ]);
    bridge_ok(&[
        "expose",
        "api",
        "http://api.lan.test:443",
        "--require-tls",
        "--targets",
        t,
    ]);
    assert_eq!(
        std::fs::metadata(&targets).expect("targets").mode() & 0o777,
        0o640
    );
    for (name, url, extra) in [
        ("imds", "http://169.254.169.254:80", &[][..]),
        ("ali", "http://100.100.100.200:80", &[][..]),
        ("v6imds", "http://[fd00:ec2::254]:80", &[][..]),
        ("mapped", "http://[::ffff:169.254.169.254]:80", &[][..]),
        ("sixtofour", "http://[2002:a9fe:a9fe::1]:80", &[][..]),
        ("nat64", "http://[64:ff9b::a9fe:a9fe]:80", &[][..]),
        ("mcast", "http://224.0.0.1:80", &[][..]),
        ("v6mcast", "http://[ff02::1]:80", &[][..]),
        ("reserved", "http://240.0.0.1:80", &[][..]),
        ("zero", "http://192.168.1.1:0", &[][..]),
        ("host", "http://api.lan.test:443", &[][..]),
        (
            "rebind",
            "http://169.254.169.254:443",
            &["--require-tls"][..],
        ),
        ("Upper", "http://10.0.0.1:80", &[][..]),
        ("a/b", "http://10.0.0.1:80", &[][..]),
        ("tcp", "tcp://10.0.0.1:80", &[][..]),
        ("many", "http://10.0.0.1:80", &["--max-streams", "65"][..]),
    ] {
        let mut args = vec!["expose", name, url, "--targets", t];
        args.extend_from_slice(extra);
        let (code, _, err) = bridge_cli(&args);
        assert_ne!(code, 0, "{name} {url} was accepted");
        assert!(!err.is_empty(), "{name}: a reason");
    }
    let ls: serde_json::Value =
        serde_json::from_str(&bridge_ok(&["ls", "--json", "--targets", t])).expect("ls");
    let names: Vec<&str> = ls["targets"]
        .as_array()
        .expect("targets")
        .iter()
        .map(|t| t["name"].as_str().expect("name"))
        .collect();
    assert_eq!(names, ["api", "pg-lan", "qwen4"]);
    assert_eq!(ls["targets"][1]["max_streams"], 8);
    assert_eq!(ls["targets"][1]["kind"], "pg");
    assert!(bridge_ok(&["ls", "--targets", t]).contains("TLS required"));
    bridge_ok(&["unexpose", "api", "--targets", t]);
    let (code, _, _) = bridge_cli(&["unexpose", "api", "--targets", t]);
    assert_ne!(code, 0);
    let status: serde_json::Value = serde_json::from_str(&bridge_ok(&[
        "status",
        "--json",
        "--state-dir",
        s,
        "--targets",
        t,
    ]))
    .expect("status");
    assert_eq!(status["paired"], true);
    assert_eq!(
        status["descriptor"]["proxy_pin"],
        data_encoding::HEXLOWER.encode(&pin)
    );
    assert_eq!(
        status["targets"]["enabled"],
        serde_json::json!(["pg-lan", "qwen4"])
    );

    // `serve` refuses, before dialing anything (exit 78): a file its own
    // user owns unless allowed, a world-readable or group-writable one, and
    // a symlink.
    let serve = |extra: &[&str], targets: &str| {
        let mut args = vec!["serve", "--state-dir", s, "--targets", targets];
        args.extend_from_slice(extra);
        bridge_cli(&args)
    };
    if nix::unistd::geteuid().as_raw() != 0 {
        let (code, _, err) = serve(&[], t);
        assert_eq!(code, 78, "{err}");
        assert!(err.contains("--allow-user-config"), "{err}");
    }
    for mode in [0o644, 0o604, 0o660] {
        std::fs::set_permissions(&targets, std::fs::Permissions::from_mode(mode)).expect("chmod");
        let (code, _, err) = serve(&["--allow-user-config"], t);
        assert_eq!(code, 78, "{mode:o}: {err}");
    }
    std::fs::set_permissions(&targets, std::fs::Permissions::from_mode(0o640)).expect("chmod");
    let link = dir.path().join("link.json");
    std::os::unix::fs::symlink(&targets, &link).expect("symlink");
    let (code, _, err) = serve(&["--allow-user-config"], link.to_str().expect("utf-8"));
    assert_eq!(code, 78, "{err}");
    assert!(err.contains("symlink"), "{err}");

    // A MAC'd file: edits need the key, and a tampered byte is refused.
    let mac_key = dir.path().join("mac.key");
    std::fs::write(&mac_key, format!("{}\n", "ab".repeat(32))).expect("key");
    std::fs::set_permissions(&mac_key, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let k = mac_key.to_str().expect("utf-8");
    // An unauthenticated file is never adopted by signing an edit.
    let (code, _, err) = bridge_cli(&[
        "expose",
        "y",
        "http://10.0.0.10:80",
        "--targets",
        t,
        "--targets-mac-key",
        k,
    ]);
    assert_eq!(code, 78, "{err}");
    assert!(err.contains("not authenticated"), "{err}");
    let maced = dir.path().join("maced").join("targets.json");
    let t = maced.to_str().expect("utf-8");
    bridge_ok(&[
        "expose",
        "y",
        "http://10.0.0.10:80",
        "--targets",
        t,
        "--targets-mac-key",
        k,
    ]);
    let targets = maced.clone();
    bridge_ok(&["ls", "--targets", t, "--targets-mac-key", k]);
    let (code, _, err) = bridge_cli(&["expose", "z", "http://10.0.0.11:80", "--targets", t]);
    assert_eq!(
        code, 78,
        "a MAC'd file is not edited without its key: {err}"
    );
    let mut bytes = std::fs::read(&targets).expect("read");
    let at = bytes
        .windows(9)
        .position(|w| w == b"10.0.0.10")
        .expect("addr");
    bytes[at + 8] = b'1';
    std::fs::write(&targets, &bytes).expect("tamper");
    let (code, _, err) = bridge_cli(&["ls", "--targets", t, "--targets-mac-key", k]);
    assert_eq!(code, 78, "{err}");
    assert!(err.contains("does not match"), "{err}");
    let (code, _, err) = serve(&["--targets-mac-key", k], t);
    assert_eq!(code, 78, "{err}");
    assert!(err.contains("does not match"), "{err}");
}

/// Review F-3: `serve` checks again, before it reads a key or dials
/// anything (exit 78), what `init`, `pair` and `expose` made: a state
/// directory or a targets directory other users may write into, and a
/// `bridge.json` or a descriptor they may write.
#[test]
fn serve_refuses_loose_state_files_and_directories() {
    use std::os::unix::fs::PermissionsExt;
    let chmod = |path: &Path, mode: u32| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let state = dir.path().join("state");
    let s = state.to_str().expect("utf-8");
    let etc = dir.path().join("etc");
    let targets = etc.join("targets.json");
    let t = targets.to_str().expect("utf-8");
    let made: serde_json::Value =
        serde_json::from_str(&bridge_ok(&["init", "--json", "--state-dir", s])).expect("init");
    let id: AgentId = made["bridge_agent_id"]
        .as_str()
        .expect("id")
        .parse()
        .expect("id");
    let descriptor = BridgeDescriptor {
        account: klav_core::ids::AccountId::generate(),
        proxy: AgentId::generate(),
        bridge: id,
        proxy_pin: [3u8; 32],
        // Never resolves: a regression must not reach the network.
        proxy_url: "tls://a0123.proxy.klav.invalid:443".into(),
    };
    bridge_ok(&[
        "pair",
        "--descriptor",
        &descriptor.encode().expect("encode"),
        "--state-dir",
        s,
    ]);
    bridge_ok(&[
        "expose",
        "qwen4",
        "http://192.168.1.211:8012",
        "--targets",
        t,
    ]);
    // Bounded: a `serve` that took the files would dial and never return.
    let serve = || {
        let mut child = Command::new(bridge_bin())
            .args(["serve", "--state-dir", s, "--targets", t])
            .arg("--allow-user-config")
            .env_remove("KLAV_BRIDGE_STATE_DIR")
            .env_remove("KLAV_BRIDGE_TARGETS")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn klav-bridge serve");
        let until = Instant::now() + 10 * SECOND;
        let code = loop {
            if let Some(status) = child.try_wait().expect("wait") {
                break status.code().unwrap_or(-1);
            }
            if Instant::now() >= until {
                let _ = child.kill();
                let _ = child.wait();
                break -1;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let mut err = String::new();
        let _ = std::io::Read::read_to_string(&mut child.stderr.take().expect("stderr"), &mut err);
        (code, String::new(), err)
    };
    let info = state.join("bridge.json");
    let paired = state.join(klav_bridge::state::DESCRIPTOR_FILE);
    assert!(paired.exists(), "the descriptor's file name");
    for (path, loose, tight, why) in [
        (state.as_path(), 0o777, 0o700, "0777"),
        (state.as_path(), 0o720, 0o700, "0720"),
        (etc.as_path(), 0o777, 0o755, "0777"),
        (info.as_path(), 0o666, 0o600, "0666"),
        (info.as_path(), 0o620, 0o600, "0620"),
        (paired.as_path(), 0o666, 0o600, "0666"),
    ] {
        chmod(path, loose);
        let (code, _, err) = serve();
        chmod(path, tight);
        assert_eq!(code, 78, "{} {loose:o}: {err}", path.display());
        assert!(err.contains(why), "{} {loose:o}: {err}", path.display());
        assert!(
            err.contains(path.to_str().expect("utf-8")),
            "names the file: {err}"
        );
    }
}
