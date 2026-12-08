//! Private bridges end to end (ADR 0058 §2.2–§2.5, §3.1, §3.3; layer 5): a
//! real `klav-server`; the person's client turning the account's
//! `private_bridges` switch on, approving a bridge with its keyless grant
//! and signing the proxy's grant `v: 7` with the bridge and its profiles; a
//! sandbox claimed on the proxy's channel; and a mock `klav-bridge`: an
//! in-process `h2::server` that dials the channel, attaches with a signed
//! request, and relays each Extended CONNECT stream to a local service,
//! recording every byte it relays (what a compromised bridge host sees).
//!
//! Each test checks what it says through the sandbox's own channel
//! connection, and the person's log with `klav log verify`'s own code.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use klav_client::ItemLocation;
use klav_client::Unlocked;
use klav_client::issuers::IssuerSpec;
use klav_client::item_grants::ItemGrantRequest;
use klav_client::proxy_admin::PairingCheck;
use klav_core::bridge::{BridgeTargetRef, BridgeTls};
use klav_core::crypto::channel::TlsSigner;
use klav_core::crypto::identity::IdentityKeyPair;
use klav_core::crypto::sandbox::{SandboxPackage, decode_package};
use klav_core::ids::{AccountId, AgentId, BridgeInstanceId};
use klav_core::model::item::{Item, ItemKind};
use klav_core::policy::{
    DomainPattern, Effect, HttpMethod, PathPrefix, Permission, Policy, Rule, Scope, Upgrade,
};
use klav_proto::Blob;
use klav_proto::agent::{BridgeGrant, BridgeProfileTarget, ProxyProfile, TunnelProfile};
use klav_proto::bridge::{ATTACH_VERSION, BridgeAttachRequest};
use klav_sdk::Agent;
use klav_sdk::sandbox as issuer_api;
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;

use crate::channel::ChannelLimits;
use crate::channel_e2e_tests::{Raw, claim_request, key, serve_layered};
use crate::e2e_tests::Upstream;
use crate::e2e_tests::common::ServerProcess;
use crate::proxy::ProxyState;
use crate::sandbox_e2e_tests::{
    Manual, URL, account, real_now, register, register_with_code, request,
};
use crate::tunnel_e2e_tests::Provider;

pub(crate) const SECOND: Duration = Duration::from_secs(1);
/// The channel's name: the SNI a bridge dials, its `Host`, and what its
/// attach signs.
pub(crate) const CHANNEL: &str = "bridge-proxy.test";
/// The credential-less model server's nominal host.
const QWEN: &str = "qwen4.lan.test";
/// A LAN API with a self-signed certificate, pinned.
const API: &str = "api.lan.test";
/// A LAN API with a certificate the system's roots vouch for (here, the
/// fixture CA's `upstream.test`).
const FULL: &str = "upstream.test";
/// A LAN API pinned to a key it does not have.
const WRONG: &str = "wrong.lan.test";
/// A LAN WebSocket service's nominal host and its tunnel host.
const WS_API: &str = "wsapi.lan.test";
const WS: &str = "ws.lan.test";
/// The values of the LAN items.
pub(crate) const LAN_TOKEN: &str = "lan_tok_9f8e7d6c5b4a3210fedcba98";
const FULL_TOKEN: &str = "full_tok_0a1b2c3d4e5f60718293a4b5";
const WRONG_TOKEN: &str = "wrong_tok_5f4e3d2c1b0a99887766554";
/// The profiles the sandbox is started with.
pub(crate) const PROFILES: [&str; 5] = ["lan-full", "lan-pinned", "lan-wrong", "qwen4", "ws-lan"];

/// `SHA-256` of the fixture leaf's `SubjectPublicKeyInfo`: the pin of a
/// LAN service with that certificate.
pub(crate) fn fixture_pin() -> [u8; 32] {
    let cert = CertificateDer::from(include_bytes!("../tests/fixtures/leaf.der").to_vec());
    let parsed = rustls::server::ParsedCertificate::try_from(&cert).expect("leaf");
    let spki = parsed.subject_public_key_info();
    let sha256 = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .expect("TLS 1.3 suite")
        .common
        .hash_provider;
    sha256
        .hash(spki.as_ref())
        .as_ref()
        .try_into()
        .expect("32 bytes")
}

/// A TLS configuration trusting only the fixture CA (`verify-full` in
/// tests).
pub(crate) fn fixture_roots() -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(
            include_bytes!("../tests/fixtures/ca.der").to_vec(),
        ))
        .expect("fixture CA");
    crate::pg::upstream::config_with(roots).expect("tls config")
}

// --- The mock bridge ------------------------------------------------------------

/// What a stream to a target of the mock bridge does.
#[derive(Clone, Debug)]
pub(crate) enum Local {
    /// A TCP service of this kind (`http` takes `http` and `ws`).
    Tcp(&'static str, SocketAddr),
    /// Writes as much as the stream takes and never reads: a stalled
    /// download. Counts the bytes it got out.
    Flood(Arc<AtomicUsize>),
    /// Echoes what it reads.
    Echo,
}

/// Where the mock bridge dials, and what it signs.
#[derive(Clone)]
pub(crate) struct Dial {
    pub(crate) addr: SocketAddr,
    pub(crate) name: String,
    pub(crate) pin: [u8; 32],
    pub(crate) account: AccountId,
    pub(crate) proxy: AgentId,
}

/// How one attach goes.
#[derive(Clone, Default)]
pub(crate) struct How {
    /// Offer only the classical X25519.
    pub(crate) classical: bool,
    /// Another instance than the bridge's own.
    pub(crate) instance: Option<BridgeInstanceId>,
    /// This channel key (a second connection of the same process).
    pub(crate) key: Option<(Arc<rustls::ClientConfig>, [u8; 32])>,
    /// Targets to name instead of all of them.
    pub(crate) targets: Option<Vec<String>>,
    /// The nonce, to replay one.
    pub(crate) nonce: Option<[u8; 16]>,
    /// `SETTINGS_MAX_CONCURRENT_STREAMS` to advertise.
    pub(crate) max_streams: Option<u32>,
    /// The channel name written in `Host` and the query and signed, when
    /// it is not the one dialed (SNI).
    pub(crate) signed_name: Option<String>,
}

/// The answer to an attach, and the bridge's HTTP/2 server after a `101`.
pub(crate) struct Attached {
    pub(crate) status: u16,
    pub(crate) head: String,
    pub(crate) code: String,
    pub(crate) session: Option<Session>,
    /// The channel key it used.
    pub(crate) key: (Arc<rustls::ClientConfig>, [u8; 32]),
}

/// A bridge's attached HTTP/2 server.
pub(crate) struct Session {
    task: tokio::task::JoinHandle<()>,
    /// While true, the server polls nothing: no ping is answered, no
    /// stream moves (a half-open connection).
    freeze: watch::Sender<bool>,
    ended: watch::Receiver<bool>,
}

impl Session {
    pub(crate) fn freeze(&self) {
        self.freeze.send_replace(true);
    }

    /// Whether its connection ended within `within`.
    pub(crate) async fn ends_within(&mut self, within: Duration) -> bool {
        tokio::time::timeout(within, self.ended.wait_for(|e| *e))
            .await
            .is_ok()
    }

    #[cfg_attr(not(feature = "nitro-parent"), allow(dead_code))]
    pub(crate) fn ended(&self) -> bool {
        *self.ended.borrow()
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A mock `klav-bridge`: its identity, its instance, its targets, and every
/// byte it relays.
pub(crate) struct MockBridge {
    pub(crate) id: AgentId,
    keys: IdentityKeyPair,
    pub(crate) instance: BridgeInstanceId,
    pub(crate) targets: Arc<Mutex<HashMap<String, Local>>>,
    pub(crate) tap: Arc<Mutex<Vec<u8>>>,
    seq: std::sync::atomic::AtomicU64,
}

impl MockBridge {
    pub(crate) fn new(id: AgentId, keys: IdentityKeyPair) -> Self {
        Self {
            id,
            keys,
            instance: BridgeInstanceId::generate(),
            targets: Arc::default(),
            tap: Arc::default(),
            seq: std::sync::atomic::AtomicU64::new(0),
        }
    }

    pub(crate) fn serve(&self, name: &str, local: Local) {
        self.targets
            .lock()
            .expect("lock")
            .insert(name.to_owned(), local);
    }

    pub(crate) fn tapped(&self) -> Vec<u8> {
        self.tap.lock().expect("lock").clone()
    }

    /// Attaches with the next `conn_seq` of its own instance.
    pub(crate) async fn attach(&self, dial: &Dial) -> Attached {
        self.attach_with(dial, How::default()).await
    }

    pub(crate) async fn attach_with(&self, dial: &Dial, how: How) -> Attached {
        let seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        self.attach_seq(dial, how, seq).await
    }

    /// Attaches with `conn_seq` = `seq`.
    pub(crate) async fn attach_seq(&self, dial: &Dial, how: How, seq: u64) -> Attached {
        let (config, digest) = match how.key.clone() {
            Some(key) => key,
            None => {
                let signer = TlsSigner::channel_key();
                let digest = signer.spki_sha256();
                let mut config =
                    klav_forward::channel::client_config(signer, dial.pin).expect("client config");
                if how.classical {
                    let provider = Arc::new(rustls::crypto::CryptoProvider {
                        kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
                        ..rustls::crypto::aws_lc_rs::default_provider()
                    });
                    let pinned = klav_forward::channel::PinnedProxy::with_algorithms(
                        dial.pin,
                        provider.signature_verification_algorithms,
                    );
                    config = rustls::ClientConfig::builder_with_provider(provider)
                        .with_protocol_versions(&[&rustls::version::TLS13])
                        .expect("versions")
                        .dangerous()
                        .with_custom_certificate_verifier(Arc::new(pinned))
                        .with_client_cert_resolver(Arc::clone(&config.client_auth_cert_resolver));
                }
                (Arc::new(config), digest)
            }
        };
        let mut targets: Vec<String> = match &how.targets {
            Some(t) => t.clone(),
            None => self.targets.lock().expect("lock").keys().cloned().collect(),
        };
        targets.sort();
        let mut attach = BridgeAttachRequest {
            v: ATTACH_VERSION,
            bridge_agent_id: self.id,
            instance_id: how.instance.unwrap_or(self.instance),
            conn_seq: seq,
            at_ms: u64::try_from(real_now()).expect("now"),
            nonce: Blob::new(
                how.nonce
                    .unwrap_or_else(klav_core::crypto::random::array::<16>)
                    .to_vec(),
            ),
            targets,
            signature: Blob::new(vec![0; 64]),
        };
        let signed_name = how.signed_name.clone().unwrap_or_else(|| dial.name.clone());
        let to_sign = attach
            .to_sign(dial.account, dial.proxy, digest, &signed_name)
            .expect("to sign");
        attach.signature = Blob::new(
            klav_core::crypto::bridge::sign_bridge_attach(&self.keys, &to_sign)
                .to_bytes()
                .to_vec(),
        );
        let body = serde_json::to_vec(&attach).expect("json");
        let name = rustls::pki_types::ServerName::try_from(dial.name.clone()).expect("name");
        let raw = Raw::named(&config, dial.addr, name)
            .await
            .expect("handshake");
        let mut io = raw.into_io();
        let mut head = format!(
            "POST /_klav/bridge/attach?channel={0} HTTP/1.1\r\nhost: {0}\r\nconnection: upgrade\r\nupgrade: klav-bridge/1\r\ncontent-type: application/json\r\ncontent-length: {1}\r\n\r\n",
            signed_name,
            body.len()
        )
        .into_bytes();
        head.extend_from_slice(&body);
        io.write_all(&head).await.expect("attach");
        io.flush().await.expect("flush");
        // Byte by byte up to the blank line: what follows a `101` is the
        // proxy's HTTP/2 preface.
        let mut got = Vec::new();
        let read = async {
            let mut b = [0u8; 1];
            while !got.ends_with(b"\r\n\r\n") {
                if io.read(&mut b).await.unwrap_or(0) == 0 {
                    break;
                }
                got.push(b[0]);
            }
        };
        tokio::time::timeout(10 * SECOND, read)
            .await
            .expect("an answer in time");
        let head = String::from_utf8_lossy(&got).to_ascii_lowercase();
        let status: u16 = head.get(9..12).and_then(|s| s.parse().ok()).unwrap_or(0);
        if status != 101 {
            let len: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .map_or(0, |v| v.trim().parse().unwrap_or(0));
            let mut body = vec![0u8; len];
            let _ = tokio::time::timeout(5 * SECOND, io.read_exact(&mut body)).await;
            let code = serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v["error"].as_str().map(str::to_owned))
                .unwrap_or_default();
            return Attached {
                status,
                head,
                code,
                session: None,
                key: (config, digest),
            };
        }
        let (freeze, frozen) = watch::channel(false);
        let (done, ended) = watch::channel(false);
        let targets = Arc::clone(&self.targets);
        let tap = Arc::clone(&self.tap);
        let max_streams = how.max_streams;
        let task = tokio::spawn(async move {
            serve_h2(io, targets, tap, frozen, max_streams).await;
            done.send_replace(true);
        });
        Attached {
            status,
            head,
            code: String::new(),
            session: Some(Session {
                task,
                freeze,
                ended,
            }),
            key: (config, digest),
        }
    }
}

/// The bridge's HTTP/2 server: Extended CONNECT on, the ADR's windows,
/// each stream relayed to its target, until the connection ends.
async fn serve_h2(
    io: crate::tunnel_e2e_tests::Io,
    targets: Arc<Mutex<HashMap<String, Local>>>,
    tap: Arc<Mutex<Vec<u8>>>,
    mut frozen: watch::Receiver<bool>,
    max_streams: Option<u32>,
) {
    let mut builder = h2::server::Builder::new();
    builder
        .enable_connect_protocol()
        .initial_window_size(crate::bridge::STREAM_WINDOW)
        .initial_connection_window_size(crate::bridge::CONNECTION_WINDOW);
    if let Some(n) = max_streams {
        builder.max_concurrent_streams(n);
    }
    let Ok(mut conn) = builder.handshake::<_, Bytes>(io).await else {
        return;
    };
    loop {
        if *frozen.borrow() {
            // Half-open: nothing polled, nothing answered.
            std::future::pending::<()>().await;
        }
        tokio::select! {
            accepted = conn.accept() => match accepted {
                Some(Ok((req, respond))) => {
                    tokio::spawn(stream(req, respond, Arc::clone(&targets), Arc::clone(&tap)));
                }
                _ => return,
            },
            _ = frozen.changed() => {}
        }
    }
}

/// One stream: checked as `klav-bridge` checks it (protocol, target, kind),
/// then relayed.
async fn stream(
    req: axum::http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    targets: Arc<Mutex<HashMap<String, Local>>>,
    tap: Arc<Mutex<Vec<u8>>>,
) {
    let refuse = |respond: &mut h2::server::SendResponse<Bytes>, status: u16, why: &str| {
        let res = axum::http::Response::builder()
            .status(status)
            .header(crate::bridge::BRIDGE_ERROR, why)
            .body(())
            .expect("response");
        let _ = respond.send_response(res, true);
    };
    let protocol = req
        .extensions()
        .get::<h2::ext::Protocol>()
        .map(|p| p.as_str().to_owned());
    if req.method() != axum::http::Method::CONNECT || protocol.as_deref() != Some("klav-bridge") {
        return refuse(&mut respond, 403, "protocol_mismatch");
    }
    let name = req.uri().path().trim_start_matches('/').to_owned();
    let kind = req
        .headers()
        .get(crate::bridge::STREAM_KIND)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let local = targets.lock().expect("lock").get(&name).cloned();
    let ok = 200;
    let mut recv = req.into_body();
    match local {
        None => refuse(&mut respond, 403, "unknown_target"),
        Some(Local::Tcp(target_kind, addr)) => {
            let fits = match target_kind {
                "http" => kind == "http" || kind == "ws",
                other => kind == other,
            };
            if !fits {
                return refuse(&mut respond, 403, "protocol_mismatch");
            }
            let Ok(tcp) = tokio::net::TcpStream::connect(addr).await else {
                return refuse(&mut respond, 502, "unreachable");
            };
            let res = axum::http::Response::builder()
                .status(ok)
                .body(())
                .expect("response");
            let Ok(send) = respond.send_response(res, false) else {
                return;
            };
            pipe(recv, send, tcp, tap).await;
        }
        Some(Local::Flood(sent)) => {
            let res = axum::http::Response::builder()
                .status(ok)
                .body(())
                .expect("response");
            let Ok(mut send) = respond.send_response(res, false) else {
                return;
            };
            let piece = Bytes::from(vec![b'x'; 16 * 1024]);
            loop {
                send.reserve_capacity(piece.len());
                match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
                    Some(Ok(n)) if n > 0 => {
                        let n = n.min(piece.len());
                        if send.send_data(piece.slice(..n), false).is_err() {
                            return;
                        }
                        sent.fetch_add(n, Ordering::SeqCst);
                    }
                    Some(Ok(_)) => {}
                    _ => return,
                }
            }
        }
        Some(Local::Echo) => {
            let res = axum::http::Response::builder()
                .status(ok)
                .body(())
                .expect("response");
            let Ok(mut send) = respond.send_response(res, false) else {
                return;
            };
            while let Some(Ok(data)) = recv.data().await {
                let n = data.len();
                let _ = recv.flow_control().release_capacity(n);
                if send_all(&mut send, &data).await.is_err() {
                    return;
                }
            }
            let _ = send.send_data(Bytes::new(), true);
        }
    }
}

async fn send_all(send: &mut h2::SendStream<Bytes>, data: &[u8]) -> Result<(), ()> {
    let mut rest = Bytes::copy_from_slice(data);
    while !rest.is_empty() {
        send.reserve_capacity(rest.len());
        match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
            Some(Ok(n)) if n > 0 => {
                let piece = rest.split_to(n.min(rest.len()));
                send.send_data(piece, false).map_err(|_| ())?;
            }
            Some(Ok(_)) => {}
            _ => return Err(()),
        }
    }
    Ok(())
}

/// Relays a stream and a TCP connection both ways, recording every byte.
async fn pipe(
    mut recv: h2::RecvStream,
    mut send: h2::SendStream<Bytes>,
    tcp: tokio::net::TcpStream,
    tap: Arc<Mutex<Vec<u8>>>,
) {
    let (mut r, mut w) = tcp.into_split();
    let up_tap = Arc::clone(&tap);
    let up = async move {
        while let Some(Ok(data)) = recv.data().await {
            up_tap.lock().expect("lock").extend_from_slice(&data);
            let n = data.len();
            if w.write_all(&data).await.is_err() {
                break;
            }
            let _ = recv.flow_control().release_capacity(n);
        }
        let _ = w.shutdown().await;
    };
    let down = async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let read = tokio::select! {
                read = r.read(&mut buf) => read,
                _ = std::future::poll_fn(|cx| send.poll_reset(cx)) => return,
            };
            match read {
                Ok(0) | Err(_) => {
                    let _ = send.send_data(Bytes::new(), true);
                    return;
                }
                Ok(n) => {
                    tap.lock().expect("lock").extend_from_slice(&buf[..n]);
                    if send_all(&mut send, &buf[..n]).await.is_err() {
                        return;
                    }
                }
            }
        }
    };
    tokio::join!(up, down);
}

// --- The world ------------------------------------------------------------------

/// How a world's grant is made.
#[derive(Default)]
pub(crate) struct Setup {
    /// The bridge's `max_streams`.
    pub(crate) max_streams: Option<u16>,
    /// Two Postgres profiles through the bridge (`pg-pinned`, `pg-off`),
    /// with the account's `pg_guard` switch on; the sandbox then gets them
    /// with `qwen4` and `lan-pinned`.
    pub(crate) pg: Option<PgSetup>,
}

/// A database behind the bridge: the item's role and password, its
/// database, and where the bridge's `pg-pinned` (TLS with the fixture
/// certificate) and `pg-off` (plain) targets reach it.
pub(crate) struct PgSetup {
    pub(crate) role: String,
    pub(crate) password: String,
    pub(crate) database: String,
    pub(crate) pinned: SocketAddr,
    pub(crate) plain: SocketAddr,
}

/// The Postgres host the profiles name (never resolved).
const PG_HOST: &str = "db.lan.test";

/// A claimed sandbox whose profiles go through one private bridge, and
/// that bridge (not attached yet).
pub(crate) struct World {
    _server: ServerProcess,
    _dir: tempfile::TempDir,
    pub(crate) ana: Unlocked,
    _t3: Agent,
    pub(crate) state: Arc<ProxyState>,
    pub(crate) addr: SocketAddr,
    pub(crate) package: SandboxPackage,
    /// The sandbox's channel key, claimed.
    pub(crate) key: Arc<rustls::ClientConfig>,
    pub(crate) bridge: MockBridge,
    pub(crate) dial: Dial,
    /// The LAN services: plaintext (the model server), TLS with the
    /// fixture certificate (the APIs), and WebSockets.
    pub(crate) plain: Upstream,
    pub(crate) tls: Upstream,
    pub(crate) ws: Provider,
}

fn proxy_rule(effect: Effect, scope: Scope) -> Rule {
    Rule {
        scope,
        ..Rule::new(Permission::Proxy, effect)
    }
}

fn domains(hosts: &[&str]) -> Vec<DomainPattern> {
    hosts
        .iter()
        .map(|h| DomainPattern::parse(h).expect("host"))
        .collect()
}

fn methods(names: &[&str]) -> Vec<HttpMethod> {
    names
        .iter()
        .map(|m| HttpMethod::parse(m).expect("method"))
        .collect()
}

pub(crate) async fn add(ana: &mut Unlocked, title: &str, value: &str) -> ItemLocation {
    let vault = ana.find_vault("Personal").expect("vault");
    let project = ana.find_project(vault, "General").expect("project");
    let mut item = Item::from_template(ItemKind::Login, title).expect("item");
    item.field_mut("password")
        .expect("password")
        .set_value(value)
        .expect("set");
    ana.add_item(vault, project, &item).await.expect("add item")
}

/// A profile of `item` (or credential-less, `None`) through `target`.
pub(crate) fn bridge_profile(
    name: &str,
    item: Option<klav_core::ids::ItemId>,
    upstream: &str,
    bridge: AgentId,
    target: &str,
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
        upstream: format!("https://{upstream}"),
        rate_per_minute: Some(1000),
        mcp: None,
        tunnel: None,
        pg: None,
        auth_none: item.is_none(),
        bridge: Some(BridgeProfileTarget {
            bridge_agent_id: bridge,
            target: target.into(),
            tls,
        }),
        request_timeout_secs: None,
    }
}

/// Registers a bridge agent with keys of its own, and the person approves
/// it with its keyless grant naming `proxy`.
pub(crate) async fn approved_bridge(
    server: &ServerProcess,
    ana: &mut Unlocked,
    proxy: AgentId,
    name: &str,
) -> MockBridge {
    let keys = IdentityKeyPair::generate();
    let id = AgentId::generate();
    let res = reqwest::Client::new()
        .post(format!("{}/v1/agents/register", server.url))
        .json(&klav_proto::agent::RegisterAgent {
            id,
            email: ana.account().email.clone(),
            name: name.into(),
            public_identity: Blob::new(keys.public().encode().to_vec()),
            note: None,
        })
        .send()
        .await
        .expect("register");
    assert!(res.status().is_success(), "{}", res.status());
    let code = klav_core::crypto::agent::pairing_code(keys.public());
    ana.approve_bridge(id, Some(proxy), &code)
        .await
        .expect("approve the bridge");
    MockBridge::new(id, keys)
}

/// The proxy's grant for `bridges`, with the world's five bridge profiles
/// on `bridge`, and what else `extra` adds.
pub(crate) struct Grant {
    pub(crate) items: Vec<ItemLocation>,
    pub(crate) profiles: Vec<ProxyProfile>,
    pub(crate) rules: Vec<Rule>,
    pub(crate) bridges: Vec<BridgeGrant>,
}

pub(crate) fn bridge_grant(bridge: &MockBridge, targets: &[&str], max: Option<u16>) -> BridgeGrant {
    let mut targets: Vec<String> = targets.iter().map(|t| (*t).to_owned()).collect();
    targets.sort();
    BridgeGrant {
        agent_id: bridge.id,
        public_identity: Blob::new(bridge.keys.public().encode().to_vec()),
        label: "home-lan".into(),
        targets,
        max_streams: max,
    }
}

/// Two Postgres profiles through the bridge, with `pinned-spki` and with
/// `none`, on one item; reads allowed, everything else asked.
async fn pg_grant(ana: &mut Unlocked, bridge: &MockBridge, grant: &mut Grant, setup: &PgSetup) {
    let vault = ana.find_vault("Personal").expect("vault");
    let project = ana.find_project(vault, "General").expect("project");
    let mut item = Item::from_template(ItemKind::Login, "LAN Postgres").expect("item");
    item.field_mut("username")
        .expect("username")
        .set_value(&setup.role)
        .expect("set");
    item.field_mut("password")
        .expect("password")
        .set_value(&setup.password)
        .expect("set");
    let pg = ana.add_item(vault, project, &item).await.expect("add item");
    let pg_profile = |name: &str, tls: klav_proto::agent::PgTls| ProxyProfile {
        name: name.into(),
        item_id: Some(pg.item),
        field: None,
        header: String::new(),
        prefix: String::new(),
        upstream: String::new(),
        rate_per_minute: None,
        mcp: None,
        tunnel: None,
        pg: Some(klav_proto::agent::PgProfile {
            transport: klav_proto::agent::PgTransport::Bridge {
                bridge_agent_id: bridge.id,
                target: name.into(),
                host: PG_HOST.into(),
            },
            databases: vec![setup.database.clone()],
            user_field: "username".into(),
            tls,
            write_item_id: None,
            allow_cleartext_over_tls: false,
        }),
        auth_none: false,
        bridge: None,
        request_timeout_secs: None,
    };
    // One profile per item: the second has its own.
    let mut other = Item::from_template(ItemKind::Login, "LAN Postgres plain").expect("item");
    other
        .field_mut("username")
        .expect("username")
        .set_value(&setup.role)
        .expect("set");
    other
        .field_mut("password")
        .expect("password")
        .set_value(&setup.password)
        .expect("set");
    let pg_plain = ana
        .add_item(vault, project, &other)
        .await
        .expect("add item");
    let mut plain = pg_profile("pg-off", klav_proto::agent::PgTls::Off);
    plain.item_id = Some(pg_plain.item);
    grant.profiles.push(pg_profile(
        "pg-pinned",
        klav_proto::agent::PgTls::PinnedSpki {
            spki_sha256: fixture_pin(),
        },
    ));
    grant.profiles.push(plain);
    grant.items.extend([pg, pg_plain]);
    let scope = |classes| Scope {
        items: vec![pg.item, pg_plain.item],
        domains: domains(&[PG_HOST]),
        sql_classes: classes,
        ..Scope::default()
    };
    use klav_core::policy::SqlClass;
    grant
        .rules
        .push(proxy_rule(Effect::Allow, scope(vec![SqlClass::Read])));
    grant.rules.push(proxy_rule(
        Effect::Ask,
        scope(vec![
            SqlClass::Write,
            SqlClass::Ddl,
            SqlClass::Admin,
            SqlClass::Unknown,
        ]),
    ));
    let b = &mut grant.bridges[0];
    b.targets
        .extend(["pg-off".to_owned(), "pg-pinned".to_owned()]);
    b.targets.sort();
}

/// The five bridge profiles of the world, their items and rules.
pub(crate) async fn lan_grant(ana: &mut Unlocked, bridge: &MockBridge, max: Option<u16>) -> Grant {
    let ws_item = ana.find_item("Northflank").expect("item");
    let api = add(ana, "LAN API", LAN_TOKEN).await;
    let full = add(ana, "LAN Full", FULL_TOKEN).await;
    let wrong = add(ana, "LAN Wrong", WRONG_TOKEN).await;
    let pin = fixture_pin();
    let qwen = BridgeTargetRef::new(bridge.id, "qwen4").expect("target");
    let mut tunnel_scope = Scope {
        items: vec![ws_item.item],
        domains: domains(&[WS]),
        methods: methods(&["GET"]),
        path_prefixes: vec![PathPrefix::parse("/tunnel").expect("prefix")],
        ..Scope::default()
    };
    tunnel_scope.upgrades = vec![Upgrade::Websocket];
    let rules = vec![
        proxy_rule(
            Effect::Allow,
            Scope {
                items: vec![api.item, full.item, wrong.item],
                domains: domains(&[API, FULL, WRONG]),
                methods: methods(&["GET", "POST"]),
                path_prefixes: vec![PathPrefix::parse("/v1").expect("prefix")],
                ..Scope::default()
            },
        ),
        proxy_rule(Effect::Allow, tunnel_scope),
        proxy_rule(
            Effect::Allow,
            Scope {
                items: vec![ws_item.item],
                domains: domains(&[WS_API]),
                methods: methods(&["GET"]),
                path_prefixes: vec![PathPrefix::parse("/v1").expect("prefix")],
                ..Scope::default()
            },
        ),
        proxy_rule(
            Effect::Allow,
            Scope {
                bridge_targets: vec![qwen],
                domains: domains(&[QWEN]),
                methods: methods(&["GET", "POST"]),
                path_prefixes: vec![PathPrefix::parse("/v1").expect("prefix")],
                ..Scope::default()
            },
        ),
    ];
    let mut ws = bridge_profile(
        "ws-lan",
        Some(ws_item.item),
        WS_API,
        bridge.id,
        "ws-lan",
        BridgeTls::PinnedSpki {
            sni: WS.into(),
            spki_sha256: pin,
        },
    );
    ws.tunnel = Some(TunnelProfile {
        hosts: vec![WS.parse().expect("tunnel host")],
        path_prefix: "/tunnel".parse().expect("prefix"),
        idle_secs: None,
        max_secs: None,
    });
    let profiles = vec![
        ProxyProfile {
            request_timeout_secs: Some(300),
            ..bridge_profile("qwen4", None, QWEN, bridge.id, "qwen4", BridgeTls::Off)
        },
        bridge_profile(
            "lan-pinned",
            Some(api.item),
            API,
            bridge.id,
            "lan-pinned",
            BridgeTls::PinnedSpki {
                sni: API.into(),
                spki_sha256: pin,
            },
        ),
        bridge_profile(
            "lan-full",
            Some(full.item),
            FULL,
            bridge.id,
            "lan-full",
            BridgeTls::VerifyFull { sni: FULL.into() },
        ),
        bridge_profile(
            "lan-wrong",
            Some(wrong.item),
            WRONG,
            bridge.id,
            "lan-wrong",
            BridgeTls::PinnedSpki {
                sni: WRONG.into(),
                spki_sha256: [0x42; 32],
            },
        ),
        ws,
    ];
    Grant {
        items: vec![ws_item, api, full, wrong],
        profiles,
        rules,
        bridges: vec![bridge_grant(
            bridge,
            &["lan-full", "lan-pinned", "lan-wrong", "qwen4", "ws-lan"],
            max,
        )],
    }
}

pub(crate) async fn world(setup: Setup) -> World {
    let server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut ana = account(&server, &dir).await;
    let (proxy, pairing) = register_with_code(&server, &dir, "klav-proxy").await;
    let proxy_id = proxy.id();
    let prepared = ana
        .prepare_proxy_use(Some("klav-proxy"))
        .await
        .expect("use");
    ana.commit_proxy_use(prepared).await.expect("use");
    // The switches first: the server takes no `v: 5` or `v: 7` grant
    // without them.
    assert!(
        ana.turn_proxy_tunnels_on()
            .await
            .expect("switch")
            .proxy_tunnels
    );
    assert!(
        ana.turn_private_bridges_on()
            .await
            .expect("switch")
            .private_bridges
    );
    let bridge = approved_bridge(&server, &mut ana, proxy_id, "home-lan").await;
    let mut grant = lan_grant(&mut ana, &bridge, setup.max_streams).await;
    if let Some(pg) = &setup.pg {
        assert!(ana.turn_pg_guard_on().await.expect("switch").pg_guard);
        pg_grant(&mut ana, &bridge, &mut grant, pg).await;
    }
    let mut rules = grant.rules;
    rules.extend(
        [Permission::Reveal, Permission::Inject, Permission::Fill]
            .into_iter()
            .map(|p| Rule::new(p, Effect::Deny)),
    );
    let report = ana
        .grant_items(
            proxy_id,
            ItemGrantRequest {
                items: grant.items,
                profiles: grant.profiles,
                policy: Policy {
                    rules,
                    expires_at: None,
                },
                issuers: Vec::new(),
                local_clients: Vec::new(),
                bridges: grant.bridges,
            },
            &pairing,
        )
        .await
        .expect("grant v: 7");
    assert!(report.complete());
    let mut t3 = register(&server, &dir, "t3-code").await;
    let sandbox_profiles: Vec<&str> = if setup.pg.is_some() {
        vec!["lan-pinned", "pg-off", "pg-pinned", "qwen4"]
    } else {
        PROFILES.to_vec()
    };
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
    let plain = Upstream::start_plain().await;
    let tls = Upstream::start().await;
    let ws = Provider::start().await;
    bridge.serve("qwen4", Local::Tcp("http", local(plain.port)));
    bridge.serve("lan-pinned", Local::Tcp("http", local(tls.port)));
    bridge.serve("lan-full", Local::Tcp("http", local(tls.port)));
    bridge.serve("lan-wrong", Local::Tcp("http", local(tls.port)));
    bridge.serve("ws-lan", Local::Tcp("http", local(ws.port)));
    let clock = Arc::new(Manual(AtomicI64::new(real_now())));
    let (state, port, addr, _) = serve_layered(
        proxy,
        clock,
        dir.path().join("proxy.sandbox-store"),
        crate::channel_e2e_tests::upstream_client(),
        ChannelLimits::default(),
        None,
        |s| s.with_tunnel_client(crate::tunnel_e2e_tests::tunnel_client()),
        |routes, _| routes,
    )
    .await;
    state.bridges().set_roots(fixture_roots());
    if let Some(pg) = &setup.pg {
        bridge.serve("pg-pinned", Local::Tcp("pg", pg.pinned));
        bridge.serve("pg-off", Local::Tcp("pg", pg.plain));
    }
    state.refresh().await.expect("refresh");
    let started = issuer_api::start(&mut t3, port, &request("chat-1", &sandbox_profiles))
        .await
        .expect("start");
    let package = decode_package(&started.package).expect("package");
    let key = key(package.proxy_pin);
    let mut claimer = Raw::with(&key, addr).await;
    claimer.send(&claim_request(&package)).await.expect("send");
    let (status, body) = claimer.answer(5 * SECOND).await.expect("claim answer");
    assert_eq!(status, 200, "{body}");
    let account_id = ana.account().account_id;
    let dial = Dial {
        addr,
        name: CHANNEL.into(),
        pin: package.proxy_pin,
        account: account_id,
        proxy: proxy_id,
    };
    World {
        _server: server,
        _dir: dir,
        ana,
        _t3: t3,
        state,
        addr,
        package,
        key,
        bridge,
        dial,
        plain,
        tls,
        ws,
    }
}

pub(crate) fn local(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

impl World {
    /// Attaches the bridge and waits until its HTTP/2 is up.
    pub(crate) async fn attach(&self) -> Attached {
        let attached = self.bridge.attach(&self.dial).await;
        assert_eq!(attached.status, 101, "{}", attached.head);
        self.ready().await;
        attached
    }

    pub(crate) async fn ready(&self) {
        for _ in 0..100 {
            if self.state.bridges().is_ready(self.bridge.id) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the bridge never got ready");
    }

    /// A call from the sandbox: status, lowercased head and body.
    pub(crate) async fn call(&self, request: &str) -> (u16, String, String) {
        let mut raw = Raw::with(&self.key, self.addr).await;
        raw.send(request.as_bytes()).await.expect("send");
        raw.whole(15 * SECOND).await.expect("an answer")
    }

    pub(crate) async fn get(&self, path: &str) -> (u16, String, String) {
        self.call(&format!(
            "GET {path} HTTP/1.1\r\nhost: 127.0.0.1:8790\r\n\r\n"
        ))
        .await
    }

    /// The account's log actions, oldest first, after it verifies.
    pub(crate) async fn log(&mut self) -> Vec<klav_client::audit::LogLine> {
        self.ana.verify_audit().await.expect("the chain verifies");
        self.ana
            .audit_log(&klav_client::audit::LogFilter::default())
            .await
            .expect("log")
            .into_iter()
            .rev()
            .collect()
    }
}

/// The `error` of an answer's body.
pub(crate) fn error_of(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v["error"].as_str().map(str::to_owned))
        .unwrap_or_default()
}

pub(crate) fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

// --- The tests -------------------------------------------------------------------

/// ADR 0058 §2.2–§2.3, T335–T336: a bridge attaches only over the hybrid
/// post-quantum key exchange, with a fresh signed attach for this channel,
/// its own grant's targets, and a key that is no sandbox's; the `101`
/// names the proxy's boot; the server logs `bridge.connected` with both
/// signatures, and the log verifies.
#[tokio::test(flavor = "multi_thread")]
async fn a_bridge_attaches_only_over_the_hybrid_group_with_a_fresh_signed_attach() {
    let mut w = world(Setup::default()).await;
    // Classical TLS 1.3: refused before anything is read or logged.
    let classical = w
        .bridge
        .attach_with(
            &w.dial,
            How {
                classical: true,
                ..How::default()
            },
        )
        .await;
    assert_eq!(
        (classical.status, classical.code.as_str()),
        (426, "klav_pq_required"),
        "{}",
        classical.head
    );
    // A sandbox's key never attaches.
    let sandbox_key = (Arc::clone(&w.key), [0; 32]);
    let as_sandbox = w
        .bridge
        .attach_with(
            &w.dial,
            How {
                key: Some(sandbox_key),
                ..How::default()
            },
        )
        .await;
    assert_eq!(as_sandbox.status, 403, "{}", as_sandbox.head);
    // A target its grant does not list.
    let more = w
        .bridge
        .attach_with(
            &w.dial,
            How {
                targets: Some(vec!["qwen4".into(), "router".into()]),
                ..How::default()
            },
        )
        .await;
    assert_eq!((more.status, more.code.as_str()), (403, "klav_not_allowed"));
    // Signed (and addressed) for another channel than the one it dialed:
    // a stolen attach never moves to another channel (T335).
    let elsewhere = w
        .bridge
        .attach_with(
            &w.dial,
            How {
                signed_name: Some("other-proxy.test".into()),
                ..How::default()
            },
        )
        .await;
    assert_eq!(
        (elsewhere.status, elsewhere.code.as_str()),
        (403, "klav_not_allowed"),
        "{}",
        elsewhere.head
    );
    // The real one: `101` with the boot ID, then HTTP/2.
    let nonce = klav_core::crypto::random::array::<16>();
    let attached = w
        .bridge
        .attach_with(
            &w.dial,
            How {
                nonce: Some(nonce),
                ..How::default()
            },
        )
        .await;
    assert_eq!(attached.status, 101, "{}", attached.head);
    assert!(
        attached.head.contains(&format!(
            "x-klav-enclave-boot: {}",
            crate::bridge::boot_id()
        )),
        "{}",
        attached.head
    );
    assert!(attached.head.contains("upgrade: klav-bridge/1"));
    w.ready().await;
    // The same attach again (its nonce): refused, the live one untouched.
    let replay = w
        .bridge
        .attach_with(
            &w.dial,
            How {
                nonce: Some(nonce),
                ..How::default()
            },
        )
        .await;
    assert_eq!(
        (replay.status, replay.code.as_str()),
        (403, "klav_not_allowed")
    );
    assert!(w.state.bridges().is_ready(w.bridge.id));
    // A credential-less call through it.
    let (status, _, body) = w.get("/qwen4/v1/models").await;
    assert_eq!((status, body.as_str()), (200, "ok"));
    let seen = w.plain.requests();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].header("host"), Some(QWEN));
    assert_eq!(seen[0].header("authorization"), None);
    let log = w.log().await;
    let actions: Vec<&str> = log.iter().map(|l| l.action.as_str()).collect();
    assert_eq!(
        actions.iter().filter(|a| **a == "bridge.connected").count(),
        1,
        "{actions:?}"
    );
    let access = log
        .iter()
        .rfind(|l| l.action == "agent.access" && l.domain.as_deref() == Some(QWEN))
        .expect("the call is logged");
    assert_eq!(access.item_id, None);
    assert_eq!(access.outcome.as_deref(), Some("allow"));
    // A bridge that allows no stream at all (audit A11): its connection
    // is dropped once its settings arrive, and it serves nothing.
    let mut session = attached.session.expect("a session");
    let none = w
        .bridge
        .attach_with(
            &w.dial,
            How {
                max_streams: Some(0),
                ..How::default()
            },
        )
        .await;
    assert_eq!(none.status, 101, "{}", none.head);
    let mut refused = none.session.expect("a session");
    assert!(refused.ends_within(5 * SECOND).await, "dropped");
    assert!(session.ends_within(5 * SECOND).await, "superseded");
    assert!(!w.state.bridges().is_ready(w.bridge.id));
    let (status, _, body) = w.get("/qwen4/v1/models").await;
    assert_eq!(
        (status, error_of(&body).as_str()),
        (503, "klav_bridge_offline")
    );
}

/// ADR 0058 §2.3, T337: a live bridge's key reaches none of the sandbox's
/// routes (status, claim, view, a profile, `CONNECT`), and a flood of
/// unbound connections never evicts the live bridge.
#[tokio::test(flavor = "multi_thread")]
async fn a_bridge_key_reaches_no_sandbox_route_and_a_flood_never_evicts_it() {
    let w = world(Setup::default()).await;
    let attached = w.attach().await;
    let (config, _) = attached.key.clone();
    let name = rustls::pki_types::ServerName::try_from(CHANNEL.to_owned()).expect("name");
    for request in [
        "GET /_klav/status HTTP/1.1\r\nhost: klav-proxy\r\n\r\n".to_owned(),
        "GET /_klav/sandbox HTTP/1.1\r\nhost: klav-proxy\r\n\r\n".to_owned(),
        "POST /_klav/release HTTP/1.1\r\nhost: klav-proxy\r\ncontent-length: 0\r\n\r\n".to_owned(),
        String::from_utf8(claim_request(&w.package)).expect("text"),
        "GET /qwen4/v1/models HTTP/1.1\r\nhost: 127.0.0.1:8790\r\n\r\n".to_owned(),
        format!("CONNECT {QWEN}:443 HTTP/1.1\r\nhost: {QWEN}:443\r\n\r\n"),
    ] {
        let mut raw = Raw::named(&config, w.addr, name.clone())
            .await
            .expect("handshake");
        raw.send(request.as_bytes()).await.expect("send");
        let (status, body) = raw.answer(5 * SECOND).await.expect("an answer");
        assert_eq!(
            (status, error_of(&body).as_str()),
            (403, "klav_not_allowed"),
            "{request}"
        );
    }
    // The sandbox is untouched by the bridge key's claim.
    let (status, _, _) = w.get("/qwen4/v1/models").await;
    assert_eq!(status, 200);
    // 40 connections bound to nothing, more than the unbound cap.
    let mut flood = Vec::new();
    for _ in 0..40 {
        flood.push(Raw::connect(w.package.proxy_pin, w.addr).await);
    }
    tokio::time::sleep(SECOND).await;
    assert!(w.state.bridges().is_ready(w.bridge.id));
    let (status, _, body) = w.get("/qwen4/v1/models").await;
    assert_eq!((status, body.as_str()), (200, "ok"));
    drop(flood);
    drop(attached);
}

/// ADR 0058 §3.1, T334: a credential reaches a LAN service through the
/// bridge only inside TLS the proxy terminates: the bridge relays nothing
/// but ciphertext (no value, header, path or body). A pin the service's key
/// does not match, and a name the roots do not vouch for, are refused
/// before anything is sent; `verify-full` with the roots works.
#[tokio::test(flavor = "multi_thread")]
async fn a_credential_crosses_the_bridge_only_inside_tls_the_proxy_terminates() {
    let w = world(Setup::default()).await;
    let attached = w.attach().await;
    let (status, head, body) = w.get("/lan-pinned/v1/echo").await;
    assert_eq!(status, 200, "{head}{body}");
    // The provider got the real value; the sandbox never does.
    assert!(!body.contains(LAN_TOKEN), "{body}");
    assert!(!head.contains(LAN_TOKEN), "{head}");
    let seen = w.tls.requests();
    let echo = seen.iter().find(|s| s.target == "/v1/echo").expect("seen");
    assert_eq!(
        echo.header("authorization"),
        Some(format!("Bearer {LAN_TOKEN}").as_str())
    );
    assert_eq!(echo.header("host"), Some(API));
    assert_eq!(echo.header("accept-encoding"), Some("identity"));
    // `verify-full`, against the roots.
    let (status, _, body) = w.get("/lan-full/v1/echo").await;
    assert_eq!(status, 200, "{body}");
    // The wrong pin: refused, and the provider never got its value.
    let (status, _, body) = w.get("/lan-wrong/v1/echo").await;
    assert_eq!(
        (status, error_of(&body).as_str()),
        (502, "klav_upstream_blocked"),
        "{body}"
    );
    assert!(
        w.tls
            .requests()
            .iter()
            .all(|s| s.header("authorization") != Some(&format!("Bearer {WRONG_TOKEN}"))),
    );
    // What the bridge host saw: TLS, never a value, header, path or body.
    let tap = w.bridge.tapped();
    assert!(tap.len() > 1024, "the bridge relayed the calls");
    for secret in [
        LAN_TOKEN.as_bytes(),
        FULL_TOKEN.as_bytes(),
        WRONG_TOKEN.as_bytes(),
        b"authorization",
        b"Bearer",
        b"/v1/echo",
        b"\"seen\"",
    ] {
        assert!(
            !contains(&tap, secret),
            "{} crossed the bridge in clear",
            String::from_utf8_lossy(secret)
        );
    }
    // Offline: at once, never a wait.
    drop(attached);
    for _ in 0..100 {
        if w.state.bridges().live(w.bridge.id).is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let started = std::time::Instant::now();
    let (status, _, body) = w.get("/lan-pinned/v1/echo").await;
    assert_eq!(
        (status, error_of(&body).as_str()),
        (503, "klav_bridge_offline")
    );
    assert!(started.elapsed() < 2 * SECOND);
}

/// ADR 0058 §3.3, §4, T340: a credential-less profile streams SSE through
/// the bridge with keepalives only between events, never with a value of
/// its own; its accesses carry no item and its bridge target, and a path
/// outside its rule is refused by the server.
#[tokio::test(flavor = "multi_thread")]
async fn a_credential_less_stream_gets_keepalives_between_events_through_the_bridge() {
    let mut w = world(Setup::default()).await;
    let attached = w.attach().await;
    w.state.set_sse_keepalive(Duration::from_millis(200));
    let (status, head, body) = w.get("/qwen4/v1/sse-pauses").await;
    assert_eq!(status, 200, "{head}");
    assert!(head.contains("content-type: text/event-stream"), "{head}");
    assert!(
        body.starts_with(": \n\n"),
        "before the first byte: {body:?}"
    );
    for whole in [
        "event: message\ndata: {\"seen\":\"\"}\n\n: \n\n",
        "data: two\r\n\r\n: \n\n",
    ] {
        assert!(body.contains(whole), "{whole:?} in {body:?}");
    }
    assert_eq!(
        crate::proxy::tests::sse_events(body.as_bytes()),
        vec![
            ("message".to_owned(), "{\"seen\":\"\"}".to_owned()),
            (String::new(), "two".to_owned()),
            (String::new(), "three".to_owned()),
        ],
        "{body:?}"
    );
    // A path its rule does not allow: the server refuses, and logs it.
    let (status, _, body) = w.get("/qwen4/admin").await;
    assert_eq!(
        (status, error_of(&body).as_str()),
        (403, "klav_not_allowed")
    );
    let log = w.log().await;
    let accesses: Vec<_> = log
        .iter()
        .filter(|l| l.action == "agent.access" && l.domain.as_deref() == Some(QWEN))
        .collect();
    assert_eq!(accesses.len(), 2, "{accesses:?}");
    assert!(accesses.iter().all(|l| l.item_id.is_none()));
    assert_eq!(
        accesses
            .iter()
            .map(|l| l.outcome.as_deref().unwrap_or(""))
            .collect::<Vec<_>>(),
        ["allow", "deny"]
    );
    drop(attached);
}

/// ADR 0058 §2.3, audits A4 and A11, T341: eight streams whose reader
/// stopped, each with its 128 KiB window full, never block a ninth; a
/// sandbox holds at most 12 of a bridge's streams, and the bridge at most
/// its `max_streams`: one more waits the open timeout, then gets `503
/// klav_bridge_busy`; a stream given back is taken again.
#[tokio::test(flavor = "multi_thread")]
async fn stalled_streams_never_block_another_and_a_full_bridge_is_busy() {
    use crate::bridge::{Kind, open};
    let w = world(Setup {
        max_streams: Some(21),
        ..Setup::default()
    })
    .await;
    let flooded = Arc::new(AtomicUsize::new(0));
    w.bridge
        .serve("lan-pinned", Local::Flood(Arc::clone(&flooded)));
    w.bridge.serve("qwen4", Local::Echo);
    let attached = w.attach().await;
    let mut timings = w.state.bridges().timings();
    timings.open = Duration::from_millis(400);
    w.state.bridges().set_timings(timings);
    let mut stalled = Vec::new();
    for _ in 0..8 {
        stalled.push(
            open(&w.state, w.bridge.id, "lan-pinned", Kind::Http, None)
                .await
                .expect("a stream"),
        );
    }
    // Each fills its window and stops: 8 × 128 KiB, never more.
    let window = crate::bridge::STREAM_WINDOW as usize;
    for _ in 0..100 {
        if flooded.load(Ordering::SeqCst) >= 8 * window {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let total = flooded.load(Ordering::SeqCst);
    assert_eq!(total, 8 * window, "every stalled stream holds its window");
    // A ninth stream on the same bridge goes through at once.
    let mut ninth = open(&w.state, w.bridge.id, "qwen4", Kind::Http, None)
        .await
        .expect("a ninth stream");
    tokio::time::timeout(2 * SECOND, async {
        ninth.write_all(b"ping through").await.expect("write");
        let mut got = [0u8; 12];
        ninth.read_exact(&mut got).await.expect("read");
        assert_eq!(&got, b"ping through");
    })
    .await
    .expect("not blocked by the stalled ones");
    // A sandbox's share: 12 streams, then busy.
    let sandbox = w.package.sandbox_id;
    let mut own = Vec::new();
    for _ in 0..crate::bridge::SANDBOX_BRIDGE_STREAMS {
        own.push(
            open(&w.state, w.bridge.id, "qwen4", Kind::Http, Some(sandbox))
                .await
                .expect("one of its share"),
        );
    }
    let started = std::time::Instant::now();
    let busy = open(&w.state, w.bridge.id, "qwen4", Kind::Http, Some(sandbox)).await;
    assert!(matches!(busy, Err(crate::errors::ProxyError::BridgeBusy)));
    assert!(started.elapsed() >= Duration::from_millis(350));
    own.pop();
    own.push(
        open(&w.state, w.bridge.id, "qwen4", Kind::Http, Some(sandbox))
            .await
            .expect("a stream given back is taken again"),
    );
    // The bridge's cap (21): 8 + 1 + 12 taken; one more is busy for anyone.
    let other = klav_core::ids::SandboxId::generate();
    let busy = open(&w.state, w.bridge.id, "qwen4", Kind::Http, Some(other)).await;
    assert!(matches!(busy, Err(crate::errors::ProxyError::BridgeBusy)));
    // A call through the sandbox's channel says so.
    let (status, head, body) = w.get("/qwen4/v1/models").await;
    assert_eq!(
        (status, error_of(&body).as_str()),
        (503, "klav_bridge_busy"),
        "{head}"
    );
    assert!(head.contains("retry-after: 2"), "{head}");
    drop((stalled, ninth, own, attached));
}

/// ADR 0058 §2.3 step 7, T334: the same instance reconnecting supersedes
/// its old connection (which closes); an older `conn_seq` is refused; another
/// instance while this one answers its ping is a clone: both close, its
/// streams are cut, and the server logs `bridge.conflict`; another instance
/// while this one is dead supersedes it.
#[tokio::test(flavor = "multi_thread")]
async fn a_clone_closes_both_and_a_reconnect_or_a_dead_one_is_superseded() {
    let mut w = world(Setup::default()).await;
    let mut timings = w.state.bridges().timings();
    timings.conflict_ping = Duration::from_millis(500);
    timings.grace = Duration::from_millis(500);
    timings.ping_every = Duration::from_millis(300);
    timings.ping_timeout = Duration::from_millis(600);
    w.state.bridges().set_timings(timings);
    let first = w.attach().await;
    let mut first_session = first.session.expect("a session");
    // The same instance, the next connection: supersedes.
    let second = w.attach().await;
    assert!(
        first_session.ends_within(3 * SECOND).await,
        "the old one closes"
    );
    let (status, _, _) = w.get("/qwen4/v1/models").await;
    assert_eq!(status, 200);
    // An older connection of the same instance: refused.
    let stale = w.bridge.attach_seq(&w.dial, How::default(), 1).await;
    assert_eq!(
        (stale.status, stale.code.as_str()),
        (409, "klav_bridge_conflict")
    );
    assert!(w.state.bridges().is_ready(w.bridge.id));
    // A stream in flight on the live one.
    let mut stream = Raw::with(&w.key, w.addr).await;
    stream
        .send(b"GET /qwen4/v1/sse HTTP/1.1\r\nhost: 127.0.0.1:8790\r\n\r\n")
        .await
        .expect("send");
    tokio::time::sleep(Duration::from_millis(500)).await;
    // A clone: another instance while the live one answers.
    let mut second_session = second.session.expect("a session");
    let clone = w
        .bridge
        .attach_with(
            &w.dial,
            How {
                instance: Some(BridgeInstanceId::generate()),
                ..How::default()
            },
        )
        .await;
    assert_eq!(
        (clone.status, clone.code.as_str()),
        (409, "klav_bridge_conflict"),
        "{}",
        clone.head
    );
    assert!(clone.head.contains("connection: close"), "{}", clone.head);
    assert!(
        second_session.ends_within(3 * SECOND).await,
        "the live one closes too"
    );
    assert!(stream.closed_within(3 * SECOND).await, "its stream is cut");
    assert!(w.state.bridges().live(w.bridge.id).is_none());
    // A dead one (no answer to its ping) is superseded by another
    // instance.
    let third = w.attach().await;
    let third_session = third.session.expect("a session");
    third_session.freeze();
    let other = w
        .bridge
        .attach_with(
            &w.dial,
            How {
                instance: Some(BridgeInstanceId::generate()),
                ..How::default()
            },
        )
        .await;
    assert_eq!(other.status, 101, "{}", other.head);
    w.ready().await;
    let (status, _, _) = w.get("/qwen4/v1/models").await;
    assert_eq!(status, 200);
    let log = w.log().await;
    let actions: Vec<&str> = log.iter().map(|l| l.action.as_str()).collect();
    assert_eq!(
        actions.iter().filter(|a| **a == "bridge.conflict").count(),
        1,
        "{actions:?}"
    );
    assert!(actions.iter().filter(|a| **a == "bridge.connected").count() >= 5);
    // A live bridge that stops answering its pings (a half-open
    // connection) is closed within a ping and its timeout.
    let other_session = other.session.expect("a session");
    other_session.freeze();
    for _ in 0..40 {
        if w.state.bridges().live(w.bridge.id).is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(w.state.bridges().live(w.bridge.id).is_none(), "found dead");
    drop((other_session, third_session));
}

/// ADR 0058 §2.3, §2.5, T334, T337: pausing the bridge cuts its open
/// stream at the next refresh, and its reconnect gets `423
/// klav_agents_paused` with `Retry-After`; revoking it cuts at once on the
/// next call through it (the server's `bridge_revoked`), and its reconnect
/// gets `403 klav_bridge_revoked`, which stops the bridge for good.
#[tokio::test(flavor = "multi_thread")]
async fn pausing_or_revoking_a_bridge_cuts_its_streams_and_refuses_its_reconnects() {
    let mut w = world(Setup::default()).await;
    let attached = w.attach().await;
    let mut session = attached.session.expect("a session");
    let mut stream = Raw::with(&w.key, w.addr).await;
    stream
        .send(b"GET /qwen4/v1/sse HTTP/1.1\r\nhost: 127.0.0.1:8790\r\n\r\n")
        .await
        .expect("send");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let until = real_now() + 3_600_000;
    w.ana
        .pause_agents(Some(w.bridge.id), until)
        .await
        .expect("pause the bridge");
    // The proxy's refresh (every 30 s) reads `paused_bridges`.
    w.state.refresh().await.expect("refresh");
    assert!(stream.closed_within(3 * SECOND).await, "the stream is cut");
    assert!(
        session.ends_within(3 * SECOND).await,
        "the bridge is closed"
    );
    let paused = w.bridge.attach(&w.dial).await;
    assert_eq!(
        (paused.status, paused.code.as_str()),
        (423, "klav_agents_paused"),
        "{}",
        paused.head
    );
    assert!(paused.head.contains("retry-after: 30"), "{}", paused.head);
    w.ana
        .resume_agents(Some(w.bridge.id))
        .await
        .expect("resume");
    w.state.refresh().await.expect("refresh");
    let again = w.attach().await;
    let mut session = again.session.expect("a session");
    let (status, _, _) = w.get("/qwen4/v1/models").await;
    assert_eq!(status, 200);
    // Revoked: the next call through it learns it from the server, and
    // the bridge is closed at once, before any refresh.
    w.ana
        .revoke_agent(w.bridge.id, false)
        .await
        .expect("revoke the bridge");
    let (status, _, body) = w.get("/qwen4/v1/models").await;
    assert_eq!(
        (status, error_of(&body).as_str()),
        (403, "klav_bridge_revoked"),
        "{body}"
    );
    assert!(
        session.ends_within(3 * SECOND).await,
        "the bridge is closed"
    );
    let revoked = w.bridge.attach(&w.dial).await;
    assert_eq!(
        (revoked.status, revoked.code.as_str()),
        (403, "klav_bridge_revoked"),
        "{}",
        revoked.head
    );
    w.log().await;
}

/// ADR 0058 §2.4: a WebSocket tunnel of a bridge profile runs over its
/// bridge with the credential injected inside TLS the proxy terminates: its
/// frames go both ways, a provider frame carrying the value cuts it, the
/// bridge sees neither the value nor the path, and the bridge's end cuts the
/// tunnel.
#[tokio::test(flavor = "multi_thread")]
async fn a_websocket_tunnel_runs_over_the_bridge_and_ends_with_it() {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;
    let w = world(Setup::default()).await;
    let attached = w.attach().await;
    let open_tunnel = || async {
        let mut io = Raw::with(&w.key, w.addr).await.into_io();
        io.write_all(format!("CONNECT {WS}:443 HTTP/1.1\r\nhost: {WS}:443\r\n\r\n").as_bytes())
            .await
            .expect("write");
        let (status, head, body) = crate::tunnel_e2e_tests::answer(&mut io).await;
        assert_eq!(status, 200, "{head}{body}");
        crate::tunnel_e2e_tests::handshake_on(io, WS, "/tunnel/echo")
            .await
            .expect("handshake")
    };
    let (mut ws, headers) = open_tunnel().await;
    assert!(headers.get("sec-websocket-extensions").is_none());
    ws.send(Message::text("hello lan")).await.expect("send");
    assert_eq!(
        crate::tunnel_e2e_tests::next_data(&mut ws).await,
        Some(Message::text("hello lan"))
    );
    let seen = w.ws.requests();
    let handshake = seen
        .iter()
        .find(|s| s.target == "/tunnel/echo")
        .expect("handshake seen");
    assert_eq!(
        handshake.header("authorization"),
        Some(format!("Bearer {}", crate::tunnel_e2e_tests::TOKEN).as_str())
    );
    assert_eq!(handshake.header("host"), Some(WS));
    // The provider echoes the value: cut before it reaches the tool.
    ws.send(Message::text("leak")).await.expect("send");
    let (code, _) =
        crate::tunnel_e2e_tests::close_of(crate::tunnel_e2e_tests::next_data(&mut ws).await);
    assert_eq!(code, 1008);
    let tap = w.bridge.tapped();
    for secret in [
        crate::tunnel_e2e_tests::TOKEN.as_bytes(),
        b"/tunnel/echo",
        b"hello lan",
        b"authorization",
    ] {
        assert!(
            !contains(&tap, secret),
            "{} crossed the bridge in clear",
            String::from_utf8_lossy(secret)
        );
    }
    // The bridge's end cuts an open tunnel.
    let (mut ws, _) = open_tunnel().await;
    w.state
        .bridges()
        .end(&w.state, w.bridge.id, crate::bridge::Gone::Revoked);
    let (code, reason) =
        crate::tunnel_e2e_tests::close_of(crate::tunnel_e2e_tests::next_data(&mut ws).await);
    assert_eq!((code, reason.as_str()), (1008, "klav_bridge_offline"));
    drop(attached);
}

/// ADR 0058 §2.4, §3.1: Postgres profiles through the bridge, from a real
/// `v: 7` grant: with `pinned-spki`, `SSLRequest` and TLS inside the
/// bridge's stream (the bridge sees no SQL, role or row); with `none`, the
/// startup in the stream as is (SCRAM keeps the password off it). The
/// server decides each session and the SQL guard each statement as for any
/// Postgres profile: a read runs on the session's access, a `DELETE` is
/// held, sealed (`0x29`) and approved once by the person, then runs.
/// Against real PostgreSQL (SCRAM-SHA-256) when `KLAV_TEST_DATABASE_URL`
/// is set, else against a scripted one.
#[tokio::test(flavor = "multi_thread")]
async fn postgres_runs_over_the_bridge_with_pinned_tls_and_without() {
    use crate::pg::e2e_tests::{Db, PG16, scripted, scripted_plain, tls_shim};
    use crate::tunnel_e2e_tests::{pg_error, pg_query, pg_startup_on};
    use klav_client::proxy_admin::SealedStatement;
    let mut db = Db::new().await;
    let pg = match &db {
        Some(d) => PgSetup {
            role: d.owner.clone(),
            password: d.owner_pw.clone(),
            database: d.name.clone(),
            pinned: local(tls_shim(d.admin.addr).await),
            plain: d.admin.addr,
        },
        None => PgSetup {
            role: "app_reader".into(),
            password: "pg-pw-0123456789abcdef-secret".into(),
            database: "app".into(),
            pinned: local(scripted(PG16, "on").await),
            plain: local(scripted_plain(PG16, "on").await),
        },
    };
    let (role, password, database) = (pg.role.clone(), pg.password.clone(), pg.database.clone());
    let mut w = world(Setup {
        pg: Some(pg),
        ..Setup::default()
    })
    .await;
    assert!(w.state.pg().guard_on(), "the refresh read the switch");
    let attached = w.attach().await;
    let mut deleted = 0;
    for (profile, id) in [("pg-pinned", 1), ("pg-off", 2)] {
        let before = w.bridge.tapped().len();
        let mut raw = Raw::with(&w.key, w.addr).await;
        raw.send(
            format!(
                "POST /_klav/pg/{profile} HTTP/1.1\r\nhost: klav-proxy\r\nconnection: upgrade\r\nupgrade: klav-pg/1\r\ncontent-length: 0\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .expect("send");
        let (status, head, _) = raw.whole(5 * SECOND).await.expect("answer");
        assert_eq!(status, 101, "{profile}: {head}");
        let mut io = raw.into_io();
        let mut bytes = Vec::new();
        let ready = pg_startup_on(&mut io, &database, &mut bytes).await;
        assert_eq!(pg_error(&ready), None, "{profile}");
        assert_eq!(ready.last().map(|m| m.tag), Some(b'Z'), "{profile}");
        let read = pg_query(&mut io, "SELECT v AS secret_column FROM t", &mut bytes).await;
        assert_eq!(pg_error(&read), None, "{profile}");
        // A write: held until the person approves it, then run once.
        let delete = format!("DELETE FROM t WHERE id = {id}");
        let held = {
            let delete = delete.clone();
            tokio::spawn(async move {
                let mut bytes = Vec::new();
                let got = pg_query(&mut io, &delete, &mut bytes).await;
                (io, got)
            })
        };
        let approval = pending_approval(&mut w.ana).await;
        match w
            .ana
            .approval_sealed_statement(approval)
            .await
            .expect("opened")
        {
            Some(SealedStatement::Opened(opened)) => {
                assert_eq!(opened.statement(), delete.as_bytes());
            }
            other => panic!("the sealed statement: {other:?}"),
        }
        let view = w
            .ana
            .find_approval(&approval.to_string())
            .await
            .expect("listed");
        w.ana
            .decide_approval(approval, true, None, &view.request_digest)
            .await
            .expect("approve");
        let (io, got) = held.await.expect("the held statement");
        assert_eq!(pg_error(&got), None, "{profile}: the approved DELETE ran");
        deleted += 1;
        if let Some(d) = &db {
            assert_eq!(d.count().await, 3 - deleted, "{profile}: one row gone");
        }
        drop(io);
        let tap = w.bridge.tapped()[before..].to_vec();
        assert!(!tap.is_empty(), "{profile}: through the bridge");
        assert!(!contains(&tap, password.as_bytes()), "{profile}");
        if profile == "pg-pinned" {
            for clear in [b"secret_column".as_slice(), role.as_bytes(), b"DELETE"] {
                assert!(
                    !contains(&tap, clear),
                    "{} crossed the bridge in clear",
                    String::from_utf8_lossy(clear)
                );
            }
        } else {
            // `none`: the SQL crosses the bridge host (risk 140); the
            // password never does.
            assert!(contains(&tap, b"secret_column"));
        }
    }
    w.ana
        .verify_audit()
        .await
        .expect("the chain verifies, bridge and Postgres claims and all");
    drop(attached);
    if let Some(d) = db.as_mut() {
        d.drop_all().await;
    }
}

/// The first approval the person has pending.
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
