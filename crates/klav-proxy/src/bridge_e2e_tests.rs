//! Private bridges end to end (ADR 0058 §2.2–§2.5, §3.1, §3.3; layer 5): a
//! real `klav-server`; the person's client turning the account's
//! `private_bridges` switch on, approving a bridge with its keyless grant
//! and signing the proxy's grant `v: 7` with the bridge and its profiles; a
//! sandbox claimed on the proxy's channel; and a mock `klav-bridge`: an
//! in-process `h2::server` that dials the channel, attaches with a signed
//! request, and relays each Extended CONNECT stream to a local service,
//! recording every byte it relays (what a compromised bridge host sees).
//!
//! The WebSocket and Postgres tests also run with the **real** `klav-bridge`
//! (its library: the same `serve` loop as its binary, layer 6) in place of
//! the mock, with a tap in front of each target recording what it relays.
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
use klav_proto::agent::{
    BridgeGrant, BridgeProfileTarget, OAuthProfile, ProxyProfile, TunnelProfile,
};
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
use crate::oauth_e2e_tests::{self, Provider as OAuthProvider};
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
    pub(crate) keys: IdentityKeyPair,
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
            None => channel_key(dial, how.classical),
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

/// The real `klav-bridge` serving a [`MockBridge`]'s identity and TCP
/// targets ([`MockBridge::run_real`]); stopped (drained) when dropped.
pub(crate) struct RealBridge {
    #[cfg_attr(
        not(all(feature = "enclave-testkit", feature = "nitro-parent")),
        allow(dead_code)
    )]
    stop: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<klav_bridge::daemon::Outcome>>,
}

impl RealBridge {
    /// Stops it (a drain, as on `SIGTERM`) and returns how it ended.
    #[cfg_attr(
        not(all(feature = "enclave-testkit", feature = "nitro-parent")),
        allow(dead_code)
    )]
    pub(crate) async fn stop(mut self) -> klav_bridge::daemon::Outcome {
        self.stop.send_replace(true);
        self.task
            .take()
            .expect("running")
            .await
            .expect("the bridge's task")
    }
}

impl Drop for RealBridge {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// A TCP tap in front of `to`, recording both directions into `tap`: what
/// the bridge host relays.
pub(crate) async fn tap_in_front(to: SocketAddr, tap: Arc<Mutex<Vec<u8>>>) -> SocketAddr {
    async fn pump<R, W>(mut from: R, mut to: W, tap: Arc<Mutex<Vec<u8>>>)
    where
        R: tokio::io::AsyncRead + Unpin,
        W: tokio::io::AsyncWrite + Unpin,
    {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match from.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    tap.lock().expect("lock").extend_from_slice(&buf[..n]);
                    if to.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = to.shutdown().await;
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let Ok(up) = tokio::net::TcpStream::connect(to).await else {
                continue;
            };
            let (r1, w1) = tcp.into_split();
            let (r2, w2) = up.into_split();
            tokio::spawn(pump(r1, w2, Arc::clone(&tap)));
            tokio::spawn(pump(r2, w1, Arc::clone(&tap)));
        }
    });
    addr
}

impl MockBridge {
    /// Runs the real `klav-bridge` with this bridge's identity, serving its
    /// [`Local::Tcp`] targets (each behind a tap into [`MockBridge::tapped`])
    /// from a checked `targets.json` model, dialing `dial` by its name.
    pub(crate) async fn run_real(&self, dial: &Dial) -> RealBridge {
        use klav_bridge::targets::{Kind as TargetKind, Target, TargetsFile};
        let locals: Vec<(String, Local)> = self
            .targets
            .lock()
            .expect("lock")
            .iter()
            .map(|(n, l)| (n.clone(), l.clone()))
            .collect();
        let mut file = TargetsFile::default();
        for (name, local) in locals {
            let Local::Tcp(kind, addr) = local else {
                continue;
            };
            let tapped = tap_in_front(addr, Arc::clone(&self.tap)).await;
            file.upsert(Target {
                name,
                kind: if kind == "pg" {
                    TargetKind::Pg
                } else {
                    TargetKind::Http
                },
                addr: tapped.to_string(),
                enabled: true,
                max_streams: klav_bridge::targets::DEFAULT_MAX_STREAMS,
                require_tls: false,
            });
        }
        let served = klav_bridge::streams::Served::new(&file).expect("the bridge's targets");
        let descriptor = klav_core::crypto::bridge::BridgeDescriptor {
            account: dial.account,
            proxy: dial.proxy,
            bridge: self.id,
            proxy_pin: dial.pin,
            proxy_url: format!("tls://{}:443", dial.name),
        };
        let proxy = klav_bridge::tunnel::Proxy::new(descriptor)
            .expect("a named proxy")
            .connecting_to(dial.addr);
        // The same keys, through their `kag1_` form.
        let keys = klav_core::crypto::agent::decode_agent_secret(
            &klav_core::crypto::agent::encode_agent_secret(&self.keys),
        )
        .expect("keys");
        let (stop, stopped) = watch::channel(false);
        let task = tokio::spawn(klav_bridge::daemon::run(
            klav_bridge::daemon::Bridge {
                keys,
                proxy,
                served: Arc::new(served),
                timing: klav_bridge::daemon::Timing::default(),
                status: None,
            },
            stopped,
        ));
        RealBridge {
            stop,
            task: Some(task),
        }
    }
}

/// A bridge attached for a test: the mock's session, or the real bridge.
#[allow(dead_code)]
pub(crate) enum Attachment {
    Mock(Attached),
    Real(RealBridge),
}

/// A new channel key for `dial`'s proxy, and its SPKI digest: offering the
/// hybrid post-quantum group, or only the classical X25519.
pub(crate) fn channel_key(dial: &Dial, classical: bool) -> (Arc<rustls::ClientConfig>, [u8; 32]) {
    let signer = TlsSigner::channel_key();
    let digest = signer.spki_sha256();
    let mut config = klav_forward::channel::client_config(signer, dial.pin).expect("client config");
    if classical {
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
    /// Both hosted callbacks feed the same account counter.
    pub(crate) traffic: Option<Arc<AtomicUsize>>,
    /// One rotating OAuth profile whose token endpoint itself crosses the
    /// bridge (`lan-oauth`).
    pub(crate) oauth: bool,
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
    pub(crate) t3: Agent,
    pub(crate) state: Arc<ProxyState>,
    pub(crate) addr: SocketAddr,
    /// The proxy's loopback listener (a program on this machine).
    pub(crate) local_port: u16,
    pub(crate) proxy_id: AgentId,
    /// The grant as last signed, but its issuers.
    pub(crate) request: ItemGrantRequest,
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
    /// The OAuth provider behind `lan-oauth`, when [`Setup::oauth`].
    pub(crate) oauth: Option<OAuthProvider>,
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
        caller_only: false,
        oauth: None,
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
        caller_only: false,
        oauth: None,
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

/// Adds the rotating OAuth item, profile, rule and bridge target of
/// [`Setup::oauth`]. Both the API calls and the token endpoint cross the same
/// private bridge target; TLS terminates only at the LAN service.
async fn oauth_lan_grant(ana: &mut Unlocked, bridge: &MockBridge, grant: &mut Grant) {
    let vault = ana.find_vault("Personal").expect("vault");
    let project = ana.find_project(vault, "General").expect("project");
    let token_url = "bridge://home-lan/lan-oauth/oauth/token";
    let mut item = oauth_e2e_tests::oauth_item("client_secret_basic");
    item.field_mut("token_url")
        .expect("token_url")
        .set_value(token_url)
        .expect("set token url");
    let loc = ana
        .add_item(vault, project, &item)
        .await
        .expect("oauth item");
    let pin = fixture_pin();
    let tls = BridgeTls::PinnedSpki {
        sni: API.into(),
        spki_sha256: pin,
    };
    let mut profile = bridge_profile(
        "lan-oauth",
        Some(loc.item),
        API,
        bridge.id,
        "lan-oauth",
        tls.clone(),
    );
    profile.oauth = Some(OAuthProfile {
        grant_type: klav_core::model::oauth::OAuthGrantType::RefreshToken,
        token_url: token_url.into(),
        token_bridge: Some(BridgeProfileTarget {
            bridge_agent_id: bridge.id,
            target: "lan-oauth".into(),
            tls,
        }),
        token_auth_method: klav_core::model::oauth::OAuthTokenAuthMethod::ClientSecretBasic,
        rotating_refresh: true,
        extra_params: Default::default(),
        min_ttl_secs: 60,
        max_ttl_secs: 3600,
    });
    grant.profiles.push(profile);
    grant.items.push(loc);
    grant.rules.push(proxy_rule(
        Effect::Allow,
        Scope {
            items: vec![loc.item],
            domains: domains(&[API]),
            methods: methods(&["GET"]),
            path_prefixes: vec![
                PathPrefix::parse("/v1").expect("prefix"),
                // Deliberately signed so the bridge token-endpoint isolation
                // test is not vacuous: without the proxy-side endpoint match,
                // this path would pass policy and reach the LAN provider.
                PathPrefix::parse("/oauth/token").expect("prefix"),
            ],
            ..Scope::default()
        },
    ));
    let targets = &mut grant.bridges[0].targets;
    targets.push("lan-oauth".to_owned());
    targets.sort();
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
    if setup.oauth {
        assert!(
            ana.turn_oauth_profiles_on()
                .await
                .expect("oauth switch")
                .oauth_profiles
        );
    }
    let bridge = approved_bridge(&server, &mut ana, proxy_id, "home-lan").await;
    let mut grant = lan_grant(&mut ana, &bridge, setup.max_streams).await;
    if setup.oauth {
        oauth_lan_grant(&mut ana, &bridge, &mut grant).await;
    }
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
    let signed = ItemGrantRequest {
        items: grant.items,
        profiles: grant.profiles,
        policy: Policy {
            rules,
            expires_at: None,
        },
        issuers: Vec::new(),
        local_clients: Vec::new(),
        bridges: grant.bridges,
        callers: Vec::new(),
    };
    let report = ana
        .grant_items(proxy_id, signed.clone(), &pairing)
        .await
        .expect("grant v: 7");
    assert!(report.complete());
    let mut t3 = register(&server, &dir, "t3-code").await;
    let mut sandbox_profiles: Vec<&str> = if setup.pg.is_some() {
        vec!["lan-pinned", "pg-off", "pg-pinned", "qwen4"]
    } else {
        PROFILES.to_vec()
    };
    if setup.oauth {
        sandbox_profiles.push("lan-oauth");
    }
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
    let oauth = if setup.oauth {
        Some(OAuthProvider::start(true).await)
    } else {
        None
    };
    if let Some(provider) = &oauth {
        bridge.serve("lan-oauth", Local::Tcp("http", local(provider.port())));
    }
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
        |s| {
            let s = s.with_tunnel_client(crate::tunnel_e2e_tests::tunnel_client());
            if let Some(traffic) = setup.traffic {
                let count = Arc::new(move |n| {
                    traffic.fetch_add(n, Ordering::Relaxed);
                });
                s.with_tunnel_bytes(count.clone()).with_bridge_bytes(count)
            } else {
                s
            }
        },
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
        t3,
        state,
        addr,
        local_port: port,
        proxy_id,
        request: signed,
        package,
        key,
        bridge,
        dial,
        plain,
        tls,
        ws,
        oauth,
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

    /// The mock bridge attached, or the real `klav-bridge` running and
    /// attached, with the same identity and targets.
    pub(crate) async fn attach_any(&self, real: bool) -> Attachment {
        if real {
            let bridge = self.bridge.run_real(&self.dial).await;
            self.ready().await;
            Attachment::Real(bridge)
        } else {
            Attachment::Mock(self.attach().await)
        }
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

    /// The person signs the proxy's grant again, changed by `change`, with
    /// the issuers it has now; the proxy takes it at once.
    pub(crate) async fn regrant(&mut self, change: impl FnOnce(&mut ItemGrantRequest)) {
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

    /// A call from a program on this machine through the loopback
    /// listener, its head read: it stays open while its answer streams.
    pub(crate) async fn local_stream(&self, path: &str) -> LocalStream {
        let mut io = tokio::net::TcpStream::connect(local(self.local_port))
            .await
            .expect("connect");
        io.write_all(
            format!(
                "GET {path} HTTP/1.1\r\nhost: 127.0.0.1:{}\r\n\r\n",
                self.local_port
            )
            .as_bytes(),
        )
        .await
        .expect("send");
        let mut head = Vec::new();
        let read = async {
            let mut b = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if io.read(&mut b).await.unwrap_or(0) == 0 {
                    break;
                }
                head.push(b[0]);
            }
        };
        tokio::time::timeout(10 * SECOND, read)
            .await
            .expect("a head in time");
        let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
        assert!(head.starts_with("http/1.1 200"), "{path}: {head}");
        LocalStream { io }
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

/// A local caller's open answer.
pub(crate) struct LocalStream {
    io: tokio::net::TcpStream,
}

impl LocalStream {
    /// Whether the proxy ended it within `wait`.
    pub(crate) async fn closed_within(&mut self, wait: Duration) -> bool {
        let mut buf = [0u8; 1024];
        tokio::time::timeout(wait, async {
            loop {
                match self.io.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
            }
        })
        .await
        .is_ok()
    }
}

/// How many `bridge.connected` events a log holds.
fn connected(log: &[klav_client::audit::LogLine]) -> usize {
    log.iter()
        .filter(|l| l.action == "bridge.connected")
        .count()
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

/// ADR 0058 §2.2–§2.3, T347–T348: a bridge attaches only over the hybrid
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
    // Only targets its grant does not list (one it lists beside them is
    // served alone: `taking_one_target_off_the_grant_cuts_only_its_streams`).
    let more = w
        .bridge
        .attach_with(
            &w.dial,
            How {
                targets: Some(vec!["router".into()]),
                ..How::default()
            },
        )
        .await;
    assert_eq!((more.status, more.code.as_str()), (403, "klav_not_allowed"));
    // Signed (and addressed) for another channel than the one it dialed:
    // a stolen attach never moves to another channel (T347).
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
    let boot = w
        .state
        .bridges()
        .boot_id()
        .to_str()
        .expect("ascii")
        .to_owned();
    assert!(
        attached
            .head
            .contains(&format!("x-klav-enclave-boot: {boot}")),
        "{}",
        attached.head
    );
    assert!(attached.head.contains("upgrade: klav-bridge/1"));
    w.ready().await;
    // The failover probe (ADR 0058 §2.5 step 3): the same boot ID, read
    // without attaching; the live bridge, the log and the server untouched.
    let probe = |config: Arc<rustls::ClientConfig>, query: &'static str| {
        let addr = w.addr;
        async move {
            let name = rustls::pki_types::ServerName::try_from(CHANNEL.to_owned()).expect("name");
            let mut raw = Raw::named(&config, addr, name).await.expect("handshake");
            raw.send(
                format!("GET /_klav/bridge/boot?{query} HTTP/1.1\r\nhost: {CHANNEL}\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .expect("send");
            raw.whole(5 * SECOND).await.expect("an answer")
        }
    };
    let channel = "channel=bridge-proxy.test";
    for config in [channel_key(&w.dial, false).0, Arc::clone(&attached.key.0)] {
        let (status, head, body) = probe(config, channel).await;
        assert_eq!(status, 200, "{head}{body}");
        assert!(body.is_empty(), "{body}");
        assert!(
            head.contains(&format!("x-klav-enclave-boot: {boot}")),
            "{head}"
        );
    }
    let (status, _, body) = probe(channel_key(&w.dial, true).0, channel).await;
    assert_eq!(
        (status, error_of(&body).as_str()),
        (426, "klav_pq_required")
    );
    let (status, _, body) = probe(Arc::clone(&w.key), channel).await;
    assert_eq!(
        (status, error_of(&body).as_str()),
        (403, "klav_not_allowed")
    );
    let (status, _, _) = probe(channel_key(&w.dial, false).0, "channel=other-proxy.test").await;
    assert_eq!(status, 403);
    assert!(w.state.bridges().is_ready(w.bridge.id));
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
    assert_eq!(connected(&log), 1, "{actions:?}");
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

/// ADR 0058 §2.3, T349: a live bridge's key reaches none of the sandbox's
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

/// ADR 0058 §3.1, T346: a credential reaches a LAN service through the
/// bridge only inside TLS the proxy terminates: the bridge relays nothing
/// but ciphertext (no value, header, path or body). A pin the service's key
/// does not match, and a name the roots do not vouch for, are refused
/// before anything is sent; `verify-full` with the roots works.
#[tokio::test(flavor = "multi_thread")]
async fn a_credential_crosses_the_bridge_only_inside_tls_the_proxy_terminates() {
    let mut w = world(Setup::default()).await;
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
    // A credentialed profile whose route says `none` in memory (tampered
    // after its load): refused before a stream opens, not a byte sent
    // (audit A6).
    let mut tampered = w
        .state
        .profiles()
        .get("lan-pinned")
        .expect("profile")
        .clone();
    let mut route = tampered.bridge.clone().expect("a bridge route");
    route.tls = Some(crate::profiles::RouteTls::Off);
    tampered.bridge = Some(route.clone());
    let relayed = w.bridge.tapped().len();
    let refused = crate::bridge::http_call(
        &w.state,
        &tampered,
        &route,
        None,
        crate::bridge::HttpRequest {
            method: axum::http::Method::GET,
            target: "/v1/echo".into(),
            headers: axum::http::HeaderMap::new(),
            body: crate::proxy::CountedBody::empty(),
        },
    )
    .await;
    assert!(matches!(
        refused,
        Err(crate::errors::ProxyError::UpstreamBlocked(
            crate::errors::Blocked::Certificate
        ))
    ));
    assert_eq!(w.bridge.tapped().len(), relayed, "not a byte sent");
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
    // A change of the credentials keeps the bridges (`held_request`): the
    // grant signed again still lists the bridge, which stays attached and
    // serves.
    let prepared = w
        .ana
        .prepare_proxy_revoke("LAN Wrong")
        .await
        .expect("prepare revoke");
    let report = w.ana.commit_proxy_change(prepared).await.expect("revoke");
    assert!(report.granted, "{report:?}");
    w.state.refresh().await.expect("refresh");
    assert!(w.state.bridge_grant(w.bridge.id).await.is_some());
    assert!(w.state.profiles().get("lan-wrong").is_none());
    assert!(w.state.bridges().is_ready(w.bridge.id));
    let (status, _, body) = w.get("/lan-pinned/v1/echo").await;
    assert_eq!(status, 200, "{body}");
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

/// ADR 0058 §3.3, §4, T352: a credential-less profile streams SSE through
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

/// ADR 0058 §2.3, audits A4 and A11, T353: eight streams whose reader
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

/// ADR 0058 §2.3 step 7, T346: the same instance reconnecting supersedes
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
    // An older connection of the same instance: refused before the
    // server is asked, so a stale retry logs no `bridge.connected`.
    let logged = connected(&w.log().await);
    let stale = w.bridge.attach_seq(&w.dial, How::default(), 1).await;
    assert_eq!(
        (stale.status, stale.code.as_str()),
        (409, "klav_bridge_conflict")
    );
    assert!(w.state.bridges().is_ready(w.bridge.id));
    assert_eq!(connected(&w.log().await), logged, "nothing logged");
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

/// ADR 0058 §2.3, §2.5, T346, T349: pausing the bridge cuts its open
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
    websocket_over_the_bridge(false).await;
}

/// [`a_websocket_tunnel_runs_over_the_bridge_and_ends_with_it`] through the
/// real `klav-bridge` (layer 6).
#[tokio::test(flavor = "multi_thread")]
async fn a_websocket_tunnel_runs_over_the_real_klav_bridge() {
    websocket_over_the_bridge(true).await;
}

async fn websocket_over_the_bridge(real: bool) {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;
    let w = world(Setup::default()).await;
    let attached = w.attach_any(real).await;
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
    postgres_over_the_bridge(false).await;
}

/// [`postgres_runs_over_the_bridge_with_pinned_tls_and_without`] through the
/// real `klav-bridge` (layer 6): its `pg` targets take only `pg` streams.
#[tokio::test(flavor = "multi_thread")]
async fn postgres_runs_over_the_real_klav_bridge() {
    postgres_over_the_bridge(true).await;
}

async fn postgres_over_the_bridge(real: bool) {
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
    let traffic = Arc::new(AtomicUsize::new(0));
    let mut w = world(Setup {
        pg: Some(pg),
        traffic: Some(Arc::clone(&traffic)),
        ..Setup::default()
    })
    .await;
    assert!(w.state.pg().guard_on(), "the refresh read the switch");
    let attached = w.attach_any(real).await;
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
        let start = traffic.load(Ordering::Relaxed);
        let relayed = w.bridge.tapped().len();
        let read = pg_query(&mut io, "SELECT v AS secret_column FROM t", &mut bytes).await;
        assert_eq!(pg_error(&read), None, "{profile}");
        let wire_bytes = w.bridge.tapped().len() - relayed;
        assert!(wire_bytes > 0);
        assert_eq!(
            traffic.load(Ordering::Relaxed) - start,
            wire_bytes,
            "{profile}: counted once"
        );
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
            // `none`: the SQL crosses the bridge host (risk 148); the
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

/// Audit A1 of layer 5: the bridge advertises 8 streams while its grant
/// allows 64. With 8 held, three rounds of 12 calls at once each wait for
/// a slot of the proxy's own and get `503 klav_bridge_busy`; none is queued
/// in `h2` past the bridge's limit, so no reset adds up to a
/// `GOAWAY(ENHANCE_YOUR_CALM)`: the bridge stays attached, its held
/// streams alive, and a slot given back serves a call.
#[tokio::test(flavor = "multi_thread")]
async fn a_bridge_never_gets_more_streams_than_it_takes() {
    use crate::bridge::{Kind, open};
    let w = world(Setup {
        max_streams: Some(64),
        ..Setup::default()
    })
    .await;
    w.bridge.serve("lan-pinned", Local::Echo);
    let attached = w
        .bridge
        .attach_with(
            &w.dial,
            How {
                max_streams: Some(8),
                ..How::default()
            },
        )
        .await;
    assert_eq!(attached.status, 101, "{}", attached.head);
    w.ready().await;
    let mut timings = w.state.bridges().timings();
    timings.open = Duration::from_millis(300);
    w.state.bridges().set_timings(timings);
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(
            open(&w.state, w.bridge.id, "lan-pinned", Kind::Http, None)
                .await
                .expect("one of the bridge's 8"),
        );
    }
    for round in 0..3 {
        let calls = (0..12).map(|_| w.get("/qwen4/v1/models"));
        for (status, head, body) in futures_util::future::join_all(calls).await {
            assert_eq!(
                (status, error_of(&body).as_str()),
                (503, "klav_bridge_busy"),
                "round {round}: {head}{body}"
            );
        }
        assert!(
            w.state.bridges().is_ready(w.bridge.id),
            "round {round}: the bridge stays attached"
        );
        // The channel's connections of the round close before the next.
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    let session = attached.session.as_ref().expect("a session");
    assert!(!session.ended(), "the bridge's connection lives");
    held.pop();
    let mut alive = 0;
    for stream in &mut held {
        let echoed = tokio::time::timeout(2 * SECOND, async {
            stream.write_all(b"still here").await.ok()?;
            let mut got = [0u8; 10];
            stream.read_exact(&mut got).await.ok()?;
            (&got == b"still here").then_some(())
        })
        .await;
        if matches!(echoed, Ok(Some(()))) {
            alive += 1;
        }
    }
    assert_eq!(alive, 7, "every held stream lives");
    let (status, _, body) = w.get("/qwen4/v1/models").await;
    assert_eq!((status, body.as_str()), (200, "ok"));
    drop((held, attached));
}

/// Audit A3 of layer 5: the person pauses only the issuer `t3-code`, not
/// the bridge. Its sandbox's call through the bridge gets `423
/// klav_agents_paused`, and only its calls are cut: the bridge stays
/// attached, and a program on this machine keeps its stream through it.
#[tokio::test(flavor = "multi_thread")]
async fn pausing_only_an_issuer_keeps_the_bridge_for_everyone_else() {
    let mut w = world(Setup::default()).await;
    let attached = w.attach().await;
    let mut session = attached.session.expect("a session");
    let mut local = w.local_stream("/qwen4/v1/sse").await;
    let issuer = w.t3.id();
    w.ana
        .pause_agents(Some(issuer), real_now() + 3_600_000)
        .await
        .expect("pause the issuer");
    let (status, _, body) = w.get("/qwen4/v1/models").await;
    assert_eq!(
        (status, error_of(&body).as_str()),
        (423, "klav_agents_paused"),
        "{body}"
    );
    assert!(w.state.bridges().is_ready(w.bridge.id), "still attached");
    assert!(!session.ends_within(SECOND).await, "the bridge stays");
    assert!(
        !local.closed_within(2 * SECOND).await,
        "the local caller's stream goes on"
    );
    let (status, _, body) = w.get("/qwen4/v1/models").await;
    assert_eq!(status, 423, "{body}");
    w.ana.resume_agents(Some(issuer)).await.expect("resume");
    let (status, _, body) = w.get("/qwen4/v1/models").await;
    assert_eq!((status, body.as_str()), (200, "ok"));
}

/// A second credential-less target on the world's bridge.
const SPARE: &str = "spare.lan.test";

fn add_spare(request: &mut ItemGrantRequest, bridge: AgentId) {
    request.bridges[0].targets.push("spare".into());
    request.bridges[0].targets.sort();
    request.profiles.push(ProxyProfile {
        request_timeout_secs: Some(300),
        ..bridge_profile("spare", None, SPARE, bridge, "spare", BridgeTls::Off)
    });
    request.policy.rules.push(proxy_rule(
        Effect::Allow,
        Scope {
            bridge_targets: vec![BridgeTargetRef::new(bridge, "spare").expect("target")],
            domains: domains(&[SPARE]),
            methods: methods(&["GET"]),
            path_prefixes: vec![PathPrefix::parse("/v1").expect("prefix")],
            ..Scope::default()
        },
    ));
}

fn remove_spare(request: &mut ItemGrantRequest) {
    request.bridges[0].targets.retain(|t| t != "spare");
    request.profiles.retain(|p| p.name != "spare");
    let spare = domains(&[SPARE]);
    request.policy.rules.retain(|r| r.scope.domains != spare);
}

/// Audit A4 of layer 5 (ADR 0058 §2.3 step 3): the grant and the attach
/// cover `qwen4` and `spare`, each with a stream open. The person takes
/// only `spare` off the grant: its stream is cut, `qwen4`'s goes on, the
/// bridge stays; the bridge reattaching with the same targets is accepted
/// and serves `qwen4` but not `spare`. Taking the bridge itself off the
/// grant cuts every stream and closes it.
#[tokio::test(flavor = "multi_thread")]
async fn taking_one_target_off_the_grant_cuts_only_its_streams() {
    use crate::bridge::{Kind, open};
    let mut w = world(Setup::default()).await;
    let mut timings = w.state.bridges().timings();
    timings.grace = Duration::from_millis(500);
    w.state.bridges().set_timings(timings);
    let bridge = w.bridge.id;
    w.bridge
        .serve("spare", Local::Tcp("http", local(w.plain.port)));
    w.regrant(|r| add_spare(r, bridge)).await;
    let attached = w.attach().await;
    let mut qwen = w.local_stream("/qwen4/v1/sse").await;
    let mut spare = w.local_stream("/spare/v1/sse").await;
    w.regrant(remove_spare).await;
    assert!(
        spare.closed_within(3 * SECOND).await,
        "spare's stream is cut"
    );
    assert!(!qwen.closed_within(SECOND).await, "qwen4's stream goes on");
    assert!(w.state.bridges().is_ready(bridge), "the bridge stays");
    assert!(w.state.bridges().serves(bridge, "qwen4"));
    assert!(!w.state.bridges().serves(bridge, "spare"));
    assert!(matches!(
        open(&w.state, bridge, "spare", Kind::Http, None).await,
        Err(crate::errors::ProxyError::BridgeOffline)
    ));
    // The bridge's `targets.json` still exposes `spare`: its attach names
    // it, and is accepted for `qwen4` alone.
    let again = w.attach().await;
    assert!(
        qwen.closed_within(5 * SECOND).await,
        "the superseded connection's stream ends"
    );
    let (status, _, body) = w.get("/qwen4/v1/models").await;
    assert_eq!((status, body.as_str()), (200, "ok"));
    assert!(matches!(
        open(&w.state, bridge, "spare", Kind::Http, None).await,
        Err(crate::errors::ProxyError::BridgeOffline)
    ));
    // The bridge itself off the grant: every stream cut, the bridge
    // closed. What stays is one public profile.
    let mut session = again.session.expect("a session");
    let mut qwen = w.local_stream("/qwen4/v1/sse").await;
    let ws_item = w.request.items[0];
    w.regrant(|r| {
        r.issuers.clear();
        r.bridges.clear();
        r.items = vec![ws_item];
        r.profiles = vec![ProxyProfile {
            bridge: None,
            ..bridge_profile(
                "northflank",
                Some(ws_item.item),
                "upstream.test",
                bridge,
                "unused",
                BridgeTls::Off,
            )
        }];
        r.policy.rules = vec![
            proxy_rule(
                Effect::Allow,
                Scope {
                    items: vec![ws_item.item],
                    domains: domains(&["upstream.test"]),
                    methods: methods(&["GET"]),
                    path_prefixes: vec![PathPrefix::parse("/v1").expect("prefix")],
                    ..Scope::default()
                },
            ),
            Rule::new(Permission::Reveal, Effect::Deny),
            Rule::new(Permission::Inject, Effect::Deny),
            Rule::new(Permission::Fill, Effect::Deny),
        ];
    })
    .await;
    assert!(qwen.closed_within(3 * SECOND).await, "its stream is cut");
    assert!(
        session.ends_within(3 * SECOND).await,
        "the bridge is closed"
    );
    assert!(w.state.bridges().live(bridge).is_none());
    drop(attached);
}

/// Audit A5 of layer 5: a claim and an attach with one channel key never
/// both win it. The claim is held after its key is on record and before
/// the server logs it; an attach with that key meanwhile is refused (the
/// key is decided under the store's lock), and the claim then goes
/// through. A live bridge's key never claims.
#[tokio::test(flavor = "multi_thread")]
async fn a_claim_and_an_attach_never_both_take_one_key() {
    let mut w = world(Setup::default()).await;
    let started = issuer_api::start(&mut w.t3, w.local_port, &request("chat-2", &PROFILES))
        .await
        .expect("start");
    let second = decode_package(&started.package).expect("package");
    let (config, digest) = channel_key(&w.dial, false);
    let (reached, go) = (
        Arc::new(tokio::sync::Notify::new()),
        Arc::new(tokio::sync::Notify::new()),
    );
    w.state
        .hold_before_claim_log(Arc::clone(&reached), Arc::clone(&go));
    let claim = async {
        let mut raw = Raw::with(&config, w.addr).await;
        raw.send(&claim_request(&second)).await.expect("send");
        raw.answer(15 * SECOND).await.expect("claim answer")
    };
    let attach = async {
        reached.notified().await;
        let attached = w
            .bridge
            .attach_with(
                &w.dial,
                How {
                    key: Some((Arc::clone(&config), digest)),
                    ..How::default()
                },
            )
            .await;
        go.notify_one();
        attached
    };
    let ((claim_status, claim_body), attached) = tokio::join!(claim, attach);
    assert_eq!(
        (attached.status, attached.code.as_str()),
        (403, "klav_not_allowed"),
        "{}",
        attached.head
    );
    assert_eq!(claim_status, 200, "{claim_body}");
    assert!(w.state.bridges().live(w.bridge.id).is_none());
    // And the other way: a live bridge's key never claims.
    let live = w.attach().await;
    let mut raw = Raw::with(&live.key.0, w.addr).await;
    raw.send(&claim_request(&w.package)).await.expect("send");
    let (status, body) = raw.answer(5 * SECOND).await.expect("an answer");
    assert_eq!(
        (status, error_of(&body).as_str()),
        (403, "klav_not_allowed")
    );
    assert!(w.state.bridges().is_ready(w.bridge.id));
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

/// ADR 0059 §4 and ADR 0058 §3: a rotating OAuth token endpoint can itself
/// be a private-bridge target. The exchange never leaves the proxy directly:
/// the bridge relays only TLS ciphertext, while the LAN provider receives
/// the signed form and the API receives the minted bearer.
#[tokio::test(flavor = "multi_thread")]
async fn an_oauth_token_endpoint_crosses_the_private_bridge_inside_tls() {
    let w = world(Setup {
        oauth: true,
        ..Setup::default()
    })
    .await;
    let _attached = w.attach().await;
    let (status, head, body) = w.get("/lan-oauth/v1/data").await;
    assert_eq!(status, 200, "{head}{body}");
    let provider = w.oauth.as_ref().expect("oauth provider");
    let token = provider.token_requests();
    assert_eq!(token.len(), 1, "{token:?}");
    assert!(token[0].body.contains("grant_type=refresh_token"));
    assert!(token[0].body.contains("refresh_token=rt-1"));
    let api = provider
        .seen()
        .into_iter()
        .find(|r| r.target == "/v1/data")
        .expect("the API call");
    assert_eq!(api.authorization.as_deref(), Some("Bearer access-1"));

    // A second immediate call uses the RAM token: exactly one token exchange
    // crossed the bridge.
    let (status, _, body) = w.get("/lan-oauth/v1/data").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(provider.token_requests().len(), 1);

    let tap = String::from_utf8_lossy(&w.bridge.tapped()).into_owned();
    for plaintext in ["rt-1", "client-secret", "access-1", "/oauth/token"] {
        assert!(
            !tap.contains(plaintext),
            "the bridge host read {plaintext} inside the TLS stream"
        );
    }
}

/// ADR 0059 §3.3: if the person reconnects the item in the narrow window
/// after the proxy's access check, the lease's `409` epoch mismatch is not
/// surfaced as a transient server failure. The proxy evicts the stale epoch,
/// reloads the fresh item and retries its authorization once.
#[tokio::test(flavor = "multi_thread")]
async fn a_lease_epoch_mismatch_reloads_the_fresh_item_and_retries_once() {
    let mut w = world(Setup {
        oauth: true,
        ..Setup::default()
    })
    .await;
    let _attached = w.attach().await;
    let (status, head, body) = w.get("/lan-oauth/v1/data").await;
    assert_eq!(status, 200, "{head}{body}");
    let provider = w.oauth.as_ref().expect("oauth provider");
    assert_eq!(provider.token_requests().len(), 1);
    let loc = w.ana.find_item("Provider OAuth").expect("oauth item");
    assert!(w.state.oauth_cache.age_cached_for_test(loc.item, 301_000));

    let reached = Arc::new(tokio::sync::Notify::new());
    let go = Arc::new(tokio::sync::Notify::new());
    w.state
        .hold_after_access(Arc::clone(&reached), Arc::clone(&go));
    let key = Arc::clone(&w.key);
    let addr = w.addr;
    let call = tokio::spawn(async move {
        let mut raw = Raw::with(&key, addr).await;
        raw.send(b"GET /lan-oauth/v1/data HTTP/1.1\r\nhost: 127.0.0.1:8790\r\n\r\n")
            .await
            .expect("send");
        raw.whole(15 * SECOND).await.expect("answer")
    });
    reached.notified().await;

    let mut item = w.ana.open_item(loc).expect("open oauth item");
    item.field_mut("oauth_epoch")
        .expect("epoch")
        .set_value("fedcba9876543210fedcba9876543210")
        .expect("new epoch");
    item.field_mut("refresh_token")
        .expect("refresh token")
        .set_value("rt-reset")
        .expect("new refresh token");
    oauth_e2e_tests::reconnect_oauth_item(&mut w.ana, &w._server, loc, &item)
        .await
        .expect("reconnect");
    go.notify_one();

    let (status, head, body) = call.await.expect("the proxied call finishes");
    assert_eq!(status, 200, "{head}{body}");
    let token = provider.token_requests();
    assert_eq!(
        token.len(),
        2,
        "one clean retry, not a second lease machine or exchange loop"
    );
    assert!(
        token[1].body.contains("refresh_token=rt-reset"),
        "{}",
        token[1].body
    );
    assert!(
        !token[1].body.contains("refresh_token=rt-2"),
        "{}",
        token[1].body
    );
}

/// ADR 0059 §4: a bridge-profile API call aimed at the token endpoint is
/// refused in the proxy before it becomes a server access. The test grant
/// deliberately allows `/oauth/token`, so disabling endpoint matching would
/// both write an `agent.access` row and reach the LAN provider.
#[tokio::test(flavor = "multi_thread")]
async fn bridge_calls_to_the_oauth_token_endpoint_are_refused_before_access() {
    let w = world(Setup {
        oauth: true,
        ..Setup::default()
    })
    .await;
    let _attached = w.attach().await;
    let accesses = oauth_e2e_tests::agent_access_count(&w._server);
    let provider = w.oauth.as_ref().expect("oauth provider");
    let seen = provider.seen().len();

    let (status, head, body) = w.get("/lan-oauth/oauth/token").await;
    assert_eq!(status, 403, "{head}{body}");
    assert!(head.contains("klav-error: klav_not_allowed"), "{head}");
    assert_eq!(
        oauth_e2e_tests::agent_access_count(&w._server),
        accesses,
        "the bridge token-endpoint call was refused before /v1/agent/access"
    );
    assert_eq!(
        provider.seen().len(),
        seen,
        "the LAN token endpoint never saw the API call"
    );
}

/// A cut after the token endpoint began its answer is still an in-flight
/// transport cut through a bridge, never proof that the rotating refresh
/// token was not consumed: the lease stays for the server's recovery.
#[tokio::test(flavor = "multi_thread")]
async fn bridge_token_cut_mid_response_leaves_the_lease_indeterminate() {
    let w = world(Setup {
        oauth: true,
        ..Setup::default()
    })
    .await;
    let _attached = w.attach().await;
    let provider = w.oauth.as_ref().expect("oauth provider");
    provider.set_token_mode(oauth_e2e_tests::TokenMode::CloseMidBody);
    let (status, head, body) = w.get("/lan-oauth/v1/data").await;
    assert_eq!(status, 502, "{head}{body}");
    assert!(head.contains("klav-error: klav_upstream_blocked"), "{head}");
    assert_eq!(provider.token_requests().len(), 1);
    let loc = w.ana.find_item("Provider OAuth").expect("oauth item");
    assert_eq!(
        oauth_e2e_tests::oauth_row_in(&w._server, loc.item),
        Some((0, "leased".to_owned()))
    );
}

/// ADR 0059 §4: the token endpoint's 64 KiB response cap and the whole
/// exchange deadline apply unchanged when the exchange crosses a private
/// bridge. The oversized fixture uses a valid short access token and an
/// unknown padding field, so only the body cap can fail the first case.
#[tokio::test(flavor = "multi_thread")]
async fn bridge_token_exchanges_enforce_the_body_cap_and_exchange_deadline() {
    let capped = world(Setup {
        oauth: true,
        ..Setup::default()
    })
    .await;
    let _attached = capped.attach().await;
    let provider = capped.oauth.as_ref().expect("oauth provider");
    provider.set_token_mode(oauth_e2e_tests::TokenMode::Oversized);
    let (status, head, body) = capped.get("/lan-oauth/v1/data").await;
    assert_eq!(status, 502, "{head}{body}");
    assert!(head.contains("klav-error: klav_upstream_blocked"), "{head}");
    assert_eq!(provider.token_requests().len(), 1);

    let stalled = world(Setup {
        oauth: true,
        ..Setup::default()
    })
    .await;
    let _attached = stalled.attach().await;
    let provider = stalled.oauth.as_ref().expect("oauth provider");
    provider.set_token_mode(oauth_e2e_tests::TokenMode::Stall);
    stalled
        .state
        .set_oauth_exchange_deadline(Duration::from_millis(200));
    let started = std::time::Instant::now();
    let (status, head, body) = stalled.get("/lan-oauth/v1/data").await;
    assert_eq!(status, 502, "{head}{body}");
    assert!(
        started.elapsed() < 5 * SECOND,
        "the bridge token exchange deadline did not fire: {:?}",
        started.elapsed()
    );
    assert_eq!(provider.token_requests().len(), 1);
    let loc = stalled.ana.find_item("Provider OAuth").expect("oauth item");
    assert_eq!(
        oauth_e2e_tests::oauth_row_in(&stalled._server, loc.item),
        Some((0, "leased".to_owned())),
        "the exchange deadline is ambiguous after the request may have been sent, so the lease is left for recovery"
    );
}

/// ADR 0059 §5.2: a caller uses a credentialed `bridge://` profile
/// exactly as a sandbox does — the call crosses the private bridge's
/// multiplexor, reaches the LAN service with the item's credential
/// injected and nothing else, and the server's log verifies with the
/// caller's attribution. The bridge's own key is refused on the caller's
/// routes, as every other role's is.
#[tokio::test(flavor = "multi_thread")]
async fn a_caller_calls_a_bridge_target_through_the_bridge() {
    let mut w = world(Setup::default()).await;
    let bridge_live = w.attach().await;
    assert!(
        w.ana
            .turn_proxy_callers_on()
            .await
            .expect("switch")
            .proxy_callers
    );
    let caller =
        crate::caller_e2e_tests::MockCaller::register(&w._server, &mut w.ana, "orchestrator").await;
    let entry = caller.entry(&["lan-pinned"], 120);
    w.regrant(|r| r.callers = vec![entry]).await;

    // The caller attaches on the channel and calls the LAN API through the
    // bridge.
    let (_conn, key, status, _) = caller.attach(&w.dial).await;
    assert_eq!(status, 200);
    let (status, _, body) = caller
        .get_with(&w.dial, &key, "/_klav/caller/lan-pinned/v1/echo")
        .await;
    assert_eq!(status, 200, "{body}");
    // The bytes crossed the bridge's relay (what it tapped grows with the
    // call: over the bridge's TLS to the target they are ciphertext), and
    // the LAN service saw the call with the item's credential — the one
    // the caller's profile injects — and nothing of a caller dimension.
    let before = w.bridge.tapped().len();
    let (status, _, _) = caller
        .get_with(&w.dial, &key, "/_klav/caller/lan-pinned/v1/echo")
        .await;
    assert_eq!(status, 200);
    assert!(
        w.bridge.tapped().len() > before,
        "the call crossed the bridge"
    );
    let seen = w.tls.requests();
    let api = seen
        .iter()
        .find(|r| r.target == "/v1/echo")
        .expect("api call");
    assert_eq!(
        api.header("authorization"),
        Some(format!("Bearer {LAN_TOKEN}").as_str())
    );
    // The bridge's key never reaches the caller's routes.
    let attached = w.attach().await;
    let (config, _) = attached.key.clone();
    let mut raw = Raw::with(&config, w.addr).await;
    raw.send(b"GET /_klav/caller/lan-pinned/v1/echo HTTP/1.1\r\nhost: 127.0.0.1:8790\r\n\r\n")
        .await
        .expect("send");
    let (status, body) = raw.answer(5 * SECOND).await.expect("an answer");
    assert_eq!(
        (status, error_of(&body).as_str()),
        (403, "klav_not_allowed"),
        "bridge key on a caller route"
    );
    let log = w.log().await;
    let access = log
        .iter()
        .rfind(|l| l.action == "agent.access" && l.domain.as_deref() == Some(API))
        .expect("the caller's call is logged");
    assert_eq!(access.outcome.as_deref(), Some("allow"));
    drop((attached, bridge_live));
}
