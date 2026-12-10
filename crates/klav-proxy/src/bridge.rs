//! Private bridges on the proxy's side (ADR 0058 §2.2–§2.5, §3.1; layer
//! 5): a `klav-bridge` on the person's LAN dials out to the proxy's channel,
//! attaches with a signed request, and the connection turns into a
//! reversed HTTP/2 connection on which the proxy is the client. Each call
//! to a bridge profile is one RFC 8441 Extended CONNECT stream to one
//! logical target; the proxy speaks HTTP/1.1, WebSocket or Postgres over
//! it, with the TLS the profile signs terminated here, so a credential
//! never crosses the bridge host in clear.
//!
//! - **Attach** ([`attach`]): `POST /_klav/bridge/attach?channel=<name>`
//!   with `Upgrade: klav-bridge/1` and the signed JSON body, refused unless
//!   the channel's key exchange was `X25519MLKEM768` (`426
//!   klav_pq_required`), the key is not a sandbox's, the bridge is in the
//!   proxy's signed `bridges`, the attach is fresh, unseen, signed by the
//!   bridge for this account, proxy, channel key and channel name, and for
//!   at least one target the grant lists: it serves the targets it attached
//!   with that the grant lists (`attached ∩ granted`). The server logs it
//!   (`bridge.connected`) before the `101`; a clone of a live bridge
//!   (another instance that still answers a `PING`) closes both and is
//!   reported (`bridge.conflict`).
//! - **The boot probe** ([`boot`]): `GET /_klav/bridge/boot?channel=<name>`
//!   answers this account's proxy's boot ID, the one its `101`s carry, and
//!   nothing else: no bridge, server call or log line is touched (ADR 0058
//!   §2.5 step 3).
//! - **The connection** ([`run`]): `128 KiB` per stream and `8 MiB` for the
//!   connection (`64 × 128 KiB`, so stalled streams never block another),
//!   a `PING` every 30 s, and the Bridge Guard every 5 s: a bridge the
//!   server says is gone or paused, one the grant no longer lists (or none
//!   of whose attached targets it still lists), or a paused proxy is closed
//!   and every call through it cut ([`crate::cuts`]). A target the grant
//!   stops listing while others stay cuts only the calls to it.
//! - **A stream** ([`open`], [`BridgeStream`]): at most `min(the grant's
//!   max_streams, 64, the bridge's SETTINGS_MAX_CONCURRENT_STREAMS)` at once
//!   and 12 per sandbox, waited for 10 s at most (`503 klav_bridge_busy`),
//!   so `h2` never queues a stream past the bridge's own limit; none when
//!   the bridge is not attached or does not serve the target (`503
//!   klav_bridge_offline`, at once).
//!
//! Nothing here is secret: the attach carries no key, the grant names
//! targets only by their logical names, and what goes through a stream is
//! either TLS the proxy terminates or a credential-less call.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use hyper_util::rt::TokioIo;
use klav_client::ClientError;
use klav_core::crypto::identity::PublicIdentity;
use klav_core::ids::{AgentId, BridgeInstanceId, SandboxId};
use klav_proto::Blob;
use klav_proto::bridge::{
    ATTACH_CLOCK_SKEW_MS, BridgeAttachRequest, BridgeAttachedRequest, BridgeConflictRequest,
    MAX_ATTACH_BODY, PATH_ATTACH, PATH_ATTACHED, PATH_BOOT, PATH_CONFLICT, UPGRADE_PROTOCOL,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio_rustls::rustls;
use zeroize::Zeroizing;

use crate::channel::{Admission, ChannelIo, Peer, fixed};
use crate::errors::{Blocked, NotAllowed, ProxyError};
use crate::profiles::{BridgeRoute, Profile, RouteTls};
use crate::proxy::{CountedBody, ProxyState};
use crate::tunnel::Outside;

/// The route a bridge attaches on.
pub const ROUTE: &str = PATH_ATTACH;
/// The route a bridge's failover probe reads the boot ID on.
pub const BOOT_ROUTE: &str = PATH_BOOT;
/// The window of each stream, both ways (ADR 0058 §2.3, audit A4).
pub const STREAM_WINDOW: u32 = 128 * 1024;
/// The connection's window: [`MAX_STREAMS`] × [`STREAM_WINDOW`], so even
/// every stream stalled at once leaves room for the others.
pub const CONNECTION_WINDOW: u32 = 8 * 1024 * 1024;
/// Streams on one bridge at once, at most (the grant's `max_streams` may
/// say fewer).
pub const MAX_STREAMS: usize = klav_proto::agent::MAX_BRIDGE_STREAMS as usize;
/// Of a bridge's streams, how many one sandbox may hold at once.
pub const SANDBOX_BRIDGE_STREAMS: usize = 12;
/// How long opening a stream may wait for a slot and the bridge's answer.
pub const OPEN_TIMEOUT: Duration = Duration::from_secs(10);
/// How often the proxy pings each bridge.
pub const PING_EVERY: Duration = Duration::from_secs(30);
/// How long a ping's answer may take before the bridge counts as gone.
pub const PING_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a live bridge has to answer the ping of a clone check.
pub const CONFLICT_PING: Duration = Duration::from_secs(2);
/// How often the Bridge Guard checks each bridge.
pub const GUARD_EVERY: Duration = Duration::from_secs(5);
/// How long a bridge has to finish the HTTP/2 handshake, settings included.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long an attach's body may take to arrive.
const ATTACH_BODY_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a superseded or drained connection keeps its streams.
const GRACE: Duration = Duration::from_secs(5);
/// How long a cut connection gets to send its `GOAWAY`.
const CUT_FLUSH: Duration = Duration::from_millis(500);
/// Nonces remembered at most; the oldest go first.
const MAX_NONCES: usize = 4096;
/// `Retry-After` of a bridge whose account or self is paused.
const PAUSED_RETRY_AFTER: &str = "30";
/// The header that carries the account's proxy's random boot ID on the
/// `101` and on the boot probe (ADR 0058 §2.5).
pub const ENCLAVE_BOOT: &str = "x-klav-enclave-boot";
/// The header naming a stream's protocol.
pub const STREAM_KIND: &str = "x-klav-stream-kind";
/// The header a bridge names its refusal of a stream with.
pub const BRIDGE_ERROR: &str = "klav-bridge-error";
/// The `:protocol` of a stream (RFC 8441).
pub const PROTOCOL: &str = "klav-bridge";
/// The `:authority` of a stream: never a real name.
pub const AUTHORITY: &str = "bridge.klav.invalid";

/// Counts bytes (Klav Cloud's egress of the day).
type ByteCount = Arc<dyn Fn(usize) + Send + Sync>;

/// What a stream carries; the bridge checks it against its target's kind
/// (T350).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// HTTP, SSE and MCP.
    Http,
    /// A WebSocket tunnel.
    Ws,
    /// A Postgres session.
    Pg,
}

impl Kind {
    /// Its `x-klav-stream-kind`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Ws => "ws",
            Self::Pg => "pg",
        }
    }
}

/// Why a bridge's connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gone {
    /// The same instance attached again with a higher `conn_seq`, or
    /// another found this one dead.
    Superseded,
    /// The proxy is stopping or draining.
    Draining,
    /// The server says it is revoked (or the server refused a call
    /// through it with `bridge_revoked`).
    Revoked,
    /// It, its account or this proxy is paused.
    Paused,
    /// The grant no longer lists it, or one of its targets.
    Removed,
    /// Another instance of it attached while it was alive (a clone).
    Conflict,
    /// It did not answer a ping in time, or its connection broke.
    Dead,
    /// Its connection ended.
    Closed,
}

impl Gone {
    /// Whether its streams may finish within a grace: only a supersede or
    /// a drain. Every other end cuts them at once.
    fn graceful(self) -> bool {
        matches!(self, Self::Superseded | Self::Draining)
    }

    fn word(self) -> &'static str {
        match self {
            Self::Superseded => "superseded",
            Self::Draining => "draining",
            Self::Revoked => "revoked",
            Self::Paused => "paused",
            Self::Removed => "removed",
            Self::Conflict => "conflict",
            Self::Dead => "dead",
            Self::Closed => "closed",
        }
    }
}

/// The waits of the bridges (tests shorten them).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Timings {
    pub(crate) open: Duration,
    pub(crate) ping_every: Duration,
    pub(crate) ping_timeout: Duration,
    pub(crate) conflict_ping: Duration,
    pub(crate) guard_every: Duration,
    pub(crate) handshake: Duration,
    pub(crate) grace: Duration,
}

impl Default for Timings {
    fn default() -> Self {
        Self {
            open: OPEN_TIMEOUT,
            ping_every: PING_EVERY,
            ping_timeout: PING_TIMEOUT,
            conflict_ping: CONFLICT_PING,
            guard_every: GUARD_EVERY,
            handshake: HANDSHAKE_TIMEOUT,
            grace: GRACE,
        }
    }
}

/// A proxy's boot ID: 16 random bytes in hex, drawn when its state is
/// made (ADR 0058 §2.5). One per account's proxy, never shared by two
/// accounts of an enclave, so it links nothing across them; a bridge whose
/// probe sees another one knows the network moved it to another proxy (a
/// failover, or a restart).
struct BootId(HeaderValue);

impl Default for BootId {
    fn default() -> Self {
        let hex: String = klav_core::crypto::random::array::<16>()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        Self(HeaderValue::from_str(&hex).unwrap_or_else(|_| HeaderValue::from_static("0")))
    }
}

/// One attached bridge connection.
pub(crate) struct Live {
    id: u64,
    pub(crate) bridge: AgentId,
    pub(crate) instance: BridgeInstanceId,
    pub(crate) conn_seq: u64,
    /// SHA-256 of its channel key's SPKI.
    pub(crate) key: [u8; 32],
    /// The targets it attached with.
    targets: Vec<String>,
    /// Those the grant lists now (`attached ∩ granted`): the only ones a
    /// stream opens to. Never empty while it is attached.
    served: Mutex<Vec<String>>,
    /// The identity the grant named when it attached.
    identity: Vec<u8>,
    send: Mutex<Option<h2::client::SendRequest<Bytes>>>,
    ready: watch::Sender<bool>,
    gone: watch::Sender<Option<Gone>>,
    streams: Arc<Semaphore>,
    shares: Mutex<HashMap<SandboxId, Arc<Semaphore>>>,
    pings: mpsc::Sender<oneshot::Sender<()>>,
    ping_requests: Mutex<Option<mpsc::Receiver<oneshot::Sender<()>>>>,
}

impl Live {
    /// Its sender, while it is attached and ready.
    fn sender(&self) -> Option<h2::client::SendRequest<Bytes>> {
        lock(&self.send).clone()
    }

    /// Whether it serves `target` now.
    fn serves(&self, target: &str) -> bool {
        lock(&self.served).iter().any(|t| t == target)
    }

    /// Serves `granted` from now on; the targets it served before and no
    /// longer does.
    fn narrow(&self, granted: Vec<String>) -> Vec<String> {
        let mut served = lock(&self.served);
        let dropped = served
            .iter()
            .filter(|t| !granted.contains(t))
            .cloned()
            .collect();
        *served = granted;
        dropped
    }

    /// Why it ended, if it did.
    fn ended(&self) -> Option<Gone> {
        *self.gone.borrow()
    }

    /// Sets why it ended, once, and drops its sender: no stream opens on it
    /// any more. Whether this call ended it.
    fn end(&self, reason: Gone) -> bool {
        let first = self.gone.send_if_modified(|was| {
            if was.is_some() {
                return false;
            }
            *was = Some(reason);
            true
        });
        lock(&self.send).take();
        first
    }

    /// Takes the sender of its handshake; `false` when it ended meanwhile.
    fn install(&self, send: h2::client::SendRequest<Bytes>) -> bool {
        let mut slot = lock(&self.send);
        if self.ended().is_some() {
            return false;
        }
        *slot = Some(send);
        drop(slot);
        self.ready.send_replace(true);
        true
    }

    /// This sandbox's share of its streams.
    fn share(&self, sandbox: SandboxId) -> Arc<Semaphore> {
        let mut shares = lock(&self.shares);
        shares.retain(|_, s| Arc::strong_count(s) > 1);
        Arc::clone(
            shares
                .entry(sandbox)
                .or_insert_with(|| Arc::new(Semaphore::new(SANDBOX_BRIDGE_STREAMS))),
        )
    }

    /// Whether it answers a ping within `within` (a clone check).
    async fn alive(&self, within: Duration) -> bool {
        let check = async {
            let mut ready = self.ready.subscribe();
            if ready.wait_for(|r| *r).await.is_err() || self.ended().is_some() {
                return false;
            }
            let (tx, rx) = oneshot::channel();
            if self.pings.try_send(tx).is_err() {
                return false;
            }
            rx.await.is_ok()
        };
        tokio::time::timeout(within, check).await.unwrap_or(false)
    }
}

/// The bridges attached to a proxy, at most one connection each.
#[derive(Default)]
pub struct Bridges {
    live: Mutex<HashMap<AgentId, Arc<Live>>>,
    /// One attach decides at a time, so two of one bridge never both win.
    attaching: tokio::sync::Mutex<()>,
    nonces: Mutex<VecDeque<(AgentId, Vec<u8>, std::time::Instant)>>,
    cap: Mutex<Option<usize>>,
    timings: Mutex<Timings>,
    /// The server's last `gone_bridges` and `paused_bridges`.
    states: Mutex<(Vec<AgentId>, Vec<AgentId>)>,
    next: AtomicU64,
    /// The TLS configuration for `verify-full` targets, built once.
    roots: OnceLock<Arc<rustls::ClientConfig>>,
    /// This proxy's boot ID.
    boot: BootId,
    /// Klav Cloud's egress count.
    bytes: Mutex<Option<ByteCount>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Bridges {
    /// Caps the distinct bridges attached at once (Klav Cloud's quota).
    pub(crate) fn set_cap(&self, cap: usize) {
        *lock(&self.cap) = Some(cap.max(1));
    }

    /// Counts every byte of every stream with `count` (Klav Cloud's egress
    /// of the day, ADR 0058 §4).
    pub(crate) fn set_bytes(&self, count: ByteCount) {
        *lock(&self.bytes) = Some(count);
    }

    pub(crate) fn timings(&self) -> Timings {
        *lock(&self.timings)
    }

    /// Other waits (tests).
    #[cfg(test)]
    pub(crate) fn set_timings(&self, timings: Timings) {
        *lock(&self.timings) = timings;
    }

    /// The `verify-full` roots (tests: a test CA, before any call).
    #[cfg(test)]
    pub(crate) fn set_roots(&self, config: Arc<rustls::ClientConfig>) {
        assert!(self.roots.set(config).is_ok(), "the roots are set once");
    }

    fn roots(&self) -> Result<Arc<rustls::ClientConfig>, ProxyError> {
        if let Some(config) = self.roots.get() {
            return Ok(Arc::clone(config));
        }
        let config = crate::pg::upstream::tls_config()
            .map_err(|_| ProxyError::UpstreamBlocked(Blocked::Certificate))?;
        Ok(Arc::clone(self.roots.get_or_init(|| config)))
    }

    /// This proxy's boot ID, as its `101`s and its boot probe write it.
    pub(crate) fn boot_id(&self) -> &HeaderValue {
        &self.boot.0
    }

    /// What the server last said of its bridges (`GET /v1/agent/me`).
    pub(crate) fn set_states(&self, gone: Vec<AgentId>, paused: Vec<AgentId>) {
        *lock(&self.states) = (gone, paused);
    }

    /// Whether the server last said `bridge` is gone or paused.
    pub(crate) fn held(&self, bridge: AgentId) -> bool {
        let states = lock(&self.states);
        states.0.contains(&bridge) || states.1.contains(&bridge)
    }

    /// Whether `bridge` is attached and serves `target` now.
    pub(crate) fn serves(&self, bridge: AgentId, target: &str) -> bool {
        self.live(bridge)
            .is_some_and(|l| l.ended().is_none() && l.serves(target))
    }

    /// The bridge `bridge`'s connection, if attached.
    pub(crate) fn live(&self, bridge: AgentId) -> Option<Arc<Live>> {
        lock(&self.live).get(&bridge).cloned()
    }

    /// The bridges attached now.
    pub(crate) fn all(&self) -> Vec<Arc<Live>> {
        lock(&self.live).values().cloned().collect()
    }

    /// Whether a bridge's attached connection has the channel key `key`.
    pub(crate) fn has_key(&self, key: &[u8; 32]) -> bool {
        lock(&self.live).values().any(|l| &l.key == key)
    }

    /// Whether the bridge is attached and ready (tests).
    #[cfg(test)]
    pub(crate) fn is_ready(&self, bridge: AgentId) -> bool {
        self.live(bridge)
            .is_some_and(|l| *l.ready.borrow() && l.ended().is_none())
    }

    /// Ends the bridge's connection for `reason`.
    pub(crate) fn end(&self, state: &ProxyState, bridge: AgentId, reason: Gone) {
        if let Some(live) = self.live(bridge) {
            self.end_live(state, &live, reason);
        }
    }

    /// Ends every bridge's connection for `reason`.
    pub(crate) fn end_all(&self, state: &ProxyState, reason: Gone) {
        for live in self.all() {
            self.end_live(state, &live, reason);
        }
    }

    /// Ends `live` for `reason`: out of the list (if it is still the
    /// bridge's), no new stream, and unless it is a supersede or a drain,
    /// every call through the bridge cut at once.
    pub(crate) fn end_live(&self, state: &ProxyState, live: &Arc<Live>, reason: Gone) {
        {
            let mut map = lock(&self.live);
            if map.get(&live.bridge).is_some_and(|l| l.id == live.id) {
                map.remove(&live.bridge);
            }
        }
        // The calls through it first, so each ends with its own reason
        // (`klav_bridge_offline`), not with its stream's error.
        if !reason.graceful() && live.ended().is_none() {
            state.cuts().cut_bridges(&[live.bridge]);
        }
        if live.end(reason) {
            tracing::info!(bridge = %live.bridge, reason = reason.word(), "private bridge closed");
        }
    }

    /// Takes `nonce` of `bridge` once within the attach window; `false` if
    /// it was seen (a replay).
    fn take_nonce(&self, bridge: AgentId, nonce: &[u8]) -> bool {
        let now = std::time::Instant::now();
        let keep = Duration::from_millis(2 * ATTACH_CLOCK_SKEW_MS + 1000);
        let mut seen = lock(&self.nonces);
        while seen
            .front()
            .is_some_and(|(_, _, at)| now.duration_since(*at) > keep)
        {
            seen.pop_front();
        }
        if seen.iter().any(|(b, n, _)| *b == bridge && n == nonce) {
            return false;
        }
        if seen.len() >= MAX_NONCES {
            seen.pop_front();
        }
        seen.push_back((bridge, nonce.to_vec(), now));
        true
    }

    /// Whether `bridge` may attach under the cap: one already attached
    /// always may (a reconnect), another while fewer are.
    fn fits(&self, bridge: AgentId) -> bool {
        let Some(cap) = *lock(&self.cap) else {
            return true;
        };
        let live = lock(&self.live);
        live.contains_key(&bridge) || live.len() < cap
    }

    /// Whether `attach` is of the instance attached now, with its
    /// `conn_seq` or an older one.
    fn stale(&self, bridge: AgentId, attach: &BridgeAttachRequest) -> bool {
        self.live(bridge).is_some_and(|old| {
            old.instance == attach.instance_id && attach.conn_seq <= old.conn_seq
        })
    }

    fn bytes(&self) -> Option<ByteCount> {
        lock(&self.bytes).clone()
    }
}

/// Where the attach leaves an accepted bridge for its connection.
pub(crate) type BridgeSlot = Arc<Mutex<Option<Pending>>>;

/// An accepted attach: the stream to come and its connection's entry.
pub(crate) struct Pending {
    pub(crate) upgrade: hyper::upgrade::OnUpgrade,
    pub(crate) live: Arc<Live>,
}

/// Why an attach is refused, as the bridge reads it.
fn refused(status: StatusCode, code: &'static str, message: &str) -> Response {
    fixed(
        status,
        code,
        message,
        "klav-bridge: retry with backoff, and stop on klav_bridge_revoked.",
    )
}

fn not_allowed(message: &str) -> Response {
    refused(StatusCode::FORBIDDEN, "klav_not_allowed", message)
}

/// `POST /_klav/bridge/attach?channel=<channel_name>` (ADR 0058 §2.3).
pub(crate) async fn attach(
    State(state): State<Arc<ProxyState>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    axum::Extension(admission): axum::Extension<Arc<Admission>>,
    req: Request,
) -> Response {
    let res = accept(&state, &peer, &admission, req).await;
    let code = res
        .headers()
        .get(crate::errors::KLAV_ERROR)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    // Only the outcome: never the body, a nonce or a target's name.
    tracing::info!(
        status = res.status().as_u16(),
        error = code,
        "private bridge attach"
    );
    res
}

/// Whether `headers` carry a browser's `Origin` or `Sec-Fetch-Site`.
fn from_a_browser(headers: &HeaderMap) -> bool {
    headers.contains_key(header::ORIGIN) || headers.contains_key("sec-fetch-site")
}

/// The one value of a header, if it has exactly one.
fn only<'a>(headers: &'a HeaderMap, name: &header::HeaderName) -> Option<&'a [u8]> {
    let mut all = headers.get_all(name).iter();
    match (all.next(), all.next()) {
        (Some(v), None) => Some(v.as_bytes()),
        _ => None,
    }
}

/// The `channel` of a query that names exactly that.
fn channel_of(query: Option<&str>) -> Option<&str> {
    query?.strip_prefix("channel=").filter(|v| !v.contains('&'))
}

async fn accept(
    state: &Arc<ProxyState>,
    peer: &Peer,
    admission: &Arc<Admission>,
    mut req: Request,
) -> Response {
    // A page in a sandbox's browser never attaches anything.
    if from_a_browser(req.headers()) {
        return not_allowed(
            "Klav's credential proxy refuses a bridge attach that carries a browser's Origin or Sec-Fetch-Site header.",
        );
    }
    // The name the bridge dialed and signed: the channel's SNI, its Host
    // and its query, all the same (and the account's own on Klav Cloud).
    let Some(name) = peer.sni.as_deref() else {
        return not_allowed("A bridge attaches only on a named channel.");
    };
    #[cfg(feature = "enclave")]
    if state.channel_name().is_some_and(|own| own != name) {
        return not_allowed("This is not this account's channel.");
    }
    let host_ok = only(req.headers(), &header::HOST).is_some_and(|h| h == name.as_bytes());
    if !host_ok || channel_of(req.uri().query()) != Some(name) {
        return not_allowed("The attach's Host and channel must be the channel's name.");
    }
    let upgrade_ok = only(req.headers(), &header::UPGRADE)
        .is_some_and(|u| u.eq_ignore_ascii_case(UPGRADE_PROTOCOL.as_bytes()));
    let connection_ok = req
        .headers()
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case("upgrade"));
    if req.method() != Method::POST || !upgrade_ok || !connection_ok {
        return refused(
            StatusCode::BAD_REQUEST,
            "klav_bad_request",
            "A bridge attach is a POST with Connection: upgrade and Upgrade: klav-bridge/1.",
        );
    }
    // Mandatory hybrid post-quantum key exchange on the bridge hop (ADR
    // 0058 §2.2, T348): a classical TLS 1.3 connection never attaches.
    if peer.kx != Some(rustls::NamedGroup::X25519MLKEM768) {
        return refused(
            StatusCode::UPGRADE_REQUIRED,
            "klav_pq_required",
            "A private bridge attaches only over TLS 1.3 with the X25519MLKEM768 key exchange.",
        );
    }
    // A sandbox's key is never a bridge's (route isolation).
    if crate::claims::key_state(state, &peer.key).await == crate::claims::KeyState::LiveSandbox {
        return not_allowed("This channel key belongs to a sandbox: it never attaches a bridge.");
    }
    let on_upgrade = hyper::upgrade::on(&mut req);
    let slot = req.extensions().get::<BridgeSlot>().cloned();
    let body = tokio::time::timeout(
        ATTACH_BODY_TIMEOUT,
        axum::body::to_bytes(req.into_body(), MAX_ATTACH_BODY),
    )
    .await;
    let bad = || {
        refused(
            StatusCode::BAD_REQUEST,
            "klav_bad_request",
            "The attach body is not a bridge attach (strict JSON, at most 8 KiB).",
        )
    };
    let Ok(Ok(body)) = body else {
        return bad();
    };
    let Ok(attach) = serde_json::from_slice::<BridgeAttachRequest>(&body) else {
        return bad();
    };
    if attach.check_format().is_err() {
        return bad();
    }
    let bridge = attach.bridge_agent_id;
    let Some(grant) = state.bridge_grant(bridge).await else {
        return not_allowed("This bridge is not a bridge of this proxy's grant.");
    };
    let now_ms = u64::try_from(klav_core_now_ms()).unwrap_or(0);
    if !attach.fresh_at(now_ms) {
        return not_allowed(
            "The attach's time is more than 5 minutes from the proxy's clock: check the bridge's clock.",
        );
    }
    let (Ok(identity), Some((account, proxy))) = (
        PublicIdentity::decode(grant.public_identity.as_bytes()),
        state.ids().await,
    ) else {
        return not_allowed("This bridge is not a bridge of this proxy's grant.");
    };
    if attach
        .verify(&identity, account, proxy, peer.key, name)
        .is_err()
    {
        return not_allowed("The attach is not signed by this bridge for this channel.");
    }
    // It serves what it attached with that the grant lists: the grant may
    // list fewer targets than the bridge's `targets.json` exposes (a target
    // the person took off it), but at least one.
    let served: Vec<String> = attach
        .targets
        .iter()
        .filter(|t| grant.serves(t))
        .cloned()
        .collect();
    if served.is_empty() {
        return not_allowed("The bridge names no target this proxy's grant lists for it.");
    }
    // Single use, once the signature holds: unsigned noise never fills it.
    if !state.bridges().take_nonce(bridge, attach.nonce.as_bytes()) {
        return not_allowed(
            "This attach was already used: a bridge signs a new nonce for each connection.",
        );
    }
    // Refused before the server logs it, so a stale retry never logs a
    // `bridge.connected` (checked again below, under the lock).
    if state.bridges().stale(bridge, &attach) {
        return stale();
    }
    if !state.bridges().fits(bridge) {
        return over_quota();
    }
    // The server logs it (`bridge.connected`), both signatures, before
    // anything is served (ADR 0058 §2.3 step 6, audit B3).
    let report = BridgeAttachedRequest {
        attach: attach.clone(),
        channel_name: name.to_owned(),
        channel_key_sha256: Blob::new(peer.key.to_vec()),
    };
    if let Err(e) = state.post_signed(PATH_ATTACHED, &report).await {
        return server_refusal(&e);
    }
    let timings = state.bridges().timings();
    let _deciding = state.bridges().attaching.lock().await;
    // Again under the lock: two attaches at once never both take the
    // account's last bridge (Klav Cloud's quota). Refused before anything
    // changes.
    if !state.bridges().fits(bridge) {
        return over_quota();
    }
    if let Some(old) = state.bridges().live(bridge) {
        if old.instance == attach.instance_id {
            if attach.conn_seq <= old.conn_seq {
                return stale();
            }
            state.bridges().end_live(state, &old, Gone::Superseded);
        } else if old.alive(timings.conflict_ping).await {
            // A clone (T346): both go, and the person is told.
            state.bridges().end_live(state, &old, Gone::Conflict);
            let conflict = BridgeConflictRequest {
                bridge_agent_id: bridge,
                live_instance_id: old.instance,
                new_instance_id: attach.instance_id,
            };
            if let Err(e) = state.post_signed(PATH_CONFLICT, &conflict).await {
                tracing::warn!(
                    bridge = %bridge,
                    kind = crate::proxy::redacted_kind(&e),
                    "could not report a private bridge's clone to the server"
                );
            }
            let mut res = refused(
                StatusCode::CONFLICT,
                "klav_bridge_conflict",
                "Another instance of this bridge is attached and answering: both were closed, and the person was told.",
            );
            res.headers_mut()
                .insert(header::CONNECTION, HeaderValue::from_static("close"));
            return res;
        } else {
            state.bridges().end_live(state, &old, Gone::Superseded);
        }
    }
    let Some(slot) = slot else {
        return bad();
    };
    let (pings, ping_requests) = mpsc::channel(4);
    let live = Arc::new(Live {
        id: state.bridges().next.fetch_add(1, Ordering::Relaxed),
        bridge,
        instance: attach.instance_id,
        conn_seq: attach.conn_seq,
        key: peer.key,
        targets: attach.targets.clone(),
        served: Mutex::new(served),
        identity: grant.public_identity.as_bytes().to_vec(),
        send: Mutex::new(None),
        ready: watch::channel(false).0,
        gone: watch::channel(None).0,
        // The bridge's own `SETTINGS_MAX_CONCURRENT_STREAMS` may lower it
        // once they arrive ([`run`]).
        streams: Arc::new(Semaphore::new(
            usize::from(grant.max_streams()).min(MAX_STREAMS),
        )),
        shares: Mutex::new(HashMap::new()),
        pings,
        ping_requests: Mutex::new(Some(ping_requests)),
    });
    {
        // A sandbox's key never becomes a bridge's, nor a bridge's a
        // sandbox's: decided under the store's lock, which a claim holds
        // while it decides too (`claims::claim`), so the two never both
        // win the same key.
        let store = state.sandboxes().store.lock().await;
        if store
            .channels
            .iter()
            .any(|c| c.channel_key_sha256.as_bytes() == peer.key.as_slice())
        {
            return not_allowed(
                "This channel key belongs to a sandbox: it never attaches a bridge.",
            );
        }
        lock(&state.bridges().live).insert(bridge, Arc::clone(&live));
    }
    // Never evicted for unbound newcomers (T349).
    admission.bind_key(&peer.key);
    *lock(&slot) = Some(Pending {
        upgrade: on_upgrade,
        live,
    });
    let mut res = Response::new(Body::empty());
    *res.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let h = res.headers_mut();
    h.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    h.insert(header::UPGRADE, HeaderValue::from_static(UPGRADE_PROTOCOL));
    h.insert(ENCLAVE_BOOT, state.bridges().boot_id().clone());
    res
}

/// `409`: the same instance is attached with this `conn_seq` or a later
/// one.
fn stale() -> Response {
    refused(
        StatusCode::CONFLICT,
        "klav_bridge_conflict",
        "This bridge is already attached with this connection or a later one.",
    )
}

/// `429`: the account has as many bridges attached as it may.
fn over_quota() -> Response {
    let mut res = refused(
        StatusCode::TOO_MANY_REQUESTS,
        "klav_rate_limited",
        "This account already has as many private bridges attached as it may at once.",
    );
    res.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
    res
}

/// `GET /_klav/bridge/boot?channel=<channel_name>` (ADR 0058 §2.5 step
/// 3): this proxy's boot ID in `X-Klav-Enclave-Boot`, the one its `101`s
/// carry, with an empty body. A bridge's make-before-break probe compares
/// it with its live connection's without attaching: no bridge, server call,
/// log line or nonce is touched. The same checks as an attach's before
/// its body: no browser, the channel's name in `Host` and the query, the
/// hybrid key exchange, and no sandbox's key.
pub(crate) async fn boot(
    State(state): State<Arc<ProxyState>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    req: Request,
) -> Response {
    if from_a_browser(req.headers()) {
        return not_allowed(
            "Klav's credential proxy refuses a bridge probe that carries a browser's Origin or Sec-Fetch-Site header.",
        );
    }
    let Some(name) = peer.sni.as_deref() else {
        return not_allowed("A bridge probes only a named channel.");
    };
    #[cfg(feature = "enclave")]
    if state.channel_name().is_some_and(|own| own != name) {
        return not_allowed("This is not this account's channel.");
    }
    let host_ok = only(req.headers(), &header::HOST).is_some_and(|h| h == name.as_bytes());
    if !host_ok || channel_of(req.uri().query()) != Some(name) {
        return not_allowed("The probe's Host and channel must be the channel's name.");
    }
    if peer.kx != Some(rustls::NamedGroup::X25519MLKEM768) {
        return refused(
            StatusCode::UPGRADE_REQUIRED,
            "klav_pq_required",
            "A private bridge probes only over TLS 1.3 with the X25519MLKEM768 key exchange.",
        );
    }
    if crate::claims::key_state(&state, &peer.key).await == crate::claims::KeyState::LiveSandbox {
        return not_allowed("This channel key belongs to a sandbox: it never probes a bridge.");
    }
    let mut res = Response::new(Body::empty());
    res.headers_mut()
        .insert(ENCLAVE_BOOT, state.bridges().boot_id().clone());
    res
}

/// The bridge's answer when the server refused to log its attach: revoked
/// (`403 klav_bridge_revoked`, the bridge stops retrying), paused (`423`
/// with `Retry-After`), out of reach (`503`), anything else refused
/// without an upgrade.
fn server_refusal(e: &ClientError) -> Response {
    match e {
        ClientError::Api {
            code: Some(klav_proto::ErrorCode::BridgeRevoked),
            ..
        } => refused(
            StatusCode::FORBIDDEN,
            "klav_bridge_revoked",
            "The person revoked this private bridge: stop retrying.",
        ),
        ClientError::Paused(_) => {
            let mut res = refused(
                StatusCode::LOCKED,
                "klav_agents_paused",
                "The person paused this bridge or Klav's agents.",
            );
            res.headers_mut().insert(
                header::RETRY_AFTER,
                HeaderValue::from_static(PAUSED_RETRY_AFTER),
            );
            res
        }
        ClientError::Network(_) => refused(
            StatusCode::SERVICE_UNAVAILABLE,
            "klav_server_unreachable",
            "Klav's credential proxy could not reach the Klav server to log this attach.",
        ),
        _ => not_allowed("The Klav server refused this bridge's attach."),
    }
}

fn klav_core_now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Why the Bridge Guard closes `live` now, if it does: this proxy paused,
/// the server saying it is gone or paused, or the grant no longer listing
/// it with the identity it attached with, or any of the targets it
/// attached with. A target the grant stops listing while another stays
/// is no longer served, and only the calls to it are cut; one it lists
/// again is served again.
async fn check(state: &ProxyState, live: &Live) -> Option<Gone> {
    if state.paused() {
        return Some(Gone::Paused);
    }
    {
        let states = lock(&state.bridges().states);
        if states.0.contains(&live.bridge) {
            return Some(Gone::Revoked);
        }
        if states.1.contains(&live.bridge) {
            return Some(Gone::Paused);
        }
    }
    let Some(grant) = state.bridge_grant(live.bridge).await else {
        return Some(Gone::Removed);
    };
    let granted: Vec<String> = live
        .targets
        .iter()
        .filter(|t| grant.serves(t))
        .cloned()
        .collect();
    if grant.public_identity.as_bytes() != live.identity.as_slice() || granted.is_empty() {
        return Some(Gone::Removed);
    }
    let dropped = live.narrow(granted);
    if !dropped.is_empty() {
        tracing::info!(bridge = %live.bridge, targets = dropped.len(), "a private bridge's targets left the grant: their calls are cut");
        state.cuts().cut_bridge_targets(live.bridge, &dropped);
    }
    None
}

/// The Bridge Guard over every attached bridge, at once (after a refresh).
pub(crate) async fn enforce(state: &ProxyState) {
    for live in state.bridges().all() {
        if let Some(reason) = check(state, &live).await {
            state.bridges().end_live(state, &live, reason);
        }
    }
}

/// Waits for a ping request, or forever without a receiver.
async fn next_request(
    rx: &mut Option<mpsc::Receiver<oneshot::Sender<()>>>,
) -> Option<oneshot::Sender<()>> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

/// Runs an attached bridge's connection on `io` (the upgraded channel
/// stream) to its end: the reversed HTTP/2 handshake, the pings, the Bridge
/// Guard, and its end when `outside` says the channel must close.
pub(crate) async fn run<T>(
    io: T,
    live: Arc<Live>,
    state: Arc<ProxyState>,
    mut outside: watch::Receiver<Option<Outside>>,
) where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let bridges = state.bridges();
    let timings = bridges.timings();
    let mut builder = h2::client::Builder::new();
    builder
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .enable_push(false);
    let shaken = tokio::time::timeout(timings.handshake, builder.handshake::<_, Bytes>(io)).await;
    let Ok(Ok((send, mut conn))) = shaken else {
        bridges.end_live(&state, &live, Gone::Dead);
        return;
    };
    // The bridge's settings: Extended CONNECT on (RFC 8441), and at least
    // one stream (a bridge that allows none is refused, audit A11).
    let settled = tokio::time::timeout(
        timings.handshake,
        std::future::poll_fn(|cx| match Pin::new(&mut conn).poll(cx) {
            Poll::Ready(_) => Poll::Ready(false),
            Poll::Pending if send.is_extended_connect_protocol_enabled() => Poll::Ready(true),
            Poll::Pending => Poll::Pending,
        }),
    )
    .await;
    let peer_max = conn.max_concurrent_send_streams();
    if settled != Ok(true) || peer_max < 1 {
        tracing::info!(bridge = %live.bridge, "a private bridge's HTTP/2 settings were refused");
        bridges.end_live(&state, &live, Gone::Dead);
        return;
    }
    // Never more streams at once than the bridge takes: above its
    // `SETTINGS_MAX_CONCURRENT_STREAMS`, `h2` would queue a stream, and a
    // queued one that times out is reset, which `h2` counts toward its
    // rapid-reset guard (`GOAWAY(ENHANCE_YOUR_CALM)`, the whole bridge).
    // No stream is open yet: none opens before `install`.
    let cap = live.streams.available_permits();
    live.streams
        .forget_permits(cap.saturating_sub(peer_max.min(cap)));
    let Some(mut pings) = conn.ping_pong() else {
        bridges.end_live(&state, &live, Gone::Dead);
        return;
    };
    if !live.install(send) {
        return;
    }
    tracing::info!(bridge = %live.bridge, "private bridge attached");
    let mut gone = live.gone.subscribe();
    let mut requests = lock(&live.ping_requests).take();
    let start = tokio::time::Instant::now();
    let mut ping_tick = tokio::time::interval_at(start + timings.ping_every, timings.ping_every);
    let mut guard_tick = tokio::time::interval_at(start + timings.guard_every, timings.guard_every);
    let mut inflight: Option<tokio::time::Instant> = None;
    let mut waiters: Vec<oneshot::Sender<()>> = Vec::new();
    let mut ending: Option<tokio::time::Instant> = None;
    loop {
        let open = ending.is_none();
        tokio::select! {
            _ = &mut conn => break,
            () = crate::proxy::sleep_until_or_never(ending) => break,
            changed = gone.changed(), if open => {
                let why = if changed.is_err() { Some(Gone::Closed) } else { *gone.borrow() };
                if let Some(why) = why {
                    let flush = if why.graceful() { timings.grace } else { CUT_FLUSH };
                    ending = Some(tokio::time::Instant::now() + flush);
                    waiters.clear();
                }
            }
            changed = outside.changed(), if open => {
                if changed.is_err() || outside.borrow().is_some() {
                    bridges.end_live(&state, &live, Gone::Draining);
                }
            }
            _ = ping_tick.tick(), if open && inflight.is_none() => {
                if pings.send_ping(h2::Ping::opaque()).is_ok() {
                    inflight = Some(tokio::time::Instant::now() + timings.ping_timeout);
                } else {
                    bridges.end_live(&state, &live, Gone::Dead);
                }
            }
            asked = next_request(&mut requests), if open => match asked {
                Some(waiter) => {
                    waiters.push(waiter);
                    if inflight.is_none() {
                        if pings.send_ping(h2::Ping::opaque()).is_ok() {
                            inflight = Some(tokio::time::Instant::now() + timings.ping_timeout);
                        } else {
                            bridges.end_live(&state, &live, Gone::Dead);
                        }
                    }
                }
                None => requests = None,
            },
            pong = std::future::poll_fn(|cx| pings.poll_pong(cx)), if open && inflight.is_some() => {
                if pong.is_ok() {
                    inflight = None;
                    for w in waiters.drain(..) {
                        let _ = w.send(());
                    }
                } else {
                    bridges.end_live(&state, &live, Gone::Dead);
                }
            }
            () = crate::proxy::sleep_until_or_never(inflight), if open && inflight.is_some() => {
                tracing::info!(bridge = %live.bridge, "a private bridge did not answer its ping");
                bridges.end_live(&state, &live, Gone::Dead);
            }
            _ = guard_tick.tick(), if open => {
                if let Some(why) = check(&state, &live).await {
                    bridges.end_live(&state, &live, why);
                }
            }
        }
    }
    bridges.end_live(&state, &live, Gone::Closed);
}

/// Opens a stream to `target` of `bridge` for `sandbox` (ADR 0058 §2.4):
/// one of the bridge's slots and one of the sandbox's share of them, then
/// an Extended CONNECT the bridge answers `200`, all within the open
/// timeout. `503 klav_bridge_offline` at once when the bridge is not
/// attached; `503 klav_bridge_busy` when no slot comes free in time.
pub(crate) async fn open(
    state: &ProxyState,
    bridge: AgentId,
    target: &str,
    kind: Kind,
    sandbox: Option<SandboxId>,
) -> Result<BridgeStream, ProxyError> {
    let bridges = state.bridges();
    let live = bridges.live(bridge).ok_or(ProxyError::BridgeOffline)?;
    // Only to a target it attached with that the grant still lists.
    if live.ended().is_some() || !live.serves(target) {
        return Err(ProxyError::BridgeOffline);
    }
    let deadline = tokio::time::Instant::now() + bridges.timings().open;
    let mut ready = live.ready.subscribe();
    if !matches!(
        tokio::time::timeout_at(deadline, ready.wait_for(|r| *r)).await,
        Ok(Ok(_))
    ) {
        return Err(ProxyError::BridgeOffline);
    }
    let own = match sandbox {
        Some(id) => Some(
            tokio::time::timeout_at(deadline, live.share(id).acquire_owned())
                .await
                .map_err(|_| ProxyError::BridgeBusy)?
                .map_err(|_| ProxyError::BridgeOffline)?,
        ),
        None => None,
    };
    let all = tokio::time::timeout_at(deadline, Arc::clone(&live.streams).acquire_owned())
        .await
        .map_err(|_| ProxyError::BridgeBusy)?
        .map_err(|_| ProxyError::BridgeOffline)?;
    let send = live.sender().ok_or(ProxyError::BridgeOffline)?;
    let mut send = match tokio::time::timeout_at(deadline, send.ready()).await {
        Ok(Ok(send)) => send,
        Ok(Err(_)) => return Err(ProxyError::BridgeOffline),
        Err(_) => return Err(ProxyError::BridgeBusy),
    };
    let mut request = axum::http::Request::builder()
        .method(Method::CONNECT)
        .uri(format!("https://{AUTHORITY}/{target}"))
        .header(STREAM_KIND, kind.as_str())
        .body(())
        .map_err(|_| ProxyError::NotAllowed(NotAllowed::Malformed))?;
    request
        .extensions_mut()
        .insert(h2::ext::Protocol::from_static(PROTOCOL));
    let (response, send_stream) = send
        .send_request(request, false)
        .map_err(|_| ProxyError::BridgeOffline)?;
    let response = match tokio::time::timeout_at(deadline, response).await {
        Ok(Ok(response)) => response,
        Ok(Err(_)) => return Err(ProxyError::BridgeOffline),
        Err(_) => return Err(ProxyError::BridgeBusy),
    };
    if response.status() != StatusCode::OK {
        let busy = response
            .headers()
            .get(BRIDGE_ERROR)
            .is_some_and(|v| v.as_bytes() == b"busy");
        return Err(if busy {
            ProxyError::BridgeBusy
        } else {
            ProxyError::UpstreamBlocked(Blocked::BridgeRefused)
        });
    }
    Ok(BridgeStream::new(
        send_stream,
        response.into_body(),
        (own, all),
        bridges.bytes(),
    ))
}

/// One stream through a private bridge as a byte stream
/// ([`crate::transport`]'s `Io`): what is written goes out as `DATA` within
/// the stream's window, and what the bridge sends is read as it comes, its
/// window given back only as it is read, so a reader that stops holds at
/// most the 128 KiB window and blocks no other stream. Dropping it resets
/// the stream (`RST_STREAM(CANCEL)`). A cut of its bridge ends what uses it
/// through [`crate::cuts`], and its connection's end ends the stream.
pub(crate) struct BridgeStream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    buf: Bytes,
    _slots: (Option<OwnedSemaphorePermit>, OwnedSemaphorePermit),
    bytes: Option<ByteCount>,
    sent_end: bool,
    recv_end: bool,
}

impl BridgeStream {
    fn new(
        send: h2::SendStream<Bytes>,
        recv: h2::RecvStream,
        slots: (Option<OwnedSemaphorePermit>, OwnedSemaphorePermit),
        bytes: Option<ByteCount>,
    ) -> Self {
        Self {
            send,
            recv,
            buf: Bytes::new(),
            _slots: slots,
            bytes,
            sent_end: false,
            recv_end: false,
        }
    }

    fn count(&self, n: usize) {
        if let Some(count) = &self.bytes {
            count(n);
        }
    }
}

fn h2_io(e: h2::Error) -> std::io::Error {
    if e.is_io() {
        e.into_io()
            .unwrap_or_else(|| std::io::Error::other("bridge stream"))
    } else {
        std::io::Error::new(std::io::ErrorKind::BrokenPipe, e)
    }
}

impl AsyncRead for BridgeStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        if this.buf.is_empty() {
            if this.recv_end {
                return Poll::Ready(Ok(()));
            }
            loop {
                match this.recv.poll_data(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(None) => {
                        this.recv_end = true;
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Some(Ok(data))) if data.is_empty() => {}
                    Poll::Ready(Some(Ok(data))) => {
                        this.buf = data;
                        break;
                    }
                    Poll::Ready(Some(Err(e))) => {
                        return Poll::Ready(match e.reason() {
                            Some(h2::Reason::NO_ERROR) => {
                                this.recv_end = true;
                                Ok(())
                            }
                            _ => Err(h2_io(e)),
                        });
                    }
                }
            }
        }
        let n = this.buf.len().min(out.remaining());
        out.put_slice(&this.buf[..n]);
        bytes::Buf::advance(&mut this.buf, n);
        // The window opens again only for what the reader took.
        let _ = this.recv.flow_control().release_capacity(n);
        this.count(n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for BridgeStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = &mut *self;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.sent_end {
            return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        // Capacity only for what there is to send, and given back after:
        // an idle stream never pins the connection's window.
        let wanted = buf.len().min(STREAM_WINDOW as usize);
        this.send.reserve_capacity(wanted);
        loop {
            let capacity = this.send.capacity();
            if capacity > 0 {
                let n = capacity.min(wanted);
                this.send
                    .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                    .map_err(h2_io)?;
                this.send.reserve_capacity(0);
                this.count(n);
                return Poll::Ready(Ok(n));
            }
            match this.send.poll_capacity(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(_))) => {}
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(h2_io(e))),
                Poll::Ready(None) => {
                    return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if !self.sent_end {
            self.sent_end = true;
            self.send.reserve_capacity(0);
            let _ = self.send.send_data(Bytes::new(), true);
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for BridgeStream {
    fn drop(&mut self) {
        if !(self.sent_end && self.recv_end) {
            self.send.send_reset(h2::Reason::CANCEL);
        }
    }
}

// --- TLS to the target, terminated here (ADR 0058 §3.1) ----------------------

/// Accepts exactly the leaf certificate whose `SubjectPublicKeyInfo` hashes
/// to the signed pin (`klav_core`'s matcher, no crypto of its own), with
/// the handshake's signatures checked by `rustls` with `aws-lc-rs`. No CA,
/// name or date is checked: the pin is the whole trust, as the person
/// signed it for a self-signed or private-CA service.
#[derive(Debug)]
pub(crate) struct PinnedSpki {
    pin: [u8; klav_core::bridge::SPKI_PIN_LEN],
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for PinnedSpki {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let parsed = rustls::server::ParsedCertificate::try_from(end_entity)?;
        let spki = parsed.subject_public_key_info();
        if klav_core::crypto::sandbox::spki_matches_pin(spki.as_ref(), &self.pin) {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// A client configuration that accepts only the leaf whose SPKI hashes to
/// `pin`: TLS 1.3 or 1.2, `aws-lc-rs`, never `ring`. Shared by HTTP
/// (`BridgeTls::PinnedSpki`) and Postgres (`PgTls::PinnedSpki`).
pub(crate) fn pinned_config(
    pin: [u8; klav_core::bridge::SPKI_PIN_LEN],
) -> Result<Arc<rustls::ClientConfig>, String> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = PinnedSpki {
        pin,
        algorithms: provider.signature_verification_algorithms,
    };
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| format!("pinned TLS: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Whether a call may go through `tls`: one that carries a credential
/// never goes without TLS the proxy terminates (ADR 0058 §3.1), whatever a
/// profile in memory says. The grant's check and the profiles' load refuse
/// it already; this is the last guard, before the first byte.
fn tls_allows(tls: &RouteTls, has_credential: bool) -> Result<(), ProxyError> {
    if has_credential && !tls.protects_credentials() {
        return Err(ProxyError::UpstreamBlocked(Blocked::Certificate));
    }
    Ok(())
}

/// `stream` with the profile's TLS on it, or as it is with `none`.
async fn with_tls(
    state: &ProxyState,
    stream: BridgeStream,
    tls: &RouteTls,
) -> Result<Box<dyn ChannelIo>, ProxyError> {
    let (config, sni) = match tls {
        RouteTls::Off => return Ok(Box::new(stream)),
        RouteTls::VerifyFull { sni } => (state.bridges().roots()?, sni),
        RouteTls::PinnedSpki { sni, config } => (Arc::clone(config), sni),
    };
    let name = rustls::pki_types::ServerName::try_from(sni.clone())
        .map_err(|_| ProxyError::UpstreamBlocked(Blocked::Certificate))?;
    let tls = tokio_rustls::TlsConnector::from(config)
        .connect(name, stream)
        .await
        .map_err(|_| ProxyError::UpstreamBlocked(Blocked::Certificate))?;
    Ok(Box::new(tls))
}

// --- HTTP/1.1 over a stream (ADR 0058 §2.4, audit B4) -------------------------

/// A request for a bridge target, built by the proxy: origin-form target,
/// the headers that may go, and the body counted against the budget.
pub(crate) struct HttpRequest {
    pub(crate) method: Method,
    pub(crate) target: String,
    pub(crate) headers: HeaderMap,
    pub(crate) body: CountedBody,
}

/// Aborts its task when dropped.
struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A bridge target's answer, and the HTTP/1.1 connection it came on: both
/// go when it drops, and the stream is reset.
pub(crate) struct BridgeResponse {
    res: hyper::Response<hyper::body::Incoming>,
    conn: AbortOnDrop,
}

impl BridgeResponse {
    pub(crate) fn status(&self) -> StatusCode {
        self.res.status()
    }

    pub(crate) fn headers(&self) -> &HeaderMap {
        self.res.headers()
    }

    /// The next piece of the body; `None` at its end. Trailers are skipped.
    pub(crate) async fn chunk(&mut self) -> std::io::Result<Option<Bytes>> {
        use http_body_util::BodyExt;
        loop {
            match self.res.body_mut().frame().await {
                None => return Ok(None),
                Some(Err(e)) => return Err(std::io::Error::other(e)),
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        return Ok(Some(data));
                    }
                }
            }
        }
    }

    /// The upgraded connection after a `101` (a WebSocket's).
    pub(crate) async fn upgrade(self) -> hyper::Result<hyper::upgrade::Upgraded> {
        let Self { mut res, conn } = self;
        let upgraded = hyper::upgrade::on(&mut res).await;
        drop(conn);
        upgraded
    }
}

/// Where a bridge HTTP send failed. A token exchange uses this to decide
/// whether the provider definitely did not consume a rotating refresh token.
enum SendPhase {
    /// Nothing of the HTTP request reached the target.
    BeforeSend(ProxyError),
    /// The request may have reached the target; its outcome is ambiguous.
    InFlight(ProxyError),
}

impl SendPhase {
    fn error(self) -> ProxyError {
        match self {
            Self::BeforeSend(error) | Self::InFlight(error) => error,
        }
    }
}

/// Sends `req` to `route`'s target over a new stream of `kind`, with the
/// profile's TLS: the answer's head, its body to come. `host` is the
/// `Host` written, when the caller has not; `has_credential` when the
/// request carries a value of the vault.
async fn send_phased(
    state: &ProxyState,
    route: &BridgeRoute,
    sandbox: Option<SandboxId>,
    kind: Kind,
    host: Option<&str>,
    has_credential: bool,
    req: HttpRequest,
) -> Result<BridgeResponse, SendPhase> {
    // HTTP and WebSocket routes always carry theirs; only Postgres has none.
    let tls = route
        .tls
        .as_ref()
        .ok_or(SendPhase::BeforeSend(ProxyError::UpstreamBlocked(
            Blocked::Certificate,
        )))?;
    tls_allows(tls, has_credential).map_err(SendPhase::BeforeSend)?;
    let stream = open(state, route.bridge, &route.target, kind, sandbox)
        .await
        .map_err(SendPhase::BeforeSend)?;
    let io = with_tls(state, stream, tls)
        .await
        .map_err(SendPhase::BeforeSend)?;
    let unreachable = || ProxyError::UpstreamBlocked(Blocked::Unreachable);
    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .handshake::<_, CountedBody>(TokioIo::new(io))
        .await
        .map_err(|_| SendPhase::BeforeSend(unreachable()))?;
    let task = if kind == Kind::Ws {
        tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        })
    } else {
        tokio::spawn(async move {
            let _ = conn.await;
        })
    };
    let conn = AbortOnDrop(task.abort_handle());
    let mut request = axum::http::Request::builder()
        .method(req.method)
        .uri(req.target)
        .body(req.body)
        .map_err(|_| SendPhase::BeforeSend(ProxyError::NotAllowed(NotAllowed::Malformed)))?;
    *request.headers_mut() = req.headers;
    if let Some(host) = host {
        request.headers_mut().insert(
            header::HOST,
            HeaderValue::from_str(host).map_err(|_| {
                SendPhase::BeforeSend(ProxyError::NotAllowed(NotAllowed::Malformed))
            })?,
        );
    }
    let res = sender
        .send_request(request)
        .await
        .map_err(|_| SendPhase::InFlight(unreachable()))?;
    Ok(BridgeResponse { res, conn })
}

async fn send(
    state: &ProxyState,
    route: &BridgeRoute,
    sandbox: Option<SandboxId>,
    kind: Kind,
    host: Option<&str>,
    has_credential: bool,
    req: HttpRequest,
) -> Result<BridgeResponse, ProxyError> {
    send_phased(state, route, sandbox, kind, host, has_credential, req)
        .await
        .map_err(SendPhase::error)
}

/// A token-call failure with enough transport truth for the OAuth lease:
/// before-send and after-response failures are definite; an in-flight cut is
/// the only ambiguous one.
pub(crate) enum TokenCallError {
    /// The request definitely did not reach the provider.
    BeforeSend(ProxyError),
    /// The request may have reached the provider.
    InFlight(ProxyError),
    /// A response arrived, so the provider definitely processed the request.
    AfterResponse(ProxyError),
}

/// An OAuth token exchange through the token endpoint's signed private
/// bridge (ADR 0059 §4). The response is bounded and never redirected; its
/// JSON is parsed by the OAuth module, including error bodies such as
/// `invalid_grant`.
pub(crate) async fn token_call(
    state: &ProxyState,
    route: &BridgeRoute,
    path: &str,
    form: Zeroizing<String>,
    basic: Option<&Zeroizing<String>>,
) -> Result<(StatusCode, Zeroizing<Vec<u8>>), TokenCallError> {
    let mut headers = HeaderMap::new();
    headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
    headers.insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static("identity"),
    );
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(form.len()));
    if let Some(basic) = basic {
        let mut credentials = Zeroizing::new(String::with_capacity(6 + basic.len()));
        credentials.push_str("Basic ");
        credentials.push_str(basic.as_str());
        let mut value = crate::profiles::shared_header(crate::token_http::ZeroedText(credentials))
            .map_err(|_| {
                TokenCallError::BeforeSend(ProxyError::UpstreamBlocked(Blocked::Unreachable))
            })?;
        value.set_sensitive(true);
        headers.insert(header::AUTHORIZATION, value);
    }
    let host = route
        .tls
        .as_ref()
        .and_then(RouteTls::sni)
        .unwrap_or(&route.target);
    let res = send_phased(
        state,
        route,
        None,
        Kind::Http,
        Some(host),
        true,
        HttpRequest {
            method: Method::POST,
            target: path.to_owned(),
            headers,
            body: crate::proxy::CountedBody::small(crate::token_http::zeroed_bytes(form)),
        },
    )
    .await
    .map_err(|error| match error {
        SendPhase::BeforeSend(error) => TokenCallError::BeforeSend(error),
        SendPhase::InFlight(error) => TokenCallError::InFlight(error),
    })?;
    if res.status().is_redirection() {
        return Err(TokenCallError::AfterResponse(ProxyError::UpstreamBlocked(
            Blocked::Redirect,
        )));
    }
    let json = crate::token_http::json_content_type(res.headers());
    if !json {
        return Err(TokenCallError::AfterResponse(ProxyError::UpstreamBlocked(
            Blocked::Unreachable,
        )));
    }
    let mut res = res;
    let mut out = Zeroizing::new(Vec::with_capacity(crate::token_http::MAX_TOKEN_RESPONSE));
    while let Some(chunk) = res
        .chunk()
        .await
        .map_err(|_| TokenCallError::InFlight(ProxyError::UpstreamBlocked(Blocked::Body)))?
    {
        if out.len().saturating_add(chunk.len()) > crate::token_http::MAX_TOKEN_RESPONSE {
            return Err(TokenCallError::AfterResponse(ProxyError::UpstreamBlocked(
                Blocked::Body,
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok((res.status(), out))
}

/// An HTTP call of `profile` through its bridge: `Host` is the profile's
/// nominal upstream, which no one resolves.
pub(crate) async fn http_call(
    state: &ProxyState,
    profile: &Profile,
    route: &BridgeRoute,
    sandbox: Option<SandboxId>,
    req: HttpRequest,
) -> Result<BridgeResponse, ProxyError> {
    let host = profile.upstream_shown();
    let has_credential = profile.item().is_some();
    send(
        state,
        route,
        sandbox,
        Kind::Http,
        Some(&host),
        has_credential,
        req,
    )
    .await
}

/// A WebSocket handshake of `profile` through a bridge (the caller wrote
/// its `Host`).
pub(crate) async fn ws_call(
    state: &ProxyState,
    profile: &Profile,
    route: &BridgeRoute,
    sandbox: Option<SandboxId>,
    req: HttpRequest,
) -> Result<BridgeResponse, ProxyError> {
    let has_credential = profile.item().is_some();
    send(state, route, sandbox, Kind::Ws, None, has_credential, req).await
}

// --- Postgres (ADR 0058 §2.4) --------------------------------------------------

/// A Postgres profile's way through its bridge: one `pg` stream per
/// connection (and per cancel), for its sandbox.
pub(crate) struct PgBridge {
    pub(crate) state: Arc<ProxyState>,
    pub(crate) bridge: AgentId,
    pub(crate) target: String,
    pub(crate) sandbox: SandboxId,
}

impl crate::pg::upstream::BridgeDial for PgBridge {
    fn open(
        &self,
    ) -> futures_util::future::BoxFuture<
        '_,
        Result<Box<dyn ChannelIo>, crate::pg::upstream::UpstreamError>,
    > {
        Box::pin(async move {
            open(
                &self.state,
                self.bridge,
                &self.target,
                Kind::Pg,
                Some(self.sandbox),
            )
            .await
            .map(|s| Box::new(s) as Box<dyn ChannelIo>)
            .map_err(|e| match e {
                ProxyError::BridgeOffline => {
                    crate::pg::upstream::UpstreamError::Tunnel("klav_bridge_offline")
                }
                ProxyError::BridgeBusy => {
                    crate::pg::upstream::UpstreamError::Tunnel("klav_bridge_busy")
                }
                _ => crate::pg::upstream::UpstreamError::Unreachable,
            })
        })
    }
}

/// Refuses a request on the channel's own routes from a key the request's
/// route does not belong to (ADR 0058 §2.3): a live bridge's key on any
/// sandbox, control or profile route, a live sandbox's on the attach or
/// the boot probe.
pub(crate) async fn isolate(
    State(state): State<Arc<ProxyState>>,
    req: Request,
    next: axum::middleware::Next,
) -> Response {
    let Some(ConnectInfo(peer)) = req.extensions().get::<ConnectInfo<Peer>>().cloned() else {
        return next.run(req).await;
    };
    let path = req.uri().path();
    let attach = matches!(path, ROUTE | BOOT_ROUTE);
    let caller = crate::callers::is_caller_route(path);
    let key_state = crate::claims::key_state(&state, &peer.key).await;
    // Each key's kind reaches only its own routes (ADR 0058 §2.3, ADR 0059
    // §5.2): a bridge's key only its attach and boot probe, a caller's
    // only its attach and its profiles, and a sandbox's neither of those.
    // Everything else is refused by default, whoever asks.
    let refused = match key_state {
        crate::claims::KeyState::LiveBridge => !attach,
        crate::claims::KeyState::LiveSandbox => attach || caller,
        crate::claims::KeyState::LiveCaller => !caller,
        _ => false,
    };
    if refused {
        return ProxyError::NotAllowed(NotAllowed::KeyRoute).into_response();
    }
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_windows_never_let_stalled_streams_block_another() {
        assert!(CONNECTION_WINDOW as usize >= MAX_STREAMS * STREAM_WINDOW as usize);
        assert_eq!(STREAM_WINDOW, 128 * 1024);
        assert_eq!(CONNECTION_WINDOW, 8 * 1024 * 1024);
    }

    /// One boot ID per account's proxy: two never share one, so it links
    /// nothing across the accounts of an enclave.
    #[test]
    fn the_boot_id_is_sixteen_random_bytes_per_proxy() {
        let (one, two) = (Bridges::default(), Bridges::default());
        let id = one.boot_id().to_str().expect("ascii").to_owned();
        assert_eq!(id.len(), 32);
        assert!(id.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(one.boot_id().to_str().expect("ascii"), id);
        assert_ne!(two.boot_id(), one.boot_id());
    }

    /// A credential never goes through a route without TLS, even when a
    /// profile in memory says so (audit A6): refused before any stream
    /// opens, so no byte is sent.
    #[test]
    fn a_credential_never_goes_without_tls() {
        assert!(matches!(
            tls_allows(&RouteTls::Off, true),
            Err(ProxyError::UpstreamBlocked(Blocked::Certificate))
        ));
        assert!(tls_allows(&RouteTls::Off, false).is_ok());
        let full = RouteTls::VerifyFull {
            sni: "api.lan.test".into(),
        };
        assert!(tls_allows(&full, true).is_ok());
    }

    #[test]
    fn the_query_names_the_channel_and_nothing_else() {
        assert_eq!(channel_of(Some("channel=a.example")), Some("a.example"));
        assert_eq!(channel_of(Some("channel=a.example&x=1")), None);
        assert_eq!(channel_of(Some("x=1")), None);
        assert_eq!(channel_of(None), None);
    }

    #[test]
    fn a_nonce_is_taken_once() {
        let bridges = Bridges::default();
        let (a, b) = (AgentId::generate(), AgentId::generate());
        assert!(bridges.take_nonce(a, &[1; 16]));
        assert!(!bridges.take_nonce(a, &[1; 16]));
        assert!(bridges.take_nonce(b, &[1; 16]));
        assert!(bridges.take_nonce(a, &[2; 16]));
    }

    #[test]
    fn only_a_supersede_or_a_drain_is_graceful() {
        for g in [Gone::Superseded, Gone::Draining] {
            assert!(g.graceful());
        }
        for g in [
            Gone::Revoked,
            Gone::Paused,
            Gone::Removed,
            Gone::Conflict,
            Gone::Dead,
            Gone::Closed,
        ] {
            assert!(!g.graceful());
        }
    }
}
