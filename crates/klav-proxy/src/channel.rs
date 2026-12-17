//! The channel listener (ADR 0036 §6; layer 6): where sandboxes' forwarders
//! reach the proxy, over TLS 1.3 with raw Ed25519 keys on both ends
//! ([`klav_forward::channel`]).
//!
//! - **Who is on the other end** is the SHA-256 of the key the forwarder
//!   proved in the handshake, nothing it says: every route looks that key
//!   up ([`crate::claims::bound`]), except the claim that binds it.
//! - **Anyone who reaches the port can finish a handshake** with a
//!   throwaway key, so nothing a peer does before it is bound to a sandbox
//!   may hold the proxy for long ([`ChannelLimits`]):
//!   - handshakes run apart from the accept loop, each with a deadline,
//!     and only so many at once;
//!   - a request's head must arrive in time, and an idle connection closes
//!     after the same time; an answer the proxy is still working on (an
//!     approval it waits for) is never cut by it;
//!   - connections whose key is bound to no sandbox have their own cap,
//!     below the total, and a deadline to become bound; when the cap is
//!     full, the oldest of them is closed for the newcomer, so holding
//!     the slots takes a steady stream of connections;
//!   - each key has its own cap, so one sandbox cannot take every slot,
//!     and a bound connection checks again every few seconds that its
//!     sandbox is still live: a stopped, revoked or expired sandbox loses
//!     its connections;
//!   - a claim's body is at most 1 KiB and must arrive in time;
//!   - on shutdown, connections get a short grace and are then cut.
//! - **Routes:**
//!   - `POST /_klav/claim` `{sandbox_id, secret}` binds the sandbox to the
//!     key ([`crate::claims::claim`]);
//!   - `GET /_klav/status` says which sandbox the key is bound to;
//!   - `POST /_klav/release` ends it with `released`;
//!   - `GET /_klav/sandbox` is the sandbox's read-only view of its own
//!     profiles and rules ([`crate::view`], ADR 0053 §2);
//!   - `POST /_klav/secret-requests` and `GET /_klav/secret-requests/{id}`
//!     raise and read the sandbox's own secret requests
//!     ([`crate::sandbox_requests`], ADR 0053 §3);
//!   - `POST /_klav/bridge/attach` attaches a private bridge
//!     ([`crate::bridge`], ADR 0058 §2.3): the connection then carries the
//!     bridge's reversed HTTP/2, and its key never reaches any other route
//!     (nor a sandbox's key this one);
//!   - `POST /_klav/caller/attach` attaches an orchestrator caller, and
//!     `/_klav/caller/<profile>/*` serves its calls
//!     ([`crate::callers`], ADR 0059 §5.2): caller keys reach only those
//!     routes, and sandbox or bridge keys neither;
//!   - any other path is a call to one of the sandbox's profiles, as mode
//!     (a) on the loopback listener: `/<profile>/<path>`.
//!
//! Every refusal is the `Klav-Error` answer of ADR 0036 §10.

mod counted_io;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use klav_core::crypto::channel::TlsSigner;
use klav_core::ids::SandboxId;
use klav_forward::channel::ChannelKxPolicy;
use klav_proto::Blob;
use serde::Deserialize;
use serde_json::json;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use zeroize::Zeroizing;

use crate::claims::{self, ChannelError};
use crate::errors::KLAV_ERROR;
use crate::proxy::ProxyState;

/// Where a claim goes.
pub const CLAIM: &str = "/_klav/claim";
/// What the key is bound to.
pub const STATUS: &str = "/_klav/status";
/// Ends the key's sandbox with `released`.
pub const RELEASE: &str = "/_klav/release";
/// Open channel connections at once; more are closed after the handshake.
pub const MAX_CHANNEL_CONNECTIONS: usize = 256;
/// How long a handshake may take: a forwarder's takes one round trip.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);
/// Largest claim body: an ID and a 32-byte secret.
pub const MAX_CLAIM_BODY: usize = 1024;
/// How long a claim's body may take to arrive.
const CLAIM_BODY_TIMEOUT: Duration = Duration::from_secs(10);
/// The variable that requires the hybrid post-quantum key exchange on the
/// channel, like `--channel-require-hybrid` (ADR 0057 §1, layer 02).
pub const REQUIRE_HYBRID_ENV: &str = "KLAV_PROXY_CHANNEL_REQUIRE_HYBRID";
/// How often a proxy that keeps seeing classical key exchanges says so
/// again: anyone who reaches the port can finish a handshake.
const CLASSICAL_WARNING_EVERY: Duration = Duration::from_secs(600);

/// The channel's key-exchange policy from `--channel-require-hybrid`
/// (`flag`) and [`REQUIRE_HYBRID_ENV`]: either one requires the hybrid
/// group. Unset, `0` or `false` leaves the default (prefer it); anything
/// else but `1` or `true` is refused rather than guessed. Like the flag,
/// which needs `--channel`, the variable is refused when it requires the
/// group of a proxy that serves no channel (`channel` false): a setting
/// that silently does nothing would look like protection.
pub fn kx_policy(
    flag: bool,
    channel: bool,
    lookup: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<ChannelKxPolicy, String> {
    let from_env = match lookup(REQUIRE_HYBRID_ENV) {
        None => false,
        Some(value) => match value.to_str() {
            Some("1" | "true") => true,
            Some("0" | "false") => false,
            _ => {
                return Err(format!(
                    "{REQUIRE_HYBRID_ENV} must be 1 or true (require the hybrid post-quantum key exchange on the channel), or 0 or false; unset it for the default"
                ));
            }
        },
    };
    if !(flag || from_env) {
        return Ok(ChannelKxPolicy::PreferHybrid);
    }
    if !channel {
        return Err(format!(
            "{REQUIRE_HYBRID_ENV}=1 (or --channel-require-hybrid) requires the hybrid key exchange on the sandbox channel, and this proxy serves none: add --channel HOST:PORT, or unset it"
        ));
    }
    Ok(ChannelKxPolicy::RequireHybrid)
}

/// The policy in the words of the logs.
pub fn kx_words(kx: ChannelKxPolicy) -> &'static str {
    match kx {
        ChannelKxPolicy::PreferHybrid => "X25519MLKEM768 preferred",
        ChannelKxPolicy::RequireHybrid => "X25519MLKEM768 required",
    }
}

/// What the channel's handshakes negotiated (ADR 0057 §1, layer 02): each
/// one at debug level, and a classical one (possible only while the hybrid
/// group is preferred, not required) as a warning too, at most once every
/// [`CLASSICAL_WARNING_EVERY`]. Only the group's name and the address: a
/// key exchange holds nothing else worth logging.
#[derive(Default)]
struct KxWatch {
    classical: AtomicU64,
    last_warning: std::sync::Mutex<Option<Instant>>,
}

impl KxWatch {
    fn saw(&self, addr: SocketAddr, group: Option<rustls::NamedGroup>) {
        let hybrid = group.is_some_and(klav_forward::channel::is_hybrid);
        tracing::debug!(%addr, kx = ?group, hybrid, "channel handshake");
        if hybrid {
            return;
        }
        let classical = self.classical.fetch_add(1, Ordering::Relaxed) + 1;
        let now = Instant::now();
        {
            let mut last = self
                .last_warning
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if last.is_some_and(|at| now.duration_since(at) < CLASSICAL_WARNING_EVERY) {
                return;
            }
            *last = Some(now);
        }
        tracing::warn!(
            %addr,
            kx = ?group,
            classical_handshakes = classical,
            "a channel peer negotiated a classical key exchange, not X25519MLKEM768: a klav-forward from before ADR 0057 asks for X25519 first. Update it, or start klav-proxy with --channel-require-hybrid ({REQUIRE_HYBRID_ENV}=1): every klav-forward then uses X25519MLKEM768, and a peer without it is refused"
        );
    }
}

/// What a peer may hold on the channel, and for how long.
#[derive(Debug, Clone, Copy)]
pub struct ChannelLimits {
    /// How long a handshake may take.
    pub handshake: Duration,
    /// Handshakes at once; the accept loop waits for a free one.
    pub max_handshakes: usize,
    /// Open connections at once.
    pub max_connections: usize,
    /// Open connections whose key is bound to no sandbox (claims, scans):
    /// below `max_connections`. When full, the oldest is closed.
    pub max_unbound: usize,
    /// Open connections of one key; more are closed.
    pub max_per_key: usize,
    /// How often a bound connection checks that its sandbox is still live.
    pub bound_recheck: Duration,
    /// How long a request's head may take, and how long an idle
    /// connection stays open (the forwarder's pool keeps idle connections
    /// for less).
    pub header_read: Duration,
    /// How long a connection may stay open with its key bound to no
    /// sandbox.
    pub unbound_deadline: Duration,
    /// How long connections are served after the stop, or after a
    /// connection is told to close, before they are cut.
    pub shutdown_grace: Duration,
}

impl Default for ChannelLimits {
    fn default() -> Self {
        Self {
            handshake: HANDSHAKE_TIMEOUT,
            max_handshakes: 64,
            max_connections: MAX_CHANNEL_CONNECTIONS,
            max_unbound: 32,
            max_per_key: 16,
            bound_recheck: Duration::from_secs(5),
            header_read: Duration::from_secs(20),
            unbound_deadline: Duration::from_secs(30),
            shutdown_grace: Duration::from_secs(5),
        }
    }
}

/// Who is on a connection: its address, the SHA-256 of the channel key it
/// proved, and what its TLS handshake said.
#[derive(Clone, Debug)]
pub struct Peer {
    /// The address it connected from (for nothing but logs).
    pub addr: SocketAddr,
    /// SHA-256 of its key's SPKI.
    pub key: [u8; 32],
    /// The key exchange its handshake negotiated: a private bridge attaches
    /// only with `X25519MLKEM768` (ADR 0058 §2.2).
    pub kx: Option<rustls::NamedGroup>,
    /// The server name it sent (lower case): the channel's name, which a
    /// bridge's attach signs.
    pub sni: Option<Arc<str>>,
}

/// What a channel connection runs over once its handshake is done: TLS
/// over TCP here, TLS over vsock or a test transport in Klav Cloud's
/// enclave (ADR 0051 §1).
pub trait ChannelIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static {}

impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static> ChannelIo for T {}

/// A connection that finished its handshake, and its slot.
pub struct Accepted {
    io: Box<dyn ChannelIo>,
    _slot: OwnedSemaphorePermit,
}

impl Accepted {
    /// A connection the hosted enclave accepted and routed to this
    /// account's listener (ADR 0051 §3.4), holding one of `slots`; `None`
    /// when they are all taken.
    pub fn routed(io: Box<dyn ChannelIo>, slots: &Arc<Semaphore>) -> Option<Self> {
        let slot = Arc::clone(slots).try_acquire_owned().ok()?;
        Some(Self { io, _slot: slot })
    }
}

/// The TLS listener: hands [`serve`] only connections whose handshake is
/// done.
pub struct ChannelListener {
    ready: mpsc::Receiver<(Accepted, Peer)>,
    local: SocketAddr,
    limits: ChannelLimits,
}

/// Binds `addr` and starts accepting with the proxy's identity, with the
/// key-exchange policy `kx`.
pub async fn bind(
    addr: SocketAddr,
    signer: TlsSigner,
    kx: ChannelKxPolicy,
) -> Result<ChannelListener, String> {
    bind_with(addr, signer, ChannelLimits::default(), kx).await
}

/// [`bind`] with other limits (tests).
pub async fn bind_with(
    addr: SocketAddr,
    signer: TlsSigner,
    limits: ChannelLimits,
    kx: ChannelKxPolicy,
) -> Result<ChannelListener, String> {
    let config = klav_forward::channel::server_config_with_policy(signer, kx)
        .map_err(|e| format!("channel TLS: {e}"))?;
    let tcp = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("cannot listen on {addr}: {e}"))?;
    let local = tcp
        .local_addr()
        .map_err(|e| format!("cannot read the bound address: {e}"))?;
    let (tx, ready) = mpsc::channel(16);
    let acceptor = TlsAcceptor::from(config);
    let handshakes = Arc::new(Semaphore::new(limits.max_handshakes));
    let open = Arc::new(Semaphore::new(limits.max_connections));
    let kx_watch = Arc::new(KxWatch::default());
    tokio::spawn(async move {
        loop {
            // Ends with the listener (`serve` returned or never ran).
            let next = tokio::select! {
                () = tx.closed() => return,
                // The semaphore is never closed.
                slot = Arc::clone(&handshakes).acquire_owned() => match slot {
                    Ok(slot) => tokio::select! {
                        () = tx.closed() => return,
                        accepted = tcp.accept() => (slot, accepted),
                    },
                    Err(_) => return,
                },
            };
            let (handshake_slot, (stream, addr)) = match next {
                (slot, Ok(pair)) => (slot, pair),
                (_, Err(e)) => {
                    tracing::warn!(error = %e, "channel accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let acceptor = acceptor.clone();
            let tx = tx.clone();
            let open = Arc::clone(&open);
            let kx_watch = Arc::clone(&kx_watch);
            tokio::spawn(async move {
                let shaken = tokio::time::timeout(limits.handshake, acceptor.accept(stream)).await;
                drop(handshake_slot);
                let io = match shaken {
                    Ok(Ok(io)) => io,
                    // A refused key, TLS 1.2, a client without a key or a
                    // port scan: the address only, at debug level.
                    Ok(Err(e)) => {
                        tracing::debug!(%addr, error = %e, "channel handshake refused");
                        return;
                    }
                    Err(_) => {
                        tracing::debug!(%addr, "channel handshake timed out");
                        return;
                    }
                };
                let kx = klav_forward::channel::negotiated_kx_group(io.get_ref().1);
                kx_watch.saw(addr, kx);
                let Some(key) = klav_forward::channel::peer_key(io.get_ref().1) else {
                    return;
                };
                let sni = io
                    .get_ref()
                    .1
                    .server_name()
                    .map(|n| Arc::from(n.to_ascii_lowercase()));
                let Ok(slot) = open.try_acquire_owned() else {
                    tracing::debug!(%addr, "channel full: connection closed");
                    return;
                };
                let io: TlsStream<TcpStream> = io;
                let _ = tx
                    .send((
                        Accepted {
                            io: Box::new(io),
                            _slot: slot,
                        },
                        Peer { addr, key, kx, sni },
                    ))
                    .await;
            });
        }
    });
    Ok(ChannelListener {
        ready,
        local,
        limits,
    })
}

impl ChannelListener {
    /// A listener fed by someone else's acceptor: Klav Cloud's enclave
    /// finishes each handshake itself, picks the account by SNI and sends
    /// the connection to that account's listener (ADR 0051 §3.4).
    pub fn from_receiver(
        ready: mpsc::Receiver<(Accepted, Peer)>,
        local: SocketAddr,
        limits: ChannelLimits,
    ) -> Self {
        Self {
            ready,
            local,
            limits,
        }
    }

    /// The address it listens on.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }
}

impl tokio::io::AsyncRead for Accepted {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for Accepted {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// The routes of the channel.
pub fn router(state: Arc<ProxyState>) -> Router {
    Router::new()
        .route(CLAIM, post(claim))
        .route(STATUS, get(status))
        .route(RELEASE, post(release))
        .route(crate::view::ROUTE, get(crate::view::serve))
        .route(
            crate::sandbox_requests::ROUTE,
            post(crate::sandbox_requests::create),
        )
        .route(
            &format!("{}/{{id}}", crate::sandbox_requests::ROUTE),
            get(crate::sandbox_requests::read),
        )
        .route(crate::pg::entry::ROUTE, post(crate::pg::entry::upgrade))
        .route(crate::bridge::ROUTE, post(crate::bridge::attach))
        .route(crate::bridge::BOOT_ROUTE, get(crate::bridge::boot))
        .route(
            crate::callers::ROUTE_ATTACH,
            post(crate::callers::attach).fallback(crate::callers::attach_wrong_method),
        )
        .route(crate::callers::ROUTE_PROFILE, any(crate::callers::call))
        .route(
            crate::callers::ROUTE_PROFILE_SLASH,
            any(crate::callers::call),
        )
        .route(
            crate::callers::ROUTE_PROFILE_REST,
            any(crate::callers::call),
        )
        .fallback(call)
        // A private bridge's key on a sandbox's route, or a sandbox's on
        // the attach: `403` before any of them (ADR 0058 §2.3).
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state),
            crate::bridge::isolate,
        ))
        .with_state(state)
}

/// Serves the channel until `stop` completes; then each connection gets
/// [`ChannelLimits::shutdown_grace`] to finish and is cut.
pub async fn serve(
    listener: ChannelListener,
    state: Arc<ProxyState>,
    stop: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), String> {
    let routes = router(Arc::clone(&state));
    serve_routes(listener, state, routes, stop).await
}

/// [`serve`] with these routes (tests add slow ones; Klav Cloud's enclave
/// adds its per-account quotas, ADR 0051 §3.3).
pub(crate) async fn serve_routes(
    mut listener: ChannelListener,
    state: Arc<ProxyState>,
    routes: Router,
    stop: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), String> {
    let limits = listener.limits;
    let admission = state.channel_admission();
    let (stopping, stopped) = watch::channel(false);
    let mut connections = tokio::task::JoinSet::new();
    tokio::pin!(stop);
    loop {
        let next = tokio::select! {
            () = &mut stop => break,
            next = listener.ready.recv() => next,
        };
        let Some((accepted, peer)) = next else {
            break;
        };
        while connections.try_join_next().is_some() {}
        let bound = claims::is_bound(&state, &peer.key).await || state.callers().has_key(&peer.key);
        let Some(ticket) = Admission::admit(&admission, &peer, bound, &limits) else {
            continue;
        };
        connections.spawn(connection(
            accepted,
            peer,
            routes.clone(),
            Arc::clone(&state),
            limits,
            ticket,
            stopped.clone(),
        ));
    }
    drop(listener);
    let _ = stopping.send(true);
    let drained = tokio::time::timeout(limits.shutdown_grace, async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    if drained.is_err() {
        connections.abort_all();
        while connections.join_next().await.is_some() {}
    }
    Ok(())
}

/// Who holds the channel's connections: each key's count, and the
/// connections bound to no sandbox, oldest first.
#[derive(Default)]
pub(crate) struct Admission {
    inner: std::sync::Mutex<AdmissionState>,
}

#[derive(Default)]
struct AdmissionState {
    next: u64,
    unbound: std::collections::VecDeque<(u64, [u8; 32], Arc<Notify>)>,
    per_key: std::collections::HashMap<[u8; 32], usize>,
}

/// A connection's place: given back when the connection ends.
struct Ticket {
    id: u64,
    key: [u8; 32],
    admission: Arc<Admission>,
    /// Closes the connection (an unbound one evicted), within the grace.
    close: Arc<Notify>,
}

impl Admission {
    fn lock(&self) -> std::sync::MutexGuard<'_, AdmissionState> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A place for `peer`, or none when its key already holds
    /// `max_per_key` connections. An unbound newcomer that finds the
    /// unbound cap full closes the oldest unbound connection.
    fn admit(this: &Arc<Self>, peer: &Peer, bound: bool, limits: &ChannelLimits) -> Option<Ticket> {
        let mut state = this.lock();
        let count = state.per_key.entry(peer.key).or_insert(0);
        if *count >= limits.max_per_key {
            tracing::debug!(addr = %peer.addr, "too many channel connections with one key: closed");
            return None;
        }
        *count += 1;
        state.next += 1;
        let id = state.next;
        let close = Arc::new(Notify::new());
        if !bound {
            while state.unbound.len() >= limits.max_unbound.max(1) {
                if let Some((_, _, oldest)) = state.unbound.pop_front() {
                    tracing::debug!(
                        "too many channel connections bound to no sandbox: the oldest closed"
                    );
                    oldest.notify_one();
                }
            }
            state.unbound.push_back((id, peer.key, Arc::clone(&close)));
        }
        Some(Ticket {
            id,
            key: peer.key,
            admission: Arc::clone(this),
            close,
        })
    }
}

impl Admission {
    /// The keys that hold at least one connection now.
    pub(crate) fn connected_keys(&self) -> std::collections::HashSet<[u8; 32]> {
        self.lock().per_key.keys().copied().collect()
    }

    /// How many open channel connections `key` holds now. Tickets leave
    /// the count when their connection task ends, so this is the guard's
    /// idle signal for attached callers.
    pub(crate) fn open_of(&self, key: &[u8; 32]) -> usize {
        self.lock().per_key.get(key).copied().unwrap_or(0)
    }

    /// `key` was just bound to a sandbox, or attached a private bridge:
    /// every connection with it leaves the unbound list at once, so none of
    /// them can be evicted for a newcomer, also the one that made the claim
    /// or the attach (review of #304, N1; ADR 0058 T349).
    pub(crate) fn bind_key(&self, key: &[u8; 32]) {
        self.lock().unbound.retain(|(_, k, _)| k != key);
    }
}

impl Ticket {
    /// Its key is bound now: it leaves the unbound list.
    fn bind(&self) {
        self.admission
            .lock()
            .unbound
            .retain(|(id, _, _)| *id != self.id);
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut state = self.admission.lock();
        state.unbound.retain(|(id, _, _)| *id != self.id);
        if let Some(count) = state.per_key.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                state.per_key.remove(&self.key);
            }
        }
    }
}

/// Serves one connection: HTTP/1.1 with a deadline on each request's head
/// and on idleness. While its key is bound to no sandbox it has a deadline
/// to become bound; once bound, it checks every
/// [`ChannelLimits::bound_recheck`] that the sandbox is still live, and
/// closes when it is not.
///
/// A `CONNECT` it accepts (mode (b), ADR 0052 §1) turns it into a mode (b)
/// connection: the same HTTP/1.1, with the same checks, over the upgraded
/// stream ([`crate::tunnel`]). A WebSocket handshake there turns it into
/// that tunnel's relay. All three run in this task, so the per-key cap,
/// the sandbox checks and the stop hold for each of them.
async fn connection(
    accepted: Accepted,
    peer: Peer,
    routes: Router,
    state: Arc<ProxyState>,
    limits: ChannelLimits,
    ticket: Ticket,
    stopped: watch::Receiver<bool>,
) {
    use hyper::service::Service as _;
    let tower = TowerToHyperService::new(
        routes
            .layer(axum::Extension(ConnectInfo(peer.clone())))
            .layer(axum::Extension(Arc::clone(&ticket.admission))),
    );
    let mut http = hyper::server::conn::http1::Builder::new();
    // `half_close`: the forwarder passes on a caller that closes its
    // sending side after its request; the answer still goes back, and the
    // connection then ends instead of waiting for the next head.
    http.timer(TokioTimer::new())
        .header_read_timeout(limits.header_read)
        .keep_alive(true)
        .half_close(true);
    let opened: Arc<std::sync::Mutex<Option<(hyper::upgrade::OnUpgrade, crate::tunnel::Opened)>>> =
        Arc::default();
    // A Postgres upgrade (ADR 0052 §6) leaves its session here, a private
    // bridge's attach (ADR 0058 §2.3) its connection.
    let pg: crate::pg::entry::PgSlot = Arc::default();
    let bridge: crate::bridge::BridgeSlot = Arc::default();
    let key = peer.key;
    let outer = {
        let tower = tower.clone();
        let state = Arc::clone(&state);
        let opened = Arc::clone(&opened);
        let pg = Arc::clone(&pg);
        let bridge = Arc::clone(&bridge);
        hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
            let tower = tower.clone();
            let state = Arc::clone(&state);
            let opened = Arc::clone(&opened);
            let pg = Arc::clone(&pg);
            let bridge = Arc::clone(&bridge);
            async move {
                if req.method() != axum::http::Method::CONNECT {
                    req.extensions_mut().insert(pg);
                    req.extensions_mut().insert(bridge);
                    return tower.call(req).await;
                }
                // A private bridge's or an orchestrator caller's key never
                // opens mode (b) (ADR 0058 §2.3, ADR 0059 §5.2).
                if matches!(
                    crate::claims::key_state(&state, &key).await,
                    crate::claims::KeyState::LiveBridge | crate::claims::KeyState::LiveCaller
                ) {
                    return Ok(crate::errors::ProxyError::NotAllowed(
                        crate::errors::NotAllowed::KeyRoute,
                    )
                    .into_response());
                }
                let chosen = crate::tunnel::connect(&state, &key, req.uri(), req.headers()).await;
                Ok(match chosen {
                    Ok(target) => {
                        let upgrade = hyper::upgrade::on(&mut req);
                        *opened.lock().unwrap_or_else(|e| e.into_inner()) = Some((upgrade, target));
                        crate::tunnel::connected()
                    }
                    Err(refused) => *refused,
                })
            }
        })
    };
    let mut guard = Guard::new(&state, peer, limits, &ticket, stopped).await;
    let served = http
        .serve_connection(TokioIo::new(accepted), outer)
        .with_upgrades();
    tokio::pin!(served);
    if guard
        .run(served.as_mut(), |s, _| s.graceful_shutdown())
        .await
        .is_none()
    {
        if let Some(pending) = bridge.lock().unwrap_or_else(|e| e.into_inner()).take() {
            state
                .bridges()
                .end_live(&state, &pending.live, crate::bridge::Gone::Closed);
        }
        return;
    }
    // A private bridge: its reversed HTTP/2, until it ends or this
    // connection must close (the drain sends its `GOAWAY`).
    let pending = bridge.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(pending) = pending {
        let live = Arc::clone(&pending.live);
        let upgraded = if guard.cut.is_some() {
            None
        } else {
            tokio::time::timeout(limits.header_read, pending.upgrade)
                .await
                .ok()
                .and_then(Result::ok)
        };
        let Some(upgraded) = upgraded else {
            state
                .bridges()
                .end_live(&state, &live, crate::bridge::Gone::Closed);
            return;
        };
        let (outside, told) = watch::channel(None);
        let run = crate::bridge::run(TokioIo::new(upgraded), live, Arc::clone(&state), told);
        tokio::pin!(run);
        guard
            .run(run.as_mut(), |_, why| {
                let _ = outside.send(Some(why));
            })
            .await;
        return;
    }
    // A Postgres session: its wire, until it ends or this connection must
    // close.
    let pending = pg.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(pending) = pending {
        if guard.cut.is_some() {
            return;
        }
        let Ok(Ok(upgraded)) = tokio::time::timeout(limits.header_read, pending.upgrade).await
        else {
            return;
        };
        let (outside, told) = watch::channel(None);
        // Northflank and private bridges already count their own streams.
        let io = TokioIo::new(upgraded);
        let run = async move {
            if pending.ctx.profile.direct().is_some()
                && let Some(count) = state.tunnel_bytes()
            {
                let io = counted_io::CountedIo { inner: io, count };
                crate::pg::session::run(io, pending.ctx, told).await;
            } else {
                crate::pg::session::run(io, pending.ctx, told).await;
            }
        };
        tokio::pin!(run);
        guard
            .run(run.as_mut(), |_, why| {
                let _ = outside.send(Some(why));
            })
            .await;
        return;
    }
    // Mode (b): the stream after the `CONNECT`'s `200`.
    let Some((upgrade, target)) = opened.lock().unwrap_or_else(|e| e.into_inner()).take() else {
        return;
    };
    if guard.cut.is_some() {
        return;
    }
    let Ok(Ok(upgraded)) = tokio::time::timeout(limits.header_read, upgrade).await else {
        return;
    };
    let target = Arc::new(target);
    let relay: crate::tunnel::RelaySlot = Arc::default();
    let inner = {
        let relay = Arc::clone(&relay);
        hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
            let tower = tower.clone();
            let mode_b = crate::tunnel::ModeB {
                opened: Arc::clone(&target),
                uri: req.uri().clone(),
                relay: Arc::clone(&relay),
            };
            async move {
                if req.method() == axum::http::Method::CONNECT {
                    return Ok(crate::errors::ProxyError::NotAllowed(
                        crate::errors::NotAllowed::Malformed,
                    )
                    .into_response());
                }
                // The routes see `/`, which only their fallback serves (every
                // route of the channel's own is under `/_klav/`), and the
                // request's own URI goes with the connection's host.
                *req.uri_mut() = axum::http::Uri::from_static("/");
                req.extensions_mut().insert(mode_b);
                tower.call(req).await
            }
        })
    };
    let served = http.serve_connection(upgraded, inner).with_upgrades();
    tokio::pin!(served);
    if guard
        .run(served.as_mut(), |s, _| s.graceful_shutdown())
        .await
        .is_none()
    {
        return;
    }
    // A tunnel: its relay, until it ends or this connection must close.
    let Some(pending) = relay.lock().unwrap_or_else(|e| e.into_inner()).take() else {
        return;
    };
    if guard.cut.is_some() {
        return;
    }
    let (outside, told) = watch::channel(None);
    let run = crate::tunnel::run(pending, told);
    tokio::pin!(run);
    guard
        .run(run.as_mut(), |_, why| {
            let _ = outside.send(Some(why));
        })
        .await;
}

/// What a channel connection checks while it serves, whatever it carries
/// (plain HTTP, a mode (b) stream, a tunnel's relay).
struct Guard<'a> {
    state: Arc<ProxyState>,
    peer: Peer,
    limits: ChannelLimits,
    ticket: &'a Ticket,
    stopped: watch::Receiver<bool>,
    bound: bool,
    ended_before: bool,
    unbound_until: tokio::time::Instant,
    check: std::pin::Pin<Box<tokio::time::Sleep>>,
    /// Set once the connection was told to close: then it is cut at this
    /// instant whatever it is doing.
    cut: Option<tokio::time::Instant>,
}

impl<'a> Guard<'a> {
    async fn new(
        state: &Arc<ProxyState>,
        peer: Peer,
        limits: ChannelLimits,
        ticket: &'a Ticket,
        stopped: watch::Receiver<bool>,
    ) -> Guard<'a> {
        // A key whose sandbox already ended connects as an unbound one (it
        // learns `401` and goes); one that ends while connected is closed.
        // A private bridge's key is held like a sandbox's while it is
        // attached (ADR 0058 §2.3).
        let now_state = claims::key_state(state, &peer.key).await;
        let bound = matches!(
            now_state,
            claims::KeyState::LiveSandbox
                | claims::KeyState::LiveBridge
                | claims::KeyState::LiveCaller
        );
        let ended_before = now_state == claims::KeyState::Ended;
        if bound {
            ticket.bind();
        }
        // Bound or not, it looks every `bound_recheck`: a key that binds on
        // this connection is then held to the bound rules at once.
        let unbound_until = tokio::time::Instant::now() + limits.unbound_deadline;
        let mut guard = Guard {
            state: Arc::clone(state),
            peer,
            limits,
            ticket,
            stopped,
            bound,
            ended_before,
            unbound_until,
            check: Box::pin(tokio::time::sleep(Duration::ZERO)),
            cut: None,
        };
        let next = guard.next_check(bound);
        guard.check.as_mut().reset(next);
        guard
    }

    fn next_check(&self, bound: bool) -> tokio::time::Instant {
        let next = tokio::time::Instant::now() + self.limits.bound_recheck;
        if bound {
            next
        } else {
            next.min(self.unbound_until)
        }
    }

    /// Drives `work` to its end, or until the connection must close: then
    /// `close` is called once (with why), and `work` gets
    /// [`ChannelLimits::shutdown_grace`] before it is dropped (`None`).
    async fn run<F: std::future::Future>(
        &mut self,
        mut work: std::pin::Pin<&mut F>,
        mut close: impl FnMut(std::pin::Pin<&mut F>, crate::tunnel::Outside),
    ) -> Option<F::Output> {
        use crate::tunnel::Outside;
        let notify = Arc::clone(&self.ticket.close);
        loop {
            let cut_at = self
                .cut
                .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(86_400));
            let closing = self.cut.is_some();
            tokio::select! {
                done = work.as_mut() => return Some(done),
                // Evicted for a newer unbound connection: closed like at
                // shutdown, so an answer on its way (a claim's) still goes
                // out within the grace. The claim itself runs apart and
                // finishes anyway.
                () = notify.notified(), if !closing => {
                    close(work.as_mut(), Outside::Stopping);
                    self.cut = Some(tokio::time::Instant::now() + self.limits.shutdown_grace);
                }
                () = self.check.as_mut(), if !closing => {
                    let now_state = claims::key_state(&self.state, &self.peer.key).await;
                    let ended_here = now_state == claims::KeyState::Ended && !self.ended_before;
                    if matches!(
                        now_state,
                        claims::KeyState::LiveSandbox
                            | claims::KeyState::LiveBridge
                            | claims::KeyState::LiveCaller
                    ) {
                        if !self.bound {
                            self.bound = true;
                            self.ticket.bind();
                        }
                        let next = self.next_check(true);
                        self.check.as_mut().reset(next);
                    } else if !self.bound && !ended_here && tokio::time::Instant::now() < self.unbound_until {
                        let next = self.next_check(false);
                        self.check.as_mut().reset(next);
                    } else {
                        tracing::debug!(addr = %self.peer.addr, was_bound = self.bound, "channel connection bound to no live sandbox: closed");
                        close(work.as_mut(), Outside::Ended);
                        self.cut = Some(tokio::time::Instant::now() + self.limits.shutdown_grace);
                    }
                }
                changed = self.stopped.changed(), if !closing => {
                    if changed.is_err() || *self.stopped.borrow() {
                        close(work.as_mut(), Outside::Stopping);
                        self.cut = Some(tokio::time::Instant::now() + self.limits.shutdown_grace);
                    }
                }
                () = tokio::time::sleep_until(cut_at), if closing => return None,
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimBody {
    sandbox_id: SandboxId,
    secret: String,
    /// The forwarder's own idle limit, in seconds (ADR 0058 §4). A
    /// forwarder from before sends none: its calls wait for a provider at
    /// most 200 s.
    #[serde(default)]
    relay_idle_secs: Option<u64>,
}

/// The idle limits a forwarder may claim with, in seconds (ADR 0058 §4):
/// below a minute every call of its sandbox would be cut within seconds
/// ([`crate::proxy::relay_cap`]); a day is far past any forwarder's.
const RELAY_IDLE_SECS: std::ops::RangeInclusive<u64> = 60..=86_400;

/// A claim's `relay_idle_secs`, when it says one, within
/// [`RELAY_IDLE_SECS`]: else `400 klav_bad_request`.
fn check_relay_idle(relay_idle_secs: Option<u64>) -> Result<(), ChannelError> {
    match relay_idle_secs {
        Some(secs) if !RELAY_IDLE_SECS.contains(&secs) => Err(ChannelError::BadRequest),
        _ => Ok(()),
    }
}

/// No browser check here, unlike `status` and `release`: a claim needs
/// the one-time secret, which a web page cannot read (no route answers
/// with it), and without it a claim has no effect. A wrong secret, from the key the forwarder bound
/// or any other, is `401 klav_sandbox_revoked` with nothing spent, nothing
/// ended and nothing counted against anyone; a form body is not JSON
/// (`400 klav_bad_request`).
async fn claim(
    State(state): State<Arc<ProxyState>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    axum::Extension(admission): axum::Extension<Arc<Admission>>,
    body: Body,
) -> Response {
    let run = async {
        let body = tokio::time::timeout(
            CLAIM_BODY_TIMEOUT,
            axum::body::to_bytes(body, MAX_CLAIM_BODY),
        )
        .await
        .map_err(|_| ChannelError::BadRequest)?
        .map_err(|_| ChannelError::TooLarge)?;
        let asked: ClaimBody =
            serde_json::from_slice(&body).map_err(|_| ChannelError::BadRequest)?;
        check_relay_idle(asked.relay_idle_secs)?;
        let secret_text = Zeroizing::new(asked.secret);
        let bytes = Zeroizing::new(
            Blob::from_text(&secret_text)
                .ok_or(ChannelError::BadRequest)?
                .into_bytes(),
        );
        drop(secret_text);
        let secret = claims::secret_from(&bytes).ok_or(ChannelError::BadRequest)?;
        drop(bytes);
        // Apart from the connection: a peer that goes away, or a
        // connection cut at its deadline, never leaves a claim half done.
        let (sandbox, relay_idle_secs) = (asked.sandbox_id, asked.relay_idle_secs);
        let claimer = Arc::clone(&state);
        let bound = tokio::spawn(async move {
            claims::claim(&claimer, sandbox, &secret, peer.key, relay_idle_secs).await
        })
        .await
        .map_err(|_| ChannelError::Store)??;
        admission.bind_key(&peer.key);
        Ok(Json(bound.with_hosts(&state)).into_response())
    };
    let answer = run.await;
    match &answer {
        // What anyone who reaches the port can cause with a throwaway key
        // (a wrong secret, an unknown or ended sandbox, a malformed body):
        // never above debug, so it cannot flood the log.
        Err(
            e @ (ChannelError::Revoked
            | ChannelError::Expired
            | ChannelError::BadRequest
            | ChannelError::TooLarge),
        ) => {
            tracing::debug!(error = code(*e), "sandbox claim refused");
        }
        // Only a holder of the secret gets here.
        Err(e) => tracing::info!(error = code(*e), "sandbox claim refused"),
        Ok(_) => {}
    }
    answer.unwrap_or_else(refusal)
}

/// The refusal of a web page's request to the channel's own routes: a
/// browser in the sandbox reaches them through the forwarder's plaintext
/// loopback port, so the key alone does not say a program asked. Checked
/// before the sandbox is looked up, so it ends nothing, spends nothing and
/// counts as no activity.
pub(crate) fn from_a_page(headers: &HeaderMap) -> Option<Response> {
    crate::proxy::not_forwarder_own(headers).then(|| {
        fixed(
            StatusCode::FORBIDDEN,
            "klav_not_allowed",
            "Klav's credential proxy takes a sandbox's status, view, secret requests and release only from its forwarder or a program addressed to 127.0.0.1 or localhost, and refuses requests that carry a browser's Origin or Sec-Fetch-Site header.",
            STOP,
        )
    })
}

async fn status(
    State(state): State<Arc<ProxyState>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    headers: HeaderMap,
) -> Response {
    if let Some(refused) = from_a_page(&headers) {
        return refused;
    }
    // The sandbox first: its status counts as activity, so a pause never
    // ends it for an hour without a connection.
    match claims::bound(&state, &peer.key).await {
        // `klav-forward status` exits 7 on it, as its help says (papercut
        // 5): the last answer the proxy had from the server, at most
        // `GRANT_REFRESH` old.
        Ok(_) if state.paused() => refusal(ChannelError::AgentsPaused),
        Ok(bound) => Json(bound.with_hosts(&state)).into_response(),
        Err(e) => refusal(e),
    }
}

async fn release(
    State(state): State<Arc<ProxyState>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    headers: HeaderMap,
) -> Response {
    // A cross-site form `POST` from any page the agent's browser opens
    // would otherwise end the sandbox.
    if let Some(refused) = from_a_page(&headers) {
        return refused;
    }
    match claims::release(&state, &peer.key).await {
        Ok(logged) => Json(json!({ "logged": logged })).into_response(),
        Err(e) => refusal(e),
    }
}

/// A call to a profile from the sandbox the key is bound to: the same
/// path as a call from this machine ([`crate::proxy::serve_call`]), with
/// the sandbox's profiles, its rate, and `sandbox` in each access.
async fn call(
    State(state): State<Arc<ProxyState>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    req: axum::extract::Request,
) -> Response {
    let mode_b = req.extensions().get::<crate::tunnel::ModeB>().cloned();
    match claims::bound(&state, &peer.key).await {
        Ok(bound) if mode_b.is_some() => {
            let caller = crate::proxy::Caller::Sandbox {
                bound,
                key: peer.key,
            };
            crate::tunnel::serve(
                &state,
                req,
                caller,
                mode_b.unwrap_or_else(|| unreachable!()),
            )
            .await
        }
        Ok(bound) => {
            crate::proxy::serve_call(
                &state,
                req,
                crate::proxy::Caller::Sandbox {
                    bound,
                    key: peer.key,
                },
            )
            .await
        }
        Err(e) => refusal(e),
    }
}

/// The `error` code of a refusal (ADR 0036 §10).
pub fn code(e: ChannelError) -> &'static str {
    match e {
        ChannelError::Revoked => "klav_sandbox_revoked",
        ChannelError::Ended(reason) => crate::errors::ended_code(reason),
        ChannelError::Expired => "klav_sandbox_expired",
        ChannelError::AgentsPaused => "klav_agents_paused",
        ChannelError::ServerUnreachable => "klav_server_unreachable",
        ChannelError::Busy => "klav_rate_limited",
        ChannelError::ServerDenied | ChannelError::ServerTooOld | ChannelError::BridgeKey => {
            "klav_not_allowed"
        }
        ChannelError::Store => "klav_proxy_store",
        ChannelError::BadRequest | ChannelError::TooLarge => "klav_bad_request",
    }
}

const STOP: &str = "Tell the person this exact message and stop. Do not retry in a loop and do not look for the token elsewhere.";

/// The status, `message` and `next` of a refusal.
fn texts(e: ChannelError) -> (StatusCode, &'static str, &'static str) {
    match e {
        ChannelError::Revoked => (
            StatusCode::UNAUTHORIZED,
            "This sandbox's access to Klav's credential proxy has ended: it was stopped, revoked, or its one-time package was already used.",
            "Tell the person this exact message and stop. Only the person or the agent that started the sandbox can start another one. Do not retry and do not look for the token elsewhere.",
        ),
        ChannelError::Ended(reason) => (
            StatusCode::UNAUTHORIZED,
            crate::errors::ended_message(reason),
            "Tell the person this exact message and stop. Only the person or the agent that started the sandbox can start another one. Do not retry and do not look for the token elsewhere.",
        ),
        ChannelError::Expired => (
            StatusCode::UNAUTHORIZED,
            "This sandbox's time with Klav's credential proxy is over.",
            "Tell the person this exact message and stop. Only the person or the agent that started the sandbox can start another one. Do not retry and do not look for the token elsewhere.",
        ),
        ChannelError::AgentsPaused => (
            StatusCode::LOCKED,
            "The person paused Klav's agents: no call goes through until they resume them.",
            STOP,
        ),
        ChannelError::ServerUnreachable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "Klav's credential proxy could not reach the Klav server, so it cannot check this sandbox.",
            STOP,
        ),
        ChannelError::Busy => (
            StatusCode::TOO_MANY_REQUESTS,
            "Klav's credential proxy is already handling a claim of this sandbox.",
            "Wait a few seconds and try once more. Do not retry in a loop.",
        ),
        ChannelError::ServerDenied => (
            StatusCode::FORBIDDEN,
            "The Klav server refused the credential proxy: the person may have revoked it.",
            STOP,
        ),
        ChannelError::BridgeKey => (
            StatusCode::FORBIDDEN,
            "This channel key belongs to a private bridge: it never claims a sandbox.",
            STOP,
        ),
        ChannelError::ServerTooOld => (
            StatusCode::FORBIDDEN,
            "The Klav server is older than this credential proxy and cannot log a sandbox's claim yet.",
            STOP,
        ),
        ChannelError::Store => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Klav's credential proxy could not save this sandbox's state.",
            "Wait a few seconds and try once more. Do not retry in a loop.",
        ),
        ChannelError::TooLarge => (
            StatusCode::PAYLOAD_TOO_LARGE,
            "Klav's credential proxy did not understand this request from the sandbox's forwarder.",
            STOP,
        ),
        ChannelError::BadRequest => (
            StatusCode::BAD_REQUEST,
            "Klav's credential proxy did not understand this request from the sandbox's forwarder.",
            STOP,
        ),
    }
}

/// `(status, code, message)` of a refusal (tests).
#[cfg(test)]
pub(crate) fn refusal_of(e: ChannelError) -> (u16, &'static str, &'static str) {
    let (status, message, _) = texts(e);
    (status.as_u16(), code(e), message)
}

pub(crate) fn refusal(e: ChannelError) -> Response {
    let (status, message, next) = texts(e);
    let mut res = fixed(status, code(e), message, next);
    if e == ChannelError::Busy {
        res.headers_mut().insert(
            axum::http::header::RETRY_AFTER,
            HeaderValue::from_static("1"),
        );
    }
    res
}

pub(crate) fn fixed(status: StatusCode, code: &'static str, message: &str, next: &str) -> Response {
    let mut res = (
        status,
        Json(json!({ "error": code, "message": message, "next": next })),
    )
        .into_response();
    res.headers_mut()
        .insert(KLAV_ERROR, HeaderValue::from_static(code));
    res
}

#[cfg(test)]
mod claim_tests {
    use super::*;

    /// ADR 0058 §4: a forwarder from before sends no `relay_idle_secs` and
    /// still claims; a current one says it; anything else stays refused.
    #[test]
    fn a_claim_reads_with_or_without_the_idle_limit() {
        let id = SandboxId::generate();
        let older: ClaimBody =
            serde_json::from_str(&format!(r#"{{"sandbox_id":"{id}","secret":"AAAA"}}"#))
                .expect("an older forwarder's claim");
        assert_eq!((older.sandbox_id, older.relay_idle_secs), (id, None));
        let current: ClaimBody = serde_json::from_str(&format!(
            r#"{{"sandbox_id":"{id}","secret":"AAAA","relay_idle_secs":660}}"#
        ))
        .expect("a current forwarder's claim");
        assert_eq!(current.relay_idle_secs, Some(660));
        for bad in [
            format!(r#"{{"sandbox_id":"{id}","secret":"AAAA","relay_idle":660}}"#),
            format!(r#"{{"sandbox_id":"{id}","secret":"AAAA","relay_idle_secs":-1}}"#),
            format!(r#"{{"sandbox_id":"{id}","secret":"AAAA","relay_idle_secs":"660"}}"#),
        ] {
            assert!(serde_json::from_str::<ClaimBody>(&bad).is_err(), "{bad}");
        }
    }

    /// Review of layer 4, A6: an idle limit under a minute (every call of
    /// the sandbox cut within seconds) or past a day is refused with `400
    /// klav_bad_request`; a minute, the current forwarder's 660 s, and none
    /// at all are taken.
    #[test]
    fn a_claim_with_an_absurd_idle_limit_is_refused() {
        for secs in [0, 1, 59, 86_401, u64::MAX] {
            let refused = check_relay_idle(Some(secs)).expect_err("refused");
            assert_eq!(refused, ChannelError::BadRequest, "{secs}");
            let res = refusal(refused);
            assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{secs}");
            assert_eq!(
                res.headers().get(KLAV_ERROR).and_then(|v| v.to_str().ok()),
                Some("klav_bad_request")
            );
        }
        for secs in [Some(60), Some(660), Some(86_400), None] {
            assert_eq!(check_relay_idle(secs), Ok(()), "{secs:?}");
        }
        assert!(RELAY_IDLE_SECS.contains(&klav_forward::forward::CLAIM_RELAY_IDLE_SECS));
    }
}

#[cfg(test)]
mod kx_tests {
    use super::*;
    use klav_core::crypto::identity::IdentityKeyPair;
    use klav_core::crypto::sandbox::proxy_pin;
    use rustls::NamedGroup;
    use rustls::pki_types::ServerName;
    use tokio_rustls::TlsConnector;

    fn env(value: Option<&'static str>) -> impl Fn(&str) -> Option<std::ffi::OsString> {
        move |name| {
            assert_eq!(name, REQUIRE_HYBRID_ENV);
            value.map(Into::into)
        }
    }

    #[test]
    fn the_flag_or_the_variable_requires_the_hybrid_group() {
        use ChannelKxPolicy::{PreferHybrid, RequireHybrid};
        for (flag, value, expected) in [
            (false, None, PreferHybrid),
            (false, Some("0"), PreferHybrid),
            (false, Some("false"), PreferHybrid),
            (false, Some("1"), RequireHybrid),
            (false, Some("true"), RequireHybrid),
            (true, None, RequireHybrid),
            (true, Some("0"), RequireHybrid),
        ] {
            assert_eq!(
                kx_policy(flag, true, env(value)),
                Ok(expected),
                "{flag} {value:?}"
            );
        }
        for value in ["", "yes", "on", "TRUE", "2"] {
            let e = kx_policy(false, true, env(Some(value))).expect_err(value);
            assert!(e.contains(REQUIRE_HYBRID_ENV), "{e}");
        }
        // Without a channel: preferring is the default anyway, and
        // requiring is refused, as the flag is.
        assert_eq!(kx_policy(false, false, env(None)), Ok(PreferHybrid));
        assert_eq!(kx_policy(false, false, env(Some("0"))), Ok(PreferHybrid));
        for (flag, value) in [(false, Some("1")), (true, None)] {
            let e = kx_policy(flag, false, env(value)).expect_err("no channel");
            assert!(e.contains("--channel HOST:PORT"), "{e}");
        }
    }

    /// The proxy's listener with `kx`, and a forwarder offering only
    /// `groups` (`None`: this workspace's preferring forwarder). The group
    /// the forwarder got, or `None` when the handshake failed; and whether
    /// the listener handed the connection on.
    async fn connect(
        kx: ChannelKxPolicy,
        groups: Option<Vec<&'static dyn rustls::crypto::SupportedKxGroup>>,
    ) -> (Option<NamedGroup>, bool) {
        let identity = IdentityKeyPair::generate();
        let pin = proxy_pin(identity.public());
        let mut listener = bind_with(
            "127.0.0.1:0".parse().expect("addr"),
            TlsSigner::server(&identity),
            ChannelLimits::default(),
            kx,
        )
        .await
        .expect("bind");
        let mut config =
            klav_forward::channel::client_config(TlsSigner::channel_key(), pin).expect("client");
        if let Some(groups) = groups {
            // The same forwarder (its pin and its channel key), with
            // another build's groups.
            let provider = Arc::new(rustls::crypto::CryptoProvider {
                kx_groups: groups,
                ..rustls::crypto::aws_lc_rs::default_provider()
            });
            let pinned = klav_forward::channel::PinnedProxy::with_algorithms(
                pin,
                provider.signature_verification_algorithms,
            );
            config = rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("versions")
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(pinned))
                .with_client_cert_resolver(Arc::clone(&config.client_auth_cert_resolver));
        }
        let tcp = TcpStream::connect(listener.local_addr())
            .await
            .expect("connect");
        let group = match TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from("proxy.invalid").expect("name"), tcp)
            .await
        {
            Ok(tls) => klav_forward::channel::negotiated_kx_group(tls.get_ref().1),
            Err(_) => None,
        };
        let handed_on =
            tokio::time::timeout(Duration::from_millis(500), listener.ready.recv()).await;
        (group, matches!(handed_on, Ok(Some(_))))
    }

    /// ADR 0057 §1, layer 02, through the proxy's own listener: preferring
    /// keeps a classical forwarder working; requiring refuses it before
    /// any route sees it, and serves the hybrid group to a current one.
    #[tokio::test]
    async fn the_listener_applies_its_policy() {
        use rustls::crypto::aws_lc_rs::kx_group::X25519;
        assert_eq!(
            connect(ChannelKxPolicy::PreferHybrid, None).await,
            (Some(NamedGroup::X25519MLKEM768), true)
        );
        assert_eq!(
            connect(ChannelKxPolicy::PreferHybrid, Some(vec![X25519])).await,
            (Some(NamedGroup::X25519), true)
        );
        assert_eq!(
            connect(ChannelKxPolicy::RequireHybrid, None).await,
            (Some(NamedGroup::X25519MLKEM768), true)
        );
        assert_eq!(
            connect(ChannelKxPolicy::RequireHybrid, Some(vec![X25519])).await,
            (None, false)
        );
    }

    #[test]
    fn a_classical_handshake_warns_once_in_a_while() {
        let watch = KxWatch::default();
        let addr: SocketAddr = "127.0.0.1:1".parse().expect("addr");
        watch.saw(addr, Some(NamedGroup::X25519MLKEM768));
        assert_eq!(watch.classical.load(Ordering::Relaxed), 0);
        assert!(watch.last_warning.lock().expect("lock").is_none());
        watch.saw(addr, Some(NamedGroup::X25519));
        let first = watch.last_warning.lock().expect("lock").expect("warned");
        watch.saw(addr, None);
        assert_eq!(watch.classical.load(Ordering::Relaxed), 2);
        assert_eq!(
            *watch.last_warning.lock().expect("lock"),
            Some(first),
            "the second one within the interval stays quiet"
        );
    }
}
