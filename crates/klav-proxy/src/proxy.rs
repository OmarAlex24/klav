//! Mode (a), the base URL (ADR 0036 §7): a tool sends plain HTTP to
//! `http://127.0.0.1:PORT/<profile>/<path>`, and the proxy sends it to the
//! profile's upstream over HTTPS with the credential in the profile's
//! header.
//!
//! For each request, in this order: the profile by name; the method and
//! path as received, checked to be ones the policy can judge and the URL
//! parser will not re-encode; the profile's rate; the body, up to a limit;
//! the Klav server, asked for the item for this one request (never
//! cached); the credential into the profile's header after every header
//! that could carry another one is dropped; no redirects, no compressed
//! answers; and the answer with the value redacted from its headers and
//! from its body as it streams.
//!
//! The request timeout covers every answer's headers. Once the body
//! starts, a non-stream answer waits [`BODY_IDLE`] and lives at most
//! [`NON_SSE_BODY_MAX`]. A `text/event-stream` answer waits
//! [`STREAM_IDLE`] for a piece, lives at most [`STREAM_MAX`], and its
//! redactor emits through each line end; while its provider is silent, a
//! comment goes out between two events every [`SSE_KEEPALIVE`], sooner
//! during an unfinished upload (ADRs 0058 §4 and 0061). Every answer is cut when its sandbox
//! ends or the person pauses the agents (ADR 0036 §7, notes of 2026-11-19
//! and 2026-12-09).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::stream;
use klav_client::ClientError;
use klav_core::ids::{AgentId, ApprovalId, ItemId};
use klav_proto::agent::ApprovalStatus;
use klav_sdk::{ProxyAccess, Redactor, Session, StreamRedactor};
use tokio::sync::RwLock;

use crate::errors::{Blocked, NotAllowed, ProxyError};
use crate::net::RefusedAddress;
use crate::profiles::{self, Profile, ProfileResource, Profiles};
use crate::rate::RateLimits;

/// Largest request body the proxy forwards (it is read whole first): large
/// prompts with images (ADR 0058 §4).
pub const DEFAULT_MAX_BODY: usize = 32 * 1024 * 1024;
/// Bytes of request bodies a self-hosted proxy holds in memory at once,
/// over all its calls (ADR 0058 §4): [`MAX_IN_FLIGHT`] bodies of
/// [`DEFAULT_MAX_BODY`] would be 1 GiB. Never less than `--max-body`, so
/// one body of that size always fits an idle proxy
/// ([`ProxyState::with_max_body`]). Each piece of a body takes its bytes
/// as it arrives and gives them back once the body is sent or its call
/// ends ([`CountedBody`]); a body that does not fit gets `503
/// klav_proxy_backlog`. Klav Cloud's proxy has
/// the account's own budget instead ([`ProxyState::with_account_budget`]).
pub const DEFAULT_BODY_BUFFER_BUDGET: usize = 128 * 1024 * 1024;
/// Longest the proxy waits for the provider's answer headers. Once the
/// answer's body starts, its own idle and maximum bounds apply instead. A
/// profile may sign its own header wait (`request_timeout_secs`, up to
/// 600 s, ADR 0058 §4); a sandbox's call waits less when its forwarder
/// would cut the connection first ([`relay_cap`]).
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
/// Longest a stream (`text/event-stream`) may stay open, counted from when
/// its redactor took the value: as long as Klav Cloud's quota for a stream
/// (ADR 0058 §4). It never outlives its sandbox either.
pub const STREAM_MAX: Duration = Duration::from_secs(60 * 60);
/// Longest a non-stream answer's body may stay open, counted like
/// [`STREAM_MAX`] (ADR 0036 §7, note of 2026-12-09). It is deliberately
/// separate: a longer SSE lifetime must never stretch other downloads.
pub const NON_SSE_BODY_MAX: Duration = Duration::from_secs(15 * 60);
/// Longest a stream waits for the provider's next piece, and for the
/// caller to take the previous one. Only the provider's bytes count: a
/// keepalive ([`SSE_KEEPALIVE`]) never does. A profile that signs a longer
/// `request_timeout_secs` waits that long, up to [`MAX_STREAM_IDLE`] (a
/// model may think for minutes mid-stream).
pub const STREAM_IDLE: Duration = Duration::from_secs(5 * 60);
/// The longest [`STREAM_IDLE`] a profile's `request_timeout_secs` may give
/// its streams.
pub const MAX_STREAM_IDLE: Duration = Duration::from_secs(10 * 60);
/// How long a stream's caller may get nothing (its provider silent, or a
/// line still held by the redactor) before a keepalive comment (`: \n\n`)
/// goes out, and between two of them: only between two events
/// ([`crate::sse_keepalive`], ADR 0058 §4).
pub const SSE_KEEPALIVE: Duration = Duration::from_secs(30);
/// An early SSE answer can hold an unread upload. Detect an abandoned
/// reader across both half-close-capable hops while it does (ADR 0061).
const UPLOAD_KEEPALIVE: Duration = Duration::from_secs(5);
/// Longest a call from a forwarder from before ADR 0058 (its claim says
/// no `relay_idle_secs`) waits for its provider: that forwarder cuts a
/// connection silent for 240 s, so the proxy answers first.
pub const LEGACY_FORWARDER_TIMEOUT: Duration = Duration::from_secs(200);
/// How much sooner than the idle limit its forwarder claimed with a
/// sandbox's call stops waiting for its provider ([`relay_cap`]).
pub const RELAY_HEADROOM: Duration = Duration::from_secs(30);
/// Requests handled at once. Each may hold a request body of up to
/// `--max-body` in memory (all of them together at most
/// [`DEFAULT_BODY_BUFFER_BUDGET`]), and a redactor with the value until its
/// answer ends (at most [`NON_SSE_BODY_MAX`], or [`STREAM_MAX`] for a
/// stream, once its body starts); one over the limit gets `429
/// klav_rate_limited`.
pub const MAX_IN_FLIGHT: usize = 32;
/// Connections open at once on the local listener; one more waits until
/// another closes.
pub const MAX_CONNECTIONS: usize = 64;
/// Longest the proxy waits for the provider's next piece of an answer, and
/// for the caller to take the previous one. Past it the answer is cut and
/// the redactor, which holds the value, is dropped. A stream has
/// [`STREAM_IDLE`] instead.
pub const BODY_IDLE: Duration = Duration::from_secs(60);
/// Largest piece of a non-stream provider chunk fed to a [`StreamRedactor`]
/// at once: small enough that one answer cannot starve the proxy's runtime,
/// with a yield between pieces. Stream chunks are fed in these pieces too,
/// but their redactor still scans and emits through each line end.
const REDACTOR_SLICE: usize = 8 * 1024;
/// Calls a minute from one sandbox, over all its profiles (ADR 0036 §8).
pub const SANDBOX_RATE_PER_MINUTE: u32 = 60;
/// Of the [`MAX_IN_FLIGHT`] requests, how many one sandbox may hold at
/// once: a sandbox never takes every slot, and its parallel subagents each
/// get one (ADR 0058 §4).
pub const SANDBOX_IN_FLIGHT: usize = 12;
/// Longest the proxy waits for the caller's next piece of a request body.
/// The whole body also has to arrive within the request timeout.
pub const REQUEST_BODY_IDLE: Duration = Duration::from_secs(10);
/// Approvals the proxy remembers at most (each until it expires).
const MAX_PENDING: usize = 256;
/// Query parameter names that carry a method in some frameworks: a request
/// with one is refused, since the policy judges the request's own method.
const METHOD_QUERY_NAMES: [&str; 4] = [
    "_method",
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
];
/// How often the proxy looks for a newer grant (new profiles, new item
/// keys after a revocation elsewhere).
pub const GRANT_REFRESH: Duration = Duration::from_secs(30);
/// Longest the first read of the account's switches and gone issuers may
/// take before serving. The Klav server's own client bound is longer; a
/// bounded attempt never keeps a restart from serving, and the periodic
/// refresh tries again.
pub(crate) const STARTUP_REFRESH_LIMIT: Duration = Duration::from_secs(15);

/// Headers the caller's request never passes upstream: framing and
/// hop-by-hop, anything that carries a credential or overrides the
/// method, and the proxy's own. The profile's header is dropped too.
const DROPPED_REQUEST_HEADERS: [&str; 32] = [
    "x-original-url",
    "x-rewrite-url",
    "x-original-uri",
    "x-original-host",
    "x-host",
    "x-forwarded",
    "via",
    "client-ip",
    "x-client-ip",
    "true-client-ip",
    "cf-connecting-ip",
    "fastly-client-ip",
    "x-cluster-client-ip",
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "upgrade",
    "expect",
    "accept-encoding",
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
    "forwarded",
    "x-real-ip",
];

/// Headers the provider's answer never passes back: framing (the body is
/// re-streamed) and hop-by-hop.
const DROPPED_RESPONSE_HEADERS: [&str; 8] = [
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "upgrade",
];

/// Headers an agent (a sandbox or an orchestrator caller) never gets back
/// from the provider: they set a credential of the provider's own (a
/// session cookie), or start a sign-in that would end in one
/// (`WWW-Authenticate`: an MCP client would begin an OAuth flow with the
/// provider, and get a token that works without the proxy; ADR 0036 §7,
/// note of 2026-11-19, T148; ADR 0059 §4).
const AGENT_DROPPED_RESPONSE_HEADERS: [&str; 3] = ["set-cookie", "set-cookie2", "www-authenticate"];

/// What the proxy remembers of an item between calls: never its value.
#[derive(Default, Clone)]
struct Seen {
    version: u64,
    tags: Vec<String>,
}

/// Everything a request needs.
pub struct ProxyState {
    session: RwLock<Session>,
    profiles: std::sync::RwLock<Profiles>,
    client: reqwest::Client,
    limits: RateLimits,
    /// What it remembers of each profile's resource between calls (ADR
    /// 0058 §3.3, audit B2): only items have versions and tags.
    seen: Mutex<HashMap<ProfileResource, Seen>>,
    /// Approvals asked for and not yet used, by request (query included),
    /// with when they expire: a retry of the same request checks it instead
    /// of asking the person again.
    pending: Mutex<HashMap<String, (ApprovalId, i64)>>,
    max_body: usize,
    request_timeout: Duration,
    /// [`STREAM_MAX`] and [`STREAM_IDLE`] (tests shorten them; Klav Cloud's
    /// proxy has its quota's `sse_max`).
    stream_limits: std::sync::RwLock<(Duration, Duration)>,
    /// [`SSE_KEEPALIVE`], in ms (tests shorten it).
    sse_keepalive_ms: std::sync::atomic::AtomicU64,
    /// Tests: another [`LEGACY_FORWARDER_TIMEOUT`].
    #[cfg(test)]
    legacy_forwarder_timeout: Mutex<Option<Duration>>,
    /// The calls in flight, to cut when their sandbox ends or the person
    /// pauses the agents.
    cuts: Arc<crate::cuts::Cuts>,
    /// The port the listener is bound to: the only one a request's `Host`
    /// may name.
    local_port: u16,
    /// `--no-local-calls` (ADR 0042 §3): every profile call on the
    /// loopback listener is refused; the issuer API and the channel stay.
    no_local_calls: bool,
    in_flight: Arc<tokio::sync::Semaphore>,
    /// The bytes of request bodies held at once
    /// ([`DEFAULT_BODY_BUFFER_BUDGET`], or the account's on Klav Cloud's
    /// proxy): each piece of a body takes its bytes as it arrives.
    body_buffer: Arc<tokio::sync::Semaphore>,
    /// Each agent's own share of `in_flight` ([`SANDBOX_IN_FLIGHT`]).
    in_flight_shares: Mutex<HashMap<SlotOwner, Arc<tokio::sync::Semaphore>>>,
    /// [`REQUEST_BODY_IDLE`], in ms (tests shorten it).
    request_body_idle_ms: std::sync::atomic::AtomicU64,
    /// [`BODY_IDLE`], in ms (tests shorten it).
    body_idle_ms: std::sync::atomic::AtomicU64,
    /// [`NON_SSE_BODY_MAX`], in ms (tests shorten it).
    non_sse_body_max_ms: std::sync::atomic::AtomicU64,
    /// Where the next call waits after its access (tests).
    #[cfg(test)]
    access_gate: Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
    /// Where the next claim waits before the server logs it (tests).
    #[cfg(test)]
    claim_gate: Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
    /// What the redactor counted per profile since start (only numbers).
    counts: Arc<crate::counts::Counts>,
    /// The sandboxes its issuers started (ADR 0036 §4).
    sandboxes: crate::sandboxes::Sandboxes,
    /// Issuers of its grant the server no longer counts as issuers
    /// (`gone_issuers` of `GET /v1/agent/me`, ADR 0036 E3.3): their
    /// sandboxes end with `issuer_removed`.
    gone_issuers: Mutex<Vec<klav_core::ids::AgentId>>,
    /// The position in the account's log of the last revocation by the
    /// person it acted on (ADR 0036 E3.3). In memory only: after a start
    /// it reads them all again, and skips those of sandboxes it no longer
    /// keeps.
    revocation_cursor: Mutex<u64>,
    /// Tests: how many more reads of the revocations answer before the
    /// next one never does (`None`: all of them).
    #[cfg(test)]
    revocation_reads: Mutex<Option<usize>>,
    /// Its store's epoch and heartbeat (ADR 0036 E3.3).
    heartbeats: std::sync::RwLock<Arc<crate::heartbeat::Heartbeats>>,
    /// Who holds the sandbox channel's connections: which channel keys are
    /// connected, for the heartbeat.
    channel_admission: Arc<crate::channel::Admission>,
    /// Whether the server's last answer to the grant's refresh (every
    /// [`GRANT_REFRESH`]) said the person paused this proxy (`403
    /// agents_paused`). Only that request sets and clears it: it names no
    /// issuer, so a pause of one issuer, which the server gives that
    /// issuer's sandboxes on their calls, never reads as the whole proxy's.
    /// A sandbox's `GET /_klav/status` answers with the pause while it is
    /// set.
    paused: std::sync::atomic::AtomicBool,
    /// Tests: every signed `POST` and `PUT` answers `409` without reaching
    /// the server, and is counted (a server that refuses every epoch).
    #[cfg(test)]
    always_conflict: Mutex<Option<usize>>,
    /// The MCP gateway's sessions, pending requests and tool definitions
    /// (ADR 0049 §5.2), in memory only.
    mcp: Arc<crate::mcp::McpState>,
    /// Whether the server's last `GET /v1/agent/me` advertised the
    /// account's `mcp_gateway` switch (ADR 0049 §9). Off until it does:
    /// then MCP profiles serve in "no tool claims" mode.
    mcp_gateway: std::sync::atomic::AtomicBool,
    /// Whether the server's last `GET /v1/agent/me` advertised the
    /// account's `sandbox_secret_requests` switch (ADR 0053 §9). Off until
    /// it does: then a sandbox's secret request is refused here.
    sandbox_secret_requests: std::sync::atomic::AtomicBool,
    /// The sandboxes' waits on their secret requests, one each (ADR 0053
    /// Q10), apart from the call slots.
    sandbox_waits: crate::sandbox_requests::Waits,
    /// Klav Cloud's hosted proxy: the account's live sandboxes, whatever
    /// their issuer (ADR 0051 §3.3). `None` for every other proxy.
    account_live_cap: Option<usize>,
    /// Klav Cloud's hosted proxy: the account's budget for calls and
    /// request bodies (ADR 0051 §3.3). `None` for every other proxy.
    account_budget: Option<AccountBudget>,
    /// Klav Cloud's hosted proxy: the account's channel name,
    /// `a<agent_id hex>.<endpoint>` (ADR 0051 §3.4), which the issuer API
    /// on the channel checks in the signed query and in `Host` (§6.4).
    /// `None` for every other proxy, whose channel serves no issuer API.
    #[cfg(feature = "enclave")]
    channel_name: Option<String>,
    /// The client the WebSocket tunnels' handshakes go through
    /// ([`crate::net::tunnel_client`]): HTTP/1.1 only. Without one, no
    /// tunnel opens.
    tunnel_client: Option<reqwest::Client>,
    /// Whether the server's last `GET /v1/agent/me` advertised the
    /// account's `proxy_tunnels` switch (ADR 0052 §10). Off until it does:
    /// then no tunnel opens.
    proxy_tunnels: std::sync::atomic::AtomicBool,
    /// The Postgres sessions' state (ADR 0052 Part 2).
    pg: crate::pg::PgState,
    /// Long-lived connections at once, tunnels for now (ADR 0052 §4),
    /// apart from the call slots: [`crate::tunnel::MAX_LONG_LIVED`] (or the
    /// account's cap on Klav Cloud's proxy), and
    /// [`crate::tunnel::SANDBOX_LONG_LIVED`] of them per sandbox.
    long_lived: crate::tunnel::LongLivedSlots,
    /// How often a tunnel pings both sides ([`crate::tunnel::PING_EVERY`];
    /// tests shorten it).
    tunnel_ping: std::sync::RwLock<Duration>,
    /// Counts both directions of WebSocket tunnels and direct Postgres
    /// sessions toward the account's daily traffic in Klav Cloud (ADR 0063 §3).
    tunnel_bytes: Option<Arc<dyn Fn(usize) + Send + Sync>>,
    /// Klav Cloud's proxy: takes what each `GET /v1/agent/me` says of the
    /// hosted proxy (its daily traffic limit, ADR 0063 §2). Set, every
    /// refresh reads `me`, on the same tick and never per call.
    hosted_status: Option<HostedStatusHook>,
    /// Tests: the port a tunnel's handshake goes to instead of 443 (the
    /// fake upstream listens on an ephemeral one). A release build always
    /// uses 443.
    #[cfg(test)]
    tunnel_port: Mutex<Option<u16>>,
    /// The private bridges attached to its channel (ADR 0058 §2.3).
    bridges: crate::bridge::Bridges,
    /// The orchestrator callers attached to its channel (ADR 0059 §5.2).
    callers: crate::callers::Callers,
    /// OAuth access-token RAM cache, per-item refresh flights and watermarks.
    pub(crate) oauth_cache: crate::oauth::OAuthCache,
    /// The OAuth token exchange's whole deadline (tests shorten it).
    oauth_exchange_ms: std::sync::atomic::AtomicU64,
    /// One OAuth commit/release/write call's server timeout (tests shorten
    /// it for recovery scheduling).
    oauth_server_write_ms: std::sync::atomic::AtomicU64,
    /// A weak way back to the shared state, so an OAuth token exchange can
    /// finish in a detached task even when its caller went away.
    self_arc: Mutex<std::sync::Weak<ProxyState>>,
}

/// Whose own share of the calls in flight a request takes: a sandbox's,
/// an orchestrator caller's, or none for a program on this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum SlotOwner {
    /// A sandbox's own share.
    Sandbox(klav_core::ids::SandboxId),
    /// An orchestrator caller's own share (ADR 0059 §5.2): never the
    /// sandbox-less share every caller would otherwise pile into.
    Caller(klav_core::ids::AgentId),
    /// A program on this machine: no own share.
    Local,
}

impl SlotOwner {
    /// The owner of `caller`'s own share.
    pub(crate) fn of(caller: &Caller) -> Self {
        match caller {
            Caller::Sandbox { bound, .. } => Self::Sandbox(bound.sandbox_id),
            Caller::Orchestrator { caller, .. } => Self::Caller(*caller),
            Caller::Local => Self::Local,
        }
    }
}

/// Klav Cloud's per-account budget (ADR 0051 §3.3), apart from the quotas
/// the enclave's middleware counts:
/// - **calls to providers at once:** [`ProxyState`]'s `in_flight` is sized
///   to it, and a call over it waits its turn for `queue_wait`, then gets
///   `503 klav_proxy_backlog`;
/// - **bytes of request bodies held at once:** [`ProxyState`]'s
///   `body_buffer` is sized to it: each piece of a body takes its bytes as
///   it arrives, and a body that does not fit gets `503
///   klav_proxy_backlog`.
///
/// Both are taken only once the call is known to come from a sandbox bound
/// to its key. A call's slot is given back when its answer ends, or when
/// the caller goes away first; its body's bytes once the body is sent (or
/// the call ends first, [`CountedBody`]).
struct AccountBudget {
    queue_wait: Duration,
}

/// Why a request body was not read whole ([`read_body`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BodyError {
    /// Over the body limit, whether it said its length or not.
    TooLarge,
    /// The budget for bodies held at once is full.
    Budget,
    /// It stalled, broke, or took longer than the request may.
    Broken,
}

impl ProxyState {
    /// The state for `session` behind a listener on `local_port`, reaching
    /// providers through `client` ([`crate::net::upstream_client`] in a
    /// release build).
    pub fn new(session: Session, client: reqwest::Client, local_port: u16) -> Self {
        let profiles = profiles::of(&session);
        Self {
            session: RwLock::new(session),
            profiles: std::sync::RwLock::new(profiles),
            client,
            limits: RateLimits::default(),
            seen: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            max_body: DEFAULT_MAX_BODY,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            stream_limits: std::sync::RwLock::new((STREAM_MAX, STREAM_IDLE)),
            sse_keepalive_ms: std::sync::atomic::AtomicU64::new(
                u64::try_from(SSE_KEEPALIVE.as_millis()).unwrap_or(u64::MAX),
            ),
            #[cfg(test)]
            legacy_forwarder_timeout: Mutex::new(None),
            cuts: Arc::new(crate::cuts::Cuts::default()),
            local_port,
            no_local_calls: false,
            in_flight: Arc::new(tokio::sync::Semaphore::new(MAX_IN_FLIGHT)),
            body_buffer: Arc::new(tokio::sync::Semaphore::new(DEFAULT_BODY_BUFFER_BUDGET)),
            in_flight_shares: Mutex::new(HashMap::new()),
            #[cfg(test)]
            access_gate: Mutex::new(None),
            #[cfg(test)]
            claim_gate: Mutex::new(None),
            request_body_idle_ms: std::sync::atomic::AtomicU64::new(
                u64::try_from(REQUEST_BODY_IDLE.as_millis()).unwrap_or(u64::MAX),
            ),
            body_idle_ms: std::sync::atomic::AtomicU64::new(
                u64::try_from(BODY_IDLE.as_millis()).unwrap_or(u64::MAX),
            ),
            non_sse_body_max_ms: std::sync::atomic::AtomicU64::new(
                u64::try_from(NON_SSE_BODY_MAX.as_millis()).unwrap_or(u64::MAX),
            ),
            counts: Arc::new(crate::counts::Counts::in_memory()),
            sandboxes: crate::sandboxes::Sandboxes::in_memory(Arc::new(
                crate::sandboxes::SystemClock,
            )),
            gone_issuers: Mutex::new(Vec::new()),
            revocation_cursor: Mutex::new(0),
            #[cfg(test)]
            revocation_reads: Mutex::new(None),
            heartbeats: std::sync::RwLock::new(Arc::new(crate::heartbeat::Heartbeats::in_memory())),
            channel_admission: Arc::new(crate::channel::Admission::default()),
            paused: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            always_conflict: Mutex::new(None),
            mcp: Arc::new(crate::mcp::McpState::default()),
            mcp_gateway: std::sync::atomic::AtomicBool::new(false),
            sandbox_secret_requests: std::sync::atomic::AtomicBool::new(false),
            sandbox_waits: crate::sandbox_requests::Waits::default(),
            account_live_cap: None,
            account_budget: None,
            #[cfg(feature = "enclave")]
            channel_name: None,
            tunnel_client: None,
            proxy_tunnels: std::sync::atomic::AtomicBool::new(false),
            pg: crate::pg::PgState::default(),
            long_lived: crate::tunnel::LongLivedSlots::new(crate::tunnel::MAX_LONG_LIVED),
            tunnel_ping: std::sync::RwLock::new(crate::tunnel::PING_EVERY),
            tunnel_bytes: None,
            hosted_status: None,
            #[cfg(test)]
            tunnel_port: Mutex::new(None),
            bridges: crate::bridge::Bridges::default(),
            callers: crate::callers::Callers::default(),
            oauth_cache: crate::oauth::OAuthCache::default(),
            oauth_exchange_ms: std::sync::atomic::AtomicU64::new(
                u64::try_from(crate::oauth::EXCHANGE_DEADLINE.as_millis()).unwrap_or(u64::MAX),
            ),
            oauth_server_write_ms: std::sync::atomic::AtomicU64::new(
                u64::try_from(crate::oauth::SERVER_WRITE_WAIT.as_millis()).unwrap_or(u64::MAX),
            ),
            self_arc: Mutex::new(std::sync::Weak::new()),
        }
    }

    /// Wraps this state in its shared owner. OAuth refresh tasks use the
    /// weak back-reference to outlive a caller that disconnects halfway.
    /// `Arc::new_cyclic` initializes that back-reference as part of the one
    /// construction, so a shared state is never observable without it.
    pub fn into_arc(self) -> Arc<Self> {
        Arc::new_cyclic(|weak| {
            let this = self;
            *this.self_arc.lock().unwrap_or_else(|e| e.into_inner()) = weak.clone();
            this
        })
    }

    /// This state as its shared owner. [`Self::into_arc`] is the state's one
    /// shared constructor and initializes the weak back-reference before the
    /// `Arc` exists, so a normal state always returns `Some`; returning an
    /// `Option` keeps this helper itself free of a panic path.
    pub(crate) fn shared(&self) -> Option<Arc<Self>> {
        self.self_arc
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .upgrade()
    }

    /// The OAuth token exchange's whole deadline.
    pub(crate) fn oauth_exchange_deadline(&self) -> Duration {
        Duration::from_millis(
            self.oauth_exchange_ms
                .load(std::sync::atomic::Ordering::Relaxed),
        )
    }

    /// One bounded OAuth server write (commit, release or reauth notice).
    pub(crate) fn oauth_server_write_wait(&self) -> Duration {
        Duration::from_millis(
            self.oauth_server_write_ms
                .load(std::sync::atomic::Ordering::Relaxed),
        )
    }

    /// Another OAuth server-write timeout (tests).
    #[cfg(test)]
    pub(crate) fn set_oauth_server_write_wait(&self, wait: Duration) {
        self.oauth_server_write_ms.store(
            u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    /// Another OAuth exchange deadline (tests).
    #[cfg(test)]
    pub(crate) fn set_oauth_exchange_deadline(&self, deadline: Duration) {
        self.oauth_exchange_ms.store(
            u64::try_from(deadline.as_millis()).unwrap_or(u64::MAX),
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    /// The private bridges attached to its channel.
    pub(crate) fn bridges(&self) -> &crate::bridge::Bridges {
        &self.bridges
    }

    /// Klav Cloud's quota (ADR 0058 §4): at most `cap` distinct private
    /// bridges of the account attached at once; a reconnect of one of them
    /// always fits.
    pub fn with_bridge_cap(self, cap: usize) -> Self {
        self.bridges.set_cap(cap);
        self
    }

    /// Counts every byte through a private bridge's streams with `count`:
    /// Klav Cloud's egress of the day (ADR 0058 §4).
    pub fn with_bridge_bytes(self, count: Arc<dyn Fn(usize) + Send + Sync>) -> Self {
        self.bridges.set_bytes(count);
        self
    }

    /// The private bridge `agent` as the proxy's current grant lists it.
    pub(crate) async fn bridge_grant(
        &self,
        agent: klav_core::ids::AgentId,
    ) -> Option<klav_proto::agent::BridgeGrant> {
        self.session
            .read()
            .await
            .grant()
            .payload
            .bridges
            .iter()
            .find(|b| b.agent_id == agent)
            .cloned()
    }

    /// The signed grant entry of orchestrator caller `agent` (ADR 0059
    /// §5.1), if the grant in force lists it.
    pub(crate) async fn caller_grant(
        &self,
        agent: klav_core::ids::AgentId,
    ) -> Option<klav_proto::agent::ProxyCaller> {
        self.session
            .read()
            .await
            .grant()
            .payload
            .callers
            .iter()
            .find(|c| c.agent_id == agent)
            .cloned()
    }

    /// Every orchestrator caller entry of the grant in force.
    pub(crate) async fn caller_grants(&self) -> Vec<klav_proto::agent::ProxyCaller> {
        self.session.read().await.grant().payload.callers.clone()
    }

    /// The orchestrator callers attached to its channel.
    pub(crate) fn callers(&self) -> &crate::callers::Callers {
        &self.callers
    }

    /// The proxy's account and agent IDs.
    pub(crate) async fn ids(&self) -> Option<(klav_core::ids::AccountId, klav_core::ids::AgentId)> {
        let session = self.session.read().await;
        let payload = &session.grant().payload;
        Some((payload.account_id, payload.agent_id))
    }

    /// Opens WebSocket tunnels through `client` (HTTP/1.1 only:
    /// [`crate::net::tunnel_client`]).
    pub fn with_tunnel_client(mut self, client: reqwest::Client) -> Self {
        self.tunnel_client = Some(client);
        self
    }

    /// The tunnels' client, while tunnels may open: the account's switch
    /// was on at the last refresh and the proxy has a client for them.
    pub(crate) fn tunnel_client(&self) -> Option<&reqwest::Client> {
        self.tunnel_client
            .as_ref()
            .filter(|_| self.proxy_tunnels.load(std::sync::atomic::Ordering::SeqCst))
    }

    /// Whether the account's `proxy_tunnels` switch was on at the last
    /// refresh (ADR 0052 §10).
    pub(crate) fn proxy_tunnels_on(&self) -> bool {
        self.proxy_tunnels.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Sets what the last refresh said of the `proxy_tunnels` switch
    /// (tests).
    #[cfg(test)]
    pub(crate) fn set_proxy_tunnels(&self, on: bool) {
        self.proxy_tunnels
            .store(on, std::sync::atomic::Ordering::SeqCst);
    }

    /// Caps the long-lived connections at `cap` at once: Klav Cloud's
    /// per-account quota of tunnels (ADR 0052 §4).
    pub fn with_long_lived_cap(mut self, cap: usize) -> Self {
        self.long_lived = crate::tunnel::LongLivedSlots::new(cap);
        self
    }

    /// Counts WebSocket tunnel and direct Postgres bytes in both directions
    /// toward Klav Cloud's daily traffic limit.
    pub fn with_tunnel_bytes(mut self, count: Arc<dyn Fn(usize) + Send + Sync>) -> Self {
        self.tunnel_bytes = Some(count);
        self
    }

    /// The WebSocket tunnel and direct Postgres byte counter, if any.
    pub(crate) fn tunnel_bytes(&self) -> Option<Arc<dyn Fn(usize) + Send + Sync>> {
        self.tunnel_bytes.clone()
    }

    /// Hands `hook` what every `GET /v1/agent/me` says of the hosted proxy
    /// (`None` from a server that says nothing), and makes every refresh
    /// read `me` (ADR 0063 §2). Klav Cloud's proxy only: a self-hosted
    /// proxy never sets it, and reads `me` only when its grant needs it.
    pub fn with_hosted_status(mut self, hook: HostedStatusHook) -> Self {
        self.hosted_status = Some(hook);
        self
    }

    /// How often a tunnel pings both sides.
    pub(crate) fn tunnel_ping(&self) -> Duration {
        *self
            .tunnel_ping
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Another ping interval for tunnels (tests).
    #[cfg(test)]
    pub(crate) fn set_tunnel_ping(&self, every: Duration) {
        *self
            .tunnel_ping
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = every;
    }

    /// The port a tunnel's handshake goes to: 443, or the tests' fake
    /// upstream.
    pub(crate) fn tunnel_port(&self) -> u16 {
        #[cfg(test)]
        if let Some(port) = *self.tunnel_port.lock().unwrap_or_else(|e| e.into_inner()) {
            return port;
        }
        443
    }

    /// Sends tunnels' handshakes to `port` instead of 443 (tests).
    #[cfg(test)]
    pub(crate) fn set_tunnel_port(&self, port: u16) {
        *self.tunnel_port.lock().unwrap_or_else(|e| e.into_inner()) = Some(port);
    }

    /// A long-lived connection's slots: one of the proxy's (or the
    /// account's) and one of the sandbox's own. `None` when either is
    /// full.
    pub(crate) fn take_long_lived(
        &self,
        sandbox: klav_core::ids::SandboxId,
    ) -> Option<crate::tunnel::LongLived> {
        self.long_lived.take(sandbox)
    }

    /// The MCP gateway's tables.
    pub(crate) fn mcp(&self) -> &Arc<crate::mcp::McpState> {
        &self.mcp
    }

    /// Whether the account's `mcp_gateway` switch was on at the last
    /// refresh (ADR 0049 §9).
    pub(crate) fn mcp_gateway(&self) -> bool {
        self.mcp_gateway.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Whether the account's `sandbox_secret_requests` switch was on at
    /// the last refresh (ADR 0053 §9).
    pub(crate) fn sandbox_secret_requests(&self) -> bool {
        self.sandbox_secret_requests
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The sandboxes' waits on their secret requests.
    pub(crate) fn sandbox_waits(&self) -> &crate::sandbox_requests::Waits {
        &self.sandbox_waits
    }

    /// Counts a request of a sandbox to the channel's secret request
    /// routes against its own rate, apart from its calls' (ADR 0053 §4):
    /// the seconds to wait when it is over.
    pub(crate) fn check_control_rate(&self, sandbox: klav_core::ids::SandboxId) -> Result<(), u64> {
        self.limits.check(
            &format!("control:{sandbox}"),
            crate::sandbox_requests::CONTROL_RATE_PER_MINUTE,
            Instant::now(),
        )
    }

    /// The session, read.
    pub(crate) async fn session(&self) -> tokio::sync::RwLockReadGuard<'_, Session> {
        self.session.read().await
    }

    /// The hardened upstream HTTPS client.
    pub(crate) fn upstream_client(&self) -> &reqwest::Client {
        &self.client
    }

    /// The Postgres sessions' state.
    pub(crate) fn pg(&self) -> &crate::pg::PgState {
        &self.pg
    }

    /// The version and tags of `item` as last delivered (`0` and none
    /// before the first access).
    pub(crate) fn seen_of(&self, item: ItemId) -> (u64, Vec<String>) {
        self.seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&ProfileResource::Item(item))
            .map(|s| (s.version, s.tags.clone()))
            .unwrap_or_default()
    }

    /// Records the version and tags an access delivered.
    pub(crate) fn record_seen(&self, item: ItemId, version: u64, tags: Vec<String>) {
        self.seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(ProfileResource::Item(item), Seen { version, tags });
    }

    /// The tags of `item` as last delivered (empty before the first call).
    pub(crate) fn seen_tags(&self, item: ItemId) -> Vec<String> {
        self.seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&ProfileResource::Item(item))
            .map(|s| s.tags.clone())
            .unwrap_or_default()
    }

    /// The wait for each piece of a request body, and for the whole of it.
    pub(crate) fn body_waits(&self) -> (Duration, Duration) {
        (
            Duration::from_millis(
                self.request_body_idle_ms
                    .load(std::sync::atomic::Ordering::Relaxed),
            ),
            self.request_timeout,
        )
    }

    /// The profile's rate and, for a sandbox, its own (ADR 0036 §8), and
    /// for an orchestrator caller its signed `rate_per_minute` (ADR 0059
    /// §5.1): all checked before either is charged, so a caller over its
    /// own rate never spends the profile's, which other callers share.
    pub(crate) fn check_rates(&self, profile: &Profile, caller: &Caller) -> Result<(), ProxyError> {
        let sandbox_rate = caller
            .sandbox()
            .map(|id| (format!("sandbox:{id}"), SANDBOX_RATE_PER_MINUTE));
        let caller_rate = match caller {
            Caller::Orchestrator {
                caller,
                rate_per_minute,
                ..
            } if *rate_per_minute > 0 => Some((format!("caller:{caller}"), *rate_per_minute)),
            _ => None,
        };
        let mut rates = vec![(profile.name.clone(), profile.rate_per_minute)];
        rates.extend(sandbox_rate);
        rates.extend(caller_rate);
        self.limits
            .check_all(&rates, Instant::now())
            .map_err(|retry_after| ProxyError::RateLimited { retry_after })
    }

    /// Whether the server's last answer said the person paused this proxy.
    pub(crate) fn paused(&self) -> bool {
        self.paused.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Takes what the grant's refresh says of a pause: `403 agents_paused`
    /// sets it, a success clears it, any other error (the server out of
    /// reach, say) leaves it as it was.
    fn note_pause<T>(&self, outcome: &Result<T, ClientError>) {
        let paused = match outcome {
            Ok(_) => false,
            Err(ClientError::Paused(_)) => true,
            Err(_) => return,
        };
        self.paused
            .store(paused, std::sync::atomic::Ordering::SeqCst);
        // Every call in flight, a stream above all, ends with the pause
        // (ADR 0036 §7, note of 2026-11-19): a new one is refused anyway.
        // So does every private bridge (ADR 0058 §2.3).
        if paused {
            self.oauth_cache.evict_all_plaintext();
            self.cuts.cut_all_paused();
            self.bridges.end_all(self, crate::bridge::Gone::Paused);
        }
    }

    /// The calls in flight.
    pub(crate) fn cuts(&self) -> &crate::cuts::Cuts {
        &self.cuts
    }

    /// Registers a call in flight, to cut when its sandbox ends or the
    /// person pauses the agents.
    pub(crate) fn register_cut(
        &self,
        sandbox: Option<klav_core::ids::SandboxId>,
    ) -> crate::cuts::CutHandle {
        self.cuts.register(sandbox)
    }

    /// [`Self::register_cut`] for a call through a private bridge's target
    /// (`None`: one through none): cut with the bridge, or with the target
    /// when the grant stops listing it, too.
    pub(crate) fn register_cut_on(
        &self,
        sandbox: Option<klav_core::ids::SandboxId>,
        bridge: Option<crate::cuts::BridgeTarget>,
    ) -> crate::cuts::CutHandle {
        self.cuts.register_on(sandbox, bridge)
    }

    /// [`Self::register_cut_on`] for a call, whoever it comes from: an
    /// orchestrator caller's registers with its caller too, so its end
    /// cuts the call (ADR 0059 §5.2).
    pub(crate) fn register_cut_for(
        &self,
        caller: &Caller,
        bridge: Option<crate::cuts::BridgeTarget>,
    ) -> crate::cuts::CutHandle {
        match caller {
            Caller::Orchestrator { caller: id, .. } => self.cuts.register_caller(*id, bridge),
            _ => self.cuts.register_on(caller.sandbox(), bridge),
        }
    }

    /// Shortens [`STREAM_MAX`] and [`STREAM_IDLE`] (tests).
    #[cfg(test)]
    pub(crate) fn set_stream_limits(&self, max: Duration, idle: Duration) {
        *self
            .stream_limits
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = (max, idle);
    }

    /// Lets a stream stay open `max` at most instead of [`STREAM_MAX`]:
    /// Klav Cloud's proxy gives its streams as long as its quota does
    /// (`sse_max`, ADR 0058 §4), never less.
    pub fn with_stream_max(self, max: Duration) -> Self {
        {
            let mut limits = self
                .stream_limits
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            limits.0 = max;
        }
        self
    }

    pub(crate) fn stream_limits(&self) -> (Duration, Duration) {
        *self
            .stream_limits
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// How long a stream's provider may be silent before a keepalive.
    fn sse_keepalive(&self) -> Duration {
        Duration::from_millis(
            self.sse_keepalive_ms
                .load(std::sync::atomic::Ordering::Relaxed),
        )
    }

    /// Another [`SSE_KEEPALIVE`] (tests).
    #[cfg(test)]
    pub(crate) fn set_sse_keepalive(&self, every: Duration) {
        self.sse_keepalive_ms.store(
            u64::try_from(every.as_millis()).unwrap_or(u64::MAX),
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    /// The idle limit of a non-stream answer's body.
    fn body_idle(&self) -> Duration {
        Duration::from_millis(self.body_idle_ms.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// Shortens [`BODY_IDLE`] (tests).
    #[cfg(test)]
    pub(crate) fn set_body_idle(&self, idle: Duration) {
        self.body_idle_ms.store(
            u64::try_from(idle.as_millis()).unwrap_or(u64::MAX),
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    /// The longest life of a non-stream answer's body.
    fn non_sse_body_max(&self) -> Duration {
        Duration::from_millis(
            self.non_sse_body_max_ms
                .load(std::sync::atomic::Ordering::Relaxed),
        )
    }

    /// Shortens [`NON_SSE_BODY_MAX`] (tests).
    #[cfg(test)]
    pub(crate) fn set_non_sse_body_max(&self, max: Duration) {
        self.non_sse_body_max_ms.store(
            u64::try_from(max.as_millis()).unwrap_or(u64::MAX),
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    /// Gives the profile `name` the `request_timeout_secs` a newer grant
    /// would sign (tests).
    #[cfg(test)]
    pub(crate) fn set_profile_request_timeout(&self, name: &str, timeout: Option<Duration>) {
        if let Some(p) = self
            .profiles
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(name)
        {
            p.request_timeout = timeout;
        }
    }

    /// Another [`LEGACY_FORWARDER_TIMEOUT`] (tests).
    #[cfg(test)]
    pub(crate) fn set_legacy_forwarder_timeout(&self, timeout: Duration) {
        *self
            .legacy_forwarder_timeout
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(timeout);
    }

    /// How long `caller`'s call through `profile` waits for the provider's
    /// answer headers: the profile's signed `request_timeout_secs`, or the
    /// proxy's own; for a sandbox, never longer than its forwarder keeps a
    /// silent connection ([`relay_cap`], ADR 0058 §4).
    pub(crate) fn request_timeout_for(&self, profile: &Profile, caller: &Caller) -> Duration {
        let wanted = profile.request_timeout.unwrap_or(self.request_timeout);
        match caller {
            Caller::Local | Caller::Orchestrator { .. } => wanted,
            Caller::Sandbox { bound, .. } => {
                #[cfg(test)]
                if bound.relay_idle_secs.is_none()
                    && let Some(legacy) = *self
                        .legacy_forwarder_timeout
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                {
                    return wanted.min(legacy);
                }
                wanted.min(relay_cap(bound.relay_idle_secs))
            }
        }
    }

    /// Whether a call to the profile `name` (mode (a) names it in the
    /// path, mode (b) by the connection's `CONNECT`) goes to a profile
    /// signed to wait longer than [`DEFAULT_REQUEST_TIMEOUT`] for its
    /// provider (an LLM's or a bridge's, ADR 0058 §4): its answer is most
    /// likely a long stream.
    #[cfg_attr(not(feature = "enclave"), allow(dead_code))]
    pub(crate) fn waits_long(&self, name: &str) -> bool {
        self.profiles
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .and_then(|p| p.request_timeout)
            .is_some_and(|t| t > DEFAULT_REQUEST_TIMEOUT)
    }

    /// How long a stream of `profile` waits for its provider's next piece:
    /// [`STREAM_IDLE`], or the profile's signed `request_timeout_secs` when
    /// that is longer, up to [`MAX_STREAM_IDLE`] (ADR 0058 §4).
    pub(crate) fn stream_idle_for(&self, profile: &Profile) -> Duration {
        let idle = self.stream_limits().1;
        match profile.request_timeout {
            Some(signed) if signed > STREAM_IDLE => idle.max(signed.min(MAX_STREAM_IDLE)),
            _ => idle,
        }
    }

    /// Cuts the calls in flight that a refusal of the server says are over:
    /// a sandbox the server bars, or one whose issuer it paused (then every
    /// live sandbox of that issuer, which the server refuses alike).
    async fn cut_for(&self, sandbox: Option<klav_core::ids::SandboxId>, e: &ProxyError) {
        let Some(sandbox) = sandbox else {
            return;
        };
        self.cut_sandboxes_for(sandbox, e).await;
    }

    /// [`Self::cut_for`], and the private bridge the call went through when
    /// the server says it is revoked or paused (ADR 0058 §2.3): it is
    /// closed at once, every call through it cut, without waiting for the
    /// next refresh.
    ///
    /// The server's `agents_paused` does not say whose pause it is: the
    /// bridge's, this proxy's, or the sandbox's issuer's. A refresh asks
    /// (the grant's refusal for the proxy, `paused_bridges` for the bridge)
    /// and closes the bridge only when it, or the proxy, is the one paused;
    /// otherwise it is the issuer's, and only its sandboxes' calls are cut,
    /// as for a public profile. The bridge stays for every other caller.
    pub(crate) async fn cut_for_call(
        &self,
        sandbox: Option<klav_core::ids::SandboxId>,
        bridge: Option<klav_core::ids::AgentId>,
        e: &ProxyError,
    ) {
        if let Some(bridge) = bridge {
            match e {
                ProxyError::BridgeRevoked => {
                    self.bridges.end(self, bridge, crate::bridge::Gone::Revoked);
                    return;
                }
                ProxyError::AgentsPaused => {
                    if let Err(err) = self.refresh().await {
                        tracing::warn!(
                            kind = redacted_kind(&err),
                            "could not ask the server whose pause refused a private bridge's call"
                        );
                    }
                    if self.paused() || self.bridges.held(bridge) {
                        return;
                    }
                }
                _ => {}
            }
        }
        self.cut_for(sandbox, e).await;
    }

    /// [`Self::cut_for_call`] for an orchestrator caller's call: a `423`
    /// may be the caller's own pause — the refresh the guard needs to cut
    /// its streams and zero its OAuth cache is due at once, not within
    /// `GRANT_REFRESH` — and the caller's calls in flight are cut as
    /// paused either way.
    pub(crate) async fn cut_for_caller_call(&self, caller: AgentId, e: &ProxyError) {
        if matches!(e, ProxyError::AgentsPaused) {
            self.cuts().pause_callers(&[caller]);
            if let Err(err) = self.refresh().await {
                tracing::warn!(
                    kind = redacted_kind(&err),
                    "could not ask the server whose pause refused a caller's call"
                );
            }
        }
    }

    async fn cut_sandboxes_for(&self, sandbox: klav_core::ids::SandboxId, e: &ProxyError) {
        match e {
            ProxyError::SandboxRevoked => self.cuts.cut_sandboxes(&[sandbox]),
            ProxyError::AgentsPaused => {
                let store = self.sandboxes.store.lock().await;
                let issuer = store
                    .sandboxes
                    .iter()
                    .find(|s| s.sandbox_id == sandbox)
                    .map(|s| s.issuer_id);
                let mut of_issuer: Vec<_> = store
                    .sandboxes
                    .iter()
                    .filter(|s| Some(s.issuer_id) == issuer)
                    .map(|s| s.sandbox_id)
                    .collect();
                drop(store);
                of_issuer.push(sandbox);
                self.cuts.pause_sandboxes(&of_issuer);
            }
            _ => {}
        }
    }

    /// Keeps its store's epoch and heartbeat in `heartbeats` (its file),
    /// instead of in memory.
    pub fn with_heartbeats(self, heartbeats: crate::heartbeat::Heartbeats) -> Self {
        *self
            .heartbeats
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(heartbeats);
        self
    }

    /// Its store's epoch and heartbeat.
    pub(crate) fn heartbeats(&self) -> Arc<crate::heartbeat::Heartbeats> {
        Arc::clone(
            &self
                .heartbeats
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// Replaces the heartbeat state, as a restart that reads the file again
    /// would (tests).
    #[cfg(test)]
    pub(crate) fn set_heartbeats(&self, heartbeats: crate::heartbeat::Heartbeats) {
        *self
            .heartbeats
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(heartbeats);
    }

    /// The sandbox channel's admission.
    pub(crate) fn channel_admission(&self) -> Arc<crate::channel::Admission> {
        Arc::clone(&self.channel_admission)
    }

    /// The channel keys (SHA-256 of the SPKI) that hold a connection now.
    pub(crate) fn connected_channel_keys(&self) -> std::collections::HashSet<[u8; 32]> {
        self.channel_admission.connected_keys()
    }

    /// Keeps the sandboxes in `sandboxes` (its store), instead of in
    /// memory.
    pub fn with_sandboxes(mut self, sandboxes: crate::sandboxes::Sandboxes) -> Self {
        self.sandboxes = sandboxes;
        self
    }

    /// The sandboxes.
    pub fn sandboxes(&self) -> &crate::sandboxes::Sandboxes {
        &self.sandboxes
    }

    /// Whether it serves profile calls on its loopback listener (not with
    /// `--no-local-calls`).
    pub(crate) fn serves_local_calls(&self) -> bool {
        !self.no_local_calls
    }

    /// The port of the local listener.
    pub(crate) fn local_port(&self) -> u16 {
        self.local_port
    }

    /// The issuer `agent` as the proxy's current grant lists it.
    pub(crate) async fn issuer(
        &self,
        agent: klav_core::ids::AgentId,
    ) -> Option<klav_proto::agent::SandboxIssuer> {
        self.session
            .read()
            .await
            .grant()
            .payload
            .issuers
            .iter()
            .find(|i| i.agent_id == agent)
            .cloned()
    }

    /// The issuers of the proxy's current grant.
    pub(crate) async fn issuers(&self) -> Vec<klav_proto::agent::SandboxIssuer> {
        self.session.read().await.grant().payload.issuers.clone()
    }

    /// Sets the list of gone issuers (tests).
    #[cfg(test)]
    pub(crate) fn set_gone_issuers(&self, gone: Vec<klav_core::ids::AgentId>) {
        *self.gone_issuers.lock().unwrap_or_else(|e| e.into_inner()) = gone;
    }

    /// Where the next read of the person's revocations starts.
    pub(crate) fn revocation_cursor(&self) -> u64 {
        *self
            .revocation_cursor
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Moves the cursor of the person's revocations to `seq` (tests: as
    /// after a restart; Klav Cloud's enclave: where the holder of a
    /// hand-off left it).
    #[cfg_attr(not(any(test, feature = "enclave")), allow(dead_code))]
    pub(crate) fn set_revocation_cursor(&self, seq: u64) {
        *self
            .revocation_cursor
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = seq;
    }

    /// Moves the cursor of the person's revocations from `from` to `to`,
    /// only if no other sweep moved it since `from` was read.
    pub(crate) fn commit_revocation_cursor(&self, from: u64, to: u64) {
        let mut cursor = self
            .revocation_cursor
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if *cursor == from {
            *cursor = to;
        }
    }

    /// Tests: from now on every signed `POST` and `PUT` answers `409`
    /// without reaching the server ([`Self::conflicts`] counts them), or,
    /// with `false`, they reach it again.
    #[cfg(test)]
    pub(crate) fn always_conflict(&self, on: bool) {
        *self
            .always_conflict
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = on.then_some(0);
    }

    /// Tests: how many requests got the `409` of [`Self::always_conflict`].
    #[cfg(test)]
    pub(crate) fn conflicts(&self) -> usize {
        self.always_conflict
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .unwrap_or(0)
    }

    /// Tests: after `reads` more reads of the revocations, the next one
    /// stalls for good, as a server that stops answering mid-read.
    #[cfg(test)]
    pub(crate) fn stall_revocations_after(&self, reads: Option<usize>) {
        *self
            .revocation_reads
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = reads;
    }

    /// The person's revocations of this proxy's sandboxes after `since`,
    /// each checked against the account's identity, under the session's
    /// read lock.
    pub(crate) async fn sandbox_revocations(
        &self,
        since: u64,
    ) -> Result<klav_sdk::revocations::RevocationPage, ClientError> {
        #[cfg(test)]
        {
            let stall = {
                let mut left = self
                    .revocation_reads
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                match left.as_mut() {
                    Some(0) => true,
                    Some(n) => {
                        *n -= 1;
                        false
                    }
                    None => false,
                }
            };
            if stall {
                std::future::pending::<()>().await;
            }
        }
        let session = self.session.read().await;
        session.agent().sandbox_revocations(since).await
    }

    /// The issuers the server last said are gone.
    pub(crate) fn gone_issuers(&self) -> Vec<klav_core::ids::AgentId> {
        self.gone_issuers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The names of the profiles it holds, Postgres profiles included.
    pub(crate) fn profile_names(&self) -> Vec<String> {
        let profiles = self.profiles();
        let mut names: Vec<String> = profiles.all().into_iter().map(|p| p.name.clone()).collect();
        // A sandbox may be given a Postgres profile too (ADR 0052 §6).
        names.extend(profiles.pg_names());
        names
    }

    /// The proxy's own agent ID.
    pub(crate) async fn proxy_id(&self) -> klav_core::ids::AgentId {
        self.session.read().await.agent().id()
    }

    /// A signed `POST` of `body` to the Klav server that must answer with
    /// success and no body.
    pub(crate) async fn post_signed<B: serde::Serialize>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<(), ClientError> {
        self.send_signed(reqwest::Method::POST, path, body).await
    }

    /// A signed `PUT` of `body`, like [`Self::post_signed`].
    pub(crate) async fn put_signed<B: serde::Serialize>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<(), ClientError> {
        self.send_signed(reqwest::Method::PUT, path, body).await
    }

    async fn send_signed<B: serde::Serialize>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: &B,
    ) -> Result<(), ClientError> {
        #[cfg(test)]
        if let Some(count) = self
            .always_conflict
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_mut()
        {
            *count += 1;
            return Err(ClientError::Api {
                status: 409,
                code: None,
                message: format!("{method} {path}: refused (test)"),
                current_version: None,
            });
        }
        let bytes = serde_json::to_vec(body)
            .map_err(|e| ClientError::Invalid(format!("request body: {e}")))?;
        let session = self.session.read().await;
        let sent = match session.agent().send(method, path, Some(&bytes)).await {
            Ok(res) => klav_client::api::empty(res).await,
            Err(e) => Err(e),
        };
        drop(session);
        sent
    }

    /// Caps the account's live sandboxes, whatever their issuer: Klav
    /// Cloud's per-account quota (ADR 0051 §3.3). A start over it is
    /// refused with `klav_rate_limited`.
    pub fn with_account_live_cap(mut self, cap: usize) -> Self {
        self.account_live_cap = Some(cap);
        self
    }

    /// Klav Cloud's hosted proxy: the account's channel name (ADR 0051
    /// §3.4), so its channel serves the issuer API (§6.4).
    #[cfg(feature = "enclave")]
    pub(crate) fn with_channel_name(mut self, name: String) -> Self {
        self.channel_name = Some(name);
        self
    }

    /// [`ProxyState::with_channel_name`], if set.
    #[cfg(feature = "enclave")]
    pub(crate) fn channel_name(&self) -> Option<&str> {
        self.channel_name.as_deref()
    }

    /// [`ProxyState::with_account_live_cap`], if set.
    pub(crate) fn account_live_cap(&self) -> Option<usize> {
        self.account_live_cap
    }

    /// Klav Cloud's per-account budget (ADR 0051 §3.3): at most `calls`
    /// calls to providers at once, a call over it waiting `queue_wait` for
    /// its turn, and at most `buffer_bytes` bytes of request bodies held at
    /// once. Over either: `503 klav_proxy_backlog`. A body over the limit
    /// then gets `413 klav_upstream_blocked` instead of the self-hosted
    /// proxy's `403`.
    pub fn with_account_budget(
        mut self,
        calls: usize,
        buffer_bytes: usize,
        queue_wait: Duration,
    ) -> Self {
        self.in_flight = Arc::new(tokio::sync::Semaphore::new(calls.max(1)));
        self.body_buffer = Arc::new(tokio::sync::Semaphore::new(
            buffer_bytes.min(tokio::sync::Semaphore::MAX_PERMITS),
        ));
        self.account_budget = Some(AccountBudget { queue_wait });
        self
    }

    /// Holds at most `bytes` of request bodies at once instead of
    /// [`DEFAULT_BODY_BUFFER_BUDGET`] (tests).
    #[cfg(test)]
    pub(crate) fn with_body_buffer_budget(mut self, bytes: usize) -> Self {
        self.body_buffer = Arc::new(tokio::sync::Semaphore::new(bytes));
        self
    }

    /// The budget for request bodies held at once.
    pub(crate) fn body_budget(&self) -> &Arc<tokio::sync::Semaphore> {
        &self.body_buffer
    }

    /// Bytes of the body budget not held now (tests).
    #[cfg(test)]
    pub(crate) fn free_buffer(&self) -> usize {
        self.body_buffer.available_permits()
    }

    /// What a body that was not read whole gets: Klav Cloud's proxy says
    /// which limit; a self-hosted one answers as it always did, and says
    /// when its own budget for bodies is full.
    pub(crate) fn body_refusal(&self, e: BodyError) -> ProxyError {
        let hosted = self.account_budget.is_some();
        match (e, hosted) {
            (BodyError::TooLarge, true) => ProxyError::BodyTooLarge,
            (BodyError::Budget, true) => ProxyError::Backlog {
                retry_after: 1,
                why: crate::errors::Backlog::Memory,
            },
            (BodyError::Budget, false) => ProxyError::Backlog {
                retry_after: 1,
                why: crate::errors::Backlog::ProxyMemory,
            },
            _ => ProxyError::NotAllowed(NotAllowed::Malformed),
        }
    }

    /// Sets the request body limit. A self-hosted proxy's body budget
    /// ([`DEFAULT_BODY_BUFFER_BUDGET`]) grows to it when it is larger, so a
    /// body of `--max-body` always fits an idle proxy; Klav Cloud's keeps
    /// the account's ([`ProxyState::with_account_budget`]).
    pub fn with_max_body(mut self, max_body: usize) -> Self {
        self.max_body = max_body;
        let wanted = max_body.min(tokio::sync::Semaphore::MAX_PERMITS);
        if self.account_budget.is_none() && self.body_buffer.available_permits() < wanted {
            self.body_buffer = Arc::new(tokio::sync::Semaphore::new(wanted));
        }
        self
    }

    /// The upstream timeout.
    pub(crate) fn request_timeout(&self) -> Duration {
        self.request_timeout
    }

    /// Sets the upstream timeout.
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Refuses every profile call on the loopback listener
    /// (`--no-local-calls`, ADR 0042 §3).
    pub fn without_local_calls(mut self) -> Self {
        self.no_local_calls = true;
        self
    }

    /// Makes the next call stop right after its access: `reached` is
    /// notified there, and it goes on when `go` is (tests).
    #[cfg(test)]
    pub(crate) fn hold_after_access(
        &self,
        reached: Arc<tokio::sync::Notify>,
        go: Arc<tokio::sync::Notify>,
    ) {
        *self.access_gate.lock().unwrap_or_else(|e| e.into_inner()) = Some((reached, go));
    }

    #[cfg(test)]
    async fn after_access(&self) {
        let gate = self
            .access_gate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some((reached, go)) = gate {
            reached.notify_one();
            go.notified().await;
        }
    }

    /// Makes the next claim stop before the server logs it: `reached` is
    /// notified there, and it goes on when `go` is (tests).
    #[cfg(test)]
    pub(crate) fn hold_before_claim_log(
        &self,
        reached: Arc<tokio::sync::Notify>,
        go: Arc<tokio::sync::Notify>,
    ) {
        *self.claim_gate.lock().unwrap_or_else(|e| e.into_inner()) = Some((reached, go));
    }

    #[cfg(test)]
    pub(crate) async fn before_claim_log(&self) {
        let gate = self
            .claim_gate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some((reached, go)) = gate {
            reached.notify_one();
            go.notified().await;
        }
    }

    /// Another wait for each piece of a request body (tests).
    #[cfg(test)]
    pub(crate) fn set_request_body_idle(&self, idle: Duration) {
        self.request_body_idle_ms.store(
            u64::try_from(idle.as_millis()).unwrap_or(u64::MAX),
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    /// Free request slots (tests).
    #[cfg(test)]
    pub(crate) fn free_slots(&self) -> usize {
        self.in_flight.available_permits()
    }

    /// The slots a request holds until its answer ends: one of all, and
    /// for an agent one of its own. A full share of the agent, or a full
    /// proxy, is `429 klav_rate_limited` at once; on Klav Cloud's proxy a
    /// call waits its turn among the account's for a while first, then
    /// gets `503 klav_proxy_backlog` ([`ProxyState::with_account_budget`]).
    pub(crate) async fn take_slots(&self, owner: SlotOwner) -> Result<Slots, ProxyError> {
        let busy = ProxyError::RateLimited { retry_after: 1 };
        let own = self.take_own_slot(owner).ok_or_else(|| busy.clone())?;
        let all = match &self.account_budget {
            Some(budget) => tokio::time::timeout(
                budget.queue_wait,
                Arc::clone(&self.in_flight).acquire_owned(),
            )
            .await
            .ok()
            .and_then(Result::ok)
            .ok_or(ProxyError::Backlog {
                retry_after: 1,
                why: crate::errors::Backlog::Calls,
            })?,
            None => Arc::clone(&self.in_flight)
                .try_acquire_owned()
                .map_err(|_| busy)?,
        };
        Ok(Slots {
            _all: all,
            _own: own,
            buffer: None,
            sending: None,
        })
    }

    /// The agent's own slot: `Some(None)` for a call from this machine,
    /// `None` when the agent's share is full.
    fn take_own_slot(&self, owner: SlotOwner) -> Option<Option<tokio::sync::OwnedSemaphorePermit>> {
        Some(match owner {
            SlotOwner::Sandbox(_) | SlotOwner::Caller(_) => {
                let mut shares = self
                    .in_flight_shares
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                // Forget the shares nobody holds (ended or idle agents):
                // each held slot keeps a clone of its share.
                shares.retain(|_, s| Arc::strong_count(s) > 1);
                let share = shares
                    .entry(owner)
                    .or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(SANDBOX_IN_FLIGHT)));
                Some(Arc::clone(share).try_acquire_owned().ok()?)
            }
            SlotOwner::Local => None,
        })
    }

    /// The profiles in force.
    pub fn profiles(&self) -> Profiles {
        self.profiles
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Whole values replaced for `profile` since start.
    pub fn redactions(&self, profile: &str) -> u64 {
        self.counts.get(profile).redacted
    }

    /// Pieces of `profile`'s value found and left as they are since start
    /// (T149): only the person sees this number.
    pub fn partial_matches(&self, profile: &str) -> u64 {
        self.counts.get(profile).partial
    }

    /// Its counts (for the task that saves them).
    pub fn counts(&self) -> Arc<crate::counts::Counts> {
        Arc::clone(&self.counts)
    }

    /// Keeps the counts in `counts` (a file `status` reads).
    pub fn with_counts(mut self, counts: crate::counts::Counts) -> Self {
        self.counts = Arc::new(counts);
        self
    }

    /// Looks for a newer grant and takes its profiles and keys, then asks
    /// which issuers are gone. Only the grant can fail it: a failed `me`
    /// leaves the last list of gone issuers as it was (logged), and no
    /// sandbox ends because of it.
    pub async fn refresh(&self) -> Result<(), ClientError> {
        let refreshed = self.refresh_grant().await;
        self.note_pause(&refreshed);
        if matches!(refreshed, Err(ClientError::Paused(_))) {
            // A paused refresh never returns before the pause's memory
            // hygiene: every RAM OAuth plaintext goes now (sealed pending
            // commits stay), and the Caller Guard cuts every attached
            // caller's streams with the pause reason within this refresh.
            self.oauth_cache.evict_all_plaintext();
            crate::callers::enforce(self).await;
        }
        refreshed?;
        if let Err(e) = self.refresh_gone_issuers().await {
            tracing::warn!(
                kind = redacted_kind(&e),
                "could not ask the server which issuers are gone; the last list stays"
            );
        }
        Ok(())
    }

    /// Looks for a newer grant and takes its profiles and keys.
    pub(crate) async fn refresh_grant(&self) -> Result<(), ClientError> {
        let mut session = self.session.write().await;
        let before = session.grant().payload.version;
        let before_callers = session.grant().payload.callers.clone();
        session.refresh().await?;
        let parsed = profiles::of(&session);
        let granted_oauth = parsed.oauth_items();
        *self.profiles.write().unwrap_or_else(|e| e.into_inner()) = parsed;
        if session.grant().payload.version != before {
            self.callers
                .note_grant_callers(&before_callers, &session.grant().payload.callers);
            self.oauth_cache.clear_for_grant(&granted_oauth);
        } else {
            self.oauth_cache.prune_ungranted(&granted_oauth);
        }
        Ok(())
    }

    /// Why the server refused a call, as far as the proxy's own copy of
    /// the grant tells: the method or the path, when its rules for this
    /// credential and host allow others and never this one
    /// ([`outside_rules`]); otherwise the server's wide reason.
    async fn why_denied(
        &self,
        profile: &Profile,
        host: &str,
        method: &str,
        path: &str,
    ) -> NotAllowed {
        // A credential-less profile's rules name its bridge target, never
        // an item: the server's wide reason stays.
        let Some(item) = profile.item() else {
            return NotAllowed::ServerDenied;
        };
        let session = self.session.read().await;
        let now = u64::try_from(now_ms() / 1000).unwrap_or(0);
        outside_rules(
            &session.grant().payload.policy,
            item,
            host,
            method,
            path,
            now,
        )
        .unwrap_or(NotAllowed::ServerDenied)
    }

    /// [`Self::refresh_gone_issuers`] before the first session, bounded so
    /// a server that never answers cannot hold startup open. On an error
    /// the flags stay off (fail closed) and the periodic refresh tries
    /// again; the grant itself was already opened before this state existed.
    pub(crate) async fn refresh_before_serving(&self) -> Result<(), ClientError> {
        tokio::time::timeout(STARTUP_REFRESH_LIMIT, self.refresh_gone_issuers())
            .await
            .map_err(|_| {
                ClientError::Network(format!(
                    "the server did not answer within {} s",
                    STARTUP_REFRESH_LIMIT.as_secs()
                ))
            })?
    }

    /// Which issuers the server no longer counts (ADR 0036 E3.3), and
    /// whether the account's `mcp_gateway` (ADR 0049 §9), `proxy_tunnels`
    /// and `pg_guard` (ADR 0052 §10) switches are on: asked only while the
    /// grant names issuers, MCP profiles, tunnels or Postgres profiles, or
    /// always for Klav Cloud's proxy ([`Self::with_hosted_status`]), under
    /// the session's read lock. On an error the last answers stay.
    pub(crate) async fn refresh_gone_issuers(&self) -> Result<(), ClientError> {
        let session = self.session.read().await;
        let issuers = !session.grant().payload.issuers.is_empty();
        let mcp = session
            .grant()
            .payload
            .profiles
            .iter()
            .any(|p| p.mcp.is_some());
        let tunnels = session
            .grant()
            .payload
            .profiles
            .iter()
            .any(|p| p.tunnel.is_some());
        let pg = session
            .grant()
            .payload
            .profiles
            .iter()
            .any(|p| p.pg.is_some());
        // Its private bridges (ADR 0058 §2.1): which are gone or paused.
        let bridges = !session.grant().payload.bridges.is_empty();
        // Its orchestrator callers (ADR 0059 §5.1): the same.
        let callers = !session.grant().payload.callers.is_empty();
        let mut bridge_states = (Vec::new(), Vec::new());
        let mut caller_states = (Vec::new(), Vec::new());
        let hosted = self.hosted_status.as_ref();
        let (gone, gateway, tunnels_on, pg_on, requests_on) =
            if !issuers && !mcp && !tunnels && !pg && !bridges && !callers && hosted.is_none() {
                (Vec::new(), false, false, false, false)
            } else {
                let res = session
                    .agent()
                    .send(reqwest::Method::GET, "/v1/agent/me", None)
                    .await?;
                let me: klav_proto::agent::AgentMe = klav_client::api::json(res).await?;
                if me.id != session.agent().id() {
                    return Err(ClientError::Security(
                        "the server answered for another agent".into(),
                    ));
                }
                // What the next proposal or statement is sealed in follows the
                // account's devices (ADR 0057 layer 08); the account's v2
                // identity is verified with the pinned account key at sealing.
                session.agent().note_formats(me.formats.as_ref());
                // Klav Cloud's proxy: its daily traffic limit, read on this
                // tick (ADR 0063 §2). A failed `me` returned above, so the
                // last limit stays.
                if let Some(hook) = hosted {
                    hook(me.hosted_proxy.as_ref());
                }
                if bridges {
                    bridge_states = (me.gone_bridges.clone(), me.paused_bridges.clone());
                }
                if callers {
                    caller_states = (me.gone_callers.clone(), me.paused_callers.clone());
                }
                (
                    if issuers { me.gone_issuers } else { Vec::new() },
                    me.mcp_gateway == Some(true),
                    me.proxy_tunnels == Some(true),
                    me.pg_guard == Some(true),
                    // Only sandboxes ask, and only a proxy with issuers has any.
                    issuers && me.sandbox_secret_requests == Some(true),
                )
            };
        drop(session);
        *self.gone_issuers.lock().unwrap_or_else(|e| e.into_inner()) = gone;
        self.mcp_gateway
            .store(gateway, std::sync::atomic::Ordering::SeqCst);
        self.proxy_tunnels
            .store(tunnels_on, std::sync::atomic::Ordering::SeqCst);
        self.pg().set_guard(pg_on);
        self.sandbox_secret_requests
            .store(requests_on, std::sync::atomic::Ordering::SeqCst);
        // The Bridge Guard at once, not 5 s later (ADR 0058 §2.3).
        self.bridges.set_states(bridge_states.0, bridge_states.1);
        crate::bridge::enforce(self).await;
        // The Caller Guard with it (ADR 0059 §5.2).
        self.callers.set_states(caller_states.0, caller_states.1);
        crate::callers::enforce(self).await;
        Ok(())
    }
}

/// What Klav Cloud's proxy does with each `GET /v1/agent/me`'s
/// `hosted_proxy` ([`ProxyState::with_hosted_status`]).
pub type HostedStatusHook =
    Arc<dyn Fn(Option<&klav_proto::agent::HostedProxyStatus>) + Send + Sync>;

/// The router: every path goes to the forwarder.
pub fn router(state: Arc<ProxyState>) -> Router {
    use crate::sandboxes;
    use axum::routing::post;
    Router::new()
        .route(sandboxes::API, post(sandboxes::start).get(sandboxes::list))
        .route(
            &format!("{}/{{id}}/stop", sandboxes::API),
            post(sandboxes::stop),
        )
        .fallback(handle)
        .with_state(state)
}

/// Who a call comes from.
#[derive(Clone)]
pub(crate) enum Caller {
    /// A program on this machine, through the loopback listener.
    Local,
    /// A sandbox, through the pinned channel: the sandbox its key is bound
    /// to (ADR 0036 §6), and that key.
    Sandbox {
        bound: crate::claims::Bound,
        key: [u8; 32],
    },
    /// An orchestrator caller, through the pinned channel (ADR 0059 §5.2):
    /// the caller its key is attached as, that key, the profiles of its
    /// signed grant entry as the call was accepted, and its own rate.
    Orchestrator {
        caller: klav_core::ids::AgentId,
        key: [u8; 32],
        profiles: Arc<Vec<String>>,
        rate_per_minute: u32,
    },
}

impl Caller {
    pub(crate) fn sandbox(&self) -> Option<klav_core::ids::SandboxId> {
        match self {
            Self::Local | Self::Orchestrator { .. } => None,
            Self::Sandbox { bound, .. } => Some(bound.sandbox_id),
        }
    }

    /// The orchestrator caller it comes from, if one.
    pub(crate) fn orchestrator(&self) -> Option<klav_core::ids::AgentId> {
        match self {
            Self::Orchestrator { caller, .. } => Some(*caller),
            _ => None,
        }
    }

    /// Whether the receiver is an agent that gets actions, not values (a
    /// sandbox or an orchestrator caller): its responses never carry a
    /// provider credential of their own (`Set-Cookie`, `WWW-Authenticate`;
    /// ADR 0059 §4).
    pub(crate) fn gets_actions(&self) -> bool {
        !matches!(self, Self::Local)
    }
}

async fn handle(State(state): State<Arc<ProxyState>>, req: Request) -> Response {
    serve_call(&state, req, Caller::Local).await
}

/// A call to a profile, from this machine or from a sandbox, with its log
/// line.
pub(crate) async fn serve_call(state: &ProxyState, req: Request, caller: Caller) -> Response {
    let started = Instant::now();
    let method = req.method().clone();
    let sandbox = caller.sandbox();
    let orchestrator = caller.orchestrator();
    let result = forward(state, req, caller).await;
    let (status, error) = match &result {
        Ok(res) => (res.status().as_u16(), ""),
        Err(e) => (e.status().as_u16(), e.code()),
    };
    // Never the path, the query, a header or a body: the server's audit
    // log has the method, host and path of every call it allowed.
    tracing::info!(
        method = %method,
        status,
        error,
        sandbox = sandbox.map(|s| s.to_string()),
        caller = orchestrator.map(|c| c.to_string()),
        elapsed_ms = started.elapsed().as_millis() as u64,
        "proxied call"
    );
    result.unwrap_or_else(IntoResponse::into_response)
}

/// The profile name and the upstream path of a local path:
/// `/railway/graphql/v2` is `railway` and `/graphql/v2`; `/railway` alone
/// is `/`.
pub(crate) fn split_profile(raw: &str) -> Option<(&str, &str)> {
    let rest = raw.strip_prefix('/')?;
    match rest.find('/') {
        Some(i) => Some((&rest[..i], &rest[i..])),
        None => Some((rest, "/")),
    }
}

/// Whether the policy can judge this method: upper-case, 1 to 16
/// letters, and not `CONNECT` or `TRACE` (spec §13.4). The path is
/// checked apart, with an explanation ([`crate::paths::path_problem`]).
fn judgeable_method(method: &str) -> bool {
    (1..=16).contains(&method.len())
        && method.bytes().all(|b| b.is_ascii_uppercase())
        && !klav_core::policy::PROXY_REFUSED_METHODS.contains(&method)
}

/// The key of a request for the approvals it waits on: the fields of the
/// server's approval key for `proxy` and the exact query, so a remembered
/// approval is never checked for a request with another query. (The
/// server's own key has no query: see `api.md` §8.7.)
#[allow(clippy::too_many_arguments)]
fn approval_key(
    profile: &Profile,
    target: Target<'_>,
    method: &str,
    path: &str,
    query: Option<&str>,
    sandbox: Option<klav_core::ids::SandboxId>,
    orchestrator: Option<klav_core::ids::AgentId>,
    mcp: Option<McpClaims<'_>>,
) -> String {
    let mcp = mcp.map(|m| (m.tool, m.args, m.local_client));
    format!(
        "{}\n{}\n{:?}\n{}\n{}\n{:?}\n{:?}\n{:?}\n{:?}",
        profile.resource,
        target.host(profile),
        target.upgrade(),
        method,
        path,
        query,
        sandbox,
        orchestrator,
        mcp
    )
}

/// Where an access is for: the profile's upstream (every call), or one of
/// its tunnel hosts for a WebSocket handshake (ADR 0052 §3), which the
/// server judges with `claims.upgrade`.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Target<'a> {
    /// The profile's upstream host.
    Upstream,
    /// A WebSocket handshake to this tunnel host.
    Tunnel(&'a str),
}

impl<'a> Target<'a> {
    /// The host the access names.
    pub(crate) fn host(self, profile: &'a Profile) -> &'a str {
        match self {
            Self::Upstream => &profile.upstream.host,
            Self::Tunnel(host) => host,
        }
    }

    /// The upgrade the access asks for.
    pub(crate) fn upgrade(self) -> Option<klav_core::policy::Upgrade> {
        match self {
            Self::Upstream => None,
            Self::Tunnel(_) => Some(klav_core::policy::Upgrade::Websocket),
        }
    }
}

/// What an MCP message adds to its access (ADR 0049 §5.4, §3.2): the tool
/// and its argument digest for a `tools/call`, and the local client while
/// the account's switch is on.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct McpClaims<'a> {
    pub(crate) tool: Option<&'a str>,
    pub(crate) args: Option<&'a str>,
    pub(crate) local_client: Option<&'a str>,
}

/// Whether a request comes from a web page or names another host: it
/// carries a browser's `Origin` or `Sec-Fetch-Site`, or its `Host` is not
/// exactly `127.0.0.1:<port>` or `localhost:<port>` (a page that rebinds
/// its own name to 127.0.0.1 still sends that name).
///
/// Only `Sec-Fetch-Site` of the Fetch Metadata headers: browsers that send
/// them always send it, while Node's built-in `fetch` sends
/// `Sec-Fetch-Mode` alone, and tools on this machine use that. A browser
/// older than Fetch Metadata sends neither on a top-level or `<img>` GET
/// (threat model T149's row); the page cannot read the answer.
pub(crate) fn not_local(headers: &HeaderMap, port: u16) -> bool {
    not_loopback(headers, |p| p == port.to_string().as_bytes())
}

/// [`not_local`] for a sandbox's call through the pinned channel: the
/// same headers checked on every request, since the forwarder relays
/// bytes and checks nothing (ADR 0036 §5). The proxy does not know the
/// port the forwarder listens on in the sandbox (`klav-forward up
/// --port`), so any port is accepted with `127.0.0.1` or `localhost`: a
/// page that rebinds its own name still sends that name. Refused: no
/// `Host`, more than one, a `Host` without a port, and `[::1]` (the
/// forwarder listens on `127.0.0.1` only, so no client reaches it there).
pub(crate) fn not_sandbox_local(headers: &HeaderMap) -> bool {
    not_loopback(headers, |p| {
        !p.is_empty()
            && p.len() <= 5
            && p.iter().all(u8::is_ascii_digit)
            && std::str::from_utf8(p)
                .ok()
                .and_then(|p| p.parse::<u16>().ok())
                .is_some_and(|p| p != 0)
    })
}

/// The `Host` the forwarder's own requests carry (`klav_forward`'s
/// `status`, `claim` and `klav-forward status`).
pub(crate) const FORWARDER_HOST: &[u8] = b"klav-proxy";

/// [`not_sandbox_local`] for the channel's own routes, `GET /_klav/status`
/// and `POST /_klav/release` (ADR 0036 §5): the same browser headers are
/// refused, and the `Host` may also be exactly `klav-proxy`, what the
/// forwarder and `klav-forward status` send. A page that rebinds its own
/// name to `127.0.0.1` still sends that name (with the port, which a
/// browser always adds when it is not 80), so a rebinding page is refused
/// here even in an engine that leaves out `Origin` on a same-origin `GET`.
pub(crate) fn not_forwarder_own(headers: &HeaderMap) -> bool {
    let mut hosts = headers.get_all(header::HOST).iter();
    match (hosts.next(), hosts.next()) {
        (Some(host), None) if host.as_bytes().eq_ignore_ascii_case(FORWARDER_HOST) => {
            headers.contains_key(header::ORIGIN) || headers.contains_key("sec-fetch-site")
        }
        _ => not_sandbox_local(headers),
    }
}

/// A browser's headers, or a `Host` other than one `127.0.0.1:<port>` or
/// `localhost:<port>` whose port `port_ok` accepts.
fn not_loopback(headers: &HeaderMap, port_ok: impl Fn(&[u8]) -> bool) -> bool {
    if headers.contains_key(header::ORIGIN) || headers.contains_key("sec-fetch-site") {
        return true;
    }
    let mut hosts = headers.get_all(header::HOST).iter();
    let (Some(host), None) = (hosts.next(), hosts.next()) else {
        return true;
    };
    let host = host.as_bytes();
    let Some(colon) = host.iter().rposition(|b| *b == b':') else {
        return true;
    };
    let (name, port) = (&host[..colon], &host[colon + 1..]);
    !((name.eq_ignore_ascii_case(b"127.0.0.1") || name.eq_ignore_ascii_case(b"localhost"))
        && port_ok(port))
}

/// Whether a query may name a method: a parameter whose name,
/// percent-decoded up to three times, is one of [`METHOD_QUERY_NAMES`], or
/// has one as its base before `[` (`_method[]`) or as its last bracketed
/// key (`a[_method]`, the nested form of Rails and PHP). A name still
/// escaped after three decodings counts too: it cannot be judged. Only for
/// this check: the query is forwarded as received. A body
/// (`application/x-www-form-urlencoded`) is not inspected.
pub(crate) fn query_names_method(query: &str) -> bool {
    query.split(['&', ';']).any(|pair| {
        let raw = pair.split('=').next().unwrap_or_default();
        let mut name = raw.as_bytes().to_vec();
        for _ in 0..3 {
            name = percent_decode(&name);
        }
        if name.contains(&b'%') {
            return true;
        }
        let name = String::from_utf8_lossy(&name).trim().to_ascii_lowercase();
        let base = name.split('[').next().unwrap_or_default().trim();
        let last_key = name
            .rsplit_once('[')
            .and_then(|(_, rest)| rest.split(']').next())
            .map(str::trim);
        [Some(name.as_str()), Some(base), last_key]
            .into_iter()
            .flatten()
            .any(|n| METHOD_QUERY_NAMES.contains(&n))
    })
}

fn percent_decode(bytes: &[u8]) -> Vec<u8> {
    let hex = |b: u8| (b as char).to_digit(16).and_then(|d| u8::try_from(d).ok());
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match (
            bytes[i],
            bytes.get(i + 1).copied().and_then(hex),
            bytes.get(i + 2).copied().and_then(hex),
        ) {
            (b'%', Some(h), Some(l)) => {
                out.push(h << 4 | l);
                i += 3;
            }
            (b'+', _, _) => {
                out.push(b' ');
                i += 1;
            }
            (b, _, _) => {
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

/// What a refused call is outside of, by the `proxy` rules that allow or
/// ask for `item` on `host`: the path when some allow this method and none
/// this path, the method in the opposite case, and the two together when
/// neither alone is the reason. `None` when no such rule exists, or one of
/// them covers this method on this path: then something else refused it (a
/// `deny` rule, the hours, a revoked proxy), and the server's wide message
/// stays. Never a value from the rules.
pub(crate) fn outside_rules(
    policy: &klav_core::policy::Policy,
    item: klav_core::ids::ItemId,
    host: &str,
    method: &str,
    path: &str,
    now_secs: u64,
) -> Option<NotAllowed> {
    use klav_core::policy::{Effect, Permission};
    let rules: Vec<_> = policy
        .rules
        .iter()
        .filter(|r| {
            r.permission == Permission::Proxy
                && r.effect != Effect::Deny
                && r.expires_at.is_none_or(|t| now_secs < t)
                && r.scope.items.contains(&item)
                && r.scope.domains.iter().any(|d| d.matches(host))
        })
        .collect();
    if rules.is_empty() {
        return None;
    }
    let method_in = |r: &&klav_core::policy::Rule| {
        r.scope.methods.is_empty() || r.scope.methods.iter().any(|m| m.as_str() == method)
    };
    let path_in = |r: &&klav_core::policy::Rule| {
        r.scope.path_prefixes.is_empty() || r.scope.path_prefixes.iter().any(|p| p.matches(path))
    };
    if rules.iter().any(|r| method_in(r) && path_in(r)) {
        return None;
    }
    let method_somewhere = rules.iter().any(method_in);
    let path_somewhere = rules.iter().any(path_in);
    Some(match (method_somewhere, path_somewhere) {
        (true, false) => NotAllowed::OutsidePath,
        (false, true) => NotAllowed::OutsideMethod,
        _ => NotAllowed::OutsideMethodOnPath,
    })
}

fn map_client_error(e: &ClientError) -> ProxyError {
    match e {
        ClientError::Network(_) => ProxyError::ServerUnreachable,
        ClientError::Paused(_) => ProxyError::AgentsPaused,
        // A sandbox's call the server bars (ADR 0036 E3.3).
        ClientError::Api {
            code: Some(klav_proto::ErrorCode::SandboxRevoked),
            ..
        } => ProxyError::SandboxRevoked,
        // The private bridge the call goes through (ADR 0058 §2.3).
        ClientError::Api {
            code: Some(klav_proto::ErrorCode::BridgeRevoked),
            ..
        } => ProxyError::BridgeRevoked,
        // The server refused the proxy's own signature (`klav_sdk::proxy`
        // passes its `401` through as it is).
        ClientError::Api { status: 401, .. } => ProxyError::NotAllowed(NotAllowed::ProxyRefused),
        ClientError::Denied(_) | ClientError::NotFound(_) | ClientError::AccountDeleting(_) => {
            ProxyError::NotAllowed(NotAllowed::ServerDenied)
        }
        _ => ProxyError::NotAllowed(NotAllowed::Unverifiable),
    }
}

async fn forward(state: &ProxyState, req: Request, caller: Caller) -> Result<Response, ProxyError> {
    // `--no-local-calls`: no local call goes further, whatever its path,
    // method or headers. Nothing is read, asked of the server or charged.
    if state.no_local_calls && matches!(caller, Caller::Local) {
        return Err(ProxyError::NotAllowed(NotAllowed::LocalCallsOff));
    }
    let (parts, body) = req.into_parts();
    // Before anything else, and before the server is asked: only
    // programs, never a web page. On the loopback listener, programs of
    // this machine. Through the channel, the key the handshake proved says
    // which sandbox calls, and the same headers say it is not a page in
    // that sandbox: the forwarder relays bytes and checks nothing, so this
    // runs here, on every request of a kept-alive connection.
    let foreign = match &caller {
        Caller::Local => not_local(&parts.headers, state.local_port),
        // A caller's local listener relays bytes and checks nothing, as a
        // sandbox's forwarder does (ADR 0059 §5.2): the same check here.
        Caller::Sandbox { .. } | Caller::Orchestrator { .. } => not_sandbox_local(&parts.headers),
    };
    if foreign {
        return Err(ProxyError::NotAllowed(NotAllowed::NotLocal));
    }
    // Origin-form only: an absolute URI (or a Host header) never chooses
    // where the request goes; the profile does.
    if parts.uri.scheme().is_some() || parts.uri.authority().is_some() {
        return Err(ProxyError::NotAllowed(NotAllowed::Malformed));
    }
    let (name, path) =
        split_profile(parts.uri.path()).ok_or(ProxyError::NotAllowed(NotAllowed::Malformed))?;
    // A Postgres profile serves no HTTP, and on this machine none at all in
    // v1 (ADR 0052 §6, §13 #6): its sessions come only through a sandbox's
    // channel.
    if state.profiles().pg(name).is_some() {
        return Err(ProxyError::NotAllowed(NotAllowed::PgSandboxOnly));
    }
    let profile = state
        .profiles()
        .get(name)
        .cloned()
        .ok_or(ProxyError::NotAllowed(NotAllowed::UnknownProfile))?;
    // A `caller_only` profile is for orchestrator callers alone (ADR 0059
    // §5.1, T360): on every other path it is, for the caller, a profile
    // the proxy does not have.
    if profile.caller_only && !matches!(caller, Caller::Orchestrator { .. }) {
        return Err(ProxyError::NotAllowed(NotAllowed::UnknownProfile));
    }
    // A sandbox only uses the profiles it was started with, and the
    // base-URL ones the person attached to it from one of its secret
    // requests (ADR 0053 §5; checked again here, since a later grant may
    // have made that name an MCP or tunnel profile): any other one is, for
    // it, a profile the proxy does not have.
    if let Caller::Sandbox { bound, .. } = &caller {
        let issued = bound.profiles.iter().any(|p| p == name);
        let attached = bound.attached.iter().any(|p| p == name)
            && profile.mcp.is_none()
            && profile.tunnel.is_none();
        if !issued && !attached {
            return Err(ProxyError::NotAllowed(NotAllowed::UnknownProfile));
        }
    }
    // An orchestrator caller only uses the profiles of its signed grant
    // entry (ADR 0059 §5.2; checked again here, as the sandbox's are).
    if let Caller::Orchestrator { profiles, .. } = &caller
        && !profiles.iter().any(|p| p == name)
    {
        return Err(ProxyError::NotAllowed(NotAllowed::UnknownProfile));
    }
    if profile.mcp.is_some() {
        return crate::mcp::forward(state, parts, body, caller, profile).await;
    }
    let path = path.to_owned();
    forward_to(state, parts, body, &caller, &profile, &path).await
}

/// A call to `profile` once it is chosen, from its method on: mode (a)
/// chose it by the first segment of the path, mode (b) by the channel's
/// `CONNECT` ([`crate::tunnel`]). `path` is what goes upstream.
pub(crate) async fn forward_to(
    state: &ProxyState,
    parts: axum::http::request::Parts,
    body: Body,
    caller: &Caller,
    profile: &Profile,
    path: &str,
) -> Result<Response, ProxyError> {
    let method = parts.method.as_str().to_owned();
    if !judgeable_method(&method) {
        return Err(ProxyError::NotAllowed(NotAllowed::Policy));
    }
    // The same rule as `klav_core::policy::is_canonical_path`, plus the
    // server's refusal of `"`, refused here with the reason, before the
    // server is asked.
    if let Some(why) = crate::paths::path_problem(path) {
        return Err(ProxyError::PathRefused(why));
    }
    // The bytes checked are the bytes sent: refuse a request the URL
    // parser would spell differently. The query is not part of the policy
    // (spec §13.4) and goes as received.
    let query = parts.uri.query();
    if query.is_some_and(query_names_method) {
        return Err(ProxyError::NotAllowed(NotAllowed::MethodInQuery));
    }
    let target = match query {
        Some(q) => format!("{}{path}?{q}", profile.upstream.origin()),
        None => format!("{}{path}", profile.upstream.origin()),
    };
    let url =
        reqwest::Url::parse(&target).map_err(|_| ProxyError::NotAllowed(NotAllowed::Malformed))?;
    if url.path() != path
        || url.query() != query
        || url.host_str() != Some(profile.upstream.host.as_str())
    {
        return Err(ProxyError::NotAllowed(NotAllowed::Malformed));
    }
    // The slots are held until the answer ends (they bound the redactors
    // holding the value), the body's bytes until the body is sent
    // ([`CountedBody`]). Taken, and the body read, before the
    // rates: a call refused for a slot, or for a body that stalls, never
    // spends a rate (review of #306, N3).
    let mut permit = state.take_slots(SlotOwner::of(caller)).await?;
    // Registered before the server is asked for the item: an end of the
    // sandbox or a pause from here on cuts this call, its answer included
    // (ADR 0036 §7, note of 2026-11-19). One that came before is the
    // server's refusal, or the check of the sandbox after the access. A
    // call through a private bridge is cut with the bridge too.
    let cut = state.register_cut_for(caller, profile.bridge_target());
    let idle = Duration::from_millis(
        state
            .request_body_idle_ms
            .load(std::sync::atomic::Ordering::Relaxed),
    );
    let (body, held) = read_body(
        body,
        state.max_body,
        idle,
        state.request_timeout,
        state.body_budget(),
    )
    .await
    .map_err(|e| state.body_refusal(e))?;
    permit.hold(held);
    state.check_rates(profile, caller)?;
    let sent = send_upstream(
        state,
        profile,
        caller,
        Outgoing {
            method: &method,
            path,
            query,
            url,
            headers: forwarded_headers(&parts.headers, &profile.header),
            body,
            mcp: None,
        },
        permit,
        cut,
    )
    .await?;
    respond(sent, caller.gets_actions(), None)
}

/// A request ready for the upstream, once its checks passed.
pub(crate) struct Outgoing<'a> {
    pub(crate) method: &'a str,
    pub(crate) path: &'a str,
    pub(crate) query: Option<&'a str>,
    pub(crate) url: reqwest::Url,
    /// The caller's headers that may go ([`forwarded_headers`]), and any
    /// the profile adds; the credential and `Accept-Encoding` are set here.
    pub(crate) headers: HeaderMap,
    pub(crate) body: Bytes,
    pub(crate) mcp: Option<McpClaims<'a>>,
}

/// A provider's answer (ADR 0058 §2.4, audit B4): from a public upstream
/// through `reqwest`, or from a target behind a private bridge through the
/// proxy's own HTTP/1.1 client over the bridge's stream. Everything after
/// it (redirect refusal, the encodings, the redactor, the keepalives, MCP,
/// the cuts) reads it the same way.
pub(crate) enum UpstreamResponse {
    /// A public upstream's.
    Public(reqwest::Response),
    /// A bridge target's.
    Bridge(crate::bridge::BridgeResponse),
}

impl From<reqwest::Response> for UpstreamResponse {
    fn from(res: reqwest::Response) -> Self {
        Self::Public(res)
    }
}

impl UpstreamResponse {
    /// Its status.
    pub(crate) fn status(&self) -> StatusCode {
        match self {
            Self::Public(res) => res.status(),
            Self::Bridge(res) => res.status(),
        }
    }

    /// Its headers.
    pub(crate) fn headers(&self) -> &HeaderMap {
        match self {
            Self::Public(res) => res.headers(),
            Self::Bridge(res) => res.headers(),
        }
    }

    /// The next piece of its body; `None` at its end.
    pub(crate) async fn chunk(&mut self) -> std::io::Result<Option<Bytes>> {
        match self {
            Self::Public(res) => res.chunk().await.map_err(std::io::Error::other),
            Self::Bridge(res) => res.chunk().await,
        }
    }
}

/// The upstream's answer, with what its body needs.
pub(crate) struct Sent {
    pub(crate) res: UpstreamResponse,
    redactor: Redactor,
    tally: Tally,
    held: Held,
    strip_oauth_headers: bool,
}

/// What one access gave besides the credential: the redactor holding its
/// value, when the value came into memory and when the sandbox ends.
pub(crate) struct Granted {
    pub(crate) redactor: Redactor,
    pub(crate) started: tokio::time::Instant,
    pub(crate) expiry: Option<tokio::time::Instant>,
    /// The OAuth access-token generation sent upstream, for a `401`'s
    /// coalescing check. `None` outside OAuth profiles.
    pub(crate) oauth_generation: Option<u64>,
}

/// What an access is for.
#[derive(Clone, Copy)]
pub(crate) struct Asked<'a> {
    pub(crate) method: &'a str,
    pub(crate) path: &'a str,
    pub(crate) query: Option<&'a str>,
    pub(crate) mcp: Option<McpClaims<'a>>,
    pub(crate) target: Target<'a>,
}

/// The instant at which a temporary item's value must stop working, or
/// `Err` when that boundary has already passed on this machine's wall
/// clock (ADR 0056). `None` is a permanent item.
fn temporary_item_deadline(
    expires_at_ms: Option<i64>,
    now_ms: i64,
) -> Result<Option<tokio::time::Instant>, ()> {
    if klav_core::model::is_expired(expires_at_ms, now_ms) {
        return Err(());
    }
    Ok(expires_at_ms.map(|expires_at| {
        let left = expires_at.saturating_sub(now_ms);
        tokio::time::Instant::now() + Duration::from_millis(u64::try_from(left).unwrap_or(0))
    }))
}

/// The server asked for the item (never cached), and the sandbox checked
/// again: a call's or a tunnel handshake's authorization, before anything
/// goes upstream. `cut` was registered before the server was asked.
pub(crate) async fn authorize(
    state: &ProxyState,
    profile: &Profile,
    caller: &Caller,
    asked: Asked<'_>,
    cut: &crate::cuts::CutHandle,
) -> Result<(Option<HeaderValue>, Granted), ProxyError> {
    authorize_force(state, profile, caller, asked, cut, false).await
}

/// [`authorize`], optionally forcing the OAuth single-flight past a fresh
/// cached token after an upstream `401` (still inside the per-item bounds).
pub(crate) async fn authorize_force(
    state: &ProxyState,
    profile: &Profile,
    caller: &Caller,
    asked: Asked<'_>,
    cut: &crate::cuts::CutHandle,
    force_oauth: bool,
) -> Result<(Option<HeaderValue>, Granted), ProxyError> {
    authorize_force_generation(state, profile, caller, asked, cut, force_oauth, None).await
}

/// [`authorize_force`], carrying the OAuth token generation the provider
/// just rejected so a refresh already completed by a concurrent caller is
/// reused instead of causing a second exchange.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn authorize_force_generation(
    state: &ProxyState,
    profile: &Profile,
    caller: &Caller,
    asked: Asked<'_>,
    cut: &crate::cuts::CutHandle,
    force_oauth: bool,
    failed_generation: Option<u64>,
) -> Result<(Option<HeaderValue>, Granted), ProxyError> {
    for attempt in 0..2 {
        match authorize_force_once(
            state,
            profile,
            caller,
            asked,
            cut,
            force_oauth,
            failed_generation,
        )
        .await
        {
            Err(ProxyError::OAuthEpochChanged) if attempt == 0 => {
                if let Some(item) = profile.item() {
                    state.oauth_cache.evict_item(item, false);
                }
                // The epoch belongs to the signed OAuth connection, not to
                // this proxy's cache. Refresh the grant once so keys and
                // profiles are the server's present truth, then authorize
                // the same call cleanly against the fresh item.
                let _ = state.refresh_grant().await;
            }
            result => return result,
        }
    }
    unreachable!("the retry loop returns on its second pass")
}

/// One authorization attempt.
#[allow(clippy::too_many_arguments)]
async fn authorize_force_once(
    state: &ProxyState,
    profile: &Profile,
    caller: &Caller,
    asked: Asked<'_>,
    cut: &crate::cuts::CutHandle,
    force_oauth: bool,
    failed_generation: Option<u64>,
) -> Result<(Option<HeaderValue>, Granted), ProxyError> {
    // A refusal comes back narrowed to the path or the method by
    // [`refused`], which logs the same decision it returns. A
    // credential-less bridge profile (`auth_none`, ADR 0058 §3.3) has no
    // item: the server judges its bridge target, and nothing is decrypted.
    let asked_item = match profile.item() {
        Some(item) => access(state, profile, item, &asked, caller).await.map(Some),
        None => bridge_access(state, profile, &asked, caller)
            .await
            .map(|()| None),
    };
    let accessed = match asked_item {
        Ok(item) => item,
        Err(e) => {
            if profile.oauth.is_some()
                && let Some(item) = profile.item()
                && (matches!(e, ProxyError::AgentsPaused) || matches!(e, ProxyError::NotAllowed(_)))
            {
                // A pause or a server refusal makes RAM plaintext unusable.
                // `access` has already dropped sealed pending commits only
                // for the definite gone-item cases; a mere policy denial must
                // never lose the only copy of a rotated refresh token.
                state.oauth_cache.evict_item(item, false);
            }
            if let Some(id) = caller.orchestrator() {
                state.cut_for_caller_call(id, &e).await;
            }
            state
                .cut_for_call(caller.sandbox(), profile.bridge_id(), &e)
                .await;
            return Err(e);
        }
    };
    let (item, item_version, oauth_state) = accessed
        .map(|a| (Some(a.item), a.version, a.oauth_state))
        .unwrap_or((None, 0, None));
    #[cfg(test)]
    state.after_access().await;
    // The sandbox may have ended while the server answered: it is checked
    // again before the value goes anywhere (review of #306, N2).
    // It must still be the same sandbox: a key is bound to one, and the
    // server authorised this call for that one (follow-up 1 of the
    // review of #304/#306).
    // Its end, as a deadline no answer outlives.
    let mut expiry = None;
    if let Caller::Sandbox { bound, key } = caller {
        let found = crate::claims::bound(state, key)
            .await
            .map_err(|e| match e {
                crate::claims::ChannelError::Expired => ProxyError::SandboxExpired,
                crate::claims::ChannelError::Ended(reason) => ProxyError::SandboxEnded(reason),
                _ => ProxyError::SandboxRevoked,
            })?;
        if found.sandbox_id != bound.sandbox_id {
            return Err(ProxyError::SandboxRevoked);
        }
        let left = found.expires_at.saturating_sub(state.sandboxes().now());
        expiry = Some(
            tokio::time::Instant::now() + Duration::from_millis(u64::try_from(left).unwrap_or(0)),
        );
    }
    if let Caller::Orchestrator {
        caller: id, key, ..
    } = caller
    {
        // It must still be the same caller, attached with the same key: the
        // server authorised this call for that one.
        let still = state
            .callers()
            .live_by_key(key)
            .is_some_and(|live| live.caller == *id);
        if !still {
            return Err(if state.callers().ended_key(key) {
                ProxyError::CallerRevoked
            } else {
                ProxyError::NotAllowed(NotAllowed::CallerKeyNotAttached)
            });
        }
    }
    if let Some(reason) = cut.reason() {
        return Err(cut_error(reason));
    }
    let Some(item) = item else {
        // Credential-less: no value to inject or redact. The redactor holds
        // none and passes every piece on as it comes.
        return Ok((
            None,
            Granted {
                redactor: Redactor::whole_values(std::iter::empty::<&str>()),
                started: tokio::time::Instant::now(),
                expiry,
                oauth_generation: None,
            },
        ));
    };
    // A temporary item expires on this machine's wall clock, online or
    // not (ADR 0056). Its value may not be put into a header at the
    // boundary, and no answer already in flight may outlive it.
    let item_deadline = match temporary_item_deadline(item.expires_at_ms(), now_ms()) {
        Ok(deadline) => deadline,
        Err(()) => {
            if profile.oauth.is_some() {
                state.oauth_cache.evict_item(item.id(), true);
            }
            return Err(ProxyError::NotAllowed(NotAllowed::Policy));
        }
    };
    if let Some(item_deadline) = item_deadline {
        expiry = Some(expiry.map_or(item_deadline, |sandbox| sandbox.min(item_deadline)));
    }
    // From here the value is in memory: the deadlines count from now.
    let started = tokio::time::Instant::now();
    if profile.oauth.is_some() {
        let material = crate::oauth::access_token(
            state,
            profile,
            item.id(),
            &item,
            item_version,
            oauth_state.as_ref(),
            force_oauth,
            failed_generation,
        )
        .await?;
        let redactor = material.redactor();
        return Ok((
            Some(material.header()),
            Granted {
                redactor,
                started,
                expiry,
                oauth_generation: Some(material.generation()),
            },
        ));
    }
    let (credential, secret) = profile
        .credential(&item)
        .map_err(|_| ProxyError::NotAllowed(NotAllowed::Policy))?;
    drop(item);
    // Only the whole value, never a piece (T149, ADR 0036 E9).
    let redactor = Redactor::whole_values([secret.as_str()]);
    drop(secret);
    Ok((
        Some(credential),
        Granted {
            redactor,
            started,
            expiry,
            oauth_generation: None,
        },
    ))
}

/// The server asked for the item (never cached), the sandbox checked
/// again, the credential put in the profile's header, and the request
/// sent; the answer's headers are back.
pub(crate) async fn send_upstream(
    state: &ProxyState,
    profile: &Profile,
    caller: &Caller,
    out: Outgoing<'_>,
    mut permit: Slots,
    cut: crate::cuts::CutHandle,
) -> Result<Sent, ProxyError> {
    let Outgoing {
        method,
        path,
        query,
        url,
        mut headers,
        body,
        mcp,
    } = out;
    if let Some(oauth) = &profile.oauth {
        let endpoint_hit = match &profile.bridge {
            Some(route) => oauth.matches_bridge(&route.target, path),
            None => url
                .host_str()
                .is_some_and(|host| oauth.matches_https(host, profile.upstream.port, path)),
        };
        if endpoint_hit {
            return Err(ProxyError::NotAllowed(NotAllowed::Policy));
        }
    }
    let (credential, granted) = authorize(
        state,
        profile,
        caller,
        Asked {
            method,
            path,
            query,
            mcp,
            target: Target::Upstream,
        },
        &cut,
    )
    .await?;

    headers.insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static("identity"),
    );
    if let Some(credential) = credential {
        headers.insert(profile.header.clone(), credential);
    }
    let upstream_method = Method::from_bytes(method.as_bytes())
        .map_err(|_| ProxyError::NotAllowed(NotAllowed::Malformed))?;
    let mut cut = cut;
    let plain_headers = headers.clone();
    let replayable = body.is_empty() && matches!(method, "GET" | "HEAD" | "DELETE" | "OPTIONS");
    let mut res = send_once(
        state,
        profile,
        caller,
        upstream_method.clone(),
        path,
        query,
        &url,
        headers,
        body.clone(),
        &granted,
        &mut permit,
        &mut cut,
    )
    .await?;
    if res.status() == reqwest::StatusCode::UNAUTHORIZED
        && profile.oauth.is_some()
        && replayable
        && granted.oauth_generation.is_some()
    {
        // One bounded retry of an idempotent, empty-bodied call. If another
        // caller's refresh already won the single-flight, its newer cached
        // token replays this same authorized call without a second access.
        if let Some((item, failed)) = profile.item().zip(granted.oauth_generation)
            && let Some(material) =
                crate::oauth::cached_newer_material(state, profile, item, failed)
        {
            drop(res);
            let mut headers = plain_headers;
            headers.insert(
                header::ACCEPT_ENCODING,
                HeaderValue::from_static("identity"),
            );
            headers.insert(profile.header.clone(), material.header());
            let fresh = Granted {
                redactor: material.redactor(),
                started: granted.started,
                expiry: granted.expiry,
                oauth_generation: Some(material.generation()),
            };
            res = send_once(
                state,
                profile,
                caller,
                upstream_method,
                path,
                query,
                &url,
                headers,
                body,
                &fresh,
                &mut permit,
                &mut cut,
            )
            .await?;
            return Ok(sent(state, profile, res, fresh, permit, cut));
        }
        // The generation the provider rejected goes with the retry: if it
        // is still current, this is the one caller that may force-refresh.
        let retry = if granted.oauth_generation.is_some()
            && oauth_forced_refresh_would_begin(state, profile)
        {
            Some(
                authorize_force_generation(
                    state,
                    profile,
                    caller,
                    Asked {
                        method,
                        path,
                        query,
                        mcp,
                        target: Target::Upstream,
                    },
                    &cut,
                    true,
                    granted.oauth_generation,
                )
                .await,
            )
        } else {
            None
        };
        if let Some(Ok((credential, fresh))) = retry {
            drop(res);
            let mut headers = plain_headers;
            headers.insert(
                header::ACCEPT_ENCODING,
                HeaderValue::from_static("identity"),
            );
            if let Some(credential) = credential {
                headers.insert(profile.header.clone(), credential);
            }
            res = send_once(
                state,
                profile,
                caller,
                upstream_method,
                path,
                query,
                &url,
                headers,
                body,
                &fresh,
                &mut permit,
                &mut cut,
            )
            .await?;
            return Ok(sent(state, profile, res, fresh, permit, cut));
        }
        // A failed forced refresh never replaces the provider's own answer:
        // the original `401` below is the truthful result of this call.
    }
    if res.status() == reqwest::StatusCode::UNAUTHORIZED
        && profile.oauth.is_some()
        && !replayable
        && granted.oauth_generation.is_some()
    {
        // Non-replayable calls return the provider's `401` at once. The
        // refresh is truly asynchronous, and the generation check inside the
        // single-flight coalesces any number of concurrent `401`s into at
        // most one token exchange.
        let shared = state.shared();
        let profile = profile.clone();
        let caller = caller.clone();
        let failed_generation = granted.oauth_generation;
        let worthwhile = failed_generation.is_some_and(|failed| {
            profile.item().is_some_and(|item| {
                !state.oauth_cache.has_newer_generation(item, failed)
                    && oauth_forced_refresh_would_begin(state, &profile)
            })
        });
        let method_owned = method.to_owned();
        let path_owned = path.to_owned();
        let query_owned = query.map(str::to_owned);
        let mcp_owned = mcp.map(|claims| {
            (
                claims.tool.map(str::to_owned),
                claims.args.map(str::to_owned),
                claims.local_client.map(str::to_owned),
            )
        });
        if worthwhile && let Some(shared) = shared {
            tokio::spawn(async move {
                let cut = shared.register_cut_for(&caller, profile.bridge_target());
                let mcp = mcp_owned
                    .as_ref()
                    .map(|(tool, args, local_client)| McpClaims {
                        tool: tool.as_deref(),
                        args: args.as_deref(),
                        local_client: local_client.as_deref(),
                    });
                let _ = authorize_force_generation(
                    &shared,
                    &profile,
                    &caller,
                    Asked {
                        method: &method_owned,
                        path: &path_owned,
                        query: query_owned.as_deref(),
                        mcp,
                        target: Target::Upstream,
                    },
                    &cut,
                    true,
                    failed_generation,
                )
                .await;
            });
        }
    }
    Ok(sent(state, profile, res, granted, permit, cut))
}

/// Whether this item's forced-refresh cooldown/cap would admit an exchange.
/// Checking before a re-authorization avoids a second `/v1/agent/access`
/// audit row (and possibly an ask card) for a retry that cannot refresh.
fn oauth_forced_refresh_would_begin(state: &ProxyState, profile: &Profile) -> bool {
    let Some(item) = profile.item() else {
        return false;
    };
    state
        .oauth_cache
        .forced_would_begin(item, crate::proxy::now_ms())
        .is_ok()
}

/// Sends one already-authorized upstream request and returns its response
/// headers. The caller decides whether an OAuth `401` may be replayed; this
/// helper itself never retries.
#[allow(clippy::too_many_arguments)]
async fn send_once(
    state: &ProxyState,
    profile: &Profile,
    caller: &Caller,
    upstream_method: Method,
    path: &str,
    query: Option<&str>,
    url: &reqwest::Url,
    mut headers: HeaderMap,
    body: Bytes,
    granted: &Granted,
    permit: &mut Slots,
    cut: &mut crate::cuts::CutHandle,
) -> Result<UpstreamResponse, ProxyError> {
    // The request timeout covers the answer's headers; once the body
    // starts, [`respond`] applies the body's own limits. The timeout is the
    // profile's, bounded by what the caller's forwarder keeps open (ADR
    // 0058 §4).
    let timeout = state.request_timeout_for(profile, caller);
    // The body holds its share of the budget until hyper has taken its
    // last bytes or the call ends, not until the answer's headers: a
    // provider may answer before it reads the body, and the body stays in
    // memory as long as it does not (review of layer 4, N1). Sent with its
    // exact length, never chunked; nothing resends it (no redirects, no
    // retries). A bridge call's body is the same [`CountedBody`], so the
    // budget counts it alike.
    let body = if body.is_empty() {
        permit.drop_body();
        CountedBody::empty()
    } else {
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from(body.len()));
        permit.send_body(body)
    };
    let (started, expiry) = (granted.started, granted.expiry);
    match &profile.bridge {
        None => {
            let request = state
                .client
                .request(upstream_method, url.clone())
                .headers(headers)
                .body(reqwest::Body::wrap(body))
                .send();
            let answer = tokio::select! {
                biased;
                reason = cut.cut() => return Err(cut_error(reason)),
                () = sleep_until_or_never(expiry) => return Err(ProxyError::SandboxExpired),
                answer = tokio::time::timeout_at(started + timeout, request) => answer,
            };
            match answer {
                Ok(Ok(res)) => Ok(UpstreamResponse::Public(res)),
                Ok(Err(e)) => Err(ProxyError::UpstreamBlocked(send_error(&e))),
                Err(_) => Err(ProxyError::UpstreamBlocked(Blocked::Unreachable)),
            }
        }
        // Through a private bridge (ADR 0058 §2.4): the same request,
        // origin-form, over the proxy's own stream to the bridge target,
        // with TLS the proxy terminates when the profile signs it.
        Some(route) => {
            let target = match query {
                Some(q) => format!("{path}?{q}"),
                None => path.to_owned(),
            };
            let request = crate::bridge::http_call(
                state,
                profile,
                route,
                caller.sandbox(),
                crate::bridge::HttpRequest {
                    method: upstream_method,
                    target,
                    headers,
                    body,
                },
            );
            let answer = tokio::select! {
                biased;
                reason = cut.cut() => return Err(cut_error(reason)),
                () = sleep_until_or_never(expiry) => return Err(ProxyError::SandboxExpired),
                answer = tokio::time::timeout_at(started + timeout, request) => answer,
            };
            match answer {
                Ok(Ok(res)) => Ok(UpstreamResponse::Bridge(res)),
                Ok(Err(e)) => Err(e),
                Err(_) => Err(ProxyError::UpstreamBlocked(Blocked::Unreachable)),
            }
        }
    }
}

/// The longest a sandbox's call may wait for its provider before its
/// forwarder would cut the silent connection (ADR 0058 §4, audit A12):
/// [`RELAY_HEADROOM`] less than the idle limit the forwarder claimed with,
/// or [`LEGACY_FORWARDER_TIMEOUT`] for one that said none (a forwarder from
/// before, which cuts at 240 s). At least a second.
pub(crate) fn relay_cap(relay_idle_secs: Option<u64>) -> Duration {
    match relay_idle_secs {
        None => LEGACY_FORWARDER_TIMEOUT,
        Some(secs) => Duration::from_secs(secs)
            .saturating_sub(RELAY_HEADROOM)
            .max(Duration::from_secs(1)),
    }
}

/// An upstream answer with what its body needs ([`respond`]): its
/// redactor, its tally, and what the call holds until the body ends.
pub(crate) fn sent(
    state: &ProxyState,
    profile: &Profile,
    res: UpstreamResponse,
    granted: Granted,
    permit: Slots,
    cut: crate::cuts::CutHandle,
) -> Sent {
    let Granted {
        redactor,
        started,
        expiry,
        oauth_generation: _,
    } = granted;
    let tally = Tally {
        profile: profile.name.clone(),
        count: 0,
        partial: 0,
        counts: Arc::clone(&state.counts),
    };
    let held = Held {
        permit,
        cut,
        started,
        expiry,
        stream_max: state.stream_limits().0,
        stream_idle: state.stream_idle_for(profile),
        keepalive: state.sse_keepalive(),
        body_idle: state.body_idle(),
        body_max: state.non_sse_body_max(),
    };
    Sent {
        res,
        redactor,
        tally,
        held,
        strip_oauth_headers: profile.oauth.is_some(),
    }
}

/// What a call in flight answers when it is cut before its answer starts.
pub(crate) fn cut_error(reason: crate::cuts::CutReason) -> ProxyError {
    match reason {
        crate::cuts::CutReason::SandboxEnded => ProxyError::SandboxRevoked,
        crate::cuts::CutReason::Paused => ProxyError::AgentsPaused,
        crate::cuts::CutReason::BridgeGone => ProxyError::BridgeOffline,
        crate::cuts::CutReason::CallerRevoked => ProxyError::CallerRevoked,
    }
}

/// Sleeps until `at`, or forever without one.
pub(crate) async fn sleep_until_or_never(at: Option<tokio::time::Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// What a call holds until its answer ends, and the limits of that answer.
pub(crate) struct Held {
    permit: Slots,
    cut: crate::cuts::CutHandle,
    /// When the redactor took the value.
    started: tokio::time::Instant,
    /// When its sandbox ends (a call from this machine has none).
    expiry: Option<tokio::time::Instant>,
    stream_max: Duration,
    stream_idle: Duration,
    /// [`SSE_KEEPALIVE`], for a stream.
    keepalive: Duration,
    /// [`BODY_IDLE`] for a non-stream body.
    body_idle: Duration,
    /// [`NON_SSE_BODY_MAX`] for a non-stream body.
    body_max: Duration,
}

/// How long an answer's body may take, and how it is cut.
pub(crate) struct BodyLimits {
    /// Longest wait for the provider's next piece, and for the caller to
    /// take the previous one.
    idle: Duration,
    /// When the answer is cut, whatever it is doing.
    deadline: tokio::time::Instant,
    /// Cuts it when its sandbox ends or the person pauses the agents.
    cut: Option<crate::cuts::CutHandle>,
    /// For a stream: how long the provider may be silent before a
    /// keepalive goes out between two events ([`SSE_KEEPALIVE`]).
    keepalive: Option<Duration>,
}

/// Whether the answer is a stream: `Content-Type: text/event-stream`, with
/// or without parameters.
pub(crate) fn is_event_stream(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("text/event-stream"))
}

/// What a request holds until its answer ends; its body's share of the
/// body budget only until the body is sent ([`CountedBody`]).
pub(crate) struct Slots {
    _all: tokio::sync::OwnedSemaphorePermit,
    _own: Option<tokio::sync::OwnedSemaphorePermit>,
    /// The bytes of the body budget the request's body holds while it is
    /// read and checked.
    buffer: Option<tokio::sync::OwnedSemaphorePermit>,
    /// The body on its way upstream, emptied when the call ends.
    sending: Option<SendingGuard>,
}

/// Bytes of a request body handed to hyper at once: a copy, so what hyper
/// still has queued never keeps the whole body alive.
const BODY_PIECE: usize = 64 * 1024;

/// A body on its way upstream and its share of the body budget, until it
/// is sent or its call ends.
type SendingSlot = Arc<Mutex<Option<(Bytes, Option<tokio::sync::OwnedSemaphorePermit>)>>>;

/// Empties the [`SendingSlot`] when the call ends: hyper's connection may
/// outlive the call while a provider that never reads keeps it open, and
/// the body must not.
struct SendingGuard(SendingSlot);

impl Drop for SendingGuard {
    fn drop(&mut self) {
        drop(self.0.lock().unwrap_or_else(|e| e.into_inner()).take());
    }
}

/// A request body on its way upstream ([`Slots::send_body`]), holding its
/// share of the body budget while it is in memory: until hyper has taken
/// its last piece, or the call ends. A provider that answers before it
/// reads the body, and then never reads it, keeps it counted while the
/// call lasts (review of layer 4, N1); one that reads it first gives it
/// back before its stream begins. The body goes in copied pieces of
/// [`BODY_PIECE`] bytes, and hyper takes the next only when its write
/// buffer has room, so after the last one only those few pieces remain
/// uncounted, never the body itself.
pub(crate) struct CountedBody {
    slot: SendingSlot,
    sent: usize,
    len: usize,
}

impl CountedBody {
    /// A body with nothing to send, holding nothing.
    pub(crate) fn empty() -> Self {
        Self {
            slot: Arc::new(Mutex::new(None)),
            sent: 0,
            len: 0,
        }
    }

    /// A small internally generated body (an OAuth token exchange), bounded
    /// by the OAuth field and parameter limits rather than by the caller-body
    /// budget. Never used for a caller's body.
    pub(crate) fn small(body: Bytes) -> Self {
        let len = body.len();
        Self {
            slot: Arc::new(Mutex::new(Some((body, None)))),
            sent: 0,
            len,
        }
    }
}

impl http_body::Body for CountedBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        let this = &mut *self;
        if this.sent >= this.len {
            return std::task::Poll::Ready(None);
        }
        let mut slot = this.slot.lock().unwrap_or_else(|e| e.into_inner());
        // The call ended before the body was sent: never a short body.
        let Some((body, _)) = slot.as_ref() else {
            return std::task::Poll::Ready(Some(Err(std::io::Error::other("the call ended"))));
        };
        let end = this.len.min(this.sent.saturating_add(BODY_PIECE));
        let piece = Bytes::copy_from_slice(body.get(this.sent..end).unwrap_or_default());
        this.sent = end;
        if this.sent >= this.len {
            // The last piece is taken: the body leaves memory with its
            // share of the budget.
            drop(slot.take());
        }
        std::task::Poll::Ready(Some(Ok(http_body::Frame::data(piece))))
    }

    fn is_end_stream(&self) -> bool {
        self.sent >= self.len
    }

    fn size_hint(&self) -> http_body::SizeHint {
        let left = self.len.saturating_sub(self.sent);
        http_body::SizeHint::with_exact(u64::try_from(left).unwrap_or(u64::MAX))
    }
}

impl Slots {
    /// Keeps the body's share of the body budget (the self-hosted proxy's,
    /// or the account's on Klav Cloud's) while the body is in memory:
    /// until [`Slots::send_body`] hands it to the body on its way.
    pub(crate) fn hold(&mut self, buffer: Option<tokio::sync::OwnedSemaphorePermit>) {
        self.buffer = buffer;
    }

    /// The body that goes upstream, with its share of the budget: both go
    /// once hyper has taken its last bytes, or when the call ends first
    /// (it failed, was cut, its caller left, or its answer ended), never
    /// when a stream's answer ends an hour later (ADR 0058 §4).
    pub(crate) fn send_body(&mut self, body: Bytes) -> CountedBody {
        let len = body.len();
        let slot: SendingSlot = Arc::new(Mutex::new(Some((body, self.buffer.take()))));
        self.sending = Some(SendingGuard(Arc::clone(&slot)));
        CountedBody { slot, sent: 0, len }
    }

    /// The guard outlives the upload. The slot empties at its last piece.
    fn upload_pending(&self) -> bool {
        self.sending
            .as_ref()
            .is_some_and(|guard| guard.0.lock().unwrap_or_else(|e| e.into_inner()).is_some())
    }

    /// Gives the body's share of the budget back: there is no body to send.
    pub(crate) fn drop_body(&mut self) {
        self.buffer = None;
    }

    /// A slot of its own (tests).
    #[cfg(test)]
    pub(crate) fn single() -> Self {
        Self {
            _all: Arc::new(tokio::sync::Semaphore::new(1))
                .try_acquire_owned()
                .expect("permit"),
            _own: None,
            buffer: None,
            sending: None,
        }
    }
}

/// The caller's body, at most `max` bytes, each piece within `idle` and the
/// whole within `total`. A caller that stops in the middle of a body never
/// holds its slots for long. Each piece takes its bytes from `budget` (the
/// self-hosted proxy's, or the account's on Klav Cloud's) as it arrives;
/// the permit returned holds them until it is dropped, and a body that
/// stops on the way gives them back at once.
pub(crate) async fn read_body(
    body: Body,
    max: usize,
    idle: Duration,
    total: Duration,
    budget: &Arc<tokio::sync::Semaphore>,
) -> Result<(Bytes, Option<tokio::sync::OwnedSemaphorePermit>), BodyError> {
    use futures_util::StreamExt;
    let read = async {
        let mut stream = body.into_data_stream();
        let mut out = Vec::new();
        let mut held: Option<tokio::sync::OwnedSemaphorePermit> = None;
        loop {
            match tokio::time::timeout(idle, stream.next()).await {
                Err(_) | Ok(Some(Err(_))) => return Err(BodyError::Broken),
                Ok(None) => return Ok((Bytes::from(out), held)),
                Ok(Some(Ok(piece))) => {
                    if out.len().saturating_add(piece.len()) > max {
                        return Err(BodyError::TooLarge);
                    }
                    if !piece.is_empty() {
                        let n = u32::try_from(piece.len()).map_err(|_| BodyError::Budget)?;
                        let taken = Arc::clone(budget)
                            .try_acquire_many_owned(n)
                            .map_err(|_| BodyError::Budget)?;
                        match held.as_mut() {
                            Some(h) => h.merge(taken),
                            None => held = Some(taken),
                        }
                    }
                    out.extend_from_slice(&piece);
                }
            }
        }
    };
    tokio::time::timeout(total, read)
        .await
        .unwrap_or(Err(BodyError::Broken))
}

/// What the server delivered for one item access: the decrypted item, its
/// version and the OAuth token state it attached for an OAuth profile.
struct AccessedItem {
    item: Box<klav_core::model::Item>,
    version: u64,
    oauth_state: Option<klav_proto::agent::OAuthStateBlob>,
}

/// Asks the server for the profile's item for this request and opens it,
/// reusing an approval this same request already waits on. A key that no
/// longer opens the item (the person changed it) makes the proxy take its
/// newer grant and ask once more.
async fn access(
    state: &ProxyState,
    profile: &Profile,
    item: ItemId,
    asked: &Asked<'_>,
    caller: &Caller,
) -> Result<AccessedItem, ProxyError> {
    let Asked {
        method,
        path,
        query,
        mcp,
        target,
    } = *asked;
    let sandbox = caller.sandbox();
    let orchestrator = caller.orchestrator();
    let key = approval_key(
        profile,
        target,
        method,
        path,
        query,
        sandbox,
        orchestrator,
        mcp,
    );
    let waiting = state
        .pending
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&key)
        .map(|(id, _)| *id);
    if let Some(id) = waiting {
        // The read guard ends with the block: [`refused`] reads the
        // session again.
        let waited = {
            let session = state.session.read().await;
            session.wait_decision(id, Duration::ZERO).await
        };
        let info = match waited {
            Ok(info) => info,
            Err(e) => {
                return Err(refused(
                    state,
                    profile,
                    target,
                    method,
                    path,
                    sandbox,
                    &e,
                    Origin::Asked,
                )
                .await);
            }
        };
        let forget = || {
            state
                .pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&key);
        };
        match info.status {
            ApprovalStatus::Denied => {
                forget();
                return Err(ProxyError::ApprovalDenied);
            }
            ApprovalStatus::Pending if info.expires_at > now_ms() => {
                return Err(ProxyError::ApprovalPending {
                    approval_id: id,
                    expires_at: info.expires_at,
                });
            }
            // Approved: the server uses it for this same request (and this
            // runtime verifies it); expired: ask again.
            _ => forget(),
        }
    }
    let mut retried = false;
    loop {
        let seen = state
            .seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&ProfileResource::Item(item))
            .cloned()
            .unwrap_or_default();
        let (got, in_grant) = {
            let session = state.session.read().await;
            // `proxy_access` refuses an item its grant does not have
            // before the server is asked: read under the same guard, for
            // the log.
            let in_grant = session.grant().items.contains_key(&item);
            let mut call = profile.call(item, method, path, &seen.tags, sandbox);
            call.caller = orchestrator;
            if orchestrator.is_some() {
                call.reason = "credential proxy call from an orchestrator caller";
            }
            if let Target::Tunnel(host) = target {
                call.host = host;
                call.upgrade = target.upgrade();
                call.reason = "WebSocket tunnel from a sandbox";
            }
            if let Some(m) = mcp {
                call.mcp_tool = m.tool;
                call.mcp_args = m.args;
                call.local_client = m.local_client;
            }
            (session.proxy_access(&call, seen.version).await, in_grant)
        };
        match got {
            Ok(ProxyAccess::Granted {
                item: opened,
                version,
                oauth_state,
                ..
            }) => {
                state.seen.lock().unwrap_or_else(|e| e.into_inner()).insert(
                    ProfileResource::Item(item),
                    Seen {
                        version,
                        tags: opened.tags().to_vec(),
                    },
                );
                return Ok(AccessedItem {
                    item: opened,
                    version,
                    oauth_state,
                });
            }
            Ok(ProxyAccess::Pending {
                approval_id,
                expires_at,
            }) => {
                remember(
                    &mut state.pending.lock().unwrap_or_else(|e| e.into_inner()),
                    key,
                    approval_id,
                    expires_at,
                );
                return Err(ProxyError::ApprovalPending {
                    approval_id,
                    expires_at,
                });
            }
            Err(ClientError::Api { status: 409, .. }) if !retried => {
                retried = true;
                // The grant changed while this access was in flight (the
                // server's `409` of ADR 0059 §5.2): refresh it, so the
                // retry is judged against the grant now in force.
                if let Err(e) = state.refresh_grant().await {
                    return Err(refused(
                        state,
                        profile,
                        target,
                        method,
                        path,
                        sandbox,
                        &e,
                        Origin::Asked,
                    )
                    .await);
                }
                continue;
            }
            Err(ClientError::Crypto(_)) if !retried => {
                retried = true;
                // Only the grant: a call never waits for, or fails on, the
                // list of gone issuers.
                if let Err(e) = state.refresh_grant().await {
                    return Err(refused(
                        state,
                        profile,
                        target,
                        method,
                        path,
                        sandbox,
                        &e,
                        Origin::Asked,
                    )
                    .await);
                }
            }
            Err(e) => {
                if profile.oauth.is_some() {
                    let evict = match &e {
                        ClientError::Paused(_) => Some(false),
                        ClientError::NotFound(_)
                        | ClientError::AccountDeleting(_)
                        | ClientError::Api {
                            status: 401 | 404, ..
                        } => Some(true),
                        ClientError::Denied(_) | ClientError::Api { status: 403, .. } => {
                            Some(false)
                        }
                        _ => None,
                    };
                    if let Some(clear_pending) = evict {
                        state.oauth_cache.evict_item(item, clear_pending);
                    }
                }
                let origin = if in_grant {
                    Origin::Asked
                } else {
                    Origin::NotInGrant
                };
                return Err(
                    refused(state, profile, target, method, path, sandbox, &e, origin).await,
                );
            }
        }
    }
}

/// Asks the server whether a credential-less bridge call may go (ADR 0058
/// §3.3): no item, so nothing is opened or injected; the server judges the
/// bridge target, host, method and path, and logs the call with no item.
/// Only a plain HTTP call: a credential-less profile never carries MCP or a
/// tunnel (the grant's checks), and is refused here if one asks.
async fn bridge_access(
    state: &ProxyState,
    profile: &Profile,
    asked: &Asked<'_>,
    caller: &Caller,
) -> Result<(), ProxyError> {
    let sandbox = caller.sandbox();
    let target = profile
        .bridge
        .as_ref()
        .and_then(profiles::BridgeRoute::target_ref)
        .ok_or(ProxyError::NotAllowed(NotAllowed::Policy))?;
    if asked.mcp.is_some() || asked.target.upgrade().is_some() {
        return Err(ProxyError::NotAllowed(NotAllowed::Policy));
    }
    let got = {
        let session = state.session.read().await;
        session
            .proxy_access_bridge(&klav_sdk::BridgeCall {
                target: &target,
                host: &profile.upstream.host,
                method: asked.method,
                path: asked.path,
                reason: if caller.orchestrator().is_some() {
                    "credential proxy call from an orchestrator caller through a private bridge"
                } else if sandbox.is_some() {
                    "credential proxy call from a sandbox through a private bridge"
                } else {
                    "credential proxy call through a private bridge"
                },
                sandbox,
                caller: caller.orchestrator(),
            })
            .await
    };
    match got {
        Ok(()) => Ok(()),
        Err(e) => Err(refused(
            state,
            profile,
            asked.target,
            asked.method,
            asked.path,
            sandbox,
            &e,
            Origin::Asked,
        )
        .await),
    }
}

/// Remembers an approval for a request, dropping the expired ones and, past
/// [`MAX_PENDING`], the ones that expire first.
fn remember(
    pending: &mut HashMap<String, (ApprovalId, i64)>,
    key: String,
    id: ApprovalId,
    expires_at: i64,
) {
    let now = now_ms();
    pending.retain(|_, (_, until)| *until > now);
    while pending.len() >= MAX_PENDING {
        let Some(first) = pending
            .iter()
            .min_by_key(|(_, (_, until))| *until)
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        pending.remove(&first);
    }
    pending.insert(key, (id, expires_at));
}

pub(crate) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// The kind of a client error, for the log: its variant, not its text
/// (which may quote the server).
pub(crate) fn redacted_kind(e: &ClientError) -> &'static str {
    match e {
        ClientError::Network(_) => "network",
        ClientError::Denied(_) => "denied",
        ClientError::Paused(_) => "paused",
        ClientError::NotFound(_) => "not_found",
        ClientError::Rollback(_) => "rollback",
        ClientError::Security(_) => "security",
        ClientError::Crypto(_) => "crypto",
        ClientError::UnsupportedVersion(_) => "unsupported_version",
        ClientError::Corrupt(_) => "corrupt",
        _ => "other",
    }
}

/// Where an error of [`access`] was decided, for its log line.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Origin {
    /// The server was asked (or the proxy checked its answer).
    Asked,
    /// The proxy's grant does not have the profile's item, so
    /// `Session::proxy_access` refused before asking the server.
    NotInGrant,
}

/// What the sandbox is told when the server's answer is an error, with
/// its log line ([`log_refused`]): a refusal the proxy's copy of the grant
/// explains is said to be for the path or the method
/// ([`ProxyState::why_denied`]). The only place this narrowing happens, so
/// the line and the answer are one decision.
#[allow(clippy::too_many_arguments)]
async fn refused(
    state: &ProxyState,
    profile: &Profile,
    target: Target<'_>,
    method: &str,
    path: &str,
    sandbox: Option<klav_core::ids::SandboxId>,
    e: &ClientError,
    origin: Origin,
) -> ProxyError {
    let answer = match map_client_error(e) {
        // A handshake's refusal stays the server's wide one: the rules
        // without `upgrades` never let one through, so "outside the path"
        // would mislead.
        ProxyError::NotAllowed(NotAllowed::ServerDenied) if target.upgrade().is_none() => {
            ProxyError::NotAllowed(
                state
                    .why_denied(profile, target.host(profile), method, path)
                    .await,
            )
        }
        other => other,
    };
    log_refused(&profile.name, method, sandbox, e, origin, &answer);
    answer
}

/// One line for each kind of error, so that a call outside the profile, an
/// item the proxy's grant does not have, a refusal for another reason, a
/// server that could not be reached and an answer that could not be
/// verified read apart. The same fields as `proxied call` (the method, the
/// sandbox) plus the profile's name, the error's kind ([`redacted_kind`])
/// and fixed words: never the path (its segments can name a project, a
/// person or a token), the query, a header, a body or the error's text
/// (which may quote the server).
///
/// For a reader of the log:
/// - "Refused" is the server's refusal, or the proxy's own copy of the
///   policy refusing what the server let through; `error` says which kind
///   (`denied`, `not_found`, …) even when the line says "outside".
/// - `the server could not be reached` is any network error of
///   `klav-client`'s API layer: no connection, but also a TLS or
///   certificate failure and an answer it could not read (invalid JSON,
///   too large). Those are WARN, not the ERROR of an unverifiable answer.
/// - One honest case reaches the ERROR line: for up to [`GRANT_REFRESH`]
///   after the person changes a rule from ask to allow, the proxy's copy
///   of the grant still asks, and `klav_sdk`'s check that an ask was
///   approved refuses the server's "allowed" with a security error.
fn log_refused(
    profile: &str,
    method: &str,
    sandbox: Option<klav_core::ids::SandboxId>,
    e: &ClientError,
    origin: Origin,
    answer: &ProxyError,
) {
    let sandbox = sandbox.map(|s| s.to_string());
    let error = redacted_kind(e);
    match answer {
        // Before the outside lines: the proxy's own reason, not the rules.
        _ if origin == Origin::NotInGrant && matches!(e, ClientError::NotFound(_)) => {
            tracing::warn!(
                method = %method,
                sandbox,
                profile,
                error,
                reason = "not_in_grant",
                "the proxy's grant does not have this profile's credential"
            );
        }
        ProxyError::NotAllowed(
            n @ (NotAllowed::OutsidePath
            | NotAllowed::OutsideMethod
            | NotAllowed::OutsideMethodOnPath),
        ) => {
            let outside = match n {
                NotAllowed::OutsidePath => "path",
                NotAllowed::OutsideMethod => "method",
                _ => "method_on_path",
            };
            tracing::warn!(
                method = %method,
                sandbox,
                profile,
                error,
                outside,
                "a call outside its profile was refused"
            );
        }
        ProxyError::ServerUnreachable => {
            tracing::warn!(method = %method, sandbox, profile, error, "the server could not be reached");
        }
        // Signs that the server, or something between, answered with what
        // it should not have: louder than the rest.
        ProxyError::NotAllowed(NotAllowed::Unverifiable)
            if matches!(
                e,
                ClientError::Rollback(_)
                    | ClientError::Security(_)
                    | ClientError::Crypto(_)
                    | ClientError::Corrupt(_)
            ) =>
        {
            tracing::error!(method = %method, sandbox, profile, error, "the server's answer could not be verified");
        }
        ProxyError::NotAllowed(NotAllowed::Unverifiable) => {
            tracing::warn!(method = %method, sandbox, profile, error, "the server's answer could not be used");
        }
        other => {
            let reason = match other {
                ProxyError::AgentsPaused => "agents_paused",
                ProxyError::SandboxRevoked => "sandbox_revoked",
                ProxyError::NotAllowed(NotAllowed::ProxyRefused) => "proxy_refused",
                ProxyError::BridgeRevoked => "bridge_revoked",
                _ => "server_denied",
            };
            tracing::warn!(method = %method, sandbox, profile, error, reason, "the server refused the call");
        }
    }
}

/// The caller's headers that may go upstream: none of
/// [`DROPPED_REQUEST_HEADERS`], none named in `Connection`, none of the
/// proxy's or Klav's own, and not the profile's header.
pub(crate) fn forwarded_headers(from: &HeaderMap, profile_header: &HeaderName) -> HeaderMap {
    let named: Vec<String> = from
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    let mut out = HeaderMap::new();
    for (name, value) in from {
        let n = name.as_str();
        if DROPPED_REQUEST_HEADERS.contains(&n)
            || n.starts_with("x-forwarded-")
            || n.starts_with("x-envoy-")
            || n.starts_with("klav-")
            || n.starts_with("proxy-")
            || name == profile_header
            || named.iter().any(|c| c == n)
        {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    out
}

/// Why a call to the provider failed, without its URL or anything else
/// from the request.
pub(crate) fn send_error(e: &reqwest::Error) -> Blocked {
    let mut source: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(e);
    while let Some(err) = source {
        if err.downcast_ref::<RefusedAddress>().is_some() {
            return Blocked::Address;
        }
        source = err.source();
    }
    Blocked::Unreachable
}

/// Counts, in one answer, the whole values replaced and the pieces left as
/// they are, and when it is dropped (after the caller has the end of the
/// answer, or the answer was cut) adds them to the profile's counts and
/// logs a line for each kind: the profile and the numbers, never what
/// matched. Pieces in a row can be a caller probing for the value (T149);
/// only the person sees them, in this log and in `klav-proxy status`.
struct Tally {
    profile: String,
    count: u64,
    partial: u64,
    counts: Arc<crate::counts::Counts>,
}

impl Drop for Tally {
    fn drop(&mut self) {
        if self.count == 0 && self.partial == 0 {
            return;
        }
        let total = self.counts.add(&self.profile, self.count, self.partial);
        if self.count > 0 {
            tracing::warn!(
                profile = %self.profile,
                replaced = self.count,
                total = total.redacted,
                "redacted the injected value from a provider's answer"
            );
        }
        if self.partial > 0 {
            tracing::warn!(
                profile = %self.profile,
                pieces = self.partial,
                total = total.partial,
                "a provider's answer held a piece of the injected value, left as it is: a caller may be probing for it (see klav-proxy status)"
            );
        }
    }
}

/// Whether a `Transfer-Encoding` asks for anything but one plain `chunked`
/// framing, across all its lines: hyper's client takes one layer of chunks
/// apart, so `gzip, chunked` would reach the redactor still compressed and
/// `chunked, chunked` with inner chunk sizes that can split the value.
fn transfer_encoded(headers: &HeaderMap) -> bool {
    let mut codings = 0;
    for value in headers.get_all(header::TRANSFER_ENCODING) {
        for coding in value.as_bytes().split(|b| *b == b',') {
            let coding = coding.trim_ascii();
            if coding.is_empty() {
                continue;
            }
            if !coding.eq_ignore_ascii_case(b"chunked") {
                return true;
            }
            codings += 1;
        }
    }
    codings > 1
}

/// What reads an answer's body after the redactor, for an MCP profile
/// (ADR 0049 §5.2): it may hold, drop or rewrite what the redactor emits,
/// and `Err` cuts the answer (never a clean end). It only ever sees
/// redacted bytes, so it cannot undo a redaction.
pub(crate) trait BodyTransform: Send + 'static {
    /// What to emit for the next redacted bytes.
    fn push(&mut self, bytes: &[u8]) -> Result<Vec<u8>, ()>;
    /// What to emit at the end of the body.
    fn finish(&mut self) -> Result<Vec<u8>, ()>;
}

/// How an MCP profile's answer is read: given its status and headers, the
/// transform for its body ([`crate::mcp`]), or an error that replaces it.
pub(crate) type McpAnswer = Box<
    dyn FnOnce(reqwest::StatusCode, &HeaderMap) -> Result<Box<dyn BodyTransform>, ProxyError>
        + Send,
>;

/// The provider's answer, checked and redacted. A `304` passes with its
/// headers and no body; any other redirect is blocked. A stream
/// (`text/event-stream`) goes out line by line, waits [`STREAM_IDLE`] for a
/// piece, and may last [`STREAM_MAX`] once its headers are in; any other
/// body waits [`BODY_IDLE`] and may last [`NON_SSE_BODY_MAX`]. An MCP
/// profile's answer never carries `WWW-Authenticate`, for any caller
/// (ADR 0049 §2.4, T265), and its body goes through `mcp`.
pub(crate) fn respond(
    sent: Sent,
    for_agent: bool,
    mcp: Option<McpAnswer>,
) -> Result<Response, ProxyError> {
    let Sent {
        res,
        redactor,
        mut tally,
        held,
        strip_oauth_headers,
    } = sent;
    let status = res.status();
    if status.is_redirection() && status != reqwest::StatusCode::NOT_MODIFIED {
        return Err(ProxyError::UpstreamBlocked(Blocked::Redirect));
    }
    let encoded = res
        .headers()
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .any(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"));
    if encoded || transfer_encoded(res.headers()) {
        return Err(ProxyError::UpstreamBlocked(Blocked::Encoded));
    }
    let is_mcp = mcp.is_some();
    let mut headers = HeaderMap::new();
    for (name, value) in res.headers() {
        let n = name.as_str();
        if DROPPED_RESPONSE_HEADERS.contains(&n)
            || n.starts_with("klav-")
            || n.starts_with("access-control-")
            // A cookie the provider sets is a credential of its own, usable
            // without the proxy and after the sandbox ends: a sandbox gets
            // actions, not values.
            || (for_agent && AGENT_DROPPED_RESPONSE_HEADERS.contains(&n))
            // No MCP client starts its own sign-in with the provider.
            || (is_mcp && n == "www-authenticate")
            || (strip_oauth_headers && (n == "set-cookie" || n == "www-authenticate"))
        {
            continue;
        }
        let (redacted, replaced, partial) = redactor.scan_bytes(value.as_bytes());
        tally.partial += partial as u64;
        let value = if replaced == 0 {
            value.clone()
        } else {
            tally.count += replaced as u64;
            HeaderValue::from_bytes(&redacted)
                .unwrap_or_else(|_| HeaderValue::from_static(klav_sdk::actions::REDACTED))
        };
        headers.append(name.clone(), value);
    }
    let transform = match mcp {
        Some(read) => Some(read(status, &headers)?),
        None => None,
    };
    let body = if status == reqwest::StatusCode::NOT_MODIFIED {
        drop((res, redactor, held));
        // Counted and logged apart, never on the way of the answer.
        tokio::spawn(async move { drop(tally) });
        Body::empty()
    } else {
        let stream = is_event_stream(res.headers());
        let (redactor, idle, longest, keepalive) = if stream {
            // Each event goes out with the chunk that ends it (step M2).
            (
                StreamRedactor::by_lines(redactor),
                held.stream_idle,
                held.stream_max,
                Some(held.keepalive),
            )
        } else {
            (
                StreamRedactor::new(redactor),
                held.body_idle,
                held.body_max,
                None,
            )
        };
        let mut deadline = held.started + longest;
        if let Some(expiry) = held.expiry {
            deadline = deadline.min(expiry);
        }
        let limits = BodyLimits {
            idle,
            deadline,
            cut: Some(held.cut),
            keepalive,
        };
        redacted_body(res, redactor, tally, held.permit, limits, transform)
    };
    let mut out = Response::new(body);
    *out.status_mut() = StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    *out.headers_mut() = headers;
    Ok(out)
}

/// Why the proxy cut an answer's body. The reason is operational only:
/// never a secret nor any of the body's bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyCutReason {
    /// No piece came from the provider, or the caller did not take one, in
    /// the body's idle limit.
    IdleTimeout,
    /// The body reached its longest life.
    MaxDuration,
    /// The sandbox ended.
    SandboxEnded,
    /// The person paused the agents.
    AgentsPaused,
    /// The private bridge the call went through is gone.
    BridgeGone,
    /// The orchestrator caller the call came from is out of the grant.
    CallerRevoked,
    /// The redactor's hold grew past its cap.
    RedactorLimit,
    /// The upstream body broke.
    UpstreamError,
    /// The caller went away.
    CallerDisconnected,
    /// The MCP transform could not read the redacted body.
    TransformError,
}

impl BodyCutReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::IdleTimeout => "idle_timeout",
            Self::MaxDuration => "max_duration",
            Self::SandboxEnded => "sandbox_ended",
            Self::AgentsPaused => "agents_paused",
            Self::BridgeGone => "bridge_gone",
            Self::CallerRevoked => "caller_revoked",
            Self::RedactorLimit => "redactor_limit",
            Self::UpstreamError => "upstream_error",
            Self::CallerDisconnected => "caller_disconnected",
            Self::TransformError => "transform_error",
        }
    }
}

impl From<crate::cuts::CutReason> for BodyCutReason {
    fn from(reason: crate::cuts::CutReason) -> Self {
        match reason {
            crate::cuts::CutReason::SandboxEnded => Self::SandboxEnded,
            crate::cuts::CutReason::Paused => Self::AgentsPaused,
            crate::cuts::CutReason::BridgeGone => Self::BridgeGone,
            crate::cuts::CutReason::CallerRevoked => Self::CallerRevoked,
        }
    }
}

/// The next thing the body task knows: a piece of the provider's body, its
/// end, or why the answer is cut.
enum NextBodyPiece {
    Chunk(Bytes),
    End,
    Cut(BodyCutReason),
}

fn log_body_cut(profile: &str, reason: BodyCutReason) {
    if reason == BodyCutReason::CallerDisconnected {
        tracing::debug!(profile = %profile, reason = reason.as_str(), "cut a provider's answer stream");
    } else {
        tracing::info!(profile = %profile, reason = reason.as_str(), "cut a provider's answer stream");
    }
}

/// Counts what the redactor saw and logs why the answer was cut. The count
/// itself is logged when `tally` drops, after the caller has the broken
/// end of the answer.
fn finish_body_cut(tally: &mut Tally, redactor: &StreamRedactor, reason: BodyCutReason) {
    tally.count += redactor.replaced() as u64;
    tally.partial += redactor.partial() as u64;
    log_body_cut(&tally.profile, reason);
}

/// Whether a cut is already due while a large provider chunk is being
/// redacted in slices.
fn immediate_body_cut(
    cut: &Option<crate::cuts::CutHandle>,
    deadline: tokio::time::Instant,
    tx: &tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>,
) -> Option<BodyCutReason> {
    if let Some(reason) = cut.as_ref().and_then(|c| c.reason()) {
        return Some(reason.into());
    }
    if tokio::time::Instant::now() >= deadline {
        return Some(BodyCutReason::MaxDuration);
    }
    if tx.is_closed() {
        return Some(BodyCutReason::CallerDisconnected);
    }
    None
}

/// Sends one redacted piece, bounded by the body's idle limit, its
/// deadline, the sandbox's end and a pause.
async fn send_body_piece(
    tx: &tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>,
    piece: Result<Bytes, std::io::Error>,
    idle: Duration,
    deadline: tokio::time::Instant,
    cut: &mut Option<crate::cuts::CutHandle>,
) -> Result<(), BodyCutReason> {
    use tokio::sync::mpsc::error::SendTimeoutError;
    let sent = tokio::select! {
        biased;
        reason = cut_or_never(cut) => return Err(reason.into()),
        () = tokio::time::sleep_until(deadline) => return Err(BodyCutReason::MaxDuration),
        sent = tx.send_timeout(piece, idle) => sent,
    };
    match sent {
        Ok(()) => Ok(()),
        Err(SendTimeoutError::Timeout(_)) => Err(BodyCutReason::IdleTimeout),
        Err(SendTimeoutError::Closed(_)) => Err(BodyCutReason::CallerDisconnected),
    }
}

/// The body, chunk by chunk through the redactor, in a task of its own: it
/// waits at most `limits.idle` ([`BODY_IDLE`], or [`STREAM_IDLE`] for a
/// stream) for the provider's next chunk and for the caller to take the
/// last one, then cuts the answer and drops the redactor (which holds the
/// value). With `limits.keepalive` (a stream), each time the caller got
/// nothing for that long (the provider silent, or a line it sends in
/// pieces still held), a keepalive comment goes out if what was sent so
/// far ends between two events ([`crate::sse_keepalive`]): it never moves
/// the wait for the provider. It is also cut at `limits.deadline`, when its sandbox ends or
/// the person pauses the agents, and as soon as the proxy sees the caller
/// went away (its slots come back then): through the channel, which takes
/// a half-close, that is when a write to it fails. A body the redactor cannot hold, one that
/// breaks, one the caller does not take in time, or one cut for any
/// reason ends with an error, never a clean end: hyper then does not
/// finish the chunked body, so the caller sees a broken transfer, never a
/// short answer that looks whole, and never an unredacted piece.
///
/// Each provider chunk reaches the redactor in pieces of at most
/// [`REDACTOR_SLICE`], with a yield between them, so one large answer
/// cannot starve a runtime worker while it is scanned.
fn redacted_body(
    mut res: UpstreamResponse,
    mut redactor: StreamRedactor,
    tally: Tally,
    permit: Slots,
    limits: BodyLimits,
    mut transform: Option<Box<dyn BodyTransform>>,
) -> Body {
    let BodyLimits {
        idle,
        deadline,
        cut: mut cut_handle,
        keepalive,
    } = limits;
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(1);
    // Set only once the last piece is in the channel: a channel that
    // closes without it is a cut answer, whatever was or was not queued.
    let complete = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let done = Arc::clone(&complete);
    tokio::spawn(async move {
        // The whole tally moves in (not just its count): it logs when the
        // task ends. `tx` is bound after it, so it drops first: the caller
        // has the end of the answer before the tally counts or logs. A cut's
        // own reason is logged just before that return, ahead of the tally,
        // on every cut regardless of what was counted, so the end's timing
        // never depends on the count.
        let mut tally = tally;
        let tx = tx;
        // A stream's bytes as they leave, after the redactor and the
        // transform: where they stand between two events.
        let mut events = keepalive.map(|_| crate::sse_keepalive::Tracker::new());
        let mut every = keepalive.map(|normal| {
            if permit.upload_pending() {
                normal.min(UPLOAD_KEEPALIVE)
            } else {
                normal
            }
        });
        // Only emitted bytes or a keepalive opportunity move this clock.
        let mut last_tick = tokio::time::Instant::now();
        loop {
            // Only a piece from the provider starts this wait again: a
            // keepalive never does, so a provider silent for `idle` ends
            // the answer whatever went out meanwhile.
            let silent_until = tokio::time::Instant::now() + idle;
            // A cut closes the channel without its last piece, which the
            // caller reads as a broken answer.
            let got = loop {
                tokio::select! {
                    biased;
                    reason = cut_or_never(&mut cut_handle) => break NextBodyPiece::Cut(reason.into()),
                    () = tokio::time::sleep_until(deadline) => break NextBodyPiece::Cut(BodyCutReason::MaxDuration),
                    () = tx.closed() => break NextBodyPiece::Cut(BodyCutReason::CallerDisconnected),
                    got = tokio::time::timeout_at(silent_until, res.chunk()) => break match got {
                        Err(_) => NextBodyPiece::Cut(BodyCutReason::IdleTimeout),
                        Ok(Err(_)) => NextBodyPiece::Cut(BodyCutReason::UpstreamError),
                        Ok(Ok(None)) => NextBodyPiece::End,
                        Ok(Ok(Some(chunk))) => NextBodyPiece::Chunk(chunk),
                    },
                    () = sleep_until_or_never(every.map(|interval| last_tick + interval)) => {
                        let Some(events) = events.as_mut() else {
                            continue;
                        };
                        // Recheck only on early ticks. Once the upload is
                        // sent, count the normal interval from the same output.
                        if every != keepalive && !permit.upload_pending() {
                            every = keepalive;
                            continue;
                        }
                        last_tick = tokio::time::Instant::now();
                        if events.state() != crate::sse_keepalive::State::AtBoundary {
                            continue;
                        }
                        // A caller that has not taken the last piece yet
                        // has bytes to read: no keepalive then.
                        match tx.try_send(Ok(Bytes::from_static(crate::sse_keepalive::KEEPALIVE))) {
                            Ok(()) => events.keepalive(),
                            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {}
                            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                                break NextBodyPiece::Cut(BodyCutReason::CallerDisconnected);
                            }
                        }
                    }
                }
            };
            let chunk = match got {
                NextBodyPiece::Cut(reason) => {
                    finish_body_cut(&mut tally, &redactor, reason);
                    return;
                }
                NextBodyPiece::End => {
                    let (mut last, replaced, partial) = redactor.finish_all();
                    tally.count += replaced as u64;
                    tally.partial += partial as u64;
                    if let Some(t) = transform.as_mut() {
                        // What the transform holds, then its end: a body it
                        // cannot read to the end is cut, never ended.
                        // The channel then closes without its last piece.
                        let Ok(mut held) = t.push(&last) else {
                            log_body_cut(&tally.profile, BodyCutReason::TransformError);
                            return;
                        };
                        let Ok(end) = t.finish() else {
                            log_body_cut(&tally.profile, BodyCutReason::TransformError);
                            return;
                        };
                        held.extend_from_slice(&end);
                        last = held;
                    }
                    if let Some(events) = events.as_mut() {
                        last = events.finish(last);
                    }
                    match send_body_piece(
                        &tx,
                        Ok(Bytes::from(last)),
                        idle,
                        deadline,
                        &mut cut_handle,
                    )
                    .await
                    {
                        Ok(()) => {
                            done.store(true, std::sync::atomic::Ordering::Release);
                        }
                        Err(reason) => log_body_cut(&tally.profile, reason),
                    }
                    return;
                }
                NextBodyPiece::Chunk(chunk) => chunk,
            };
            for slice in chunk.chunks(REDACTOR_SLICE) {
                if let Some(reason) = immediate_body_cut(&cut_handle, deadline, &tx) {
                    finish_body_cut(&mut tally, &redactor, reason);
                    return;
                }
                let redacted = match redactor.push(slice) {
                    Ok(out) => out,
                    Err(_) => {
                        finish_body_cut(&mut tally, &redactor, BodyCutReason::RedactorLimit);
                        return;
                    }
                };
                tokio::task::yield_now().await;
                if let Some(reason) = immediate_body_cut(&cut_handle, deadline, &tx) {
                    finish_body_cut(&mut tally, &redactor, reason);
                    return;
                }
                let out = match transform.as_mut() {
                    None => redacted,
                    Some(t) => match t.push(&redacted) {
                        Ok(out) => out,
                        Err(()) => {
                            finish_body_cut(&mut tally, &redactor, BodyCutReason::TransformError);
                            return;
                        }
                    },
                };
                // Nothing to emit yet (a line not ended, a held tail).
                if out.is_empty() {
                    continue;
                }
                let out = match events.as_mut() {
                    Some(events) => {
                        // After an early keepalive, without a leading BOM
                        // ([`crate::sse_keepalive`]).
                        let out = events.outgoing(Bytes::from(out));
                        if out.is_empty() {
                            continue;
                        }
                        last_tick = tokio::time::Instant::now();
                        out
                    }
                    None => Bytes::from(out),
                };
                if let Err(reason) =
                    send_body_piece(&tx, Ok(out), idle, deadline, &mut cut_handle).await
                {
                    finish_body_cut(&mut tally, &redactor, reason);
                    return;
                }
            }
        }
    });
    Body::from_stream(stream::unfold(Some(rx), move |state| {
        let complete = Arc::clone(&complete);
        async move {
            let mut rx = state?;
            match rx.recv().await {
                Some(Err(e)) => Some((Err(e), None)),
                Some(piece) => Some((piece, Some(rx))),
                None if complete.load(std::sync::atomic::Ordering::Acquire) => None,
                None => Some((Err(cut()), None)),
            }
        }
    }))
}

/// Waits until `cut` says why the call is cut, or forever without one.
async fn cut_or_never(cut: &mut Option<crate::cuts::CutHandle>) -> crate::cuts::CutReason {
    match cut {
        Some(c) => c.cut().await,
        None => std::future::pending().await,
    }
}

fn cut() -> std::io::Error {
    std::io::Error::other("klav-proxy cut the provider's answer")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn the_profile_is_the_first_segment() {
        assert_eq!(
            split_profile("/railway/graphql/v2"),
            Some(("railway", "/graphql/v2"))
        );
        assert_eq!(split_profile("/railway"), Some(("railway", "/")));
        assert_eq!(split_profile("/railway/"), Some(("railway", "/")));
        assert_eq!(split_profile("railway"), None);
    }

    #[test]
    fn only_methods_the_policy_can_judge_go_on() {
        assert!(judgeable_method("GET"));
        assert!(!judgeable_method("get"));
        assert!(!judgeable_method("CONNECT"));
        assert!(!judgeable_method("TRACE"));
        assert!(!judgeable_method("M-SEARCH"));
        assert!(!judgeable_method("ABCDEFGHIJKLMNOPQ"));
    }

    #[test]
    fn credentials_and_overrides_never_pass_upstream() {
        let mut from = HeaderMap::new();
        for (n, v) in [
            ("authorization", "Bearer klav-placeholder"),
            ("cookie", "a=b"),
            ("x-api-key", "placeholder"),
            ("x-http-method-override", "DELETE"),
            ("x-method-override", "DELETE"),
            ("x-http-method", "DELETE"),
            ("host", "evil.test"),
            ("connection", "x-secret-hop"),
            ("x-secret-hop", "1"),
            ("klav-error", "spoof"),
            ("accept-encoding", "gzip"),
            ("content-type", "application/json"),
        ] {
            from.append(HeaderName::from_static(n), HeaderValue::from_static(v));
        }
        let out = forwarded_headers(&from, &HeaderName::from_static("x-api-key"));
        let names: Vec<&str> = out.keys().map(HeaderName::as_str).collect();
        assert_eq!(names, vec!["content-type"]);
        let mut from = HeaderMap::new();
        for n in [
            "x-forwarded-for",
            "x-forwarded-port",
            "x-forwarded-prefix",
            "forwarded",
            "x-original-url",
            "x-rewrite-url",
            "x-real-ip",
            "x-forwarded",
            "x-original-host",
            "x-host",
            "x-original-uri",
            "via",
            "client-ip",
            "x-client-ip",
            "true-client-ip",
            "cf-connecting-ip",
            "fastly-client-ip",
            "x-cluster-client-ip",
            "x-envoy-original-path",
            "x-envoy-external-address",
            "accept",
        ] {
            from.append(HeaderName::from_static(n), HeaderValue::from_static("1"));
        }
        let out = forwarded_headers(&from, &HeaderName::from_static("authorization"));
        let names: Vec<&str> = out.keys().map(HeaderName::as_str).collect();
        assert_eq!(names, vec!["accept"]);
    }

    #[test]
    fn only_programs_of_this_machine_may_call() {
        let headers = |pairs: &[(&'static str, &'static str)]| {
            let mut h = HeaderMap::new();
            for (n, v) in pairs {
                h.append(HeaderName::from_static(n), HeaderValue::from_static(v));
            }
            h
        };
        assert!(!not_local(&headers(&[("host", "127.0.0.1:8790")]), 8790));
        assert!(!not_local(&headers(&[("host", "LOCALHOST:8790")]), 8790));
        // Node's built-in `fetch` sends `Sec-Fetch-Mode` alone (no `Origin`,
        // no `Sec-Fetch-Site`): a program of this machine, let through.
        assert!(!not_local(
            &headers(&[
                ("host", "127.0.0.1:8790"),
                ("sec-fetch-mode", "cors"),
                ("sec-fetch-dest", "empty"),
                ("sec-fetch-user", "?1"),
            ]),
            8790
        ));
        for bad in [
            &[][..],
            &[("host", "127.0.0.1")][..],
            &[("host", "127.0.0.1:8791")][..],
            &[("host", "evil.test:8790")][..],
            &[("host", "[::1]:8790")][..],
            &[("host", "127.0.0.1:8790"), ("host", "127.0.0.1:8790")][..],
            &[("host", "127.0.0.1:8790"), ("origin", "null")][..],
            &[("host", "127.0.0.1:8790"), ("sec-fetch-site", "cross-site")][..],
            &[("host", "127.0.0.1:8790"), ("sec-fetch-site", "none")][..],
        ] {
            assert!(not_local(&headers(bad), 8790), "{bad:?}");
        }
    }

    fn header_map(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (n, v) in pairs {
            h.append(HeaderName::from_static(n), HeaderValue::from_static(v));
        }
        h
    }

    /// The `Host` edge cases of the loopback check, for a sandbox's call
    /// through the channel (any port) and for the channel's own routes
    /// (also `klav-proxy`, the forwarder's own `Host`).
    #[test]
    fn the_sandbox_host_check_takes_one_plain_loopback_host() {
        for good in [
            "127.0.0.1:8790",
            "127.0.0.1:1",
            "localhost:65535",
            "LocalHost:8790",
        ] {
            let h = header_map(&[("host", good)]);
            assert!(!not_sandbox_local(&h), "{good}");
            assert!(!not_forwarder_own(&h), "{good}");
        }
        for bad in [
            // A trailing dot names the same host to DNS, but it is not the
            // spelling the forwarder's callers use.
            "localhost.:8790",
            "127.0.0.1.:8790",
            // Userinfo is never part of a `Host`.
            "user@127.0.0.1:8790",
            "127.0.0.1:8790@evil.example:8790",
            // Ports out of range, empty, signed or too long.
            "127.0.0.1:0",
            "127.0.0.1:65536",
            "localhost:99999",
            "127.0.0.1:",
            "127.0.0.1:+80",
            "127.0.0.1:008790",
            // The forwarder listens on `127.0.0.1` only.
            "[::1]:8790",
            "[::1]",
            "127.0.0.2:8790",
            "evil.example:8790",
            "127.0.0.1",
        ] {
            let h = header_map(&[("host", bad)]);
            assert!(not_sandbox_local(&h), "{bad}");
            assert!(not_forwarder_own(&h), "{bad}");
        }
        // Two `Host` headers, even both loopback.
        let two = header_map(&[("host", "127.0.0.1:8790"), ("host", "127.0.0.1:8790")]);
        assert!(not_sandbox_local(&two));
        assert!(not_forwarder_own(&two));
        let two = header_map(&[("host", "klav-proxy"), ("host", "klav-proxy")]);
        assert!(not_forwarder_own(&two));
        assert!(not_sandbox_local(&HeaderMap::new()));
        assert!(not_forwarder_own(&HeaderMap::new()));

        // `klav-proxy` only for the channel's own routes, never with a
        // port or a browser's header.
        for own in ["klav-proxy", "KLAV-PROXY"] {
            let h = header_map(&[("host", own)]);
            assert!(!not_forwarder_own(&h), "{own}");
            assert!(not_sandbox_local(&h), "{own}");
        }
        for bad in ["klav-proxy:8790", "klav-proxy.", "x.klav-proxy"] {
            assert!(not_forwarder_own(&header_map(&[("host", bad)])), "{bad}");
        }
        for browser in [("origin", "null"), ("sec-fetch-site", "same-origin")] {
            for host in ["klav-proxy", "127.0.0.1:8790"] {
                let h = header_map(&[("host", host), browser]);
                assert!(not_forwarder_own(&h), "{host} {browser:?}");
                assert!(not_sandbox_local(&h), "{host} {browser:?}");
            }
        }
    }

    #[test]
    fn a_query_that_names_the_method_is_seen_in_its_spellings() {
        for q in [
            "_method=DELETE",
            "a=1&_Method=PUT",
            "%5Fmethod=DELETE",
            "%5fmethod=x",
            "%255Fmethod=x",
            "a;_method=x",
            "_method",
            "x-http-method-override=DELETE",
            "+_method=x",
            // Arrays and nested keys (Rails, PHP).
            "_method[]=DELETE",
            "%5Fmethod%5B%5D=DELETE",
            "a[_method]=x",
            "a[b][_method]=x",
            "a%5B_method%5D=x",
            // Escaped four times: still escaped after three, refused.
            "%2525255Fmethod=x",
        ] {
            assert!(query_names_method(q), "{q}");
        }
        for q in [
            "method=x",
            "a=_method",
            "my_method=x",
            "q=%5Fmethod",
            "",
            "a[method]=x",
            "_method_x[]=1",
            "a[_method]x[y]=1",
        ] {
            assert!(!query_names_method(q), "{q}");
        }
    }

    #[test]
    fn the_server_refusing_the_signature_is_told_by_its_status() {
        let refused = ClientError::Api {
            status: 401,
            code: None,
            message: "anything".into(),
            current_version: None,
        };
        assert_eq!(
            map_client_error(&refused),
            ProxyError::NotAllowed(NotAllowed::ProxyRefused)
        );
        // Words in a denial (a path that says "signature") change nothing.
        let denied = ClientError::Denied("the server refused it; /v1/signature".into());
        assert_eq!(
            map_client_error(&denied),
            ProxyError::NotAllowed(NotAllowed::ServerDenied)
        );
    }

    /// A refused call says whether its method or its path is outside the
    /// rules, from the proxy's own grant, and only when no rule covers
    /// both; otherwise the server's wide reason stays.
    #[test]
    fn a_refused_call_says_which_part_is_outside_the_rules() {
        use klav_core::policy::{
            DomainPattern, Effect, HttpMethod, PathPrefix, Permission, Policy, Rule, Scope,
        };
        let item = klav_core::ids::ItemId::generate();
        let rule = |effect, methods: &[&str], prefix: &str| Rule {
            permission: Permission::Proxy,
            effect,
            scope: Scope {
                items: vec![item],
                domains: vec![DomainPattern::parse("api.example.com").expect("host")],
                methods: methods
                    .iter()
                    .map(|m| HttpMethod::parse(m).expect("method"))
                    .collect(),
                path_prefixes: vec![PathPrefix::parse(prefix).expect("prefix")],
                ..Scope::default()
            },
            expires_at: None,
            once: false,
            origin: None,
        };
        let policy = Policy {
            rules: vec![rule(Effect::Allow, &["GET"], "/v1")],
            expires_at: None,
        };
        let why = |policy: &Policy, method: &str, path: &str| {
            outside_rules(policy, item, "api.example.com", method, path, 1)
        };
        assert_eq!(
            why(&policy, "GET", "/v2/projects"),
            Some(NotAllowed::OutsidePath)
        );
        assert_eq!(
            why(&policy, "POST", "/v1/projects"),
            Some(NotAllowed::OutsideMethod)
        );
        assert_eq!(
            why(&policy, "POST", "/v2"),
            Some(NotAllowed::OutsideMethodOnPath)
        );
        // Inside the rules: refused for another reason, said widely.
        assert_eq!(why(&policy, "GET", "/v1/projects"), None);
        // Another item or host, or only `deny` rules: nothing to say.
        let other = klav_core::ids::ItemId::generate();
        assert_eq!(
            outside_rules(&policy, other, "api.example.com", "GET", "/v2", 1),
            None
        );
        assert_eq!(
            outside_rules(&policy, item, "evil.example", "GET", "/v2", 1),
            None
        );
        let denies = Policy {
            rules: vec![rule(Effect::Deny, &["GET"], "/v1")],
            expires_at: None,
        };
        assert_eq!(why(&denies, "GET", "/v2"), None);
        // One rule has the method, another the path: the two together.
        let split = Policy {
            rules: vec![
                rule(Effect::Allow, &["GET"], "/v1"),
                rule(Effect::Ask, &["POST"], "/v2"),
            ],
            expires_at: None,
        };
        assert_eq!(
            why(&split, "POST", "/v1/x"),
            Some(NotAllowed::OutsideMethodOnPath)
        );
        assert_eq!(why(&split, "POST", "/v2/x"), None);
        // An expired rule counts for nothing.
        let mut lapsed = rule(Effect::Allow, &["GET"], "/v1");
        lapsed.expires_at = Some(1);
        let lapsed = Policy {
            rules: vec![lapsed],
            expires_at: None,
        };
        assert_eq!(why(&lapsed, "GET", "/v2"), None);
        // The messages name the part, and nothing of the rules.
        for (part, said) in [
            (NotAllowed::OutsidePath, "path is outside"),
            (NotAllowed::OutsideMethod, "method is outside"),
            (
                NotAllowed::OutsideMethodOnPath,
                "method on this path is outside",
            ),
        ] {
            let res = ProxyError::NotAllowed(part).into_response();
            assert_eq!(res.status(), StatusCode::FORBIDDEN);
            assert_eq!(res.headers()[crate::errors::KLAV_ERROR], "klav_not_allowed");
            let text = ProxyError::NotAllowed(part).message();
            assert!(text.contains(said), "{text}");
            assert!(!text.contains("/v1") && !text.contains("GET"), "{text}");
        }
    }

    /// A provider's answer in `pieces`; `Err` breaks the body there.
    fn upstream(pieces: Vec<Result<&'static [u8], &'static str>>) -> reqwest::Response {
        let frames = pieces.into_iter().map(|p| {
            p.map(|b| http_body::Frame::data(Bytes::from_static(b)))
                .map_err(std::io::Error::other)
        });
        let body = http_body_util::StreamBody::new(futures_util::stream::iter(frames));
        reqwest::Response::from(axum::http::Response::new(reqwest::Body::wrap(body)))
    }

    fn body_of(res: reqwest::Response, idle: Duration) -> Body {
        let limits = BodyLimits {
            idle,
            deadline: tokio::time::Instant::now() + Duration::from_secs(3600),
            cut: None,
            keepalive: None,
        };
        body_with(res, StreamRedactor::new(Redactor::new([SECRET])), limits)
    }

    const SECRET: &str = "secret-value-0123456789";

    fn body_with(res: reqwest::Response, redactor: StreamRedactor, limits: BodyLimits) -> Body {
        body_with_slots(res, redactor, limits, Slots::single())
    }

    fn body_with_slots(
        res: reqwest::Response,
        redactor: StreamRedactor,
        limits: BodyLimits,
        slots: Slots,
    ) -> Body {
        let tally = Tally {
            profile: "p".into(),
            count: 0,
            partial: 0,
            counts: Arc::new(crate::counts::Counts::in_memory()),
        };
        redacted_body(res.into(), redactor, tally, slots, limits, None)
    }

    /// A provider's answer fed piece by piece through the sender, as a
    /// stream that stays open until the sender drops.
    fn live_upstream() -> (tokio::sync::mpsc::UnboundedSender<Bytes>, reqwest::Response) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Bytes>();
        let frames = futures_util::stream::unfold(rx, |mut rx| async move {
            let piece = rx.recv().await?;
            Some((Ok::<_, std::io::Error>(http_body::Frame::data(piece)), rx))
        });
        let body = http_body_util::StreamBody::new(frames);
        let res = reqwest::Response::from(axum::http::Response::new(reqwest::Body::wrap(body)));
        (tx, res)
    }

    fn send(feed: &tokio::sync::mpsc::UnboundedSender<Bytes>, piece: &'static [u8]) {
        feed.send(Bytes::from_static(piece)).expect("feed");
    }

    /// The next piece of `body` within `wait`: `None` when none came,
    /// `Some(Err)` when it broke, `Some(Ok(empty))` when it ended.
    async fn next_piece(body: &mut Body, wait: Duration) -> Option<Result<Bytes, ()>> {
        use http_body_util::BodyExt;
        match tokio::time::timeout(wait, body.frame()).await {
            Err(_) => None,
            Ok(None) => Some(Ok(Bytes::new())),
            Ok(Some(Err(_))) => Some(Err(())),
            Ok(Some(Ok(frame))) => Some(Ok(frame.into_data().unwrap_or_default())),
        }
    }

    fn stream_limits(deadline: Duration, cut: Option<crate::cuts::CutHandle>) -> BodyLimits {
        BodyLimits {
            idle: Duration::from_secs(5),
            deadline: tokio::time::Instant::now() + deadline,
            cut,
            keepalive: None,
        }
    }

    const SHORT: Duration = Duration::from_millis(300);

    /// A stream's event goes out with the chunk that ends it, redacted,
    /// even with the value split across two chunks of one line; the default
    /// rule would hold the line's end until the next chunk.
    #[tokio::test]
    async fn a_stream_emits_each_line_with_the_chunk_that_ends_it() {
        let (feed, res) = live_upstream();
        let redactor = StreamRedactor::by_lines(Redactor::whole_values([SECRET]));
        let mut body = body_with(res, redactor, stream_limits(Duration::from_secs(30), None));
        send(&feed, b"data: {\"token\":\"secret-val");
        assert!(
            next_piece(&mut body, SHORT).await.is_none(),
            "half a line waits"
        );
        send(&feed, b"ue-0123456789\"}\n\n");
        let got = next_piece(&mut body, Duration::from_secs(5))
            .await
            .expect("the event")
            .expect("not broken");
        assert_eq!(
            String::from_utf8_lossy(&got),
            format!(
                "data: {{\"token\":\"{}\"}}\n\n",
                klav_sdk::actions::REDACTED
            )
        );
        send(&feed, b"data: two\r\n\r\n");
        let got = next_piece(&mut body, Duration::from_secs(5))
            .await
            .expect("the second event")
            .expect("not broken");
        assert_eq!(&got[..], b"data: two\r\n\r\n");
        drop(feed);
        let mut rest = Vec::new();
        loop {
            match next_piece(&mut body, Duration::from_secs(5)).await {
                Some(Ok(b)) if b.is_empty() => break,
                Some(Ok(b)) => rest.extend_from_slice(&b),
                other => panic!("{other:?}"),
            }
        }
        assert!(rest.is_empty(), "nothing held back: {rest:?}");
    }

    /// A stream line longer than the 1 MiB hold is cut as an error.
    #[tokio::test]
    async fn a_stream_line_over_the_hold_cap_is_cut() {
        static HALF: [u8; klav_sdk::actions::MAX_STREAM_HOLD / 2 + 1] =
            [b'x'; klav_sdk::actions::MAX_STREAM_HOLD / 2 + 1];
        let (feed, res) = live_upstream();
        let redactor = StreamRedactor::by_lines(Redactor::whole_values([SECRET]));
        let mut body = body_with(res, redactor, stream_limits(Duration::from_secs(30), None));
        send(&feed, b"data: ok\n");
        assert_eq!(
            next_piece(&mut body, Duration::from_secs(5)).await,
            Some(Ok(Bytes::from_static(b"data: ok\n")))
        );
        feed.send(Bytes::from_static(&HALF)).expect("feed");
        feed.send(Bytes::from_static(&HALF)).expect("feed");
        assert_eq!(
            next_piece(&mut body, Duration::from_secs(5)).await,
            Some(Err(()))
        );
    }

    /// A stream's limits with a keepalive every [`TICK`] and `idle`.
    fn keepalive_limits(idle: Duration) -> BodyLimits {
        BodyLimits {
            idle,
            deadline: tokio::time::Instant::now() + Duration::from_secs(60),
            cut: None,
            keepalive: Some(TICK),
        }
    }

    /// The keepalive interval of these tests.
    const TICK: Duration = Duration::from_millis(80);
    /// Several keepalive intervals.
    const PAUSE: Duration = Duration::from_millis(500);
    const KEEPALIVE: &[u8] = crate::sse_keepalive::KEEPALIVE;

    /// What `body` sends during `wait`: its bytes, and whether it broke.
    async fn sent_during(body: &mut Body, wait: Duration) -> (Vec<u8>, bool) {
        use http_body_util::BodyExt;
        let until = tokio::time::Instant::now() + wait;
        let mut out = Vec::new();
        loop {
            match tokio::time::timeout_at(until, body.frame()).await {
                Err(_) | Ok(None) => return (out, false),
                Ok(Some(Err(_))) => return (out, true),
                Ok(Some(Ok(frame))) => {
                    out.extend_from_slice(&frame.into_data().unwrap_or_default());
                }
            }
        }
    }

    /// `bytes` without its leading keepalives, and how many there were.
    fn after_keepalives(mut bytes: &[u8]) -> (&[u8], usize) {
        let mut n = 0;
        while let Some(rest) = bytes.strip_prefix(KEEPALIVE) {
            bytes = rest;
            n += 1;
        }
        (bytes, n)
    }

    /// The events a WHATWG event stream parser dispatches from `bytes`:
    /// `(type, data)` for each, comments left out. Line ends are CR LF, LF
    /// or CR; an event ends at an empty line.
    pub(crate) fn sse_events(bytes: &[u8]) -> Vec<(String, String)> {
        // A BOM is dropped only as the stream's very first bytes.
        let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
        let mut lines = Vec::new();
        let mut line = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'\r' | b'\n' => {
                    if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
                        i += 1;
                    }
                    lines.push(std::mem::take(&mut line));
                }
                b => line.push(b),
            }
            i += 1;
        }
        let (mut events, mut kind, mut data) = (Vec::new(), String::new(), String::new());
        for line in lines {
            let line = String::from_utf8(line).expect("utf-8");
            if line.is_empty() {
                if !data.is_empty() {
                    data.pop();
                    events.push((std::mem::take(&mut kind), std::mem::take(&mut data)));
                }
                kind.clear();
                continue;
            }
            if line.starts_with(':') {
                continue;
            }
            let (name, value) = line.split_once(':').unwrap_or((line.as_str(), ""));
            let value = value.strip_prefix(' ').unwrap_or(value);
            match name {
                "data" => {
                    data.push_str(value);
                    data.push('\n');
                }
                "event" => kind = value.to_owned(),
                _ => {}
            }
        }
        events
    }

    /// ADR 0058 §4 (T352): a silent provider's stream gets `: \n\n` only
    /// between two events: before the first byte, and after an event ended
    /// in any line end (LF, CR LF split over two chunks, CR); never after a
    /// field line whose event is still open. The value is redacted as
    /// before, and what the caller reads parses to the provider's events.
    #[tokio::test]
    async fn a_silent_stream_gets_keepalives_only_between_events() {
        let (feed, res) = live_upstream();
        let redactor = StreamRedactor::by_lines(Redactor::whole_values([SECRET]));
        let mut body = body_with(res, redactor, keepalive_limits(Duration::from_secs(30)));
        let mut all = Vec::new();
        let mut step = async |piece: &'static [u8]| {
            if !piece.is_empty() {
                send(&feed, piece);
            }
            let (got, broken) = sent_during(&mut body, PAUSE).await;
            assert!(!broken);
            all.extend_from_slice(&got);
            got
        };
        // Before the first byte.
        let got = step(b"").await;
        let (rest, n) = after_keepalives(&got);
        assert!(rest.is_empty() && n >= 2, "{got:?}");
        // An event's first line, then silence: nothing more.
        assert_eq!(step(b"event: message\n").await, b"event: message\n");
        // Its data, with the value: redacted, then keepalives.
        let got = step(b"data: {\"t\":\"secret-value-0123456789\"}\n\n").await;
        let line = format!("data: {{\"t\":\"{}\"}}\n\n", klav_sdk::actions::REDACTED);
        let (rest, n) = after_keepalives(got.strip_prefix(line.as_bytes()).expect("the event"));
        assert!(rest.is_empty() && n >= 1, "{got:?}");
        // CR LF, its empty line in the next chunk: none in between.
        assert_eq!(step(b"data: two\r\n").await, b"data: two\r\n");
        let got = step(b"\r\n").await;
        let (rest, n) = after_keepalives(got.strip_prefix(b"\r\n").expect("the end"));
        assert!(rest.is_empty() && n >= 1, "{got:?}");
        // A lone CR whose LF comes in the next chunk is still in the event.
        assert_eq!(step(b"data: three\r").await, b"data: three\r");
        let got = step(b"\n\r\n").await;
        let (rest, n) = after_keepalives(got.strip_prefix(b"\n\r\n").expect("the end"));
        assert!(rest.is_empty() && n >= 1, "{got:?}");
        // CR line ends.
        let got = step(b"data: four\r\r").await;
        let (rest, n) = after_keepalives(got.strip_prefix(b"data: four\r\r").expect("event"));
        assert!(rest.is_empty() && n >= 1, "{got:?}");
        drop(feed);
        let (got, broken) = sent_during(&mut body, PAUSE).await;
        assert!(!broken, "a clean end");
        all.extend_from_slice(&got);
        assert!(!String::from_utf8_lossy(&all).contains(SECRET));
        let redacted = format!("{{\"t\":\"{}\"}}", klav_sdk::actions::REDACTED);
        assert_eq!(
            sse_events(&all),
            vec![
                ("message".to_owned(), redacted),
                (String::new(), "two".to_owned()),
                (String::new(), "three".to_owned()),
                (String::new(), "four".to_owned()),
            ]
        );
    }

    /// Without a value to redact (a profile with no credential: every byte
    /// goes out as it comes), a line cut midway gets no keepalive either:
    /// the tracker reads what left, not the provider's chunks.
    #[tokio::test]
    async fn a_stream_with_nothing_to_redact_gets_no_keepalive_mid_line() {
        let (feed, res) = live_upstream();
        let redactor = StreamRedactor::by_lines(Redactor::new(std::iter::empty::<&str>()));
        let mut body = body_with(res, redactor, keepalive_limits(Duration::from_secs(30)));
        let (got, _) = sent_during(&mut body, PAUSE).await;
        assert!(after_keepalives(&got).1 >= 2, "before the first byte");
        send(&feed, b"data: par");
        let (got, _) = sent_during(&mut body, PAUSE).await;
        assert_eq!(got, b"data: par", "mid-line: none");
        send(&feed, b"tial\n");
        let (got, _) = sent_during(&mut body, PAUSE).await;
        assert_eq!(got, b"tial\n", "mid-event: none");
        send(&feed, b"\n");
        let (got, _) = sent_during(&mut body, PAUSE).await;
        let (rest, n) = after_keepalives(got.strip_prefix(b"\n").expect("the end"));
        assert!(rest.is_empty() && n >= 1, "{got:?}");
    }

    /// A provider that sends a long line in small pieces, which the
    /// redactor holds until its end, still leaves the caller with nothing:
    /// keepalives go out (the caller's bytes end between two events), and
    /// the line then arrives whole after them.
    #[tokio::test]
    async fn a_held_line_arriving_in_pieces_still_gets_keepalives() {
        let (feed, res) = live_upstream();
        let redactor = StreamRedactor::by_lines(Redactor::whole_values([SECRET]));
        let mut body = body_with(res, redactor, keepalive_limits(Duration::from_secs(30)));
        send(&feed, b"data: one\n\n");
        let (got, _) = sent_during(&mut body, Duration::from_millis(40)).await;
        assert_eq!(got, b"data: one\n\n");
        let begun = std::time::Instant::now();
        send(&feed, b"data: lo");
        let mut got = Vec::new();
        while begun.elapsed() < PAUSE {
            // A piece every half keepalive: the provider is never silent
            // for a whole one.
            send(&feed, b"o");
            got.extend(sent_during(&mut body, TICK / 2).await.0);
        }
        let (rest, n) = after_keepalives(&got);
        assert!(rest.is_empty() && n >= 2, "{got:?}");
        send(&feed, b"ng\n\n");
        let (got, _) = sent_during(&mut body, Duration::from_millis(40)).await;
        assert!(
            got.starts_with(b"data: loo") && got.ends_with(b"ng\n\n"),
            "{got:?}"
        );
    }

    /// An MCP profile's transform emits whole events only: while the
    /// provider pauses inside an event, the caller has seen none of it, so
    /// a keepalive may go; the event then arrives whole.
    #[tokio::test]
    async fn after_a_transform_keepalives_follow_what_it_emits() {
        struct WholeEvents(crate::mcp::sse::Reader);
        impl BodyTransform for WholeEvents {
            fn push(&mut self, bytes: &[u8]) -> Result<Vec<u8>, ()> {
                let events = self.0.push(bytes).map_err(|_| ())?;
                Ok(events.iter().flat_map(|e| e.to_bytes()).collect())
            }
            fn finish(&mut self) -> Result<Vec<u8>, ()> {
                Ok(Vec::new())
            }
        }
        let (feed, res) = live_upstream();
        let tally = Tally {
            profile: "p".into(),
            count: 0,
            partial: 0,
            counts: Arc::new(crate::counts::Counts::in_memory()),
        };
        let mut body = redacted_body(
            res.into(),
            StreamRedactor::by_lines(Redactor::whole_values([SECRET])),
            tally,
            Slots::single(),
            keepalive_limits(Duration::from_secs(30)),
            Some(Box::new(WholeEvents(crate::mcp::sse::Reader::default()))),
        );
        send(&feed, b"event: message\n");
        let (got, _) = sent_during(&mut body, PAUSE).await;
        let (rest, n) = after_keepalives(&got);
        assert!(rest.is_empty() && n >= 2, "the event is held: {got:?}");
        send(&feed, b"data: {\"jsonrpc\":\"2.0\"}\n\n");
        let (got, _) = sent_during(&mut body, PAUSE).await;
        let (rest, n) = after_keepalives(
            got.strip_prefix(&b"event: message\ndata: {\"jsonrpc\":\"2.0\"}\n\n"[..])
                .expect("the whole event"),
        );
        assert!(rest.is_empty() && n >= 1, "{got:?}");
    }

    /// Review of layer 4, A7: keepalives that go out before the provider's
    /// first byte never strand its BOM mid-stream: the caller reads the
    /// keepalives and the stream without it, which parses as the stream
    /// alone, also with the BOM a byte a chunk.
    #[tokio::test]
    async fn a_bom_after_early_keepalives_is_dropped() {
        const STREAM: &[u8] = b"\xEF\xBB\xBFevent: message_start\ndata: {\"n\":1}\n\ndata: two\n\n";
        let (feed, res) = live_upstream();
        let redactor = StreamRedactor::by_lines(Redactor::whole_values([SECRET]));
        let mut body = body_with(res, redactor, keepalive_limits(Duration::from_secs(30)));
        let (early, _) = sent_during(&mut body, PAUSE).await;
        let (rest, n) = after_keepalives(&early);
        assert!(rest.is_empty() && n >= 2, "{early:?}");
        for piece in [&STREAM[..1], &STREAM[1..2], &STREAM[2..3], &STREAM[3..]] {
            send(&feed, piece);
        }
        drop(feed);
        let (got, broken) = sent_during(&mut body, Duration::from_secs(5)).await;
        assert!(!broken);
        let (rest, _) = after_keepalives(&got);
        assert_eq!(rest, &STREAM[3..]);
        let mut all = early;
        all.extend_from_slice(&got);
        assert_eq!(sse_events(&all), sse_events(STREAM));
        assert_eq!(sse_events(STREAM).len(), 2);
    }

    /// Review of layer 4, A7, for a profile with no credential to redact
    /// (`auth_none`): its redactor holds no value and passes each piece on
    /// as it comes, and a BOM split a byte a chunk after early keepalives
    /// is still dropped.
    #[tokio::test]
    async fn a_split_bom_after_early_keepalives_is_dropped_with_no_value_to_redact() {
        const STREAM: &[u8] = b"\xEF\xBB\xBFdata: {\"n\":1}\n\ndata: two\n\n";
        let (feed, res) = live_upstream();
        let redactor = StreamRedactor::by_lines(Redactor::whole_values(std::iter::empty()));
        let mut body = body_with(res, redactor, keepalive_limits(Duration::from_secs(30)));
        let (early, _) = sent_during(&mut body, PAUSE).await;
        let (rest, n) = after_keepalives(&early);
        assert!(rest.is_empty() && n >= 2, "{early:?}");
        for piece in [&STREAM[..1], &STREAM[1..2], &STREAM[2..3], &STREAM[3..]] {
            send(&feed, piece);
        }
        drop(feed);
        let (got, broken) = sent_during(&mut body, Duration::from_secs(5)).await;
        assert!(!broken);
        let (rest, _) = after_keepalives(&got);
        assert_eq!(rest, &STREAM[3..]);
        let mut all = early;
        all.extend_from_slice(&got);
        assert_eq!(sse_events(&all), sse_events(STREAM));
        assert_eq!(sse_events(STREAM).len(), 2);
    }

    /// A keepalive never moves the wait for the provider: a provider silent
    /// for good is cut at the idle limit, with an error, after the
    /// keepalives that went out meanwhile.
    #[tokio::test]
    async fn keepalives_never_keep_a_silent_provider_alive() {
        let (feed, res) = live_upstream();
        let redactor = StreamRedactor::by_lines(Redactor::whole_values([SECRET]));
        let idle = Duration::from_millis(600);
        let mut body = body_with(res, redactor, keepalive_limits(idle));
        send(&feed, b"data: one\n\n");
        let begun = std::time::Instant::now();
        let (got, broken) = sent_during(&mut body, Duration::from_secs(5)).await;
        assert!(broken, "cut, never a clean end");
        let elapsed = begun.elapsed();
        assert!(
            elapsed >= idle && elapsed < Duration::from_secs(2),
            "{elapsed:?}"
        );
        let (rest, n) = after_keepalives(got.strip_prefix(b"data: one\n\n").expect("event"));
        assert!(rest.is_empty() && n >= 3, "{got:?}");
        drop(feed);
    }

    /// A sandbox's call waits for its provider as long as its profile
    /// signed, but never longer than its forwarder keeps a silent
    /// connection: 200 s for one from before ADR 0058, 30 s less than the
    /// idle limit a newer one claimed with (audit A12).
    #[test]
    fn a_forwarder_from_before_bounds_a_sandboxs_wait() {
        assert_eq!(relay_cap(None), Duration::from_secs(200));
        assert_eq!(relay_cap(Some(660)), Duration::from_secs(630));
        assert_eq!(relay_cap(Some(240)), Duration::from_secs(210));
        assert_eq!(relay_cap(Some(10)), Duration::from_secs(1));
        assert_eq!(
            relay_cap(Some(klav_forward::forward::CLAIM_RELAY_IDLE_SECS)),
            Duration::from_secs(630)
        );
        assert!(relay_cap(Some(u64::MAX)) >= Duration::from_secs(600));
    }

    /// ADR 0058 §4: the limits it raised.
    #[test]
    fn the_streaming_limits_are_those_of_adr_0058() {
        assert_eq!(STREAM_MAX, Duration::from_secs(60 * 60));
        assert_eq!(NON_SSE_BODY_MAX, Duration::from_secs(15 * 60));
        assert_eq!(BODY_IDLE, Duration::from_secs(60));
        assert_eq!(STREAM_IDLE, Duration::from_secs(300));
        assert_eq!(MAX_STREAM_IDLE, Duration::from_secs(600));
        assert_eq!(SSE_KEEPALIVE, Duration::from_secs(30));
        assert_eq!(SANDBOX_IN_FLIGHT, 12);
        assert_eq!(MAX_IN_FLIGHT, 32);
        assert_eq!(DEFAULT_MAX_BODY, 32 * 1024 * 1024);
        assert_eq!(DEFAULT_BODY_BUFFER_BUDGET, 128 * 1024 * 1024);
        assert_eq!(klav_forward::forward::RELAY_IDLE, Duration::from_secs(660));
    }

    /// A provider can start answering before taking the request. Once it
    /// takes the last piece, even an already scheduled early tick must
    /// respect the normal interval again.
    #[tokio::test]
    async fn only_a_pending_upload_accelerates_sse_keepalives() {
        use http_body_util::BodyExt;
        let (feed, res) = live_upstream();
        let redactor = StreamRedactor::by_lines(Redactor::whole_values([SECRET]));
        let mut slots = Slots::single();
        let budget = Arc::new(tokio::sync::Semaphore::new(1));
        slots.hold(Some(Arc::clone(&budget).try_acquire_owned().unwrap()));
        let mut upload = slots.send_body(Bytes::from_static(b"x"));
        let mut limits = keepalive_limits(STREAM_IDLE);
        limits.keepalive = Some(SSE_KEEPALIVE);
        let mut body = body_with_slots(res, redactor, limits, slots);
        let wait = Duration::from_secs(8);
        assert_eq!(
            next_piece(&mut body, wait).await,
            Some(Ok(Bytes::from_static(KEEPALIVE)))
        );
        assert_eq!(budget.available_permits(), 0);
        upload.frame().await.expect("upload").expect("piece");
        assert_eq!(budget.available_permits(), 1);
        assert_eq!(next_piece(&mut body, wait).await, None);
        send(&feed, b"data: done\n\n");
        assert_eq!(
            next_piece(&mut body, SHORT).await,
            Some(Ok(Bytes::from_static(b"data: done\n\n")))
        );
    }

    /// The self-hosted budget for bodies held at once (ADR 0058 §4): a
    /// body that would go over it is refused as it arrives, before it is
    /// held whole, and what a refused or finished body took comes back.
    #[tokio::test]
    async fn bodies_held_at_once_stay_within_the_budget() {
        let budget = Arc::new(tokio::sync::Semaphore::new(1000));
        let body = |n: usize, pieces: usize| {
            let piece = Bytes::from(vec![b'x'; n / pieces]);
            Body::from_stream(futures_util::stream::iter(
                (0..pieces).map(move |_| Ok::<_, std::io::Error>(piece.clone())),
            ))
        };
        let read = |b: Body| read_body(b, 4096, SHORT, Duration::from_secs(5), &budget);
        let (first, held) = read(body(600, 3)).await.expect("within the budget");
        assert_eq!(first.len(), 600);
        assert_eq!(budget.available_permits(), 400);
        // A second body over what is left: refused midway, its bytes back.
        assert_eq!(read(body(600, 3)).await.err(), Some(BodyError::Budget));
        assert_eq!(budget.available_permits(), 400);
        let (_, small) = read(body(400, 2)).await.expect("what is left");
        assert_eq!(budget.available_permits(), 0);
        drop((held, small));
        assert_eq!(budget.available_permits(), 1000);
    }

    /// The deadline cuts a stream that is still sending, with an error.
    #[tokio::test]
    async fn the_deadline_cuts_a_live_stream() {
        let (feed, res) = live_upstream();
        let redactor = StreamRedactor::by_lines(Redactor::whole_values([SECRET]));
        let mut body = body_with(
            res,
            redactor,
            stream_limits(Duration::from_millis(400), None),
        );
        let begun = std::time::Instant::now();
        let mut broke = false;
        for _ in 0..40 {
            let _ = feed.send(Bytes::from_static(b"data: tick\n"));
            match next_piece(&mut body, Duration::from_secs(5)).await {
                Some(Ok(b)) if b.is_empty() => panic!("a clean end"),
                Some(Ok(_)) => tokio::time::sleep(Duration::from_millis(50)).await,
                Some(Err(())) => {
                    broke = true;
                    break;
                }
                None => panic!("stalled"),
            }
        }
        assert!(broke, "never cut");
        let took = begun.elapsed();
        assert!(
            took >= Duration::from_millis(350) && took < Duration::from_secs(2),
            "{took:?}"
        );
    }

    /// A cut (the sandbox ended, a pause) breaks the answer at once, and
    /// its slot comes back.
    #[tokio::test]
    async fn a_cut_breaks_the_answer_at_once() {
        let cuts = Arc::new(crate::cuts::Cuts::default());
        let sandbox = klav_core::ids::SandboxId::generate();
        let (feed, res) = live_upstream();
        let redactor = StreamRedactor::by_lines(Redactor::whole_values([SECRET]));
        let limits = stream_limits(Duration::from_secs(60), Some(cuts.register(Some(sandbox))));
        let mut body = body_with(res, redactor, limits);
        send(&feed, b"data: one\n");
        assert!(matches!(
            next_piece(&mut body, Duration::from_secs(5)).await,
            Some(Ok(_))
        ));
        assert_eq!(cuts.open(), 1);
        cuts.cut_sandboxes(&[sandbox]);
        assert_eq!(
            next_piece(&mut body, Duration::from_secs(1)).await,
            Some(Err(()))
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(cuts.open(), 0, "the task ended and dropped its handle");
    }

    /// A caller that goes away frees the answer's slot without waiting for
    /// the idle limit, even while the provider sends nothing.
    #[tokio::test]
    async fn a_caller_that_leaves_frees_the_slot_at_once() {
        let cuts = Arc::new(crate::cuts::Cuts::default());
        let (_feed, res) = live_upstream();
        let redactor = StreamRedactor::by_lines(Redactor::whole_values([SECRET]));
        let limits = BodyLimits {
            idle: Duration::from_secs(600),
            deadline: tokio::time::Instant::now() + Duration::from_secs(600),
            cut: Some(cuts.register(None)),
            keepalive: None,
        };
        let body = body_with(res, redactor, limits);
        drop(body);
        let begun = std::time::Instant::now();
        while cuts.open() > 0 && begun.elapsed() < Duration::from_secs(2) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(cuts.open(), 0);
    }

    /// One binary answer served through the redactor, for the single-worker
    /// test below. `repeat` keeps it coming, as a download that never ends.
    async fn pack_response(data: Bytes, repeat: bool, deadline: Duration) -> Response {
        let (feed, res) = live_upstream();
        tokio::spawn(async move {
            loop {
                if feed.send(data.clone()).is_err() {
                    return;
                }
                tokio::task::yield_now().await;
                if !repeat {
                    return;
                }
            }
        });
        let limits = BodyLimits {
            idle: Duration::from_secs(5),
            deadline: tokio::time::Instant::now() + deadline,
            cut: None,
            keepalive: None,
        };
        let body = body_with(
            res,
            StreamRedactor::new(Redactor::whole_values([SECRET])),
            limits,
        );
        let mut out = Response::new(body);
        out.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-git-upload-pack-result"),
        );
        out
    }

    /// On one runtime worker, large non-SSE binary bodies are redacted in
    /// slices: concurrent connections finish byte-identically, a competing
    /// task interleaves with the redaction, and a deadline still cuts a
    /// streaming body promptly.
    #[tokio::test(flavor = "current_thread")]
    async fn large_non_stream_bodies_are_sliced_without_starving_the_worker() {
        let len = 256 * 1024 + 123;
        let data = pack_data(len);
        let pack_data = data.clone();
        let cut_data = data.clone();
        let app = Router::new()
            .route(
                "/pack",
                axum::routing::get(move || {
                    let data = pack_data.clone();
                    async move { pack_response(data, false, Duration::from_secs(30)).await }
                }),
            )
            .route(
                "/cut",
                axum::routing::get(move || {
                    let data = cut_data.clone();
                    async move { pack_response(data, true, Duration::from_millis(400)).await }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let turns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let competitor = {
            let stop = Arc::clone(&stop);
            let turns = Arc::clone(&turns);
            tokio::spawn(async move {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    turns.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    tokio::task::yield_now().await;
                }
            })
        };

        let client = reqwest::Client::new();
        let mut downloads = Vec::new();
        for _ in 0..3 {
            let client = client.clone();
            let url = format!("http://{addr}/pack");
            downloads.push(tokio::spawn(async move {
                let res = client.get(url).send().await.expect("headers");
                assert_eq!(
                    res.headers()[header::CONTENT_TYPE],
                    "application/x-git-upload-pack-result"
                );
                let got = res.bytes().await.expect("a whole binary body");
                assert_eq!(got.len(), len);
                got
            }));
        }
        for download in downloads {
            let got = download.await.expect("download task");
            assert_eq!(got.as_ref(), data.as_ref());
        }

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        competitor.await.expect("competing task");
        let turns = turns.load(std::sync::atomic::Ordering::Relaxed);
        assert!(
            turns >= 16,
            "the competing task got only {turns} turns while the large bodies were redacted"
        );

        let begun = std::time::Instant::now();
        let res = client
            .get(format!("http://{addr}/cut"))
            .send()
            .await
            .expect("headers");
        assert!(
            res.bytes().await.is_err(),
            "the deadline cut ends as a stream error"
        );
        let took = begun.elapsed();
        assert!(
            took >= Duration::from_millis(350) && took < Duration::from_secs(2),
            "the deadline fired promptly: {took:?}"
        );
    }

    fn pack_data(len: usize) -> Bytes {
        Bytes::from(
            (0..len)
                .map(|i| (32 + (i * 31 + i / 7) % 95) as u8)
                .collect::<Vec<_>>(),
        )
    }

    /// A non-SSE body with no new piece is cut at its idle limit, never as
    /// a clean end.
    #[tokio::test(flavor = "current_thread")]
    async fn a_silent_non_stream_body_is_cut_at_its_idle_limit() {
        let (feed, res) = live_upstream();
        let limits = BodyLimits {
            idle: Duration::from_millis(200),
            deadline: tokio::time::Instant::now() + Duration::from_secs(30),
            cut: None,
            keepalive: None,
        };
        let mut body = body_with(res, StreamRedactor::new(Redactor::new([SECRET])), limits);
        feed.send(Bytes::from(vec![b'x'; 1024])).expect("feed");
        assert!(matches!(
            next_piece(&mut body, Duration::from_secs(2)).await,
            Some(Ok(_))
        ));
        let begun = std::time::Instant::now();
        assert_eq!(
            next_piece(&mut body, Duration::from_secs(2)).await,
            Some(Err(()))
        );
        let took = begun.elapsed();
        assert!(
            took >= Duration::from_millis(150) && took < Duration::from_secs(1),
            "{took:?}"
        );
    }

    /// A sandbox's end or a pause of the agents cuts an active non-SSE
    /// body at once, with a stream error.
    async fn a_non_stream_body_is_cut(paused: bool) {
        let cuts = Arc::new(crate::cuts::Cuts::default());
        let sandbox = klav_core::ids::SandboxId::generate();
        let (feed, res) = live_upstream();
        let limits = BodyLimits {
            idle: Duration::from_secs(5),
            deadline: tokio::time::Instant::now() + Duration::from_secs(30),
            cut: Some(cuts.register(Some(sandbox))),
            keepalive: None,
        };
        let mut body = body_with(res, StreamRedactor::new(Redactor::new([SECRET])), limits);
        feed.send(Bytes::from(vec![b'x'; 1024])).expect("feed");
        assert!(matches!(
            next_piece(&mut body, Duration::from_secs(2)).await,
            Some(Ok(_))
        ));
        if paused {
            cuts.cut_all_paused();
        } else {
            cuts.cut_sandboxes(&[sandbox]);
        }
        let begun = std::time::Instant::now();
        assert_eq!(
            next_piece(&mut body, Duration::from_secs(2)).await,
            Some(Err(()))
        );
        assert!(begun.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_sandboxs_end_cuts_an_active_non_stream_body() {
        a_non_stream_body_is_cut(false).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn pausing_the_agents_cuts_an_active_non_stream_body() {
        a_non_stream_body_is_cut(true).await;
    }

    #[test]
    fn a_stream_is_told_by_its_content_type() {
        let ct = |v: &'static str| {
            let mut h = HeaderMap::new();
            h.insert(header::CONTENT_TYPE, HeaderValue::from_static(v));
            h
        };
        assert!(is_event_stream(&ct("text/event-stream")));
        assert!(is_event_stream(&ct("Text/Event-Stream; charset=utf-8")));
        assert!(!is_event_stream(&ct("application/json")));
        assert!(!is_event_stream(&ct("text/event-streams")));
        assert!(!is_event_stream(&HeaderMap::new()));
    }

    const PIECE: &[u8] = &[b'a'; 4096];

    #[tokio::test]
    async fn a_whole_answer_ends_cleanly() {
        let body = body_of(
            upstream(vec![Ok(PIECE), Ok(PIECE), Ok(b"end")]),
            Duration::from_secs(5),
        );
        let got = axum::body::to_bytes(body, usize::MAX).await.expect("whole");
        assert_eq!(got.len(), 2 * PIECE.len() + 3);
    }

    #[tokio::test]
    async fn a_caller_too_slow_gets_a_broken_answer_not_a_short_one() {
        let body = body_of(
            upstream(vec![Ok(PIECE), Ok(PIECE), Ok(PIECE), Ok(b"end")]),
            Duration::from_millis(50),
        );
        // The caller does not read: the second piece waits for the slot
        // past the idle limit and the task gives up.
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(axum::body::to_bytes(body, usize::MAX).await.is_err());
    }

    #[tokio::test]
    async fn a_body_that_breaks_upstream_ends_in_an_error() {
        let body = body_of(
            upstream(vec![Ok(PIECE), Err("reset")]),
            Duration::from_secs(5),
        );
        assert!(axum::body::to_bytes(body, usize::MAX).await.is_err());
    }

    #[test]
    fn only_plain_chunked_framing_passes() {
        let te = |v: &'static str| {
            let mut h = HeaderMap::new();
            h.append(header::TRANSFER_ENCODING, HeaderValue::from_static(v));
            h
        };
        assert!(!transfer_encoded(&HeaderMap::new()));
        assert!(!transfer_encoded(&te("chunked")));
        assert!(!transfer_encoded(&te("Chunked")));
        assert!(!transfer_encoded(&te("chunked, ")));
        // Two layers of chunks, on one line or two: hyper takes one apart.
        let mut twice = te("chunked");
        twice.append(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        assert!(transfer_encoded(&twice));
        for v in [
            "chunked, chunked",
            "chunked,Chunked",
            "gzip, chunked",
            "deflate",
            "chunked, gzip",
            "identity",
            "br,chunked",
        ] {
            assert!(transfer_encoded(&te(v)), "{v}");
        }
    }

    #[test]
    fn a_remembered_approval_is_keyed_by_the_exact_query() {
        let profile = Profile {
            name: "p".into(),
            resource: crate::profiles::ProfileResource::Item(ItemId::generate()),
            bridge: None,
            field: None,
            header: HeaderName::from_static("authorization"),
            prefix: String::new(),
            upstream: crate::profiles::Upstream {
                host: "api.example.com".into(),
                port: 443,
            },
            rate_per_minute: 60,
            mcp: None,
            tunnel: None,
            request_timeout: None,
            oauth: None,
            caller_only: false,
        };
        // A sandbox never reuses another's (or this machine's) approval.
        let one = klav_core::ids::SandboxId::generate();
        let two = klav_core::ids::SandboxId::generate();
        let up = Target::Upstream;
        let keys = [
            approval_key(
                &profile,
                up,
                "DELETE",
                "/v1/items/1",
                None,
                None,
                None,
                None,
            ),
            approval_key(
                &profile,
                up,
                "DELETE",
                "/v1/items/1",
                Some(""),
                None,
                None,
                None,
            ),
            approval_key(
                &profile,
                up,
                "DELETE",
                "/v1/items/1",
                Some("a=1"),
                None,
                None,
                None,
            ),
            approval_key(
                &profile,
                up,
                "DELETE",
                "/v1/items/1",
                Some("a=2"),
                None,
                None,
                None,
            ),
            approval_key(
                &profile,
                up,
                "DELETE",
                "/v1/items/1",
                None,
                Some(one),
                None,
                None,
            ),
            approval_key(
                &profile,
                up,
                "DELETE",
                "/v1/items/1",
                None,
                Some(two),
                None,
                None,
            ),
            // A handshake never reuses a plain call's approval, nor one to
            // another tunnel host (ADR 0052 §3).
            approval_key(
                &profile,
                Target::Tunnel("api.example.com"),
                "DELETE",
                "/v1/items/1",
                None,
                None,
                None,
                None,
            ),
            approval_key(
                &profile,
                Target::Tunnel("t.example.com"),
                "DELETE",
                "/v1/items/1",
                None,
                None,
                None,
                None,
            ),
        ];
        for (i, a) in keys.iter().enumerate() {
            for b in &keys[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    fn remembered_approvals_are_capped_and_expire() {
        let now = now_ms();
        let mut pending = HashMap::new();
        remember(&mut pending, "old".into(), ApprovalId::generate(), now - 1);
        remember(
            &mut pending,
            "live".into(),
            ApprovalId::generate(),
            now + 60_000,
        );
        assert!(!pending.contains_key("old"), "expired ones go");
        for i in 0..(MAX_PENDING + 10) {
            let until = now + 120_000 + i64::try_from(i).unwrap();
            remember(&mut pending, format!("k{i}"), ApprovalId::generate(), until);
        }
        assert_eq!(pending.len(), MAX_PENDING);
        assert!(
            !pending.contains_key("live"),
            "the first to expire goes first"
        );
        assert!(pending.contains_key(&format!("k{}", MAX_PENDING + 9)));
    }

    /// A log in memory, written as `klav-proxy` writes its log without
    /// `KLAV_LOG_FORMAT=json` (and without colors).
    #[derive(Clone, Default)]
    pub(crate) struct LogBuffer(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for LogBuffer {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl LogBuffer {
        pub(crate) fn subscriber(&self) -> impl tracing::Subscriber + Send + Sync + 'static {
            let writer = self.clone();
            tracing_subscriber::fmt()
                .with_writer(move || writer.clone())
                .with_ansi(false)
                .with_max_level(tracing::Level::INFO)
                .finish()
        }

        /// [`LogBuffer::subscriber`] at TRACE for Klav's own crates (INFO
        /// for the rest): the zero-logging tests read every line Klav
        /// writes, debug and trace included.
        pub(crate) fn verbose_subscriber(
            &self,
        ) -> impl tracing::Subscriber + Send + Sync + 'static {
            let writer = self.clone();
            tracing_subscriber::fmt()
                .with_writer(move || writer.clone())
                .with_ansi(false)
                .with_env_filter(tracing_subscriber::EnvFilter::new(
                    "info,klav_proxy=trace,klav_sdk=trace,klav_client=trace,klav_forward=trace,klav_core=trace",
                ))
                .finish()
        }

        pub(crate) fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap_or_else(|e| e.into_inner())).into_owned()
        }
    }

    /// The log lines `f` writes on this thread.
    fn logged(f: impl FnOnce()) -> String {
        let log = LogBuffer::default();
        tracing::subscriber::with_default(log.subscriber(), f);
        log.text()
    }

    /// What no line about a refused call may hold: the error's text (the
    /// server's words), and nothing of the request.
    const MARKER: &str = "MARKER-refused-0123456789";

    /// The one line `log_refused` writes for `e`, after the narrowing
    /// [`refused`] does, checked for what it must not hold.
    fn line_for(e: &ClientError, answer: ProxyError) -> String {
        let sandbox = klav_core::ids::SandboxId::generate();
        let out = logged(|| {
            log_refused(
                "northflank",
                "DELETE",
                Some(sandbox),
                e,
                Origin::Asked,
                &answer,
            )
        });
        assert_eq!(out.lines().count(), 1, "{out}");
        assert!(!out.contains(MARKER), "{out}");
        assert!(out.contains(&format!("sandbox=\"{sandbox}\"")), "{out}");
        assert!(out.contains(" method=DELETE "), "{out}");
        assert!(out.contains(" profile=\"northflank\""), "{out}");
        out.trim_end().to_owned()
    }

    #[test]
    fn a_call_outside_the_profile_has_its_own_line() {
        let denied = ClientError::Denied(MARKER.into());
        for (why, outside) in [
            (NotAllowed::OutsidePath, "path"),
            (NotAllowed::OutsideMethod, "method"),
            (NotAllowed::OutsideMethodOnPath, "method_on_path"),
        ] {
            let line = line_for(&denied, ProxyError::NotAllowed(why));
            assert!(line.contains(" WARN "), "{line}");
            assert!(
                line.contains("a call outside its profile was refused"),
                "{line}"
            );
            assert!(
                line.ends_with(&format!(" error=\"denied\" outside=\"{outside}\"")),
                "{line}"
            );
        }
        // The server's own kind stays on the line when the rules narrow
        // another refusal to "outside".
        for (e, error) in [
            (ClientError::NotFound(MARKER.into()), "not_found"),
            (ClientError::AccountDeleting(None), "other"),
        ] {
            let line = line_for(&e, ProxyError::NotAllowed(NotAllowed::OutsidePath));
            assert!(
                line.ends_with(&format!(" error=\"{error}\" outside=\"path\"")),
                "{line}"
            );
        }
        // Without the sandbox, from this machine, it says so too.
        let out = logged(|| {
            log_refused(
                "northflank",
                "GET",
                None,
                &denied,
                Origin::Asked,
                &ProxyError::NotAllowed(NotAllowed::OutsidePath),
            );
        });
        assert!(
            out.contains("a call outside its profile was refused"),
            "{out}"
        );
        assert!(!out.contains("sandbox="), "{out}");
    }

    #[test]
    fn a_refusal_for_another_reason_says_which() {
        let api = |status, code| ClientError::Api {
            status,
            code,
            message: MARKER.into(),
            current_version: None,
        };
        for (e, error, reason) in [
            (
                ClientError::Denied(MARKER.into()),
                "denied",
                "server_denied",
            ),
            (
                ClientError::NotFound(MARKER.into()),
                "not_found",
                "server_denied",
            ),
            (ClientError::AccountDeleting(None), "other", "server_denied"),
            (ClientError::Paused(None), "paused", "agents_paused"),
            (
                api(403, Some(klav_proto::ErrorCode::SandboxRevoked)),
                "other",
                "sandbox_revoked",
            ),
            (api(401, None), "other", "proxy_refused"),
        ] {
            // A refusal the grant does not explain stays `ServerDenied`.
            let line = line_for(&e, map_client_error(&e));
            assert!(line.contains(" WARN "), "{line}");
            assert!(line.contains("the server refused the call"), "{line}");
            assert!(
                line.ends_with(&format!(" error=\"{error}\" reason=\"{reason}\"")),
                "{line}"
            );
            assert!(!line.contains("outside"), "{line}");
        }
    }

    /// An item the proxy's grant does not have is the proxy's own
    /// refusal, before the server is asked: never "the server refused",
    /// and never "outside", whatever the rules narrow it to.
    #[test]
    fn an_item_not_in_the_grant_is_the_proxys_own_refusal() {
        let e = ClientError::NotFound(MARKER.into());
        for answer in [
            ProxyError::NotAllowed(NotAllowed::ServerDenied),
            ProxyError::NotAllowed(NotAllowed::OutsidePath),
        ] {
            let sandbox = klav_core::ids::SandboxId::generate();
            let out = logged(|| {
                log_refused(
                    "northflank",
                    "DELETE",
                    Some(sandbox),
                    &e,
                    Origin::NotInGrant,
                    &answer,
                );
            });
            let line = out.trim_end();
            assert_eq!(out.lines().count(), 1, "{out}");
            assert!(!out.contains(MARKER), "{out}");
            assert!(line.contains(" WARN "), "{line}");
            assert!(
                line.contains("the proxy's grant does not have this profile's credential"),
                "{line}"
            );
            assert!(!line.contains("server"), "{line}");
            assert!(!line.contains("outside"), "{line}");
            assert!(line.contains(&format!("sandbox=\"{sandbox}\"")), "{line}");
            assert!(
                line.ends_with(" error=\"not_found\" reason=\"not_in_grant\""),
                "{line}"
            );
        }
    }

    #[test]
    fn an_answer_that_could_not_be_verified_is_an_error() {
        for (e, error) in [
            (ClientError::Rollback(MARKER.into()), "rollback"),
            (ClientError::Security(MARKER.into()), "security"),
            (
                ClientError::Crypto(klav_core::crypto::CryptoError::Decryption),
                "crypto",
            ),
            (ClientError::Corrupt(MARKER.into()), "corrupt"),
        ] {
            let line = line_for(&e, map_client_error(&e));
            assert!(line.contains(" ERROR "), "{line}");
            assert!(
                line.contains("the server's answer could not be verified"),
                "{line}"
            );
            assert!(line.ends_with(&format!(" error=\"{error}\"")), "{line}");
        }
    }

    #[test]
    fn an_answer_that_could_not_be_used_says_so() {
        let e = ClientError::Api {
            status: 500,
            code: None,
            message: MARKER.into(),
            current_version: None,
        };
        let line = line_for(&e, map_client_error(&e));
        assert!(line.contains(" WARN "), "{line}");
        assert!(
            line.contains("the server's answer could not be used"),
            "{line}"
        );
        assert!(!line.contains("verified"), "{line}");
        assert!(line.ends_with(" error=\"other\""), "{line}");
        // A blob of a newer format (ADR 0057): this proxy needs an update.
        let e = ClientError::UnsupportedVersion(2);
        let line = line_for(&e, map_client_error(&e));
        assert!(line.contains(" WARN "), "{line}");
        assert!(line.ends_with(" error=\"unsupported_version\""), "{line}");
    }

    #[test]
    fn a_server_that_could_not_be_reached_says_so() {
        let e = ClientError::Network(MARKER.into());
        let line = line_for(&e, map_client_error(&e));
        assert!(line.contains(" WARN "), "{line}");
        assert!(line.contains("the server could not be reached"), "{line}");
        assert!(line.ends_with(" error=\"network\""), "{line}");
    }

    #[test]
    fn temporary_item_deadline_is_inclusive_and_permanent_items_have_none() {
        let expires = now_ms() + 60_000;
        assert!(temporary_item_deadline(None, now_ms()).is_ok_and(|d| d.is_none()));
        assert!(temporary_item_deadline(Some(expires), expires - 1).is_ok_and(|d| d.is_some()));
        assert!(temporary_item_deadline(Some(expires), expires).is_err());
        assert!(temporary_item_deadline(Some(expires), expires + 1).is_err());
    }
}
