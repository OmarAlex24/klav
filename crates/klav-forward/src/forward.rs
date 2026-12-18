//! The forwarder's two jobs (ADR 0036 §5, §7 mode (a), §10): claim the
//! sandbox once over the pinned channel, then relay every local connection
//! to the proxy over a channel connection of its own.
//!
//! A tool's call goes through as bytes: the proxy parses it, applies the
//! profile, and answers every refusal with its own `Klav-Error` JSON. The
//! forwarder answers by itself when dialing the channel fails (the stage's
//! `klav_channel_*` code) or a connected answer is lost
//! (`klav_proxy_unreachable`).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use klav_core::crypto::channel::TlsSigner;
use klav_core::crypto::sandbox::{PIN_LEN, SandboxPackage, URL_SCHEME};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::client::TlsStream;
use zeroize::Zeroizing;

use crate::channel::{ChannelDialError, ChannelDialErrorKind};
use crate::http::{self, Answer};

/// How long a connection to the proxy may take (TCP and the handshake).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the proxy may take to answer a claim: its own trip to Klav's
/// server takes up to 60 s.
pub const CLAIM_TIMEOUT: Duration = Duration::from_secs(90);
/// How long the proxy may take to answer a status.
pub const STATUS_TIMEOUT: Duration = Duration::from_secs(20);
/// How long a release may take in all, the connection included, tried
/// once (`klav-forward down`). Short on purpose: `down` may be the line
/// before `up` in a setup script, and must not hold it while the proxy is
/// away. The proxy ends the sandbox before it sends the end to Klav's
/// server, so a release cut off after its request left was most likely
/// done anyway, and `down` says it cannot tell.
pub const RELEASE_TIMEOUT: Duration = Duration::from_secs(10);
/// Channel connections at once for calls, below the proxy's 16 per key,
/// so [`STATUS_LANE`] and the status of `keep_alive` always find room.
pub const MAX_RELAYED: usize = 12;
/// Channel connections at once for `GET /_klav/status` (`klav-forward
/// status`), apart from the calls: a status never waits for a call.
pub const STATUS_LANE: usize = 2;
/// Local connections that may wait at once, for their first byte or for
/// a turn; one more gets `klav_forward_busy` at once.
pub const MAX_WAITING: usize = 64;
/// How long a local connection may stay silent before its first byte. It
/// holds no turn meanwhile; the proxy gives a request's head as long.
pub const FIRST_BYTE: Duration = Duration::from_secs(20);
/// How long a request waits for one of the [`MAX_RELAYED`] turns before it
/// gets `klav_forward_busy`.
pub const TURN_WAIT: Duration = Duration::from_secs(10);
/// How long a relayed connection may pass no byte in either direction.
/// Longer than the proxy can stay silent in a call: up to 60 s for Klav's
/// server and up to 600 s for the provider's headers (a profile's signed
/// `request_timeout_secs`, ADR 0058 §4), and longer than a stream's
/// silence (`STREAM_IDLE`, up to 600 s; its keepalives between events
/// pass bytes anyway). The same as the load balancer's idle timeout in
/// front of Klav Cloud's proxy. The proxy learns it from the claim
/// ([`CLAIM_RELAY_IDLE_SECS`]).
pub const RELAY_IDLE: Duration = Duration::from_secs(660);
/// What the claim says of [`RELAY_IDLE`] (`relay_idle_secs`, ADR 0058 §4):
/// the proxy then waits for a provider as long as the profile says, up to
/// 30 s less than this. A forwarder that says nothing (one from before)
/// gets at most 200 s.
pub const CLAIM_RELAY_IDLE_SECS: u64 = RELAY_IDLE.as_secs();
/// How often a running forwarder tells the proxy it is still there: the
/// proxy ends a sandbox after 1 hour with no call (ADR 0036 §5).
pub const KEEP_ALIVE: Duration = Duration::from_secs(5 * 60);

/// The sandbox the channel key is bound to, as the proxy says it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bound {
    /// Its ID.
    pub sandbox_id: String,
    /// Its issuer's label.
    pub label: String,
    /// The profiles its calls may use.
    pub profiles: Vec<String>,
    /// When it ends (Unix ms).
    pub expires_at: i64,
    /// The hosts mode (b) opens for it (ADR 0052 §1, §10): its profiles'
    /// upstreams (`host`, or `host:port` off 443) and tunnel hosts
    /// (`*.base` for one label). `None` from a proxy older than mode (b),
    /// which sends no such field; never written to `state.json`, whose
    /// `v: 1` an older forwarder reads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosts: Option<Vec<String>>,
    /// Its Postgres profiles (ADR 0052 §6), from a proxy with the Postgres
    /// proxy; never written to `state.json` either.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pg: Option<Vec<crate::pg::Listed>>,
}

impl Bound {
    /// The same sandbox without its mode (b) hosts and Postgres profiles:
    /// what `state.json` keeps.
    pub fn without_hosts(&self) -> Self {
        Self {
            hosts: None,
            pg: None,
            ..self.clone()
        }
    }

    /// Its profiles that serve HTTP: all but the Postgres ones.
    pub fn http_profiles(&self) -> Vec<String> {
        let pg = self.pg.as_deref().unwrap_or_default();
        self.profiles
            .iter()
            .filter(|p| !pg.iter().any(|l| &l.profile == *p))
            .cloned()
            .collect()
    }
}

/// A refusal, as the proxy (or the forwarder) words it (ADR 0036 §10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refusal {
    /// HTTP status.
    #[serde(skip)]
    pub status: u16,
    /// `klav_*` code.
    pub error: String,
    /// What happened, for the person.
    pub message: String,
    /// What the agent should do.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

/// The message and next step of `klav_proxy_unreachable` (ADR 0036 §10).
pub const UNREACHABLE_MESSAGE: &str = "Klav's credential proxy did not give a whole answer (the connection was lost or its answer was cut).";
/// See [`UNREACHABLE_MESSAGE`].
pub const UNREACHABLE_NEXT: &str = "Tell the person this exact message and stop. Do not retry in a loop and do not look for the token elsewhere.";

/// Only for transient dial failures, before any request could have left.
pub const DIAL_RETRY_NEXT: &str = "No request was sent. This may be transient. Wait a few seconds and retry once. If it fails again, tell the person this exact message and stop. Do not retry in a loop and do not look for the token elsewhere.";

/// The message and next step of `klav_forward_busy`.
pub const BUSY_MESSAGE: &str = "Klav's forwarder in this sandbox already has as many calls open as it relays at once, and this one waited too long for a turn.";
/// See [`BUSY_MESSAGE`].
pub const BUSY_NEXT: &str = "Wait a few seconds and try again, with fewer calls at once. Close connections a tool keeps open and idle. Do not start another klav-forward.";

impl Refusal {
    /// Every turn is taken (the forwarder's own answer).
    pub fn busy() -> Self {
        Self {
            status: 503,
            error: "klav_forward_busy".into(),
            message: BUSY_MESSAGE.into(),
            next: Some(BUSY_NEXT.into()),
        }
    }

    /// The proxy could not be reached after a connection was made, or its
    /// answer was lost. Dial failures use [`Refusal::dial`], which says
    /// which stage failed.
    pub fn unreachable() -> Self {
        Self {
            status: 503,
            error: "klav_proxy_unreachable".into(),
            message: UNREACHABLE_MESSAGE.into(),
            next: Some(UNREACHABLE_NEXT.into()),
        }
    }

    /// Dialing the proxy failed before any byte of a request could be
    /// sent. `hosted` only chooses whether the message names Klav Cloud: a
    /// hosted failure never blames a person's sleeping Mac.
    pub fn dial(error: &ChannelDialError, hosted: bool) -> Self {
        let subject = if hosted {
            "Klav Cloud's credential proxy"
        } else {
            "Klav's credential proxy"
        };
        let message = match error.kind() {
            ChannelDialErrorKind::DnsResolution => format!(
                "The address of {subject} could not be resolved to an IP address. No request was sent."
            ),
            ChannelDialErrorKind::TcpConnectTimeout if hosted => format!(
                "{subject} did not answer the TCP connection in time. No request was sent, and the peer's key was never checked."
            ),
            ChannelDialErrorKind::TcpConnectTimeout => format!(
                "{subject} did not answer the TCP connection in time. Its host may be down or unreachable from this sandbox; if it runs on a Mac, that Mac may be asleep. No request was sent."
            ),
            ChannelDialErrorKind::TcpConnect if hosted => format!(
                "The TCP connection to {subject} was refused or failed before TLS started. No request was sent, and the peer's key was never checked."
            ),
            ChannelDialErrorKind::TcpConnect => format!(
                "The TCP connection to {subject} was refused or failed before TLS started. The proxy may not be listening there, or the network path from this sandbox may be down. No request was sent."
            ),
            ChannelDialErrorKind::TlsHandshakeTimeout => format!(
                "TCP reached {subject}, but its TLS handshake did not finish in time. No request was sent, and the peer's key was neither verified nor rejected."
            ),
            ChannelDialErrorKind::TlsPinMismatch => format!(
                "{subject} answered TLS, but TLS verification rejected its key: it is not the key this sandbox's package pins. Another service or an interception may be answering at that address. No request was sent."
            ),
            ChannelDialErrorKind::TlsHandshake => format!(
                "TCP reached {subject}, but the channel's TLS handshake failed before the peer could be trusted. No request was sent."
            ),
        };
        Self {
            status: 503,
            error: error.kind().refusal_code().into(),
            message,
            next: Some(if error.kind().is_transient() {
                DIAL_RETRY_NEXT.into()
            } else {
                UNREACHABLE_NEXT.into()
            }),
        }
    }

    /// Worth trying again with the same secret: the proxy or its server
    /// did not answer, or another attempt of this key is on its way.
    pub fn retryable(&self) -> bool {
        matches!(
            self.error.as_str(),
            "klav_proxy_unreachable"
                | "klav_server_unreachable"
                | "klav_rate_limited"
                | "klav_channel_dns_failed"
                | "klav_channel_tcp_timeout"
                | "klav_channel_tcp_failed"
                | "klav_channel_tls_timeout"
                | "klav_channel_tls_failed"
        )
    }

    /// A refusal from the proxy's answer.
    pub fn of(answer: &Answer) -> Self {
        let mut refusal: Refusal =
            serde_json::from_slice(&answer.body).unwrap_or_else(|_| Refusal {
                status: 0,
                error: answer
                    .header("klav-error")
                    .unwrap_or("klav_proxy_unreachable")
                    .to_owned(),
                message: format!(
                    "The proxy answered {} without an explanation.",
                    answer.status
                ),
                next: None,
            });
        refusal.status = answer.status;
        refusal
    }
}

/// The server name a forwarder before ADR 0051's layer 3 sent whatever the
/// URL: the pin, not the name, authenticated the proxy. Still what goes
/// out when the URL's host is not a valid DNS name.
pub const LEGACY_SERVER_NAME: &str = "klav-proxy";

/// The TLS server name for a proxy at `address` (`HOST:PORT`): the URL's
/// host, so Klav Cloud's hosted proxy can pick the account's key by SNI
/// (`a<agent_id>.proxy.klav.dev`, ADR 0051 §3.4). An IP literal (`[::1]:443`
/// or `127.0.0.1:443`) becomes an IP name, for which rustls sends no SNI; a
/// host that is not a valid name falls back to [`LEGACY_SERVER_NAME`]. A
/// self-hosted proxy ignores SNI, so nothing changes for it.
pub fn server_name_for(address: &str) -> ServerName<'static> {
    let host = if let Some(rest) = address.strip_prefix('[') {
        rest.split_once(']').map(|(host, _)| host)
    } else {
        address.rsplit_once(':').map(|(host, _)| host)
    };
    host.filter(|h| !h.is_empty())
        .and_then(|h| ServerName::try_from(h.to_ascii_lowercase()).ok())
        .unwrap_or_else(|| ServerName::try_from(LEGACY_SERVER_NAME).expect("a valid name"))
}

/// Whether `name` has the shape of an account's channel at Klav Cloud:
/// `a<32 hex of the proxy agent id>.<endpoint>`. Only the wording uses it;
/// trust still comes from the pin alone.
fn hosted_channel_name(name: &ServerName<'static>) -> bool {
    let ServerName::DnsName(host) = name else {
        return false;
    };
    let Some((first, domain)) = host.as_ref().split_once('.') else {
        return false;
    };
    !domain.is_empty()
        && first.len() == 33
        && first.starts_with('a')
        && first[1..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// The proxy, as the package names it, and the channel key.
pub struct Proxy {
    config: Arc<rustls::ClientConfig>,
    address: String,
    name: ServerName<'static>,
    hosted: bool,
}

impl Proxy {
    /// The proxy at `url` (`tls://HOST:PORT`), pinned to `pin`, with the
    /// channel key `signer`.
    pub fn new(url: &str, pin: [u8; PIN_LEN], signer: TlsSigner) -> Result<Self, String> {
        let address = url
            .strip_prefix(URL_SCHEME)
            .ok_or_else(|| "the proxy address is not tls://host:port".to_owned())?;
        let config = crate::channel::client_config(signer, pin)
            .map_err(|e| format!("channel configuration: {e}"))?;
        let name = server_name_for(address);
        Ok(Self {
            config: Arc::new(config),
            address: address.to_owned(),
            hosted: hosted_channel_name(&name),
            name,
        })
    }

    /// [`Proxy::new`] sending `name` as SNI whatever the URL: what a
    /// forwarder before ADR 0051's layer 3 did with [`LEGACY_SERVER_NAME`]
    /// (tests of the hosted proxy check it fails closed).
    pub fn with_server_name(mut self, name: ServerName<'static>) -> Self {
        self.name = name;
        self
    }

    /// A new channel connection, with TCP keepalive
    /// ([`crate::keepalive`]): a call may wait minutes for its first byte.
    /// Every failure is logged here as one non-secret line; the caller
    /// turns it into the refusal its own API owes.
    pub async fn connect(&self) -> Result<TlsStream<TcpStream>, ChannelDialError> {
        crate::channel::dial_channel(
            &self.address,
            self.name.clone(),
            Arc::clone(&self.config),
            CONNECT_TIMEOUT,
        )
        .await
        .inspect_err(|e| tracing_line(&e.log_line()))
    }

    /// The refusal this proxy owes for a dial failure.
    pub(crate) fn dial_refusal(&self, error: &ChannelDialError) -> Refusal {
        Refusal::dial(error, self.hosted)
    }

    /// One request of the forwarder's own, read to the end.
    async fn request(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        wait: Duration,
    ) -> Result<Answer, Refusal> {
        self.request_noting(method, path, body, wait, &AtomicBool::new(false))
            .await
    }

    /// [`Proxy::request`], setting `sent` just before the first byte of the
    /// request is written: until then only the TCP connection and the TLS
    /// handshake ran (no early data), and the proxy has nothing to act on.
    async fn request_noting(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        wait: Duration,
        sent: &AtomicBool,
    ) -> Result<Answer, Refusal> {
        let run = async {
            let mut tls = self.connect().await.map_err(|e| self.dial_refusal(&e))?;
            let mut req = Zeroizing::new(
                format!(
                    "{method} {path} HTTP/1.1\r\nhost: klav-proxy\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                )
                .into_bytes(),
            );
            req.extend_from_slice(body);
            sent.store(true, Ordering::SeqCst);
            tls.write_all(&req)
                .await
                .map_err(|_| Refusal::unreachable())?;
            tls.flush().await.map_err(|_| Refusal::unreachable())?;
            http::read_answer(&mut tls)
                .await
                .map_err(|_| Refusal::unreachable())
        };
        tokio::time::timeout(wait, run)
            .await
            .map_err(|_| Refusal::unreachable())?
    }

    /// Claims the sandbox with its one-time secret, once.
    pub async fn claim(&self, package: &SandboxPackage) -> Result<Bound, Refusal> {
        self.claim_noting(package, &AtomicBool::new(false)).await
    }

    /// [`Proxy::claim`], setting `sent` once a byte of the claim's request
    /// may have left (see [`Proxy::request_noting`]).
    async fn claim_noting(
        &self,
        package: &SandboxPackage,
        sent: &AtomicBool,
    ) -> Result<Bound, Refusal> {
        let body = claim_body(package, Some(CLAIM_RELAY_IDLE_SECS));
        let answer = self
            .request_noting("POST", "/_klav/claim", &body, CLAIM_TIMEOUT, sent)
            .await?;
        // A proxy from before ADR 0058 reads the claim strictly and
        // refuses `relay_idle_secs` as malformed, before it looks at the
        // secret or the sandbox: nothing was spent, and the same claim
        // without it goes through (that proxy waits 120 s for a provider
        // by default, well inside [`RELAY_IDLE`]).
        if answer.status == 400 && Refusal::of(&answer).error == "klav_bad_request" {
            let body = claim_body(package, None);
            let answer = self
                .request_noting("POST", "/_klav/claim", &body, CLAIM_TIMEOUT, sent)
                .await?;
            return bound_of(&answer);
        }
        bound_of(&answer)
    }

    /// Claims the sandbox, trying again while the refusal says to (the
    /// proxy or its server down, another attempt on its way) until
    /// `deadline`. The secret stays in memory meanwhile (ADR 0036 §5).
    /// `sent` turns true once any attempt may have written a byte of its
    /// request; while it is false, the package was not used.
    pub async fn claim_until(
        &self,
        package: &SandboxPackage,
        deadline: tokio::time::Instant,
        sent: &AtomicBool,
    ) -> Result<Bound, Refusal> {
        let mut wait = Duration::from_secs(1);
        loop {
            match self.claim_noting(package, sent).await {
                Err(refusal)
                    if refusal.retryable() && tokio::time::Instant::now() + wait < deadline =>
                {
                    tokio::time::sleep(wait).await;
                    wait = (wait * 2).min(Duration::from_secs(10));
                }
                other => return other,
            }
        }
    }

    /// Ends the sandbox the key is bound to, with `released` (`POST
    /// /_klav/release`): what `klav-forward down` does before it stops.
    /// `Ok(logged)` says whether Klav's server already has the end. `sent`
    /// turns true once a byte of the request may have left: while it is
    /// false, the proxy got nothing and the sandbox was not released.
    pub async fn release(&self, sent: &AtomicBool) -> Result<bool, Refusal> {
        let answer = self
            .request_noting("POST", "/_klav/release", b"", RELEASE_TIMEOUT, sent)
            .await?;
        if answer.status != 200 {
            return Err(Refusal::of(&answer));
        }
        let logged = serde_json::from_slice::<serde_json::Value>(&answer.body)
            .ok()
            .and_then(|v| v.get("logged").and_then(serde_json::Value::as_bool))
            .unwrap_or(false);
        Ok(logged)
    }

    /// The sandbox the key is bound to (it counts as activity).
    pub async fn status(&self) -> Result<Bound, Refusal> {
        let answer = self
            .request("GET", "/_klav/status", b"", STATUS_TIMEOUT)
            .await?;
        bound_of(&answer)
    }
}

fn bound_of(answer: &Answer) -> Result<Bound, Refusal> {
    if answer.status == 200 {
        serde_json::from_slice(&answer.body).map_err(|_| Refusal {
            status: answer.status,
            error: "klav_proxy_unreachable".into(),
            message: "The proxy's answer could not be read.".into(),
            next: Some(UNREACHABLE_NEXT.into()),
        })
    } else {
        Err(Refusal::of(answer))
    }
}

/// The body of `POST /_klav/claim`, built in one zeroized buffer: the
/// secret is never in a `String` or a JSON value (base64url needs no
/// escaping). With `relay_idle_secs`, the forwarder's own idle limit
/// (ADR 0058 §4).
fn claim_body(package: &SandboxPackage, relay_idle_secs: Option<u64>) -> Zeroizing<Vec<u8>> {
    let mut body = Zeroizing::new(Vec::with_capacity(192));
    body.extend_from_slice(b"{\"sandbox_id\":\"");
    body.extend_from_slice(package.sandbox_id.to_string().as_bytes());
    body.extend_from_slice(b"\",\"secret\":\"");
    base64url_into(package.secret.expose(), &mut body);
    body.push(b'"');
    if let Some(secs) = relay_idle_secs {
        body.extend_from_slice(b",\"relay_idle_secs\":");
        body.extend_from_slice(secs.to_string().as_bytes());
    }
    body.push(b'}');
    body
}

/// Appends `bytes` as unpadded base64url, the proxy's text form of the
/// secret (`Blob`), to `out`: no intermediate copy outside `out`.
fn base64url_into(bytes: &[u8], out: &mut Vec<u8>) {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]);
        }
    }
}

/// How the relay holds local connections; [`RelayLimits::default`] is
/// the constants above, and tests use shorter ones.
#[derive(Debug, Clone, Copy)]
pub struct RelayLimits {
    /// [`MAX_RELAYED`].
    pub max_relayed: usize,
    /// [`MAX_WAITING`].
    pub max_waiting: usize,
    /// [`FIRST_BYTE`].
    pub first_byte: Duration,
    /// [`TURN_WAIT`].
    pub turn_wait: Duration,
    /// [`RELAY_IDLE`].
    pub idle: Duration,
}

impl Default for RelayLimits {
    fn default() -> Self {
        Self {
            max_relayed: MAX_RELAYED,
            max_waiting: MAX_WAITING,
            first_byte: FIRST_BYTE,
            turn_wait: TURN_WAIT,
            idle: RELAY_IDLE,
        }
    }
}

/// Relays every connection on `listener` to the proxy, each over a
/// channel connection of its own, with [`RelayLimits::default`].
pub async fn serve(listener: TcpListener, proxy: Arc<Proxy>) {
    serve_with(listener, proxy, RelayLimits::default()).await;
}

/// [`serve`] with `limits`. A connection waits for its first byte without
/// a turn; `GET /_klav/status` then takes one of the [`STATUS_LANE`], any
/// other request one of `max_relayed`. Past `max_waiting`, or after
/// `turn_wait`, it gets `klav_forward_busy`: never a hang.
pub async fn serve_with(listener: TcpListener, proxy: Arc<Proxy>, limits: RelayLimits) {
    let calls = Arc::new(tokio::sync::Semaphore::new(limits.max_relayed));
    serve_sharing(listener, proxy, limits, calls).await;
}

/// [`serve_with`], taking its call turns from `calls`: the forwarder's
/// `max_relayed` channel connections, which mode (b)'s intercepted
/// connections share ([`crate::mode_b::serve`]), so both together stay
/// below the proxy's cap per key (ADR 0052 §4).
pub async fn serve_sharing(
    listener: TcpListener,
    proxy: Arc<Proxy>,
    limits: RelayLimits,
    calls: Arc<tokio::sync::Semaphore>,
) {
    serve_sharing_profiles(listener, proxy, limits, calls, Arc::new(BTreeSet::new())).await;
}

/// [`serve_sharing`] with the sandbox's profile names for cut diagnostics.
pub async fn serve_sharing_profiles(
    listener: TcpListener,
    proxy: Arc<Proxy>,
    limits: RelayLimits,
    calls: Arc<tokio::sync::Semaphore>,
    profiles: Arc<BTreeSet<String>>,
) {
    let statuses = Arc::new(tokio::sync::Semaphore::new(STATUS_LANE));
    let waiting = Arc::new(tokio::sync::Semaphore::new(limits.max_waiting));
    // Connections past `max_waiting` being answered and closed, each for
    // [`DRAIN`] at most.
    let refusing = Arc::new(tokio::sync::Semaphore::new(limits.max_waiting));
    loop {
        let Ok((local, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let Ok(waits) = Arc::clone(&waiting).try_acquire_owned() else {
            match Arc::clone(&refusing).try_acquire_owned() {
                // Answered and closed as any refusal: what the caller sent
                // is read away first, so the close does not reset the
                // answer away.
                Ok(refusal) => {
                    tokio::spawn(async move {
                        answer_and_close(local, &busy_answer()).await;
                        drop(refusal);
                    });
                }
                // A flood past both: the answer without waiting (it fits in
                // the socket's buffer), and a close that may reset it.
                Err(_) => {
                    let _ = local.try_write(&busy_answer());
                }
            }
            continue;
        };
        let (proxy, calls, statuses, profiles) = (
            Arc::clone(&proxy),
            Arc::clone(&calls),
            Arc::clone(&statuses),
            Arc::clone(&profiles),
        );
        tokio::spawn(async move {
            let Some(status) = first_bytes(&local, limits.first_byte).await else {
                return;
            };
            let lane = if status { statuses } else { calls };
            let turn = tokio::time::timeout(limits.turn_wait, lane.acquire_owned()).await;
            drop(waits);
            let Ok(Ok(turn)) = turn else {
                answer_and_close(local, &busy_answer()).await;
                return;
            };
            relay(local, &proxy, limits.idle, turn, profiles).await;
        });
    }
}

/// The forwarder's `klav_forward_busy` answer.
pub(crate) fn busy_answer() -> Vec<u8> {
    let r = Refusal::busy();
    http::error_answer(
        r.status,
        "Service Unavailable",
        &r.error,
        &serde_json::to_value(&r).expect("json"),
    )
}

/// How long a closing local connection reads and drops what its caller
/// still sends.
const DRAIN: Duration = Duration::from_secs(1);

/// Writes the forwarder's own answer and closes: its sending side first,
/// then what the caller still sends is read and dropped for a moment
/// ([`drain`]), so the close does not reset the connection before the
/// caller reads it.
pub(crate) async fn answer_and_close(mut local: TcpStream, answer: &[u8]) {
    let done = async {
        local.write_all(answer).await?;
        local.shutdown().await
    };
    let Ok(Ok(())) = tokio::time::timeout(DRAIN, done).await else {
        return;
    };
    drain(&mut local).await;
}

/// Reads and drops what the caller still sends, until it closes its side
/// or [`DRAIN`] passes. A socket closed with unread input is reset, and a
/// reset can take away the answer the caller has not read yet.
async fn drain<R: tokio::io::AsyncRead + Unpin>(local: &mut R) {
    use tokio::io::AsyncReadExt;
    let read = async {
        let mut sink = [0u8; 16 * 1024];
        while local.read(&mut sink).await.is_ok_and(|n| n > 0) {}
    };
    let _ = tokio::time::timeout(DRAIN, read).await;
}

/// Waits up to `deadline` for a connection's first bytes, without reading
/// them: `Some(true)` for `GET /_klav/status`, `Some(false)` for anything
/// else, `None` if it closed or stayed silent.
async fn first_bytes(local: &TcpStream, deadline: Duration) -> Option<bool> {
    const STATUS: &[u8] = b"GET /_klav/status";
    let peek = async {
        let mut seen = [0u8; STATUS.len()];
        loop {
            let n = local.peek(&mut seen).await.ok()?;
            if n == 0 {
                return None;
            }
            if !STATUS.starts_with(&seen[..n]) {
                return Some(false);
            }
            if n == STATUS.len() {
                return Some(true);
            }
            // Part of the line: `peek` would return the same bytes at once.
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(deadline, peek).await.ok().flatten()
}

/// One local connection: its bytes to the proxy and back, or the
/// forwarder's own `klav_proxy_unreachable`. `turn` goes back as soon as
/// the channel connection is closed (or, with no proxy, once the caller's
/// request head is read), before the local one is drained.
async fn relay(
    mut local: TcpStream,
    proxy: &Proxy,
    idle: Duration,
    turn: tokio::sync::OwnedSemaphorePermit,
    profiles: Arc<BTreeSet<String>>,
) {
    let _ = local.set_nodelay(true);
    match proxy.connect().await {
        Ok(remote) => pump_profiles(local, remote, idle, Some(turn), Some(profiles)).await,
        Err(e) => {
            // Answer the request the caller sent, so the tool shows why.
            // The turn stays taken while the head is awaited: connections
            // that never finish theirs are then no more than the turns.
            let head =
                tokio::time::timeout(Duration::from_secs(5), http::read_head(&mut local)).await;
            drop(turn);
            if let Ok(Some(_)) = head {
                let r = proxy.dial_refusal(&e);
                let answer = http::error_answer(
                    r.status,
                    "Service Unavailable",
                    &r.error,
                    &serde_json::to_value(&r).expect("json"),
                );
                answer_and_close(local, &answer).await;
            } else {
                let _ = local.shutdown().await;
            }
        }
    }
}

/// What the relay may say about one HTTP exchange without keeping or
/// logging any bytes: the profile only when it is one the proxy claimed
/// for this sandbox (never caller-controlled text), whether the request is
/// `HEAD`, and how far the response framing got. Headers, tokens and
/// bodies are read only to count framing and are never logged.
/// HTTP/1.1 pipelining (sending a second request before the first response
/// completes) is not tracked.
struct ExchangeWatch {
    profiles: Arc<BTreeSet<String>>,
    request_line: Vec<u8>,
    request_done: bool,
    head_request: bool,
    rearmed: bool,
    profile: Option<String>,
    response: ResponseWatch,
}

impl ExchangeWatch {
    fn new(profiles: Arc<BTreeSet<String>>) -> Self {
        Self {
            profiles,
            request_line: Vec::new(),
            request_done: false,
            head_request: false,
            rearmed: false,
            profile: None,
            response: ResponseWatch::default(),
        }
    }

    fn request(&mut self, bytes: &[u8]) {
        if self.request_done || matches!(self.response.state, ResponseState::Unknown) {
            return;
        }
        let newline = bytes.iter().position(|b| *b == b'\n');
        let take = newline.map_or(bytes.len(), |n| n + 1);
        self.request_line.extend_from_slice(&bytes[..take]);
        if self.rearmed && !looks_like_http1_request_line_prefix(&self.request_line) {
            // Leftover body bytes from an early refusal on a kept-alive
            // connection are not a second request; claim nothing further.
            self.request_done = true;
            self.request_line.clear();
            self.response.state = ResponseState::Unknown;
            return;
        }
        if newline.is_none() && self.request_line.len() <= http::MAX_HEAD {
            return;
        }
        self.request_done = true;
        let line = std::str::from_utf8(&self.request_line)
            .ok()
            .map(str::to_owned);
        // The line is bounded and parsed here; nothing of the headers is
        // retained, even when the line itself is malformed.
        self.request_line.clear();
        let Some(line) = line else {
            if self.rearmed {
                self.response.state = ResponseState::Unknown;
            }
            return;
        };
        let mut parts = line.split_whitespace();
        let (Some(method), Some(path), Some(version), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            if self.rearmed {
                self.response.state = ResponseState::Unknown;
            }
            return;
        };
        if self.rearmed && !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
            self.response.state = ResponseState::Unknown;
            return;
        }
        self.head_request = method.eq_ignore_ascii_case("head");
        let segment = path
            .strip_prefix('/')
            .unwrap_or_default()
            .split(['/', '?'])
            .next()
            .unwrap_or_default();
        let valid = !segment.is_empty()
            && segment.len() <= 64
            && segment.bytes().enumerate().all(|(i, b)| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || (i != 0 && (b == b'-' || b == b'_'))
            });
        if valid && self.profiles.contains(segment) {
            self.profile = Some(segment.to_owned());
        }
    }

    fn response(&mut self, bytes: &[u8]) {
        self.response.push(bytes, self.head_request);
    }

    fn can_rearm(&self) -> bool {
        self.response.complete() && !self.response.connection_close
    }

    fn reset(&mut self) {
        let mut next = Self::new(Arc::clone(&self.profiles));
        next.rearmed = true;
        *self = next;
    }

    /// Where a remote end cuts the response, or `None` when it is complete,
    /// idle between exchanges (no byte of a next request or response seen),
    /// or its framing is one this diagnostic does not claim to know.
    fn cut_at(&self, clean_eof: bool) -> Option<&'static str> {
        let idle = !self.request_done
            && self.request_line.is_empty()
            && self.response.head.is_empty()
            && matches!(self.response.state, ResponseState::Start);
        if idle {
            return None;
        }
        self.response.cut_at(clean_eof)
    }

    fn profile(&self) -> &str {
        self.profile.as_deref().unwrap_or("unknown")
    }
}

/// Whether `bytes` can still be the start of an HTTP/1.x request line
/// (`METHOD SP target SP HTTP/1.x\r?\n`). Used only after a keep-alive reset
/// so leftover upload body bytes after an early refusal are never mistaken
/// for a new request.
fn looks_like_http1_request_line_prefix(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return true;
    }
    let line = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return false;
    }
    let mut parts = line.split(|&b| b == b' ');
    let method = parts.next().unwrap_or_default();
    if method.is_empty() || method.len() > 16 || !method.iter().all(u8::is_ascii_uppercase) {
        return false;
    }
    let Some(target) = parts.next() else {
        return true;
    };
    if target.is_empty() {
        return parts.next().is_none();
    }
    if !matches!(target[0], b'/' | b'*' | b'h' | b'H')
        || !target.iter().all(|&b| (0x21..=0x7e).contains(&b))
    {
        return false;
    }
    let Some(version) = parts.next() else {
        return true;
    };
    if parts.next().is_some() {
        return false;
    }
    b"HTTP/1.1".starts_with(version) || b"HTTP/1.0".starts_with(version)
}

#[derive(Default)]
struct ResponseWatch {
    head: Vec<u8>,
    state: ResponseState,
    connection_close: bool,
}

impl ResponseWatch {
    fn push(&mut self, bytes: &[u8], head_request: bool) {
        if matches!(self.state, ResponseState::Start) {
            self.head.extend_from_slice(bytes);
            if let Some(end) = self.head.windows(4).position(|w| w == b"\r\n\r\n") {
                let rest = self.head.split_off(end + 4);
                let parsed = HeadParse::of_head(&self.head, head_request);
                self.head.clear();
                match parsed {
                    HeadParse::Interim => {
                        self.state = ResponseState::Start;
                        self.push(&rest, head_request);
                    }
                    HeadParse::Final {
                        state,
                        connection_close,
                    } => {
                        self.state = state;
                        self.connection_close = connection_close;
                        self.push_body(&rest);
                    }
                }
                return;
            } else {
                if self.head.len() > http::MAX_HEAD {
                    self.state = ResponseState::Unknown;
                }
                return;
            }
        }
        self.push_body(bytes);
    }

    fn push_body(&mut self, bytes: &[u8]) {
        match &mut self.state {
            ResponseState::Fixed { remaining } => {
                *remaining = remaining.saturating_sub(bytes.len());
                if *remaining == 0 {
                    self.state = ResponseState::Complete;
                }
            }
            ResponseState::Chunked(chunked) => chunked.push(bytes),
            ResponseState::Start
            | ResponseState::CloseDelimited
            | ResponseState::Complete
            | ResponseState::Unknown => {}
        }
    }

    fn complete(&self) -> bool {
        matches!(&self.state, ResponseState::Complete)
            || matches!(&self.state, ResponseState::Chunked(c) if c.stage == ChunkStage::Done)
    }

    fn cut_at(&self, clean_eof: bool) -> Option<&'static str> {
        match &self.state {
            ResponseState::Start => Some("response_head"),
            ResponseState::Fixed { .. } => Some("fixed_length_body"),
            ResponseState::Chunked(c) if c.stage == ChunkStage::Done => None,
            ResponseState::Chunked(c) => Some(c.stage()),
            ResponseState::CloseDelimited => (!clean_eof).then_some("close_delimited_body"),
            ResponseState::Complete | ResponseState::Unknown => None,
        }
    }
}

#[derive(Default)]
enum ResponseState {
    #[default]
    Start,
    Fixed {
        remaining: usize,
    },
    Chunked(ChunkedWatch),
    CloseDelimited,
    Complete,
    Unknown,
}

enum HeadParse {
    Interim,
    Final {
        state: ResponseState,
        connection_close: bool,
    },
}

impl HeadParse {
    fn of_head(head: &[u8], head_request: bool) -> Self {
        let Ok(text) = std::str::from_utf8(head) else {
            return Self::Final {
                state: ResponseState::Unknown,
                connection_close: false,
            };
        };
        let mut lines = text.split("\r\n");
        let Some(status) = lines
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|status| status.parse::<u16>().ok())
        else {
            return Self::Final {
                state: ResponseState::Unknown,
                connection_close: false,
            };
        };
        if (100..200).contains(&status) {
            return if status == 101 {
                // Switching Protocols is final; what follows is no longer
                // HTTP response framing this watcher can know.
                Self::Final {
                    state: ResponseState::Unknown,
                    connection_close: true,
                }
            } else {
                Self::Interim
            };
        }
        let mut chunked = false;
        let mut length = None;
        let mut connection_close = false;
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim();
            if name.eq_ignore_ascii_case("transfer-encoding") {
                chunked = value
                    .split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case("chunked"));
            } else if name.eq_ignore_ascii_case("content-length") {
                length = value.parse::<usize>().ok();
            } else if name.eq_ignore_ascii_case("connection")
                && value
                    .split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case("close"))
            {
                connection_close = true;
            }
        }
        if head_request || status == 204 || status == 304 {
            return Self::Final {
                state: ResponseState::Complete,
                connection_close,
            };
        }
        let state = if chunked {
            ResponseState::Chunked(ChunkedWatch::default())
        } else if let Some(remaining) = length {
            if remaining == 0 {
                ResponseState::Complete
            } else {
                ResponseState::Fixed { remaining }
            }
        } else {
            connection_close = true;
            ResponseState::CloseDelimited
        };
        Self::Final {
            state,
            connection_close,
        }
    }
}

#[derive(Default)]
struct ChunkedWatch {
    stage: ChunkStage,
    line: Vec<u8>,
    data_left: usize,
    tail: Vec<u8>,
    bad: bool,
}

impl ChunkedWatch {
    fn push(&mut self, bytes: &[u8]) {
        let mut pos = 0;
        while pos < bytes.len() && !self.bad && self.stage != ChunkStage::Done {
            match self.stage {
                ChunkStage::Size | ChunkStage::Trailers => {
                    let end = bytes[pos..]
                        .iter()
                        .position(|b| *b == b'\n')
                        .map_or(bytes.len(), |n| pos + n + 1);
                    self.line.extend_from_slice(&bytes[pos..end]);
                    pos = end;
                    if self.line.len() > 1024 {
                        self.bad = true;
                    } else if self.line.ends_with(b"\n") {
                        self.line_complete();
                    }
                }
                ChunkStage::Data => {
                    let take = self.data_left.min(bytes.len() - pos);
                    self.data_left -= take;
                    pos += take;
                    if self.data_left == 0 {
                        self.stage = ChunkStage::DataEnd;
                    }
                }
                ChunkStage::DataEnd => {
                    let take = (2 - self.tail.len()).min(bytes.len() - pos);
                    self.tail.extend_from_slice(&bytes[pos..pos + take]);
                    pos += take;
                    if self.tail.len() == 2 {
                        if self.tail == b"\r\n" {
                            self.tail.clear();
                            self.stage = ChunkStage::Size;
                        } else {
                            self.bad = true;
                        }
                    }
                }
                ChunkStage::Done => {}
            }
        }
    }

    fn line_complete(&mut self) {
        let mut line = self.line.as_slice();
        if let Some(rest) = line.strip_suffix(b"\n") {
            line = rest;
        }
        if let Some(rest) = line.strip_suffix(b"\r") {
            line = rest;
        }
        match self.stage {
            ChunkStage::Size => {
                let Some(size) = std::str::from_utf8(line)
                    .ok()
                    .and_then(|line| line.split(';').next())
                    .and_then(|hex| usize::from_str_radix(hex.trim(), 16).ok())
                else {
                    self.bad = true;
                    return;
                };
                self.line.clear();
                self.stage = if size == 0 {
                    ChunkStage::Trailers
                } else {
                    self.data_left = size;
                    ChunkStage::Data
                };
            }
            ChunkStage::Trailers => {
                if line.is_empty() {
                    self.stage = ChunkStage::Done;
                } else if line.len() > 1024 {
                    self.bad = true;
                }
                self.line.clear();
            }
            _ => self.bad = true,
        }
    }

    fn stage(&self) -> &'static str {
        if self.bad {
            return "malformed_chunked_body";
        }
        match self.stage {
            ChunkStage::Size => "chunked_size",
            ChunkStage::Data => "chunked_body",
            ChunkStage::DataEnd => "chunked_body_end",
            ChunkStage::Trailers => "chunked_trailers",
            ChunkStage::Done => "complete",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum ChunkStage {
    #[default]
    Size,
    Data,
    DataEnd,
    Trailers,
    Done,
}

/// Logs the proxy's end of a response that the watcher knows is not whole.
/// The line has only an allow-listed profile name and static or OS-error
/// kinds: never a header, a token or a byte of the response.
fn log_response_cut(
    watch: Option<&ExchangeWatch>,
    reason: &str,
    io: Option<std::io::ErrorKind>,
    clean_eof: bool,
) {
    let Some(watch) = watch else {
        return;
    };
    let Some(at) = watch.cut_at(clean_eof) else {
        return;
    };
    let kind = io
        .map(|kind| format!(" kind={}", crate::channel::io_kind_name(kind)))
        .unwrap_or_default();
    tracing_line(&format!(
        "relay cut: profile={} reason={reason}{kind} at={at}",
        watch.profile()
    ));
}

/// The bytes of one connection, both ways, until the proxy closes its
/// side (the local side is closed right after, whatever the caller does)
/// or no byte passes either way for `idle`. A caller that closes its
/// sending side still gets the rest of the answer: the proxy is told (its
/// channel takes half-closed connections) and closes after answering.
/// At the end, the channel connection closes and `turn` goes back first;
/// then what the caller still sends is read away ([`drain`]) so the
/// local close does not reset the answer.
pub(crate) async fn pump<L, R>(
    local: L,
    remote: R,
    idle: Duration,
    turn: Option<tokio::sync::OwnedSemaphorePermit>,
) where
    L: tokio::io::AsyncRead + tokio::io::AsyncWrite,
    R: tokio::io::AsyncRead + tokio::io::AsyncWrite,
{
    pump_profiles(local, remote, idle, turn, None).await;
}

/// [`pump`], with the profile names mode (a) may safely name in a cut
/// diagnostic. Other byte relays pass `None`: their bytes are not an HTTP
/// response this diagnostic understands.
async fn pump_profiles<L, R>(
    local: L,
    remote: R,
    idle: Duration,
    turn: Option<tokio::sync::OwnedSemaphorePermit>,
    profiles: Option<Arc<BTreeSet<String>>>,
) where
    L: tokio::io::AsyncRead + tokio::io::AsyncWrite,
    R: tokio::io::AsyncRead + tokio::io::AsyncWrite,
{
    use tokio::io::AsyncReadExt;
    let (mut local_in, mut local_out) = tokio::io::split(local);
    let (mut remote_in, mut remote_out) = tokio::io::split(remote);
    let mut up = vec![0u8; 16 * 1024];
    let mut down = vec![0u8; 16 * 1024];
    let mut caller_sends = true;
    let mut watch = profiles.map(ExchangeWatch::new);
    loop {
        tokio::select! {
            read = local_in.read(&mut up), if caller_sends => match read {
                // The caller sends no more: the proxy learns it too, answers
                // what it has, and closes, which gives the turn back.
                Ok(0) | Err(_) => {
                    caller_sends = false;
                    let _ = tokio::time::timeout(idle, remote_out.shutdown()).await;
                }
                Ok(n) => {
                    if let Some(w) = &mut watch {
                        w.request(&up[..n]);
                    }
                    let sent = async {
                        remote_out.write_all(&up[..n]).await?;
                        remote_out.flush().await
                    };
                    match tokio::time::timeout(idle, sent).await {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => {
                            log_response_cut(watch.as_ref(), "proxy_write_error", Some(e.kind()), false);
                            break;
                        }
                        Err(_) => break,
                    }
                }
            },
            read = remote_in.read(&mut down) => match read {
                Ok(0) => {
                    log_response_cut(watch.as_ref(), "proxy_eof", None, true);
                    break;
                }
                Err(e) => {
                    log_response_cut(watch.as_ref(), "proxy_read_error", Some(e.kind()), false);
                    break;
                }
                Ok(n) => {
                    if let Some(w) = &mut watch {
                        w.response(&down[..n]);
                        if w.can_rearm() {
                            w.reset();
                        }
                    }
                    let sent = local_out.write_all(&down[..n]);
                    if !matches!(tokio::time::timeout(idle, sent).await, Ok(Ok(()))) {
                        break;
                    }
                }
            },
            () = tokio::time::sleep(idle) => break,
        }
    }
    // The answer is all written: the end of it, the channel connection
    // and the turn go, then what the caller still sends is read away.
    let _ = tokio::time::timeout(DRAIN, local_out.shutdown()).await;
    drop((remote_in, remote_out, turn));
    if caller_sends {
        drain(&mut local_in).await;
    }
}

/// Tells the proxy every `every` ([`KEEP_ALIVE`] by default) that the
/// forwarder is still there, and returns the proxy's refusal once its own
/// status says the sandbox was revoked before its time was up
/// ([`stops_on`]): the forwarder then stops (papercut 13). Only this
/// status counts, never a relayed call's refusal, which the server may
/// give while the proxy still holds the sandbox. A pause, an expired
/// sandbox, or a proxy out of reach, is logged and waited out.
pub async fn keep_alive(proxy: Arc<Proxy>, every: Duration, expires_at: i64) -> Refusal {
    keep_alive_watching(proxy, every, expires_at, |_| {}).await
}

/// [`keep_alive`], handing each live status to `live` (mode (b) compares
/// its hosts with the ones its certificate names).
pub async fn keep_alive_watching(
    proxy: Arc<Proxy>,
    every: Duration,
    expires_at: i64,
    mut live: impl FnMut(&Bound),
) -> Refusal {
    let mut said_expired = false;
    loop {
        tokio::time::sleep(every).await;
        match proxy.status().await {
            Ok(bound) => live(&bound),
            Err(r) if stops_on(&r, now_ms(), expires_at) => {
                tracing_line(&format!("the sandbox ended ({}): {}", r.error, r.message));
                return r;
            }
            // Logged once: it keeps asking, so the proxy keeps the
            // sandbox's connection alive, but an expiry does not change.
            Err(r) if r.error == EXPIRED => {
                if !said_expired {
                    tracing_line(&format!("the sandbox expired ({}): {}", r.error, r.message));
                    said_expired = true;
                }
            }
            Err(r) => tracing_line(&format!("status: {}: {}", r.error, r.message)),
        }
    }
}

/// The proxy's code for a sandbox whose time is over.
const EXPIRED: &str = "klav_sandbox_expired";

/// How close to its `expires_at` a revocation may be the proxy's end for
/// the sandbox's time: a proxy that restarted, or an older one, says
/// `klav_sandbox_revoked` for that too, and clocks drift.
pub const EXPIRY_MARGIN_MS: i64 = 10 * 60 * 1000;

/// Whether the proxy's refusal of a status stops the forwarder: the
/// sandbox was revoked, more than [`EXPIRY_MARGIN_MS`] before its time was
/// up. An expired sandbox's forwarder keeps listening, so each tool gets
/// `klav_sandbox_expired` with its `next` (ADR 0036, accepted default "El
/// reenviador al vencer"), and a pause stops nothing: it can end.
///
/// `now_ms` is the sandbox's clock and `expires_at` the proxy's: a sandbox
/// whose clock runs more than the margin behind the proxy's, against a
/// restarted or older proxy that says `klav_sandbox_revoked` for an end by
/// time, still exits then.
pub fn stops_on(r: &Refusal, now_ms: i64, expires_at: i64) -> bool {
    r.error == "klav_sandbox_revoked" && now_ms.saturating_add(EXPIRY_MARGIN_MS) < expires_at
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or_default()
}

/// One line on the forwarder's log (stderr, or its log file as a daemon).
/// Never a secret: only codes and the proxy's own messages.
#[allow(clippy::print_stderr)]
pub fn tracing_line(line: &str) {
    eprintln!("klav-forward: {line}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_exchange_watch_knows_a_cut_chunked_answer_from_a_complete_one() {
        let profiles = Arc::new(BTreeSet::from(["northflank".to_owned()]));
        let mut watch = ExchangeWatch::new(profiles);
        watch.request(b"GET /northflank/cut HTTP/1.1\r\nhost: x\r\n\r\n");
        assert_eq!(watch.profile(), "northflank");
        watch.response(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n4\r\nleak\r\n");
        assert_eq!(watch.cut_at(true), Some("chunked_size"));
        watch.response(b"0\r\n\r\n");
        assert_eq!(watch.cut_at(true), None);

        let profiles = Arc::new(BTreeSet::from(["northflank".to_owned()]));
        let mut sized = ExchangeWatch::new(profiles);
        sized.request(b"GET /northflank/x HTTP/1.1\r\n\r\n");
        sized.response(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\no");
        assert_eq!(sized.cut_at(true), Some("fixed_length_body"));
        sized.response(b"k");
        assert_eq!(sized.cut_at(true), None);
    }

    #[test]
    fn the_exchange_watch_rearms_and_skips_interim_answers() {
        let profiles = Arc::new(BTreeSet::from(["northflank".to_owned()]));
        let mut w = ExchangeWatch::new(profiles);
        assert_eq!(w.cut_at(true), None);
        assert_eq!(w.cut_at(false), None);
        for byte in b"HEAD /northflank/x HTTP/1.1\r\n" {
            w.request(&[*byte]);
        }
        assert_eq!(w.profile(), "northflank");
        assert!(w.request_line.is_empty());
        w.response(b"HTTP/1.1 100 Continue\r\n\r\n");
        assert_eq!(w.cut_at(true), Some("response_head"));
        assert!(!w.can_rearm());
        w.response(b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\n");
        assert_eq!(w.cut_at(true), None);
        assert!(w.can_rearm());
        w.reset();
        assert_eq!(w.cut_at(true), None);
        assert_eq!(w.cut_at(false), None);
        w.request(b"GET /northflank/y HTTP/1.1\r\n\r\n");
        w.response(b"HTTP/1.1 100 Continue\r\n\r\n");
        assert_eq!(w.cut_at(true), Some("response_head"));
        w.response(b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\na");
        assert_eq!(w.cut_at(true), Some("fixed_length_body"));

        // A 1-byte start of a second request still catches a cut before headers.
        let mut partial = ExchangeWatch::new(Arc::new(BTreeSet::from(["northflank".to_owned()])));
        partial.request(b"GET /northflank/a HTTP/1.1\r\n\r\n");
        partial.response(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
        assert!(partial.can_rearm());
        partial.reset();
        partial.request(b"G");
        assert_eq!(partial.cut_at(true), Some("response_head"));

        // Early refusal during a streaming upload (both with Connection: close
        // and without it): leftover request body bytes never trigger a false cut.
        let mut closed = ExchangeWatch::new(Arc::new(BTreeSet::from(["northflank".to_owned()])));
        closed.request(b"POST /northflank/upload HTTP/1.1\r\ncontent-length: 8192\r\n\r\n");
        closed.response(
            b"HTTP/1.1 403 Forbidden\r\nconnection: close\r\ncontent-length: 4\r\n\r\ndeny",
        );
        assert!(!closed.can_rearm());
        closed.request(&[b'a'; 4096]);
        assert_eq!(closed.cut_at(true), None);
        assert_eq!(closed.cut_at(false), None);

        for body in [
            vec![b'a'; 4096],
            vec![b'A'; 4096],
            b"{\"query\":\"{ viewer { id } }\"}".to_vec(),
        ] {
            let mut ka = ExchangeWatch::new(Arc::new(BTreeSet::from(["northflank".to_owned()])));
            ka.request(b"POST /northflank/upload HTTP/1.1\r\ncontent-length: 8192\r\n\r\n");
            ka.response(b"HTTP/1.1 403 Forbidden\r\ncontent-length: 4\r\n\r\ndeny");
            assert!(ka.can_rearm());
            ka.reset();
            ka.request(&body);
            assert_eq!(ka.cut_at(true), None);
            assert_eq!(ka.cut_at(false), None);
        }
    }

    /// Papercut 13: only a revocation well before the sandbox's time stops
    /// the forwarder; an expiry, a revocation near it (a restarted or older
    /// proxy says revoked for its time too) and a pause never do.
    #[test]
    fn only_a_revocation_before_its_time_stops_the_forwarder() {
        let refusal = |error: &str| Refusal {
            status: 401,
            error: error.into(),
            message: String::new(),
            next: None,
        };
        let expires_at = 10 * EXPIRY_MARGIN_MS;
        let early = expires_at - EXPIRY_MARGIN_MS - 1;
        assert!(stops_on(
            &refusal("klav_sandbox_revoked"),
            early,
            expires_at
        ));
        assert!(!stops_on(
            &refusal("klav_sandbox_revoked"),
            early + 1,
            expires_at
        ));
        assert!(!stops_on(
            &refusal("klav_sandbox_revoked"),
            expires_at + 1,
            expires_at
        ));
        for other in [
            "klav_sandbox_expired",
            "klav_agents_paused",
            "klav_proxy_unreachable",
        ] {
            assert!(!stops_on(&refusal(other), early, expires_at), "{other}");
        }
    }

    #[test]
    fn the_secret_is_unpadded_base64url() {
        let b64 = |bytes: &[u8]| {
            let mut out = Vec::new();
            base64url_into(bytes, &mut out);
            String::from_utf8(out).expect("ascii")
        };
        assert_eq!(b64(b""), "");
        assert_eq!(b64(b"f"), "Zg");
        assert_eq!(b64(b"fo"), "Zm8");
        assert_eq!(b64(b"foo"), "Zm9v");
        assert_eq!(b64(b"foob"), "Zm9vYg");
        assert_eq!(b64(&[0xfb, 0xff]), "-_8");
        assert_eq!(b64(&[7u8; 32]).len(), 43);
    }

    fn package_for(pin: [u8; PIN_LEN], url: &str) -> SandboxPackage {
        SandboxPackage {
            sandbox_id: klav_core::ids::SandboxId::generate(),
            secret: klav_core::crypto::sandbox::SandboxSecret::from_bytes(&[7; 32]),
            expires_at_ms: 1,
            proxy_pin: pin,
            url: url.into(),
        }
    }

    /// The claim says the forwarder's idle limit (ADR 0058 §4), or nothing
    /// for a proxy from before; the rest is what it always was.
    #[test]
    fn the_claim_says_its_idle_limit() {
        let package = package_for([0; PIN_LEN], "tls://127.0.0.1:1");
        let secret = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";
        let id = package.sandbox_id;
        assert_eq!(
            claim_body(&package, Some(CLAIM_RELAY_IDLE_SECS)).as_slice(),
            format!(r#"{{"sandbox_id":"{id}","secret":"{secret}","relay_idle_secs":660}}"#)
                .as_bytes()
        );
        assert_eq!(
            claim_body(&package, None).as_slice(),
            format!(r#"{{"sandbox_id":"{id}","secret":"{secret}"}}"#).as_bytes()
        );
        let json: serde_json::Value =
            serde_json::from_slice(&claim_body(&package, Some(660))).expect("json");
        assert_eq!(json["relay_idle_secs"], 660);
        assert_eq!(CLAIM_RELAY_IDLE_SECS, 660);
    }

    /// A proxy from before ADR 0058 reads the claim strictly and answers
    /// `400 klav_bad_request` to `relay_idle_secs`: the forwarder claims
    /// again without it, and the sandbox is claimed. Any other refusal is
    /// not retried that way.
    #[tokio::test]
    async fn a_proxy_from_before_gets_the_claim_without_the_idle_limit() {
        use klav_core::crypto::identity::IdentityKeyPair;
        use tokio::io::AsyncReadExt;
        let identity = IdentityKeyPair::generate();
        let pin = klav_core::crypto::sandbox::proxy_pin(identity.public());
        let server = crate::channel::server_config(TlsSigner::server(&identity)).expect("server");
        let acceptor = tokio_rustls::TlsAcceptor::from(server);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let package = package_for(pin, &format!("tls://{addr}"));
        let bound = format!(
            r#"{{"sandbox_id":"{}","label":"chat","profiles":["p"],"expires_at":1}}"#,
            package.sandbox_id
        );
        let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let log = Arc::clone(&seen);
        // Strict as a proxy from before: an unknown field is a bad request.
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    continue;
                };
                let mut got = Vec::new();
                let mut buf = [0u8; 1024];
                while !got.ends_with(b"}") {
                    match tls.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                let text = String::from_utf8_lossy(&got).into_owned();
                let body = text.split("\r\n\r\n").nth(1).unwrap_or_default().to_owned();
                log.lock().expect("lock").push(body.clone());
                let (status, answer) = if body.contains("relay_idle_secs") {
                    (
                        "400 Bad Request",
                        r#"{"error":"klav_bad_request","message":"not a claim"}"#.to_owned(),
                    )
                } else {
                    ("200 OK", bound.clone())
                };
                let _ = tls
                    .write_all(
                        format!(
                            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{answer}",
                            answer.len()
                        )
                        .as_bytes(),
                    )
                    .await;
                let _ = tls.shutdown().await;
            }
        });
        let proxy =
            Proxy::new(&format!("tls://{addr}"), pin, TlsSigner::channel_key()).expect("proxy");
        let claimed = proxy.claim(&package).await.expect("claimed");
        assert_eq!(claimed.sandbox_id, package.sandbox_id.to_string());
        let seen = seen.lock().expect("lock").clone();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert!(
            seen[0].ends_with(r#","relay_idle_secs":660}"#),
            "{}",
            seen[0]
        );
        assert!(!seen[1].contains("relay_idle_secs"), "{}", seen[1]);
    }

    #[test]
    fn only_a_missing_proxy_or_server_or_a_busy_claim_is_retried() {
        for (code, retry) in [
            ("klav_proxy_unreachable", true),
            ("klav_server_unreachable", true),
            ("klav_rate_limited", true),
            ("klav_sandbox_revoked", false),
            ("klav_sandbox_expired", false),
            ("klav_agents_paused", false),
            ("klav_not_allowed", false),
        ] {
            let r = Refusal {
                status: 0,
                error: code.into(),
                message: String::new(),
                next: None,
            };
            assert_eq!(r.retryable(), retry, "{code}");
        }
    }

    /// A local connection (the caller's end, the forwarder's end) and a
    /// stand-in for the channel (the forwarder's end, the proxy's end),
    /// with `pump` running between them.
    async fn pumped(
        idle: Duration,
    ) -> (
        TcpStream,
        tokio::io::DuplexStream,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let caller = TcpStream::connect(listener.local_addr().expect("addr"))
            .await
            .expect("connect");
        let (local, _) = listener.accept().await.expect("accept");
        let (remote, proxy) = tokio::io::duplex(64 * 1024);
        (caller, proxy, tokio::spawn(pump(local, remote, idle, None)))
    }

    /// The pump has ended (its turn came back before the drain), within 2 s.
    async fn ended(pump: tokio::task::JoinHandle<()>) {
        tokio::time::timeout(Duration::from_secs(2), pump)
            .await
            .expect("the pump ends")
            .expect("pump");
    }

    async fn read_all(stream: &mut TcpStream, within: Duration) -> Vec<u8> {
        use tokio::io::AsyncReadExt;
        let mut out = Vec::new();
        tokio::time::timeout(within, stream.read_to_end(&mut out))
            .await
            .expect("closed in time")
            .expect("read");
        out
    }

    /// The proxy closes its side (its idle deadline): the local side is
    /// closed at once, though the caller (a pooling client) stays silent,
    /// so its turn comes back.
    #[tokio::test]
    async fn the_local_side_closes_when_the_proxy_does() {
        let (mut caller, proxy, pump) = pumped(Duration::from_secs(60)).await;
        drop(proxy);
        assert!(
            read_all(&mut caller, Duration::from_secs(2))
                .await
                .is_empty()
        );
        tokio::time::timeout(Duration::from_secs(2), pump)
            .await
            .expect("the turn is back")
            .expect("pump");
    }

    /// No byte either way for `idle`: the connection ends.
    #[tokio::test]
    async fn a_silent_connection_ends_after_its_idle_deadline() {
        let (mut caller, _proxy, pump) = pumped(Duration::from_millis(300)).await;
        let started = tokio::time::Instant::now();
        assert!(
            read_all(&mut caller, Duration::from_secs(3))
                .await
                .is_empty()
        );
        assert!(started.elapsed() >= Duration::from_millis(250));
        ended(pump).await;
    }

    /// A slow answer that keeps flowing outlives the idle deadline in total:
    /// idle means no byte in either direction.
    #[tokio::test]
    async fn a_slow_answer_that_flows_is_never_cut() {
        use tokio::io::AsyncWriteExt;
        let (mut caller, mut proxy, pump) = pumped(Duration::from_millis(300)).await;
        let started = tokio::time::Instant::now();
        let writer = tokio::spawn(async move {
            for b in b"a slow answer" {
                tokio::time::sleep(Duration::from_millis(100)).await;
                proxy.write_all(&[*b]).await.expect("write");
            }
        });
        writer.await.expect("writer");
        // The proxy has gone quiet: the idle deadline ends it now.
        assert_eq!(
            read_all(&mut caller, Duration::from_secs(3)).await,
            b"a slow answer"
        );
        assert!(started.elapsed() >= Duration::from_millis(1300));
        ended(pump).await;
    }

    /// A caller that sends its request and closes its sending side still
    /// gets the whole answer, and the connection then ends.
    #[tokio::test]
    async fn a_caller_that_half_closes_gets_its_answer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut caller, mut proxy, pump) = pumped(Duration::from_secs(60)).await;
        caller
            .write_all(b"GET / HTTP/1.1\r\n\r\n")
            .await
            .expect("send");
        caller.shutdown().await.expect("half-close");
        let mut request = [0u8; 18];
        tokio::time::timeout(Duration::from_secs(2), proxy.read_exact(&mut request))
            .await
            .expect("the request in time")
            .expect("the request");
        assert_eq!(&request, b"GET / HTTP/1.1\r\n\r\n");
        tokio::time::sleep(Duration::from_millis(100)).await;
        proxy.write_all(b"the answer").await.expect("answer");
        drop(proxy);
        assert_eq!(
            read_all(&mut caller, Duration::from_secs(2)).await,
            b"the answer"
        );
        ended(pump).await;
    }

    /// A request with a `len`-byte body the forwarder never reads.
    fn request_with_body(len: usize) -> Vec<u8> {
        let mut out = format!(
            "POST /northflank/v1/x HTTP/1.1\r\nhost: 127.0.0.1\r\ncontent-length: {len}\r\n\r\n"
        )
        .into_bytes();
        out.resize(out.len() + len, b'x');
        out
    }

    /// A proxy that is never reached: nothing listens at its address.
    fn unreached_proxy() -> Arc<Proxy> {
        let free = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = free.local_addr().expect("addr");
        drop(free);
        Arc::new(
            Proxy::new(
                &format!("tls://{addr}"),
                [0u8; PIN_LEN],
                TlsSigner::channel_key(),
            )
            .expect("proxy"),
        )
    }

    /// Every waiting place held by a silent connection: the next one gets
    /// the forwarder's own `503 klav_forward_busy` at once, and whole,
    /// though it sent a request whose body the forwarder never reads. The
    /// close reads that body away first, so the answer is not reset away
    /// before the caller reads it.
    #[tokio::test]
    async fn the_connection_past_the_waiting_places_gets_its_whole_busy_answer() {
        use tokio::io::AsyncWriteExt;
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let limits = RelayLimits {
            first_byte: Duration::from_secs(30),
            ..RelayLimits::default()
        };
        // Connected first, so the forwarder accepts them first.
        let mut silent = Vec::new();
        for _ in 0..MAX_WAITING {
            silent.push(TcpStream::connect(addr).await.expect("connect"));
        }
        let mut late = TcpStream::connect(addr).await.expect("connect");
        late.write_all(&request_with_body(16 * 1024))
            .await
            .expect("send");
        tokio::spawn(serve_with(listener, unreached_proxy(), limits));
        // The forwarder answers and closes before the caller reads.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let answer = read_all(&mut late, Duration::from_secs(3)).await;
        let text = String::from_utf8_lossy(&answer).to_ascii_lowercase();
        assert!(text.starts_with("http/1.1 503"), "{text}");
        assert!(text.contains("klav-error: klav_forward_busy"), "{text}");
        assert!(text.contains(&BUSY_NEXT.to_ascii_lowercase()), "{text}");
        drop(silent);
    }

    /// The proxy answers and closes while the caller is still sending (a
    /// body the proxy did not need, a pipelined request): the caller still
    /// reads the whole answer, because the forwarder reads what is left
    /// before it closes the local side instead of resetting it.
    #[tokio::test]
    async fn an_answer_ahead_of_the_callers_bytes_is_not_reset_away() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (caller, mut proxy, pump) = pumped(Duration::from_secs(60)).await;
        let (mut caller_in, mut caller_out) = caller.into_split();
        // The proxy answers at once, closes its sending side and drops
        // whatever else comes.
        proxy.write_all(b"the answer").await.expect("answer");
        proxy.shutdown().await.expect("close");
        tokio::spawn(async move {
            let mut sink = vec![0u8; 64 * 1024];
            while proxy.read(&mut sink).await.is_ok_and(|n| n > 0) {}
        });
        // Meanwhile the caller sends 4 MiB, and keeps its side open.
        let sender = tokio::spawn(async move {
            let chunk = vec![b'x'; 64 * 1024];
            for _ in 0..64 {
                if caller_out.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            caller_out
        });
        ended(pump).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut answer = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), caller_in.read_to_end(&mut answer))
            .await
            .expect("closed in time")
            .expect("the answer, not a reset");
        assert_eq!(answer, b"the answer");
        drop(sender);
    }

    /// When the proxy closes, the turn comes back at once, while the local
    /// side is still being drained of a caller that keeps it open (a
    /// pooling client that has not noticed the close yet).
    #[tokio::test]
    async fn the_turn_comes_back_before_the_local_side_is_drained() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let _caller = TcpStream::connect(listener.local_addr().expect("addr"))
            .await
            .expect("connect");
        let (local, _) = listener.accept().await.expect("accept");
        let (remote, proxy) = tokio::io::duplex(1024);
        let turns = Arc::new(tokio::sync::Semaphore::new(1));
        let turn = Arc::clone(&turns).try_acquire_owned().expect("turn");
        let pump = tokio::spawn(pump(local, remote, Duration::from_secs(60), Some(turn)));
        drop(proxy);
        let begun = tokio::time::Instant::now();
        while turns.available_permits() == 0 && begun.elapsed() < Duration::from_secs(2) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(turns.available_permits(), 1);
        assert!(
            begun.elapsed() < Duration::from_millis(500),
            "{:?}",
            begun.elapsed()
        );
        // Still draining the silent caller, for at most [`DRAIN`].
        assert!(!pump.is_finished());
        ended(pump).await;
    }

    /// The proxy's TCP connect is refused: the forwarder's own distinct
    /// `503` dial refusal arrives whole, though the request's body was
    /// never read.
    #[tokio::test]
    async fn the_unreachable_answer_is_not_reset_away_by_an_unread_body() {
        use tokio::io::AsyncWriteExt;
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(serve_with(
            listener,
            unreached_proxy(),
            RelayLimits::default(),
        ));
        let mut caller = TcpStream::connect(addr).await.expect("connect");
        caller
            .write_all(&request_with_body(16 * 1024))
            .await
            .expect("send");
        tokio::time::sleep(Duration::from_millis(500)).await;
        let answer = read_all(&mut caller, Duration::from_secs(3)).await;
        let text = String::from_utf8_lossy(&answer).to_ascii_lowercase();
        assert!(text.starts_with("http/1.1 503"), "{text}");
        assert!(
            text.contains("klav-error: klav_channel_tcp_failed"),
            "{text}"
        );
    }
}
