//! The streams the proxy opens on an attached connection (ADR 0058 §2.3,
//! §2.4; T344, T350, T353).
//!
//! After the `101`, the bridge is the HTTP/2 **server** on the connection it
//! dialed out (`h2`, reversed): Extended CONNECT on
//! (`SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`), 64 streams at once, never fewer
//! on a live connection (the proxy sizes its own semaphore from it), a
//! `128 KiB` window per stream and `8 MiB` for the connection (`64 ×
//! 128 KiB`, so even every stream stalled at once never blocks another).
//!
//! Each stream is one RFC 8441 Extended CONNECT: `:method CONNECT`,
//! `:protocol klav-bridge`, `:scheme https`, `:authority
//! bridge.klav.invalid`, `:path /<target>`, and `x-klav-stream-kind` `http`,
//! `ws` or `pg`. It is refused with `klav-bridge-error` when:
//!
//! | Status | `klav-bridge-error` | Why |
//! |---|---|---|
//! | `403` | `unknown_target` | a path that is not `/<name>`, or a name not listed and enabled |
//! | `403` | `protocol_mismatch` | not that Extended CONNECT, or a kind its target does not speak (`http` takes `http` and `ws`; `pg` only `pg`) |
//! | `503` | `busy` | the target's `max_streams` are all taken |
//! | `403` | `address_refused` | an address it resolves to is on the deny-list (checked right before the connect) |
//! | `502` | `unreachable` | the connect failed or took more than `10 s` |
//!
//! Otherwise the bridge connects (`TCP_NODELAY`), answers `200`, and pipes
//! raw bytes both ways: never more than one `16 KiB` read and the stream's
//! window in flight, the window given back only as bytes reach the target,
//! half-closes passed on, and the target's slot given back when the stream
//! ends. The bridge never parses what crosses: HTTP, TLS, WebSockets and
//! Postgres are the proxy's.

use std::collections::BTreeMap;
use std::future::poll_fn;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use h2::server::SendResponse;
use h2::{RecvStream, SendStream};
use klav_core::bridge::bridge_target_name_ok;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

use crate::addr::{self, DialError, Resolve, SystemResolver, TargetAddr};
use crate::targets::{Kind, TargetsFile};

/// The window of each stream (ADR 0058 §2.3, audit A4).
pub const STREAM_WINDOW: u32 = 128 * 1024;
/// The connection's window: [`MAX_STREAMS`] × [`STREAM_WINDOW`].
pub const CONNECTION_WINDOW: u32 = 8 * 1024 * 1024;
/// Streams at once on one connection (`SETTINGS_MAX_CONCURRENT_STREAMS`).
pub const MAX_STREAMS: u32 = 64;
/// The `:protocol` of a stream.
pub const PROTOCOL: &str = "klav-bridge";
/// The `:authority` of a stream: never a real name.
pub const AUTHORITY: &str = "bridge.klav.invalid";
/// The header naming a stream's kind.
pub const STREAM_KIND: &str = "x-klav-stream-kind";
/// The header a refusal names its reason in.
pub const BRIDGE_ERROR: &str = "klav-bridge-error";
/// How long connecting to a target may take.
pub const TARGET_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// The largest read from a target before it goes out as `DATA`.
const PIPE_CHUNK: usize = 16 * 1024;

/// What a stream carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamKind {
    /// HTTP, SSE and MCP.
    Http,
    /// A WebSocket tunnel.
    Ws,
    /// A Postgres session.
    Pg,
}

impl StreamKind {
    /// `x-klav-stream-kind`.
    pub fn parse(value: &[u8]) -> Option<Self> {
        match value {
            b"http" => Some(Self::Http),
            b"ws" => Some(Self::Ws),
            b"pg" => Some(Self::Pg),
            _ => None,
        }
    }

    /// Whether a target of `kind` takes it (T350): HTTP targets take HTTP
    /// and WebSockets, Postgres targets only Postgres.
    pub fn fits(self, kind: Kind) -> bool {
        matches!(
            (self, kind),
            (Self::Http | Self::Ws, Kind::Http) | (Self::Pg, Kind::Pg)
        )
    }
}

/// A refused stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    /// The `:status`.
    pub status: u16,
    /// `klav-bridge-error`.
    pub code: &'static str,
}

/// Not `/<name>`, or no enabled target of that name.
pub const UNKNOWN_TARGET: Refusal = Refusal {
    status: 403,
    code: "unknown_target",
};
/// Not the bridge's Extended CONNECT, or a kind the target does not speak.
pub const PROTOCOL_MISMATCH: Refusal = Refusal {
    status: 403,
    code: "protocol_mismatch",
};
/// An address on the deny-list.
pub const ADDRESS_REFUSED: Refusal = Refusal {
    status: 403,
    code: "address_refused",
};
/// The target did not answer.
pub const UNREACHABLE: Refusal = Refusal {
    status: 502,
    code: "unreachable",
};
/// Every slot of the target is taken.
pub const BUSY: Refusal = Refusal {
    status: 503,
    code: "busy",
};

/// A target the bridge serves.
#[derive(Debug)]
pub struct ServedTarget {
    /// What it speaks.
    pub kind: Kind,
    /// Where it is.
    pub addr: TargetAddr,
    slots: Arc<Semaphore>,
}

/// The targets a connection serves: the enabled ones of `targets.json`,
/// read once when `serve` starts.
pub struct Served {
    targets: BTreeMap<String, ServedTarget>,
    resolver: Arc<dyn Resolve>,
    connect_timeout: Duration,
}

impl std::fmt::Debug for Served {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Served")
            .field("targets", &self.targets)
            .finish_non_exhaustive()
    }
}

impl Served {
    /// The enabled targets of `file` (checked again).
    pub fn new(file: &TargetsFile) -> Result<Self, String> {
        file.check()?;
        let mut targets = BTreeMap::new();
        for target in file.enabled() {
            targets.insert(
                target.name.clone(),
                ServedTarget {
                    kind: target.kind,
                    addr: target.address()?,
                    slots: Arc::new(Semaphore::new(usize::from(target.max_streams))),
                },
            );
        }
        if targets.is_empty() {
            return Err("no enabled target".into());
        }
        Ok(Self {
            targets,
            resolver: Arc::new(SystemResolver),
            connect_timeout: TARGET_CONNECT_TIMEOUT,
        })
    }

    /// Resolves host names with `resolver` (tests).
    pub fn with_resolver(mut self, resolver: Arc<dyn Resolve>) -> Self {
        self.resolver = resolver;
        self
    }

    /// The names it serves, sorted: what an attach names.
    pub fn names(&self) -> Vec<String> {
        self.targets.keys().cloned().collect()
    }

    /// The target `name`, if served.
    pub fn target(&self, name: &str) -> Option<&ServedTarget> {
        self.targets.get(name)
    }
}

/// An admitted stream: its target and the slot it holds.
#[derive(Debug)]
pub struct Admitted<'a> {
    /// The target's name.
    pub name: &'a str,
    /// The target.
    pub target: &'a ServedTarget,
    /// What it carries.
    pub kind: StreamKind,
    /// Its slot among the target's `max_streams`, given back on drop.
    pub slot: OwnedSemaphorePermit,
}

/// Decides a stream's request: the bridge's Extended CONNECT, a listed
/// enabled target, a kind it speaks, and a free slot.
pub fn admit<'a, B>(req: &http::Request<B>, served: &'a Served) -> Result<Admitted<'a>, Refusal> {
    if req.method() != http::Method::CONNECT {
        return Err(PROTOCOL_MISMATCH);
    }
    let protocol = req
        .extensions()
        .get::<h2::ext::Protocol>()
        .map(h2::ext::Protocol::as_str);
    if protocol != Some(PROTOCOL)
        || req.uri().scheme_str() != Some("https")
        || req.uri().authority().map(http::uri::Authority::as_str) != Some(AUTHORITY)
    {
        return Err(PROTOCOL_MISMATCH);
    }
    if req.uri().query().is_some() {
        return Err(UNKNOWN_TARGET);
    }
    let name = req
        .uri()
        .path()
        .strip_prefix('/')
        .filter(|n| bridge_target_name_ok(n))
        .ok_or(UNKNOWN_TARGET)?;
    let mut kinds = req.headers().get_all(STREAM_KIND).iter();
    let kind = match (kinds.next(), kinds.next()) {
        (Some(one), None) => StreamKind::parse(one.as_bytes()).ok_or(PROTOCOL_MISMATCH)?,
        _ => return Err(PROTOCOL_MISMATCH),
    };
    let (name, target) = served.targets.get_key_value(name).ok_or(UNKNOWN_TARGET)?;
    if !kind.fits(target.kind) {
        return Err(PROTOCOL_MISMATCH);
    }
    let slot = Arc::clone(&target.slots)
        .try_acquire_owned()
        .map_err(|_| BUSY)?;
    Ok(Admitted {
        name,
        target,
        kind,
        slot,
    })
}

fn refuse(respond: &mut SendResponse<Bytes>, refusal: Refusal) {
    let res = http::Response::builder()
        .status(refusal.status)
        .header(BRIDGE_ERROR, refusal.code)
        .body(())
        .expect("a valid response");
    let _ = respond.send_response(res, true);
}

/// Serves one stream to its end.
pub async fn handle(
    req: http::Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
    served: Arc<Served>,
) {
    let (name, kind, addr, slot) = match admit(&req, &served) {
        Ok(a) => (a.name.to_owned(), a.kind, a.target.addr.clone(), a.slot),
        Err(refusal) => {
            tracing::info!(
                path = %req.uri().path().chars().take(64).collect::<String>(),
                code = refusal.code,
                "refused a stream"
            );
            return refuse(&mut respond, refusal);
        }
    };
    // The proxy may give up on the stream (`RST_STREAM`, or the connection
    // ends) while the target is still being dialed: the slot comes back
    // then, not after the dial's timeout.
    let dialed = tokio::select! {
        dialed = addr::dial(&addr, served.resolver.as_ref(), served.connect_timeout) => dialed,
        _ = poll_fn(|cx| respond.poll_reset(cx)) => {
            tracing::debug!(target = %name, "the proxy reset a stream while it was dialed");
            return;
        }
    };
    let tcp = match dialed {
        Ok(tcp) => tcp,
        Err(DialError::Refused(why)) => {
            tracing::warn!(target = %name, %why, "refused to dial a target's address");
            return refuse(&mut respond, ADDRESS_REFUSED);
        }
        Err(DialError::Unreachable) => {
            tracing::info!(target = %name, "a target did not answer");
            return refuse(&mut respond, UNREACHABLE);
        }
    };
    let ok = http::Response::builder()
        .status(200)
        .body(())
        .expect("a valid response");
    let Ok(send) = respond.send_response(ok, false) else {
        return;
    };
    tracing::debug!(target = %name, kind = ?kind, "stream open");
    pipe(req.into_body(), send, tcp).await;
    drop(slot);
    tracing::debug!(target = %name, "stream closed");
}

/// Sends all of `data` within the stream's window.
async fn send_all(send: &mut SendStream<Bytes>, data: &[u8]) -> Result<(), ()> {
    let mut rest = Bytes::copy_from_slice(data);
    while !rest.is_empty() {
        send.reserve_capacity(rest.len());
        match poll_fn(|cx| send.poll_capacity(cx)).await {
            Some(Ok(0)) => {}
            Some(Ok(n)) => {
                let piece = rest.split_to(n.min(rest.len()));
                send.send_data(piece, false).map_err(|_| ())?;
            }
            Some(Err(_)) | None => return Err(()),
        }
    }
    Ok(())
}

/// How one half of a pipe ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HalfEnd {
    /// Its sender half-closed (`END_STREAM`, or the target's FIN), passed on.
    Clean,
    /// The stream was reset, the connection ended, or the target failed:
    /// the whole stream ends now.
    Fatal,
}

/// Proxy → target: until the proxy's `END_STREAM` (then a FIN toward the
/// target), a reset of the stream, or a failed write.
async fn pipe_up<W: AsyncWrite + Unpin>(mut recv: RecvStream, mut wr: W) -> HalfEnd {
    while let Some(chunk) = recv.data().await {
        let Ok(chunk) = chunk else {
            return HalfEnd::Fatal;
        };
        let n = chunk.len();
        if wr.write_all(&chunk).await.is_err() {
            return HalfEnd::Fatal;
        }
        // The window comes back only once the target took the bytes.
        let _ = recv.flow_control().release_capacity(n);
    }
    // The proxy ended its side: so does the bridge, toward the target.
    let _ = wr.shutdown().await;
    HalfEnd::Clean
}

/// Target → proxy: until the target's FIN (then `END_STREAM`), a reset of
/// the stream (also seen while waiting on the target), or a failed read.
async fn pipe_down<R: AsyncRead + Unpin>(mut rd: R, send: &mut SendStream<Bytes>) -> HalfEnd {
    let mut buf = vec![0u8; PIPE_CHUNK];
    loop {
        let read = tokio::select! {
            read = rd.read(&mut buf) => read,
            _ = poll_fn(|cx| send.poll_reset(cx)) => return HalfEnd::Fatal,
        };
        match read {
            Ok(0) => {
                return match send.send_data(Bytes::new(), true) {
                    Ok(()) => HalfEnd::Clean,
                    Err(_) => HalfEnd::Fatal,
                };
            }
            Ok(n) => {
                if send_all(send, &buf[..n]).await.is_err() {
                    return HalfEnd::Fatal;
                }
            }
            Err(_) => return HalfEnd::Fatal,
        }
    }
}

/// Pipes a stream and a TCP connection both ways until both are done.
///
/// A half-close on one side lets the other finish. Anything else ends both
/// halves at once and drops the TCP connection, so the target's slot comes
/// back: a reset of the stream (`RST_STREAM`, or the HTTP/2 connection
/// ending, which resets every stream on it), even while a write to a target
/// that stopped reading is stuck; or a failed read or write on either side.
async fn pipe<T>(recv: RecvStream, mut send: SendStream<Bytes>, tcp: T)
where
    T: AsyncRead + AsyncWrite + Send + 'static,
{
    let (rd, wr) = tokio::io::split(tcp);
    let up = pipe_up(recv, wr);
    tokio::pin!(up);
    let mut up_done = false;
    let fatal = {
        let down = pipe_down(rd, &mut send);
        tokio::pin!(down);
        loop {
            tokio::select! {
                end = &mut up, if !up_done => match end {
                    HalfEnd::Fatal => break true,
                    HalfEnd::Clean => up_done = true,
                },
                end = &mut down => match end {
                    HalfEnd::Fatal => break true,
                    HalfEnd::Clean if up_done => return,
                    HalfEnd::Clean => break false,
                },
            }
        }
    };
    if fatal {
        // Ends the stream toward the proxy if it is not already reset; the
        // halves (and the TCP connection) drop when this returns.
        send.send_reset(h2::Reason::CANCEL);
        return;
    }
    // The target half-closed; the proxy's side is still writing to it. A
    // reset of the stream ends that write even if the target stopped
    // reading.
    tokio::select! {
        end = &mut up => {
            if end == HalfEnd::Fatal {
                send.send_reset(h2::Reason::CANCEL);
            }
        }
        _ = poll_fn(|cx| send.poll_reset(cx)) => {}
    }
}

/// The settings of the bridge's HTTP/2 server (ADR 0058 §2.3, §2.4).
pub fn builder() -> h2::server::Builder {
    let mut builder = h2::server::Builder::new();
    builder
        .enable_connect_protocol()
        .max_concurrent_streams(MAX_STREAMS)
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .max_send_buffer_size(STREAM_WINDOW as usize)
        .max_header_list_size(16 * 1024);
    builder
}

/// The timings of one connection.
#[derive(Debug, Clone, Copy)]
pub struct ConnTiming {
    /// How long the HTTP/2 handshake may take.
    pub handshake: Duration,
    /// How often the bridge pings the proxy (it pings the bridge too).
    pub ping_every: Duration,
    /// How long a ping's answer may take before the connection counts as
    /// gone (a half-open one, after a zone failed).
    pub ping_timeout: Duration,
    /// How long a drained connection keeps its streams.
    pub drain_grace: Duration,
}

impl Default for ConnTiming {
    fn default() -> Self {
        Self {
            handshake: Duration::from_secs(10),
            ping_every: Duration::from_secs(30),
            ping_timeout: Duration::from_secs(10),
            drain_grace: Duration::from_secs(10),
        }
    }
}

/// How a connection ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnEnd {
    /// The proxy closed it (a drain, a cut, a supersede).
    Closed,
    /// The bridge drained it (a failover, a shutdown).
    Drained,
    /// The proxy stopped answering pings.
    Silent,
    /// The connection failed.
    Failed(String),
}

/// Waits until `flag` is true (or its sender is gone), holding no borrow of
/// it across an `.await` of the caller.
pub async fn until_true(flag: &mut watch::Receiver<bool>) {
    let _ = flag.wait_for(|v| *v).await;
}

/// Serves HTTP/2 on an attached connection until it ends, or until `drain`
/// turns true: then `GOAWAY`, and its streams get `drain_grace` to finish.
pub async fn serve_connection<T>(
    io: T,
    served: Arc<Served>,
    mut drain: watch::Receiver<bool>,
    timing: ConnTiming,
) -> ConnEnd
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut conn =
        match tokio::time::timeout(timing.handshake, builder().handshake::<_, Bytes>(io)).await {
            Ok(Ok(conn)) => conn,
            Ok(Err(e)) => return ConnEnd::Failed(format!("HTTP/2 handshake: {e}")),
            Err(_) => return ConnEnd::Failed("HTTP/2 handshake timed out".into()),
        };
    // `Ok` once a ping went unanswered; `Err` when the pinger ended because
    // the connection did (then `accept` says how).
    let (silent_tx, mut silent) = tokio::sync::oneshot::channel::<()>();
    let mut pinger_gone = false;
    let pinger = conn.ping_pong().map(|mut pings| {
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(timing.ping_every).await;
                match tokio::time::timeout(timing.ping_timeout, pings.ping(h2::Ping::opaque()))
                    .await
                {
                    Ok(Ok(_)) => {}
                    Ok(Err(_)) => return,
                    Err(_) => {
                        let _ = silent_tx.send(());
                        return;
                    }
                }
            }
        })
    });
    let end = loop {
        tokio::select! {
            accepted = conn.accept() => match accepted {
                Some(Ok((req, respond))) => {
                    tokio::spawn(handle(req, respond, Arc::clone(&served)));
                }
                Some(Err(e)) => break ConnEnd::Failed(e.to_string()),
                None => break ConnEnd::Closed,
            },
            pinged = &mut silent, if !pinger_gone => match pinged {
                Ok(()) => break ConnEnd::Silent,
                Err(_) => pinger_gone = true,
            },
            () = until_true(&mut drain) => {
                conn.graceful_shutdown();
                let _ = tokio::time::timeout(timing.drain_grace, async {
                    // Streams that crossed the GOAWAY are still served; the
                    // connection's end (or an error) ends the drain.
                    while let Some(Ok((req, respond))) = conn.accept().await {
                        tokio::spawn(handle(req, respond, Arc::clone(&served)));
                    }
                })
                .await;
                break ConnEnd::Drained;
            }
        }
    };
    if let Some(pinger) = pinger {
        pinger.abort();
    }
    end
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::targets::{DEFAULT_MAX_STREAMS, Target};
    use std::net::SocketAddr;

    fn file(targets: Vec<Target>) -> TargetsFile {
        TargetsFile { v: 1, targets }
    }

    fn target(name: &str, kind: Kind, addr: &str, max: u16) -> Target {
        Target {
            name: name.into(),
            kind,
            addr: addr.into(),
            enabled: true,
            max_streams: max,
            require_tls: false,
        }
    }

    fn served() -> Served {
        let mut off = target("off", Kind::Http, "127.0.0.1:9", DEFAULT_MAX_STREAMS);
        off.enabled = false;
        Served::new(&file(vec![
            target("qwen4", Kind::Http, "127.0.0.1:8012", 2),
            target("pg-lan", Kind::Pg, "127.0.0.1:5432", 1),
            off,
        ]))
        .expect("served")
    }

    fn connect(path: &str, kind: Option<&str>) -> http::Request<()> {
        let mut builder = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(format!("https://{AUTHORITY}{path}"));
        if let Some(kind) = kind {
            builder = builder.header(STREAM_KIND, kind);
        }
        let mut req = builder.body(()).expect("request");
        req.extensions_mut()
            .insert(h2::ext::Protocol::from_static(PROTOCOL));
        req
    }

    fn refused(req: &http::Request<()>, served: &Served) -> Option<Refusal> {
        admit(req, served).err()
    }

    /// T344, T350: a stream names one listed, enabled target, by a valid
    /// name, with a kind its target speaks.
    #[test]
    fn a_stream_names_an_enabled_target_with_a_kind_it_speaks() {
        let s = served();
        assert_eq!(s.names(), ["pg-lan", "qwen4"]);
        for (path, kind) in [("/qwen4", "http"), ("/qwen4", "ws"), ("/pg-lan", "pg")] {
            let ok = admit(&connect(path, Some(kind)), &s).expect("admitted");
            assert_eq!(format!("/{}", ok.name), path);
        }
        for (path, kind, why) in [
            ("/nope", "http", UNKNOWN_TARGET),
            ("/off", "http", UNKNOWN_TARGET),
            ("/../etc", "http", UNKNOWN_TARGET),
            ("/Qwen4", "http", UNKNOWN_TARGET),
            ("/qwen4/v1", "http", UNKNOWN_TARGET),
            ("/qwen_4", "http", UNKNOWN_TARGET),
            ("/", "http", UNKNOWN_TARGET),
            ("/qwen4?x=1", "http", UNKNOWN_TARGET),
            ("/pg-lan", "http", PROTOCOL_MISMATCH),
            ("/pg-lan", "ws", PROTOCOL_MISMATCH),
            ("/qwen4", "pg", PROTOCOL_MISMATCH),
            ("/qwen4", "tcp", PROTOCOL_MISMATCH),
            ("/qwen4", "HTTP", PROTOCOL_MISMATCH),
        ] {
            assert_eq!(
                refused(&connect(path, Some(kind)), &s),
                Some(why),
                "{path} {kind}"
            );
        }
        assert_eq!(
            refused(&connect("/qwen4", None), &s),
            Some(PROTOCOL_MISMATCH)
        );
        let mut twice = connect("/qwen4", Some("http"));
        twice
            .headers_mut()
            .append(STREAM_KIND, http::HeaderValue::from_static("http"));
        assert_eq!(refused(&twice, &s), Some(PROTOCOL_MISMATCH));
        let mut get = connect("/qwen4", Some("http"));
        *get.method_mut() = http::Method::GET;
        assert_eq!(refused(&get, &s), Some(PROTOCOL_MISMATCH));
        let mut other = connect("/qwen4", Some("http"));
        other
            .extensions_mut()
            .insert(h2::ext::Protocol::from_static("websocket"));
        assert_eq!(refused(&other, &s), Some(PROTOCOL_MISMATCH));
        let mut plain = connect("/qwen4", Some("http"));
        plain.extensions_mut().clear();
        assert_eq!(refused(&plain, &s), Some(PROTOCOL_MISMATCH));
        let mut authority = connect("/qwen4", Some("http"));
        *authority.uri_mut() = "https://192.168.1.1/qwen4".parse().expect("uri");
        assert_eq!(refused(&authority, &s), Some(PROTOCOL_MISMATCH));
    }

    /// Each target holds at most its `max_streams`; a slot comes back when
    /// its stream ends.
    #[test]
    fn a_full_target_is_busy_until_a_slot_comes_back() {
        let s = served();
        let one = admit(&connect("/qwen4", Some("http")), &s).expect("one");
        let two = admit(&connect("/qwen4", Some("ws")), &s).expect("two");
        assert_eq!(refused(&connect("/qwen4", Some("http")), &s), Some(BUSY));
        // Another target is not affected.
        let pg = admit(&connect("/pg-lan", Some("pg")), &s).expect("pg");
        drop(one);
        admit(&connect("/qwen4", Some("http")), &s).expect("a slot came back");
        drop((two, pg));
    }

    /// A resolver that sends every name to one address.
    struct To(std::net::IpAddr);

    impl Resolve for To {
        fn lookup<'a>(
            &'a self,
            _host: &'a str,
            port: u16,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = std::io::Result<Vec<SocketAddr>>> + Send + 'a>,
        > {
            let ip = self.0;
            Box::pin(async move { Ok(vec![SocketAddr::new(ip, port)]) })
        }
    }

    /// The proxy's side in these tests: an HTTP/2 client on one end of a
    /// pipe, the bridge's server on the other.
    async fn connection(
        served: Served,
    ) -> (
        h2::client::SendRequest<Bytes>,
        watch::Sender<bool>,
        tokio::task::JoinHandle<ConnEnd>,
    ) {
        let (client, drain, server, _conn) =
            connection_to(Arc::new(served), ConnTiming::default()).await;
        (client, drain, server)
    }

    /// [`connection`] on targets another connection may share, with the
    /// task that drives the proxy's side (aborting it drops the connection).
    async fn connection_to(
        served: Arc<Served>,
        timing: ConnTiming,
    ) -> (
        h2::client::SendRequest<Bytes>,
        watch::Sender<bool>,
        tokio::task::JoinHandle<ConnEnd>,
        tokio::task::JoinHandle<()>,
    ) {
        let (near, far) = tokio::io::duplex(1 << 20);
        let (drain, drained) = watch::channel(false);
        let server = tokio::spawn(serve_connection(far, served, drained, timing));
        let (client, conn) = h2::client::Builder::new()
            .handshake::<_, Bytes>(near)
            .await
            .expect("client");
        let conn = tokio::spawn(async move {
            let _ = conn.await;
        });
        let client = client.ready().await.expect("ready");
        // The bridge's SETTINGS come after the handshake, as the proxy
        // waits for them.
        for _ in 0..200 {
            if client.is_extended_connect_protocol_enabled() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        (client, drain, server, conn)
    }

    async fn open(
        client: &mut h2::client::SendRequest<Bytes>,
        path: &str,
        kind: &str,
    ) -> (http::Response<RecvStream>, SendStream<Bytes>) {
        let mut ready = client.clone().ready().await.expect("ready");
        assert!(ready.is_extended_connect_protocol_enabled());
        let req = connect(path, Some(kind));
        let (response, send) = ready.send_request(req, false).expect("send");
        (response.await.expect("response"), send)
    }

    fn error_of(res: &http::Response<RecvStream>) -> Option<&str> {
        res.headers()
            .get(BRIDGE_ERROR)
            .and_then(|v| v.to_str().ok())
    }

    /// Opens a stream and gives its status and refusal code, dropping both
    /// halves (the proxy resets a refused stream that way).
    async fn answer(
        client: &mut h2::client::SendRequest<Bytes>,
        path: &str,
        kind: &str,
    ) -> (u16, Option<String>) {
        let (res, send) = open(client, path, kind).await;
        let got = (res.status().as_u16(), error_of(&res).map(str::to_owned));
        drop((res, send));
        got
    }

    /// End to end over a real HTTP/2 connection: bytes reach a target and
    /// come back, a refused address and a closed port are refused with
    /// their codes, a saturated target is busy, and a drain ends the
    /// connection with `GOAWAY`.
    #[tokio::test]
    async fn streams_pipe_bytes_and_refuse_with_their_codes() {
        let echo = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let echo_addr = echo.local_addr().expect("addr");
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = echo.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = tcp.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        let closed = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            l.local_addr().expect("addr")
        };
        let mut host = target("rebound", Kind::Http, "rebound.lan.test:443", 4);
        host.require_tls = true;
        let served = Served::new(&file(vec![
            target("echo", Kind::Http, &echo_addr.to_string(), 1),
            target("gone", Kind::Http, &closed.to_string(), 4),
            host,
        ]))
        .expect("served")
        .with_resolver(Arc::new(To("169.254.169.254".parse().expect("ip"))));
        let (mut client, drain, server) = connection(served).await;

        let (res, mut send) = open(&mut client, "/echo", "http").await;
        assert_eq!(res.status(), 200);
        let mut recv = res.into_body();
        send.send_data(Bytes::from_static(b"hello lan"), false)
            .expect("data");
        let mut got = Vec::new();
        while got.len() < 9 {
            let chunk = recv.data().await.expect("data").expect("ok");
            let _ = recv.flow_control().release_capacity(chunk.len());
            got.extend_from_slice(&chunk);
        }
        assert_eq!(got, b"hello lan");
        // `echo` allows one stream: a second is busy while it is open.
        assert_eq!(
            answer(&mut client, "/echo", "http").await,
            (503, Some("busy".into()))
        );
        // A half-close passes through: the target's end comes back.
        send.send_data(Bytes::new(), true).expect("end");
        while let Some(chunk) = recv.data().await {
            chunk.expect("ok");
        }
        drop(send);
        let mut again = 0;
        for _ in 0..50 {
            again = answer(&mut client, "/echo", "http").await.0;
            if again == 200 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(again, 200, "the slot came back");

        for (path, kind, status, code) in [
            ("/rebound", "http", 403, "address_refused"),
            ("/gone", "http", 502, "unreachable"),
            ("/missing", "http", 403, "unknown_target"),
            ("/echo", "pg", 403, "protocol_mismatch"),
        ] {
            assert_eq!(
                answer(&mut client, path, kind).await,
                (status, Some(code.into())),
                "{path}"
            );
        }

        drain.send_replace(true);
        let end = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("drained in time")
            .expect("task");
        assert_eq!(end, ConnEnd::Drained);
    }

    /// ADR 0058 §2.3, audit A4: the connection's settings.
    #[tokio::test]
    async fn the_connection_advertises_the_adrs_settings() {
        let served = Served::new(&file(vec![target(
            "qwen4",
            Kind::Http,
            "127.0.0.1:8012",
            1,
        )]))
        .expect("served");
        let (client, _drain, _server) = connection(served).await;
        assert!(client.is_extended_connect_protocol_enabled());
        assert_eq!(client.current_max_send_streams(), MAX_STREAMS as usize);
        assert!(CONNECTION_WINDOW as usize >= MAX_STREAMS as usize * STREAM_WINDOW as usize);
    }

    /// A LAN target that accepts every connection and never reads from it,
    /// with a small receive buffer so it stalls soon. Keeps each accepted
    /// socket (the test reads one later to see it closed).
    async fn stalled_target() -> (
        SocketAddr,
        tokio::sync::mpsc::UnboundedReceiver<tokio::net::TcpStream>,
    ) {
        let socket = tokio::net::TcpSocket::new_v4().expect("socket");
        socket.set_recv_buffer_size(4096).expect("rcvbuf");
        socket
            .bind("127.0.0.1:0".parse().expect("addr"))
            .expect("bind");
        let listener = socket.listen(16).expect("listen");
        let addr = listener.local_addr().expect("addr");
        let (held, accepted) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                if held.send(tcp).is_err() {
                    return;
                }
            }
        });
        (addr, accepted)
    }

    /// Sends to the target until the stream's window stops coming back: the
    /// bridge is then stuck writing to a target that does not read.
    async fn push_until_stalled(send: &mut SendStream<Bytes>) -> usize {
        let chunk = Bytes::from(vec![0x5a; 16 * 1024]);
        let mut pushed = 0;
        let until = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            assert!(
                tokio::time::Instant::now() < until,
                "the target never stalled ({pushed} bytes)"
            );
            send.reserve_capacity(chunk.len());
            match tokio::time::timeout(
                Duration::from_millis(300),
                poll_fn(|cx| send.poll_capacity(cx)),
            )
            .await
            {
                Err(_) => return pushed,
                Ok(Some(Ok(0))) => {}
                Ok(Some(Ok(n))) => {
                    let n = n.min(chunk.len());
                    send.send_data(chunk.slice(..n), false).expect("data");
                    pushed += n;
                }
                Ok(other) => panic!("the stream ended while pushing: {other:?}"),
            }
        }
    }

    /// Opens `/stall` until it is answered `200` or `within` passes.
    async fn next_stream_status(
        client: &mut h2::client::SendRequest<Bytes>,
        within: Duration,
    ) -> (u16, Option<String>) {
        let until = tokio::time::Instant::now() + within;
        loop {
            let got = answer(client, "/stall", "http").await;
            if got.0 == 200 || tokio::time::Instant::now() >= until {
                return got;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Whether the bridge's end of `tcp` closes within `within` (the bytes
    /// still buffered are read first).
    async fn closes_within(tcp: &mut tokio::net::TcpStream, within: Duration) -> bool {
        let mut buf = vec![0u8; 64 * 1024];
        tokio::time::timeout(within, async {
            loop {
                match tcp.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
            }
        })
        .await
        .is_ok()
    }

    fn stalled_served(addr: SocketAddr) -> Arc<Served> {
        Arc::new(
            Served::new(&file(vec![target(
                "stall",
                Kind::Http,
                &addr.to_string(),
                1,
            )]))
            .expect("served"),
        )
    }

    /// Review F-1: a target that accepts and stops reading pins the bridge's
    /// write to it. The proxy's `RST_STREAM(CANCEL)` must still end the
    /// stream at once: the TCP connection closes and the target's only slot
    /// comes back, so the next stream is `200`, not `503 busy`.
    #[tokio::test]
    async fn a_reset_frees_the_slot_of_a_target_that_stopped_reading() {
        let (addr, mut accepted) = stalled_target().await;
        let served = stalled_served(addr);
        let (mut client, _drain, _server, _conn) =
            connection_to(Arc::clone(&served), ConnTiming::default()).await;
        let (res, mut send) = open(&mut client, "/stall", "http").await;
        assert_eq!(res.status(), 200);
        let mut held = accepted
            .recv()
            .await
            .expect("the target got the connection");
        let pushed = push_until_stalled(&mut send).await;
        assert!(pushed > 0, "nothing reached the target");
        assert_eq!(
            answer(&mut client, "/stall", "http").await,
            (503, Some("busy".into())),
            "the stalled stream holds the only slot"
        );

        let reset_at = tokio::time::Instant::now();
        send.send_reset(h2::Reason::CANCEL);
        drop((res, send));
        assert_eq!(
            next_stream_status(&mut client, Duration::from_secs(1))
                .await
                .0,
            200,
            "the slot came back after the reset"
        );
        assert!(reset_at.elapsed() < Duration::from_secs(1));
        assert!(
            closes_within(&mut held, Duration::from_secs(5)).await,
            "the bridge closed its connection to the stalled target"
        );
    }

    /// Review F-1: the same when the whole HTTP/2 connection goes (a cut, a
    /// failover): the stream's slot comes back for the next connection.
    #[tokio::test]
    async fn a_dropped_connection_frees_the_slot_of_a_target_that_stopped_reading() {
        let (addr, mut accepted) = stalled_target().await;
        let served = stalled_served(addr);
        let (mut client, _drain, server, conn) =
            connection_to(Arc::clone(&served), ConnTiming::default()).await;
        let (res, mut send) = open(&mut client, "/stall", "http").await;
        assert_eq!(res.status(), 200);
        let mut held = accepted
            .recv()
            .await
            .expect("the target got the connection");
        assert!(push_until_stalled(&mut send).await > 0);

        let cut_at = tokio::time::Instant::now();
        conn.abort();
        drop((res, send, client));
        let end = tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .expect("the bridge saw the connection end")
            .expect("task");
        assert!(
            matches!(end, ConnEnd::Closed | ConnEnd::Failed(_)),
            "{end:?}"
        );
        let (mut again, _drain, _server, _conn) =
            connection_to(Arc::clone(&served), ConnTiming::default()).await;
        assert_eq!(
            next_stream_status(&mut again, Duration::from_secs(1))
                .await
                .0,
            200,
            "the slot came back after the connection dropped"
        );
        assert!(cut_at.elapsed() < Duration::from_secs(2));
        assert!(closes_within(&mut held, Duration::from_secs(5)).await);
    }

    /// The pinger ending because the connection did (its ping failed) is
    /// not a silent proxy: a closed connection is reported closed.
    #[tokio::test]
    async fn a_closed_connection_is_not_reported_silent() {
        let served = Arc::new(
            Served::new(&file(vec![target(
                "qwen4",
                Kind::Http,
                "127.0.0.1:8012",
                1,
            )]))
            .expect("served"),
        );
        let timing = ConnTiming {
            ping_every: Duration::from_millis(1),
            ..ConnTiming::default()
        };
        for _ in 0..20 {
            let (client, _drain, server, conn) = connection_to(Arc::clone(&served), timing).await;
            conn.abort();
            drop(client);
            let end = tokio::time::timeout(Duration::from_secs(5), server)
                .await
                .expect("ended")
                .expect("task");
            assert!(
                matches!(end, ConnEnd::Closed | ConnEnd::Failed(_)),
                "{end:?}"
            );
        }
    }
}
