//! The `northflank-addon` transport (ADR 0052 §8, Q12 (a); layer 13): a
//! Postgres profile reaches a Northflank addon through Northflank's
//! port-forwarding tunnel, opened with the token of another profile of the
//! same grant. This is the only vendor code in `klav-proxy`, behind
//! [`Tunnels`]; the wire, SCRAM and the SQL guard are layer 12's, unchanged,
//! over the byte stream this module hands them ([`TunnelIo`]).
//!
//! 1. **The info call** ([`Tunnels::discover`]): `GET
//!    /v1/port-forwarding/info/[teams/{team}/]projects/{p}/addons/{a}` on the
//!    Northflank profile's `upstream`, a signed access like any call
//!    ([`crate::proxy::send_upstream`]), so the person's rules on that profile
//!    apply. Its answer is read with a cap, and only `targetDomain` and the
//!    instances' `podName`, `internalHostname` and `ports[].internalPort`
//!    are taken ([`parse_info`], the shape `@northflank/js-client` reads).
//! 2. **The tunnel host, fail-closed (T286)**: `targetDomain` must be a bare,
//!    normalized host name that the Northflank profile's signed
//!    `tunnel.hosts` match. Anything else is refused before a socket opens:
//!    the API can't send the token to a host the person didn't sign.
//! 3. **The pod**: among the instances exposing the signed port, the first by
//!    name (`postgres-0` before `postgres-1`), so the choice is deterministic.
//!    The port is the profile's signed one, never the API's.
//! 4. **The tunnel** ([`Tunnels::open`]): `wss://{targetDomain}/tunnel/…/
//!    instance/{pod}/port/{port}`, one access with `claims.upgrade`
//!    ([`crate::tunnel::open_upstream`]), and the proxy speaks Postgres
//!    inside binary frames ([`TunnelIo`]).
//! 5. **TLS inside the tunnel**: `verify-full` sends `SSLRequest` through
//!    the tunnel and verifies the addon's certificate, with the system's
//!    roots, for the chosen pod's `internalHostname` (Northflank's Postgres
//!    addons require TLS and present a Let's Encrypt certificate for
//!    `*.<addon>.addon.code.run`, ADR 0052 §15, layer 17). That name comes
//!    from the same signed, host-checked info call as the tunnel host; an
//!    answer without a valid one fails closed, never in plaintext. `tls:
//!    none` sends no `SSLRequest` (the WebSocket's TLS, verified for
//!    `targetDomain`, protects the hop), for an addon with TLS turned off.
//!
//! Neither the token nor the password is logged or put in an error: the
//! token stays in the access's `Redactor` (and a frame from the tunnel that
//! carries it cuts the tunnel, as §4's relay does; under `verify-full` the
//! frames are TLS records, so a reflected token fails TLS instead), the
//! password in SCRAM.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::http::{HeaderMap, HeaderValue, header};
use futures_util::future::BoxFuture;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::task::JoinHandle;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::{Bytes, Message, Utf8Bytes};

use super::upstream::UpstreamError;
use crate::channel::ChannelIo;
use crate::cuts::CutHandle;
use crate::errors::ProxyError;
use crate::proxy::{Caller, ProxyState};
use crate::tunnel::{Scanner, UpstreamHandshake, Upstreamed};

/// Largest info answer read: a handful of instances is a few KiB.
pub(crate) const MAX_INFO: usize = 64 * 1024;
/// Longest pod name taken from the answer (a DNS subdomain's limit).
const MAX_POD: usize = 253;
/// How much of the tunnel's stream is buffered between the WebSocket and
/// the session, each way.
const PIPE: usize = 64 * 1024;
/// Largest binary message the proxy sends into the tunnel.
const CHUNK: usize = 16 * 1024;
/// Longest one write may wait, either way, before the tunnel is broken: a
/// stalled side never holds the pings, the deadline or the cut (as the
/// relay's `SEND_WAIT`).
const SEND_WAIT: Duration = Duration::from_secs(60);

/// Where the info call found the addon: the tunnel host (checked against
/// the signed `tunnel.hosts`), the pod, and the pod's internal host name,
/// the name its certificate is checked for under `verify-full`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Found {
    pub(crate) host: String,
    pub(crate) pod: String,
    /// The chosen instance's `internalHostname` (or, when absent,
    /// `internalHostnameFull`), if it is a bare host name; else `None`, and
    /// a `verify-full` session fails closed.
    pub(crate) internal_hostname: Option<String>,
}

/// How a session reaches a Northflank addon. Behind a trait so the wire
/// engine does not know about Northflank, and the tests can open a tunnel
/// without a Klav server.
pub(crate) trait Tunnels: Send + Sync {
    /// The info call: where the addon is.
    fn discover(&self) -> BoxFuture<'_, Result<Found, UpstreamError>>;
    /// A fresh tunnel to `found`, as a byte stream (a session's connection,
    /// an approved write's, or a cancel's).
    fn open<'a>(
        &'a self,
        found: &'a Found,
    ) -> BoxFuture<'a, Result<Box<dyn ChannelIo>, UpstreamError>>;
}

/// The signed transport's fields.
#[derive(Debug, Clone)]
pub(crate) struct Addon {
    /// The Northflank profile whose token opens the tunnel.
    pub(crate) profile: String,
    pub(crate) project: String,
    pub(crate) addon: String,
    pub(crate) team: Option<String>,
    pub(crate) port: u16,
}

impl Addon {
    /// The transport of a Postgres profile, if it is `northflank_addon`.
    pub(crate) fn of(t: &klav_proto::agent::PgTransport) -> Option<Self> {
        match t {
            klav_proto::agent::PgTransport::NorthflankAddon {
                profile,
                project,
                addon,
                team,
                port,
            } => Some(Self {
                profile: profile.clone(),
                project: project.clone(),
                addon: addon.clone(),
                team: team.clone(),
                port: *port,
            }),
            klav_proto::agent::PgTransport::Direct { .. }
            | klav_proto::agent::PgTransport::Bridge { .. } => None,
        }
    }

    fn team_prefix(&self) -> String {
        self.team
            .as_deref()
            .map_or_else(String::new, |t| format!("teams/{t}/"))
    }

    /// The info call's path.
    pub(crate) fn info_path(&self) -> String {
        format!(
            "/v1/port-forwarding/info/{}projects/{}/addons/{}",
            self.team_prefix(),
            self.project,
            self.addon
        )
    }

    /// The tunnel's path to `pod`.
    pub(crate) fn tunnel_path(&self, pod: &str) -> String {
        format!(
            "/tunnel/{}projects/{}/addons/{}/instance/{pod}/port/{}",
            self.team_prefix(),
            self.project,
            self.addon,
            self.port
        )
    }
}

/// Whether `pod` is a name the proxy puts in a URL: lower-case letters,
/// digits, `-` and `.`, starting and ending with a letter or digit, no
/// empty label.
fn pod_ok(pod: &str) -> bool {
    (1..=MAX_POD).contains(&pod.len())
        && pod
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        && pod.split('.').all(|label| {
            !label.is_empty()
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
        })
}

/// Whether `name` is a bare host name as the proxy would write it: no
/// port, path, user, trailing dot or IP literal, only `a-z 0-9 - .`.
fn bare_host(name: &str) -> bool {
    klav_core::policy::normalize_host(name).as_deref() == Some(name)
        && !klav_core::policy::is_ip_literal(name)
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

/// An instance's internal host name: `internalHostname`, or
/// `internalHostnameFull` only when the first is absent. `None` when the
/// one taken is not a bare host name with at least two labels.
fn internal_hostname(instance: &serde_json::Value) -> Option<String> {
    let name = instance
        .get("internalHostname")
        .or_else(|| instance.get("internalHostnameFull"))?
        .as_str()?;
    (bare_host(name) && name.contains('.')).then(|| name.to_owned())
}

/// Reads an info answer: `targetDomain`, checked by `signed` (the
/// Northflank profile's `tunnel.hosts`), and the first pod, by name, whose
/// `ports` expose `port`, with that same instance's internal host name.
pub(crate) fn parse_info(
    body: &[u8],
    port: u16,
    signed: impl Fn(&str) -> bool,
) -> Result<Found, UpstreamError> {
    if body.len() > MAX_INFO {
        return Err(UpstreamError::Discovery);
    }
    let v: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| UpstreamError::Discovery)?;
    let domain = v
        .get("targetDomain")
        .and_then(serde_json::Value::as_str)
        .ok_or(UpstreamError::Discovery)?;
    if !bare_host(domain) {
        return Err(UpstreamError::TunnelHost);
    }
    if !signed(domain) {
        return Err(UpstreamError::TunnelHost);
    }
    let instances = v
        .get("instances")
        .and_then(serde_json::Value::as_array)
        .ok_or(UpstreamError::Discovery)?;
    let mut pods: Vec<(&str, Option<String>)> = Vec::new();
    for i in instances {
        let Some(pod) = i.get("podName").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let exposes = i
            .get("ports")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|ports| {
                ports.iter().any(|p| {
                    p.get("internalPort").and_then(serde_json::Value::as_u64)
                        == Some(u64::from(port))
                })
            });
        if exposes && pod_ok(pod) {
            pods.push((pod, internal_hostname(i)));
        }
    }
    // The first pod by name; its own internal host name, never another's.
    let (pod, internal_hostname) = pods
        .into_iter()
        .min_by(|a, b| a.0.cmp(b.0))
        .ok_or(UpstreamError::NoInstance)?;
    Ok(Found {
        host: domain.to_owned(),
        pod: pod.to_owned(),
        internal_hostname,
    })
}

// --- The tunnel as a byte stream ---------------------------------------------

/// A tunnel as the byte stream a Postgres connection needs: what the
/// session writes goes out as binary messages, and binary messages coming
/// back are its bytes. A task owns the WebSocket: it pings every `ping`
/// (below the parent's 300 s relay idle), answers the tunnel's pings (the
/// codec does), closes at `deadline` or on the cut, and treats a text
/// message, a protocol error or a frame carrying the token as the end.
/// Dropping the stream stops the task and closes the socket at once
/// (T295).
pub(crate) struct TunnelIo {
    io: DuplexStream,
    task: JoinHandle<()>,
}

impl Drop for TunnelIo {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl AsyncRead for TunnelIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for TunnelIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// What a tunnel's task runs with besides the socket.
pub(crate) struct Pump {
    /// The token's redactor: a frame from the tunnel carrying it cuts.
    pub(crate) scanner: Option<Scanner>,
    pub(crate) ping: Duration,
    pub(crate) deadline: Option<tokio::time::Instant>,
    /// Klav Cloud's egress count.
    pub(crate) bytes: Option<Arc<dyn Fn(usize) + Send + Sync>>,
    pub(crate) cut: Option<CutHandle>,
}

impl TunnelIo {
    /// Runs `ws` as a byte stream.
    pub(crate) fn new<S>(ws: WebSocketStream<S>, pump: Pump) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (ours, theirs) = tokio::io::duplex(PIPE);
        let task = tokio::spawn(run(ws, theirs, pump));
        Self { io: ours, task }
    }
}

async fn run<S>(ws: WebSocketStream<S>, pipe: DuplexStream, pump: Pump)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Pump {
        mut scanner,
        ping,
        deadline,
        bytes,
        mut cut,
    } = pump;
    let (mut from_session, mut to_session) = tokio::io::split(pipe);
    let (mut tx, mut rx) = ws.split();
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + ping, ping);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut buf = vec![0u8; CHUNK];
    let count = |n: usize| {
        if let Some(c) = &bytes {
            c(n);
        }
    };
    let (code, reason): (u16, &'static str) = loop {
        tokio::select! {
            biased;
            _ = async {
                match cut.as_mut() {
                    Some(c) => { c.cut().await; }
                    None => std::future::pending::<()>().await,
                }
            } => break (1008, "klav_cut"),
            () = crate::proxy::sleep_until_or_never(deadline) => break (1000, "klav_tunnel_max_time"),
            _ = tick.tick() => {
                if !matches!(tokio::time::timeout(SEND_WAIT, tx.send(Message::Ping(Bytes::new()))).await, Ok(Ok(()))) {
                    return;
                }
            }
            read = from_session.read(&mut buf) => match read {
                Ok(0) | Err(_) => break (1000, ""),
                Ok(n) => {
                    count(n);
                    if !matches!(tokio::time::timeout(SEND_WAIT, tx.send(Message::binary(buf[..n].to_vec()))).await, Ok(Ok(()))) {
                        return;
                    }
                }
            },
            next = rx.next() => match next {
                Some(Ok(Message::Binary(b))) => {
                    if scanner.as_mut().is_some_and(|s| s.hits(&b)) {
                        tracing::warn!("klav_redacted_cut: a Northflank tunnel sent the token back, so it was cut");
                        break (1008, "klav_redacted_cut");
                    }
                    count(b.len());
                    if !matches!(tokio::time::timeout(SEND_WAIT, to_session.write_all(&b)).await, Ok(Ok(()))) {
                        break (1000, "");
                    }
                }
                // The codec answers pings; pongs and raw frames are nothing.
                Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => {}
                // Postgres is binary: text is out of protocol.
                Some(Ok(Message::Text(_))) => break (1003, "klav_binary_only"),
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return,
            },
        }
    };
    let frame = CloseFrame {
        code: CloseCode::from(code),
        reason: Utf8Bytes::from_static(reason),
    };
    let _ =
        tokio::time::timeout(Duration::from_secs(5), tx.send(Message::Close(Some(frame)))).await;
}

// --- Through the proxy ----------------------------------------------------------

/// The proxy's [`Tunnels`]: both calls are signed accesses on the Northflank
/// profile, from the sandbox the channel key is bound to, each with its own
/// call slot, rate and cut. The session's long-lived place covers the
/// tunnel: none is taken here.
pub(crate) struct StateTunnels {
    pub(crate) state: Arc<ProxyState>,
    pub(crate) caller: Caller,
    pub(crate) addon: Addon,
}

impl StateTunnels {
    /// The Northflank profile, read again for each call (the grant may have
    /// changed), with its tunnel part.
    fn profile(&self) -> Result<crate::profiles::Profile, UpstreamError> {
        let profile = self
            .state
            .profiles()
            .get(&self.addon.profile)
            .cloned()
            .ok_or(UpstreamError::Discovery)?;
        if profile.mcp.is_some() || profile.tunnel.is_none() {
            return Err(UpstreamError::TunnelHost);
        }
        Ok(profile)
    }

    async fn discover_inner(&self) -> Result<Found, UpstreamError> {
        let profile = self.profile()?;
        let sandbox = self.caller.sandbox();
        let path = self.addon.info_path();
        if crate::paths::path_problem(&path).is_some() {
            return Err(UpstreamError::Discovery);
        }
        let url = reqwest::Url::parse(&format!("{}{path}", profile.upstream.origin()))
            .map_err(|_| UpstreamError::Discovery)?;
        if url.path() != path || url.host_str() != Some(profile.upstream.host.as_str()) {
            return Err(UpstreamError::Discovery);
        }
        let permit = self
            .state
            .take_slots(crate::proxy::SlotOwner::of(&self.caller))
            .await
            .map_err(access_error)?;
        let cut = self.state.register_cut(sandbox);
        self.state
            .check_rates(&profile, &self.caller)
            .map_err(access_error)?;
        let mut headers = HeaderMap::new();
        headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
        let sent = crate::proxy::send_upstream(
            &self.state,
            &profile,
            &self.caller,
            crate::proxy::Outgoing {
                method: "GET",
                path: &path,
                query: None,
                url,
                headers,
                body: Bytes::new(),
                mcp: None,
            },
            permit,
            cut,
        )
        .await
        .map_err(access_error)?;
        let mut res = sent.res;
        if res.status() != reqwest::StatusCode::OK {
            tracing::info!(
                status = res.status().as_u16(),
                "the Northflank info call was refused"
            );
            return Err(UpstreamError::Discovery);
        }
        let read = async {
            let mut body = Vec::new();
            while let Some(chunk) = res.chunk().await.map_err(|_| UpstreamError::Discovery)? {
                if body.len() + chunk.len() > MAX_INFO {
                    return Err(UpstreamError::Discovery);
                }
                body.extend_from_slice(&chunk);
            }
            Ok(body)
        };
        let body = tokio::time::timeout(self.state.request_timeout(), read)
            .await
            .map_err(|_| UpstreamError::Unreachable)??;
        let tunnel = profile.tunnel.as_ref().ok_or(UpstreamError::TunnelHost)?;
        let found = parse_info(&body, self.addon.port, |h| tunnel.has_host(h));
        if found == Err(UpstreamError::TunnelHost) {
            tracing::warn!(
                profile = profile.name,
                "the Northflank info call named a tunnel host this profile's signed tunnel hosts do not match: refused (T286)"
            );
        }
        found
    }

    async fn open_inner(&self, found: &Found) -> Result<Box<dyn ChannelIo>, UpstreamError> {
        let profile = self.profile()?;
        let tunnel = profile.tunnel.clone().ok_or(UpstreamError::TunnelHost)?;
        // Checked again: the grant may have changed since the info call.
        if !tunnel.has_host(&found.host) || !pod_ok(&found.pod) {
            return Err(UpstreamError::TunnelHost);
        }
        let client = self
            .state
            .tunnel_client()
            .cloned()
            .ok_or(UpstreamError::Tunnel("klav_tunnels_off"))?;
        let sandbox = self.caller.sandbox();
        let path = self.addon.tunnel_path(&found.pod);
        if crate::paths::path_problem(&path).is_some() || !tunnel.path_prefix.matches(&path) {
            return Err(UpstreamError::Tunnel("klav_not_allowed"));
        }
        let port = self.state.tunnel_port();
        let authority = if port == 443 {
            found.host.clone()
        } else {
            format!("{}:{port}", found.host)
        };
        let url = reqwest::Url::parse(&format!("https://{authority}{path}"))
            .map_err(|_| UpstreamError::Tunnel("klav_not_allowed"))?;
        if url.path() != path || url.query().is_some() || url.host_str() != Some(&found.host) {
            return Err(UpstreamError::Tunnel("klav_not_allowed"));
        }
        let permit = self
            .state
            .take_slots(crate::proxy::SlotOwner::of(&self.caller))
            .await
            .map_err(access_error)?;
        let cut = self.state.register_cut(sandbox);
        self.state
            .check_rates(&profile, &self.caller)
            .map_err(access_error)?;
        let opened = crate::tunnel::open_upstream(
            &self.state,
            Some(&client),
            UpstreamHandshake {
                profile: &profile,
                caller: &self.caller,
                host: &found.host,
                path: &path,
                query: None,
                url,
                headers: HeaderMap::new(),
                protocols: &[],
            },
            cut,
        )
        .await
        .map_err(access_error)?;
        drop(permit);
        match opened {
            Upstreamed::Open {
                ws, granted, cut, ..
            } => {
                let longest = granted.started + tunnel.max;
                let deadline = match granted.expiry {
                    Some(end) if end <= longest => end,
                    _ => longest,
                };
                Ok(Box::new(TunnelIo::new(
                    *ws,
                    Pump {
                        scanner: Some(Scanner::new(granted.redactor)),
                        ping: self.state.tunnel_ping(),
                        deadline: Some(deadline),
                        bytes: self.state.tunnel_bytes(),
                        cut: Some(cut),
                    },
                )))
            }
            Upstreamed::Refused { res, .. } => {
                tracing::info!(
                    status = res.status().as_u16(),
                    "the Northflank tunnel host refused the handshake"
                );
                Err(UpstreamError::Tunnel("klav_tunnel_refused"))
            }
        }
    }
}

impl Tunnels for StateTunnels {
    fn discover(&self) -> BoxFuture<'_, Result<Found, UpstreamError>> {
        Box::pin(self.discover_inner())
    }

    fn open<'a>(
        &'a self,
        found: &'a Found,
    ) -> BoxFuture<'a, Result<Box<dyn ChannelIo>, UpstreamError>> {
        Box::pin(self.open_inner(found))
    }
}

/// A refusal of either call, by its code alone: never the provider's or the
/// server's words.
fn access_error(e: ProxyError) -> UpstreamError {
    UpstreamError::Tunnel(e.code())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addon(team: Option<&str>) -> Addon {
        Addon {
            profile: "northflank".into(),
            project: "horizon-stack".into(),
            addon: "postgres".into(),
            team: team.map(str::to_owned),
            port: 5432,
        }
    }

    #[test]
    fn paths_are_the_clients() {
        assert_eq!(
            addon(None).info_path(),
            "/v1/port-forwarding/info/projects/horizon-stack/addons/postgres"
        );
        assert_eq!(
            addon(Some("acme")).info_path(),
            "/v1/port-forwarding/info/teams/acme/projects/horizon-stack/addons/postgres"
        );
        assert_eq!(
            addon(Some("acme")).tunnel_path("postgres-0"),
            "/tunnel/teams/acme/projects/horizon-stack/addons/postgres/instance/postgres-0/port/5432"
        );
    }

    fn signed(h: &str) -> bool {
        h == "tunnel.example.test"
    }

    #[test]
    fn the_info_answer_is_read_strictly() {
        let body = br#"{"targetDomain":"tunnel.example.test","namespace":"x","instances":[
            {"podName":"postgres-1","internalHostname":"postgres-1.pg--abc.addon.code.run","ports":[{"internalPort":5432,"name":"pg"}]},
            {"podName":"postgres-0","internalHostname":"postgres-0.pg--abc.addon.code.run","ports":[{"internalPort":5432}]},
            {"podName":"metrics-0","internalHostname":"metrics-0.pg--abc.addon.code.run","ports":[{"internalPort":9187}]}
        ]}"#;
        assert_eq!(
            parse_info(body, 5432, signed),
            Ok(Found {
                host: "tunnel.example.test".into(),
                pod: "postgres-0".into(),
                internal_hostname: Some("postgres-0.pg--abc.addon.code.run".into()),
            })
        );
        // No instance exposes the signed port.
        assert_eq!(
            parse_info(body, 6543, signed),
            Err(UpstreamError::NoInstance)
        );
    }

    /// The shape of the live answer (ADR 0052 §15, layer 17): the pod
    /// chosen by name carries its own internal host name.
    #[test]
    fn the_internal_hostname_is_the_chosen_pods_own() {
        let body = br#"{"targetDomain":"tunnel.example.test","instances":[
            {"podName":"read","internalHostname":"read.postgres--vpwd8sqpxyx6.addon.code.run","ports":[{"internalPort":5432}]},
            {"podName":"primary","internalHostname":"primary.postgres--vpwd8sqpxyx6.addon.code.run","ports":[{"internalPort":5432}]}
        ]}"#;
        let found = parse_info(body, 5432, signed).expect("found");
        assert_eq!(found.pod, "primary");
        assert_eq!(
            found.internal_hostname.as_deref(),
            Some("primary.postgres--vpwd8sqpxyx6.addon.code.run")
        );
        // `internalHostnameFull` only when `internalHostname` is absent.
        let full = serde_json::json!({
            "targetDomain": "tunnel.example.test",
            "instances": [{"podName": "primary",
                "internalHostnameFull": "primary.pg.addon.code.run",
                "ports": [{"internalPort": 5432}]}],
        })
        .to_string();
        assert_eq!(
            parse_info(full.as_bytes(), 5432, signed)
                .expect("found")
                .internal_hostname
                .as_deref(),
            Some("primary.pg.addon.code.run")
        );
        // The chosen pod has none: another pod's is never borrowed.
        let borrowed = serde_json::json!({
            "targetDomain": "tunnel.example.test",
            "instances": [
                {"podName": "a", "ports": [{"internalPort": 5432}]},
                {"podName": "b", "internalHostname": "b.pg.addon.code.run",
                    "ports": [{"internalPort": 5432}]},
            ],
        })
        .to_string();
        let found = parse_info(borrowed.as_bytes(), 5432, signed).expect("found");
        assert_eq!((found.pod.as_str(), found.internal_hostname), ("a", None));
    }

    /// A malformed internal host name is no name: the pod is still found
    /// (a `tls: none` profile does not use it), and `verify-full` fails
    /// closed on the `None`.
    #[test]
    fn a_malformed_internal_hostname_is_none() {
        for name in [
            serde_json::json!("primary.pg.addon.code.run:5432"),
            serde_json::json!("primary.pg.addon.code.run."),
            serde_json::json!("Primary.pg.addon.code.run"),
            serde_json::json!("primary.pg.addon.code.run/x"),
            serde_json::json!("user@primary.pg.addon.code.run"),
            serde_json::json!("10.0.0.7"),
            serde_json::json!("[::1]"),
            serde_json::json!("*.pg.addon.code.run"),
            serde_json::json!("primary_pg.addon.code.run"),
            serde_json::json!("primary"),
            serde_json::json!(""),
            serde_json::json!(5),
            serde_json::json!(null),
        ] {
            // Present but invalid: `internalHostnameFull` is not a fallback.
            let body = serde_json::json!({
                "targetDomain": "tunnel.example.test",
                "instances": [{"podName": "primary", "internalHostname": name,
                    "internalHostnameFull": "primary.pg.addon.code.run",
                    "ports": [{"internalPort": 5432}]}],
            })
            .to_string();
            let found = parse_info(body.as_bytes(), 5432, signed).expect("found");
            assert_eq!(found.pod, "primary");
            assert_eq!(found.internal_hostname, None, "{name}");
        }
    }

    #[test]
    fn a_tunnel_host_the_person_did_not_sign_is_refused() {
        for domain in [
            "evil.example.test",
            "tunnel.example.test:443",
            "tunnel.example.test.",
            "TUNNEL.example.test",
            "127.0.0.1",
            "tunnel.example.test/x",
            "user@tunnel.example.test",
            "",
        ] {
            let body = serde_json::json!({
                "targetDomain": domain,
                "instances": [{"podName": "postgres-0", "ports": [{"internalPort": 5432}]}],
            })
            .to_string();
            assert_eq!(
                parse_info(body.as_bytes(), 5432, signed),
                Err(UpstreamError::TunnelHost),
                "{domain}"
            );
        }
    }

    #[test]
    fn odd_pod_names_and_shapes_are_refused() {
        for pod in [
            "../x",
            "a/b",
            "A-0",
            "-a",
            "a-",
            "a..b",
            "a?b",
            "a%2f",
            "",
            &"a".repeat(254),
        ] {
            let body = serde_json::json!({
                "targetDomain": "tunnel.example.test",
                "instances": [{"podName": pod, "ports": [{"internalPort": 5432}]}],
            })
            .to_string();
            assert_eq!(
                parse_info(body.as_bytes(), 5432, signed),
                Err(UpstreamError::NoInstance),
                "{pod}"
            );
        }
        for body in [
            &b"not json"[..],
            br#"{"instances":[]}"#,
            br#"{"targetDomain":"tunnel.example.test"}"#,
            br#"{"targetDomain":5,"instances":[]}"#,
        ] {
            assert!(parse_info(body, 5432, signed).is_err());
        }
        let huge = vec![b' '; MAX_INFO + 1];
        assert_eq!(
            parse_info(&huge, 5432, signed),
            Err(UpstreamError::Discovery)
        );
    }

    /// The byte stream over a WebSocket: binary both ways, pings sent, a
    /// text message or the token ends it, and dropping it closes the socket.
    #[tokio::test]
    async fn a_tunnel_is_a_byte_stream_of_binary_messages() {
        use tokio_tungstenite::tungstenite::protocol::Role;
        let (a, b) = tokio::io::duplex(1 << 20);
        let ours = WebSocketStream::from_raw_socket(a, Role::Client, None).await;
        let mut far = WebSocketStream::from_raw_socket(b, Role::Server, None).await;
        let mut io = TunnelIo::new(
            ours,
            Pump {
                scanner: Some(Scanner::new(klav_sdk::Redactor::whole_values([
                    "token-0123456789",
                ]))),
                ping: Duration::from_millis(50),
                deadline: None,
                bytes: None,
                cut: None,
            },
        );
        io.write_all(b"hello").await.expect("write");
        let mut got = Vec::new();
        let mut pinged = false;
        while got.len() < 5 {
            match far.next().await.expect("open").expect("frame") {
                Message::Binary(b) => got.extend_from_slice(&b),
                Message::Ping(_) => pinged = true,
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!(got, b"hello");
        far.send(Message::binary(b"wor".to_vec()))
            .await
            .expect("send");
        far.send(Message::binary(b"ld".to_vec()))
            .await
            .expect("send");
        let mut back = [0u8; 5];
        io.read_exact(&mut back).await.expect("read");
        assert_eq!(&back, b"world");
        while !pinged {
            if let Message::Ping(_) = far.next().await.expect("open").expect("frame") {
                pinged = true;
            }
        }
        // The token from the tunnel cuts it: the session sees the end.
        far.send(Message::binary(b"..token-0123456789..".to_vec()))
            .await
            .expect("send");
        let mut rest = Vec::new();
        let n = tokio::time::timeout(Duration::from_secs(5), io.read_to_end(&mut rest))
            .await
            .expect("ends")
            .expect("eof");
        assert_eq!(n, 0, "nothing of the frame reached the session");
        let close = loop {
            match far.next().await {
                Some(Ok(Message::Close(f))) => break f,
                Some(Ok(_)) => continue,
                _ => panic!("no close"),
            }
        };
        assert_eq!(
            close.map(|f| f.reason.to_string()).as_deref(),
            Some("klav_redacted_cut")
        );
    }

    #[tokio::test]
    async fn dropping_the_stream_closes_the_socket() {
        use tokio_tungstenite::tungstenite::protocol::Role;
        let (a, b) = tokio::io::duplex(1 << 16);
        let ours = WebSocketStream::from_raw_socket(a, Role::Client, None).await;
        let mut far = WebSocketStream::from_raw_socket(b, Role::Server, None).await;
        let io = TunnelIo::new(
            ours,
            Pump {
                scanner: None,
                ping: Duration::from_secs(60),
                deadline: None,
                bytes: None,
                cut: None,
            },
        );
        drop(io);
        let end = tokio::time::timeout(Duration::from_secs(5), far.next())
            .await
            .expect("the far side sees the end");
        assert!(!matches!(end, Some(Ok(Message::Binary(_)))));
    }
}
