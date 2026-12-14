//! Mode (b) and the WebSocket tunnels (ADR 0052 §1–§4; layer 5).
//!
//! - **Mode (b).** A sandbox's forwarder sends `CONNECT host:port` on the
//!   pinned channel for a host of one of the sandbox's profiles ([`hosts`],
//!   in the claim and status answers). The proxy picks the profile by that
//!   host alone ([`connect`]): an upstream host on its own port, or a
//!   tunnel host on 443. Any other host, or one two profiles name, is
//!   refused (T286). On `200` the forwarder opens the tool's TLS itself
//!   and relays the decrypted HTTP/1.1 on the same connection, which the
//!   channel serves ([`crate::channel`]): each request must carry that
//!   host in `Host` (`421` otherwise) and goes through [`serve`].
//! - **An API host** takes the same calls as mode (a) ([`crate::proxy::forward_to`]),
//!   never a WebSocket handshake.
//! - **A tunnel host** takes only a WebSocket handshake under the tunnel's
//!   path ([`handshake`]), judged as one access with `claims.upgrade`
//!   (ADR 0052 §3, Q6): the proxy builds the upstream handshake itself,
//!   with the real credential, a key of its own and no extensions, over
//!   HTTP/1.1 through [`crate::net::tunnel_client`].
//! - **The relay** ([`run`]) is frame by frame, the proxy a WebSocket
//!   endpoint on both sides: masking checked, messages capped at
//!   [`MAX_MESSAGE`], pings both ways every [`PING_EVERY`], an idle limit
//!   and a total one (never past the sandbox's end), and a cut through
//!   [`crate::cuts`] the moment the sandbox ends or the person pauses.
//!   What comes from the provider is scanned for the injected value across
//!   frame boundaries and never held back: a match closes both sides with
//!   `1008` before the frame that completes it is sent ([`Scanner`],
//!   risk 115).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use hyper_util::rt::TokioIo;
use klav_core::ids::SandboxId;
use klav_sdk::Redactor;
use tokio::sync::watch;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::handshake::client::generate_key;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::{Bytes, Error as WsError, Message, Utf8Bytes};
use zeroize::Zeroizing;

use crate::errors::{Blocked, NotAllowed, ProxyError};
use crate::profiles::Profile;
use crate::proxy::{Asked, Caller, ProxyState, Target};

/// Long-lived connections (tunnels) one sandbox may hold at once, apart
/// from its call slots (ADR 0052 §4, `SANDBOX_LONG_LIVED`). Each holds a
/// channel connection, so this leaves at least 4 of the forwarder's 12
/// relayed connections and of the proxy's 16 per key.
pub(crate) const SANDBOX_LONG_LIVED: usize = 8;
/// Long-lived connections a proxy holds at once (ADR 0052 §4). Klav Cloud's
/// proxy caps each account at its own quota instead.
pub(crate) const MAX_LONG_LIVED: usize = 32;
/// How often a tunnel pings both sides: below the forwarder's 240 s and the
/// Nitro parent's 300 s relay idle (ADR 0052 §4).
pub(crate) const PING_EVERY: Duration = Duration::from_secs(60);
/// Largest WebSocket message, and frame, either way (ADR 0052 §4).
pub(crate) const MAX_MESSAGE: usize = 16 * 1024 * 1024;
/// How long hyper may take to hand over an upgraded connection.
const UPGRADE_WAIT: Duration = Duration::from_secs(10);
/// How long the other side has to answer a close.
const CLOSE_GRACE: Duration = Duration::from_secs(5);
/// Longest a frame may wait for its reader before the tunnel is broken.
const SEND_WAIT: Duration = Duration::from_secs(60);

/// The provider's side of a tunnel: `reqwest`'s upgraded connection to a
/// public tunnel host, or hyper's over a private bridge's stream (ADR 0058
/// §2.4).
pub(crate) type UpstreamIo = Box<dyn crate::channel::ChannelIo>;

/// The long-lived connections' places (ADR 0052 §4): `cap` at once in
/// all, and [`SANDBOX_LONG_LIVED`] per sandbox, apart from the call slots.
pub(crate) struct LongLivedSlots {
    all: Arc<tokio::sync::Semaphore>,
    per_sandbox: Mutex<std::collections::HashMap<SandboxId, Arc<tokio::sync::Semaphore>>>,
}

/// What a long-lived connection (a tunnel) holds until it closes.
pub(crate) struct LongLived {
    _all: tokio::sync::OwnedSemaphorePermit,
    _own: tokio::sync::OwnedSemaphorePermit,
}

impl LongLivedSlots {
    pub(crate) fn new(cap: usize) -> Self {
        Self {
            all: Arc::new(tokio::sync::Semaphore::new(cap.max(1))),
            per_sandbox: Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// A place for one more of `sandbox`'s, or `None` when its own share
    /// or the whole is full. Given back when dropped.
    pub(crate) fn take(&self, sandbox: SandboxId) -> Option<LongLived> {
        let own = {
            let mut shares = self.per_sandbox.lock().unwrap_or_else(|e| e.into_inner());
            // Forget the shares nobody holds: each place keeps a clone.
            shares.retain(|_, s| Arc::strong_count(s) > 1);
            let share = shares
                .entry(sandbox)
                .or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(SANDBOX_LONG_LIVED)));
            Arc::clone(share).try_acquire_owned().ok()?
        };
        let all = Arc::clone(&self.all).try_acquire_owned().ok()?;
        Some(LongLived {
            _all: all,
            _own: own,
        })
    }
}

/// A mode (b) connection, as its `CONNECT` opened it: the host, and the
/// profile whose credential goes there.
#[derive(Debug)]
pub(crate) struct Opened {
    /// The `CONNECT` host, lower case.
    pub(crate) host: String,
    /// The `CONNECT` port.
    pub(crate) port: u16,
    /// The profile it was chosen for.
    pub(crate) profile: String,
    /// Whether the host is one of the profile's tunnel hosts (else its
    /// upstream).
    pub(crate) tunnel: bool,
}

/// Where a tunnel's handshake leaves its relay for the connection that
/// carries it ([`crate::channel`] runs it in the same task).
pub(crate) type RelaySlot = Arc<Mutex<Option<Relay>>>;

/// What a request on a mode (b) connection carries to the channel's
/// routes: the connection's host, its original URI (the router sees `/`),
/// and where a handshake leaves its relay.
#[derive(Clone)]
pub(crate) struct ModeB {
    pub(crate) opened: Arc<Opened>,
    pub(crate) uri: Uri,
    pub(crate) relay: RelaySlot,
}

/// The mode (b) hosts of a sandbox's profiles, for its forwarder (the claim
/// and status answers): each upstream as `host`, or `host:port` when its
/// port is not 443, and each tunnel host as signed (`*.base` for one
/// label), all on 443. An MCP profile has none: it is served only at its
/// base URL. A `caller_only` profile has none either: it is never a
/// sandbox's mode (b) host, even when corruption puts it in the sandbox's
/// signed list. Sorted, without repeats.
pub(crate) fn hosts(profiles: &crate::profiles::Profiles, names: &[String]) -> Vec<String> {
    let mut out = std::collections::BTreeSet::new();
    for profile in names.iter().filter_map(|n| profiles.get(n)) {
        if profile.mcp.is_some() || profile.caller_only {
            continue;
        }
        out.insert(profile.upstream_shown());
        for host in profile.tunnel.iter().flat_map(|t| &t.hosts) {
            out.insert(host.to_string());
        }
    }
    out.into_iter().collect()
}

/// A `CONNECT` on the channel from the sandbox bound to `key`: the
/// profile the host belongs to, or the refusal to send back.
pub(crate) async fn connect(
    state: &ProxyState,
    key: &[u8; 32],
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<Opened, Box<Response>> {
    let bound = crate::claims::bound(state, key)
        .await
        .map_err(|e| Box::new(crate::channel::refusal(e)))?;
    let opened = choose(
        &state.profiles(),
        state.tunnel_client().is_some(),
        &bound.profiles,
        uri,
        headers,
    );
    let error = opened.as_ref().err().map_or("", ProxyError::code);
    tracing::info!(
        sandbox = %bound.sandbox_id,
        error,
        "mode (b) connection"
    );
    opened.map_err(|e| Box::new(e.into_response()))
}

/// The profile among the sandbox's (`names`) whose host a `CONNECT` to
/// `uri` names: an upstream on its own port, or a tunnel host on 443 while
/// tunnels may open (`tunnels`).
fn choose(
    profiles: &crate::profiles::Profiles,
    tunnels: bool,
    names: &[String],
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<Opened, ProxyError> {
    let malformed = ProxyError::NotAllowed(NotAllowed::Malformed);
    let authority = uri.authority().ok_or(malformed.clone())?;
    if uri.scheme().is_some() || authority.as_str().contains('@') {
        return Err(malformed);
    }
    let port = authority.port_u16().ok_or(malformed.clone())?;
    let host = authority.host().to_ascii_lowercase();
    if host.is_empty()
        || host.ends_with('.')
        || host.starts_with('[')
        || klav_core::policy::is_ip_literal(&host)
    {
        return Err(ProxyError::NotAllowed(NotAllowed::NotSandboxHost));
    }
    // A `Host` on the `CONNECT` itself must name the same host and port.
    let mut given = headers.get_all(header::HOST).iter();
    match (given.next(), given.next()) {
        (None, _) => {}
        (Some(h), None)
            if h.as_bytes()
                .eq_ignore_ascii_case(authority.as_str().as_bytes()) => {}
        _ => return Err(ProxyError::Misdirected),
    }
    let mut found = names
        .iter()
        .filter_map(|n| profiles.get(n))
        .filter(|p| !p.caller_only)
        .filter_map(|p| {
            if p.upstream.host == host && p.upstream.port == port {
                Some((p, false))
            } else if port == 443 && p.tunnel.as_ref().is_some_and(|t| t.has_host(&host)) {
                Some((p, true))
            } else {
                None
            }
        });
    let (profile, tunnel) = found
        .next()
        .ok_or(ProxyError::NotAllowed(NotAllowed::NotSandboxHost))?;
    if found.next().is_some() {
        return Err(ProxyError::NotAllowed(NotAllowed::AmbiguousHost));
    }
    if profile.mcp.is_some() {
        return Err(ProxyError::NotAllowed(NotAllowed::McpBaseUrlOnly));
    }
    if tunnel && !tunnels {
        return Err(ProxyError::NotAllowed(NotAllowed::TunnelsOff));
    }
    Ok(Opened {
        host,
        port,
        profile: profile.name.clone(),
        tunnel,
    })
}

/// The answer to an accepted `CONNECT`.
pub(crate) fn connected() -> Response {
    Response::new(Body::empty())
}

/// A request on a mode (b) connection, with its log line (the same fields
/// as a mode (a) call's, and `mode`).
pub(crate) async fn serve(state: &ProxyState, req: Request, caller: Caller, mb: ModeB) -> Response {
    let started = std::time::Instant::now();
    let method = req.method().clone();
    let sandbox = caller.sandbox();
    let result = route(state, req, &caller, mb).await;
    let (status, error) = match &result {
        Ok(res) => (res.status().as_u16(), ""),
        Err(e) => (e.status().as_u16(), e.code()),
    };
    tracing::info!(
        method = %method,
        status,
        error,
        sandbox = sandbox.map(|s| s.to_string()),
        mode = "b",
        elapsed_ms = started.elapsed().as_millis() as u64,
        "proxied call"
    );
    result.unwrap_or_else(IntoResponse::into_response)
}

async fn route(
    state: &ProxyState,
    mut req: Request,
    caller: &Caller,
    mb: ModeB,
) -> Result<Response, ProxyError> {
    let ModeB { opened, uri, relay } = mb;
    *req.uri_mut() = uri;
    if misdirected(req.headers(), &opened) {
        return Err(ProxyError::Misdirected);
    }
    if req.uri().scheme().is_some() || req.uri().authority().is_some() {
        return Err(ProxyError::NotAllowed(NotAllowed::Malformed));
    }
    let Caller::Sandbox { bound, .. } = caller else {
        return Err(ProxyError::NotAllowed(NotAllowed::NotSandboxHost));
    };
    // The grant may have changed since the `CONNECT`: the host must still
    // be this profile's, and the profile still the sandbox's.
    let profile = state
        .profiles()
        .get(&opened.profile)
        .cloned()
        .filter(|p| bound.profiles.contains(&p.name) && p.mcp.is_none())
        .filter(|p| {
            if opened.tunnel {
                p.tunnel.as_ref().is_some_and(|t| t.has_host(&opened.host))
            } else {
                p.upstream.host == opened.host && p.upstream.port == opened.port
            }
        })
        .ok_or(ProxyError::NotAllowed(NotAllowed::NotSandboxHost))?;
    let websocket = has_token(req.headers(), header::UPGRADE, "websocket");
    if opened.tunnel {
        if !websocket {
            return Err(ProxyError::NotAllowed(NotAllowed::TunnelOnly));
        }
        return handshake(state, req, caller, &profile, &opened.host, &relay).await;
    }
    if websocket {
        return Err(ProxyError::NotAllowed(NotAllowed::UpgradeRefused));
    }
    let (parts, body) = req.into_parts();
    let path = parts.uri.path().to_owned();
    crate::proxy::forward_to(state, parts, body, caller, &profile, &path).await
}

/// Whether a request's `Host` is anything but exactly one header naming
/// the connection's host, with or without its port.
fn misdirected(headers: &HeaderMap, opened: &Opened) -> bool {
    let mut hosts = headers.get_all(header::HOST).iter();
    let (Some(host), None) = (hosts.next(), hosts.next()) else {
        return true;
    };
    let Ok(host) = host.to_str() else {
        return true;
    };
    let host = host.to_ascii_lowercase();
    let with_port = format!("{}:{}", opened.host, opened.port);
    !(host == with_port || (host == opened.host))
}

/// Whether a comma-separated header holds `token` (case-insensitive).
fn has_token(headers: &HeaderMap, name: header::HeaderName, token: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case(token))
}

/// The tool's `Sec-WebSocket-Key`, when the request is a well-formed
/// handshake (RFC 6455 §4.1): `Upgrade: websocket` alone, `Connection`
/// with `upgrade`, version 13, one key of 16 bytes in base64, and no body.
fn tool_key(headers: &HeaderMap) -> Option<String> {
    let mut upgrades = headers.get_all(header::UPGRADE).iter();
    let one_upgrade = matches!(
        (upgrades.next(), upgrades.next()),
        (Some(v), None) if v.as_bytes().eq_ignore_ascii_case(b"websocket")
    );
    let version = headers.get_all(header::SEC_WEBSOCKET_VERSION).iter();
    let version_13 = version.map(HeaderValue::as_bytes).eq([b"13".as_slice()]);
    let mut keys = headers.get_all(header::SEC_WEBSOCKET_KEY).iter();
    let key = match (keys.next(), keys.next()) {
        (Some(k), None) => k.to_str().ok()?.to_owned(),
        _ => return None,
    };
    let decoded = base64_len(&key)?;
    let body = headers.contains_key(header::TRANSFER_ENCODING)
        || headers
            .get(header::CONTENT_LENGTH)
            .is_some_and(|v| v.as_bytes() != b"0");
    (one_upgrade
        && version_13
        && has_token(headers, header::CONNECTION, "upgrade")
        && decoded == 16
        && !body)
        .then_some(key)
}

/// The length a standard, padded base64 text decodes to, if it is one.
fn base64_len(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let pad = bytes.iter().rev().take_while(|b| **b == b'=').count();
    if pad > 2
        || !bytes[..bytes.len() - pad]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'/')
    {
        return None;
    }
    Some(bytes.len() / 4 * 3 - pad)
}

/// The subprotocols the tool offers (`Sec-WebSocket-Protocol`), each a
/// token; `None` when one is not.
fn offered_protocols(headers: &HeaderMap) -> Option<Vec<String>> {
    let mut out = Vec::new();
    for value in headers.get_all(header::SEC_WEBSOCKET_PROTOCOL) {
        for p in value.to_str().ok()?.split(',') {
            let p = p.trim();
            if p.is_empty()
                || !p
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?={}".contains(&b))
            {
                return None;
            }
            out.push(p.to_owned());
        }
    }
    Some(out)
}

/// Headers the tool's handshake never passes upstream: the proxy writes
/// its own key and version, never an extension, and the protocols it
/// checked.
const TOOL_HANDSHAKE_HEADERS: [header::HeaderName; 5] = [
    header::SEC_WEBSOCKET_KEY,
    header::SEC_WEBSOCKET_VERSION,
    header::SEC_WEBSOCKET_EXTENSIONS,
    header::SEC_WEBSOCKET_ACCEPT,
    header::SEC_WEBSOCKET_PROTOCOL,
];

/// A WebSocket handshake to a tunnel host: checked, judged as one access
/// with `claims.upgrade`, sent upstream with the real credential, and
/// answered `101` with the relay left in `slot`. A provider's answer other
/// than `101` goes back like any mode (a) answer, redacted.
async fn handshake(
    state: &ProxyState,
    mut req: Request,
    caller: &Caller,
    profile: &Profile,
    host: &str,
    slot: &RelaySlot,
) -> Result<Response, ProxyError> {
    let not_handshake = ProxyError::NotAllowed(NotAllowed::TunnelOnly);
    // A public tunnel host goes through the tunnels' client; a bridge
    // profile's through its private bridge (ADR 0058 §2.4). Either way,
    // only while the account's switch is on.
    let client = match &profile.bridge {
        Some(_) if state.proxy_tunnels_on() => None,
        _ => Some(
            state
                .tunnel_client()
                .cloned()
                .ok_or(ProxyError::NotAllowed(NotAllowed::TunnelsOff))?,
        ),
    };
    let tunnel = profile.tunnel.clone().ok_or(not_handshake.clone())?;
    let sandbox = caller
        .sandbox()
        .ok_or(ProxyError::NotAllowed(NotAllowed::NotSandboxHost))?;
    // Before the parts are taken apart: hyper keeps it in the request.
    let tool_upgrade = hyper::upgrade::on(&mut req);
    let (parts, body) = req.into_parts();
    drop(body);
    if parts.method != Method::GET {
        return Err(not_handshake);
    }
    let path = parts.uri.path();
    if let Some(why) = crate::paths::path_problem(path) {
        return Err(ProxyError::PathRefused(why));
    }
    if !tunnel.path_prefix.matches(path) {
        return Err(not_handshake);
    }
    let query = parts.uri.query();
    if query.is_some_and(crate::proxy::query_names_method) {
        return Err(ProxyError::NotAllowed(NotAllowed::MethodInQuery));
    }
    let key = tool_key(&parts.headers).ok_or(not_handshake.clone())?;
    let protocols = offered_protocols(&parts.headers).ok_or(not_handshake)?;
    let port = state.tunnel_port();
    let authority = if port == 443 {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    };
    let target = match query {
        Some(q) => format!("https://{authority}{path}?{q}"),
        None => format!("https://{authority}{path}"),
    };
    let url =
        reqwest::Url::parse(&target).map_err(|_| ProxyError::NotAllowed(NotAllowed::Malformed))?;
    if url.path() != path || url.query() != query || url.host_str() != Some(host) {
        return Err(ProxyError::NotAllowed(NotAllowed::Malformed));
    }
    // The tunnel's place first: a sandbox at its cap spends nothing else.
    let long_lived = state
        .take_long_lived(sandbox)
        .ok_or(ProxyError::TunnelsFull)?;
    // A call slot for the handshake only: the open tunnel holds its own.
    let permit = state
        .take_slots(crate::proxy::SlotOwner::of(caller))
        .await?;
    // Registered before the server is asked, as every call (T295), and
    // with its private bridge, if any.
    let cut = state.register_cut_on(Some(sandbox), profile.bridge_target());
    state.check_rates(profile, caller)?;
    let mut headers = crate::proxy::forwarded_headers(&parts.headers, &profile.header);
    for name in &TOOL_HANDSHAKE_HEADERS {
        headers.remove(name);
    }
    let opened = open_upstream(
        state,
        client.as_ref(),
        UpstreamHandshake {
            profile,
            caller,
            host,
            path,
            query,
            url,
            headers,
            protocols: &protocols,
        },
        cut,
    )
    .await?;
    let (upstream, chosen, granted, cut) = match opened {
        Upstreamed::Open {
            ws,
            chosen,
            granted,
            cut,
        } => (*ws, chosen, granted, cut),
        Upstreamed::Refused { res, granted, cut } => {
            let sent = crate::proxy::sent(state, profile, res, granted, permit, cut);
            return crate::proxy::respond(sent, true, None);
        }
    };
    let started = granted.started;
    let expiry = granted.expiry;
    drop(permit);
    let longest = started + tunnel.max;
    let (deadline, at_expiry) = match expiry {
        Some(end) if end <= longest => (end, true),
        _ => (longest, false),
    };
    let relay = Relay {
        tool: tool_upgrade,
        upstream,
        scanner: Scanner::new(granted.redactor),
        idle: tunnel.idle,
        deadline,
        at_expiry,
        ping: state.tunnel_ping(),
        cut,
        _slots: long_lived,
        profile: profile.name.clone(),
        sandbox,
        bytes: state.tunnel_bytes(),
        counts: state.counts(),
    };
    *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(relay);
    let mut res = Response::new(Body::empty());
    *res.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let h = res.headers_mut();
    h.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    h.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    h.insert(
        header::SEC_WEBSOCKET_ACCEPT,
        HeaderValue::from_str(&derive_accept_key(key.as_bytes()))
            .map_err(|_| ProxyError::NotAllowed(NotAllowed::Malformed))?,
    );
    if let Some(p) = chosen {
        h.insert(header::SEC_WEBSOCKET_PROTOCOL, p);
    }
    Ok(res)
}

/// A WebSocket handshake the proxy sends to a tunnel host with the real
/// credential: a tool's (relayed by [`handshake`]) or the proxy's own for a
/// Postgres profile's `northflank-addon` transport ([`crate::pg::northflank`]).
pub(crate) struct UpstreamHandshake<'a> {
    pub(crate) profile: &'a Profile,
    pub(crate) caller: &'a Caller,
    /// The tunnel host, one of `profile`'s signed `tunnel.hosts`.
    pub(crate) host: &'a str,
    /// The path, under `tunnel.path_prefix`, checked by the caller.
    pub(crate) path: &'a str,
    pub(crate) query: Option<&'a str>,
    pub(crate) url: reqwest::Url,
    /// Headers that may go besides the handshake's own and the credential.
    pub(crate) headers: HeaderMap,
    /// The subprotocols to offer (none for Postgres).
    pub(crate) protocols: &'a [String],
}

/// What a tunnel host answered [`open_upstream`].
pub(crate) enum Upstreamed {
    /// `101`, checked: the provider's side, the protocol it chose, what
    /// the access gave and the cut registered before it.
    Open {
        ws: Box<WebSocketStream<UpstreamIo>>,
        chosen: Option<HeaderValue>,
        granted: crate::proxy::Granted,
        cut: crate::cuts::CutHandle,
    },
    /// Any other status, as it came.
    Refused {
        res: crate::proxy::UpstreamResponse,
        granted: crate::proxy::Granted,
        cut: crate::cuts::CutHandle,
    },
}

/// One access with `claims.upgrade` (ADR 0052 §3, Q6), then the handshake
/// to the tunnel host with the real credential, a key of the proxy's own
/// and no extension; the provider's `101` is checked ([`check_answer`])
/// and its side framed with the tunnels' caps ([`config`]). `cut` was
/// registered before the server is asked (T295).
///
/// A bridge profile's handshake (ADR 0058 §2.4) goes over the proxy's own
/// HTTP/1.1 client on a `ws` stream through its private bridge, with the
/// TLS the profile signs terminated here: the same request, the same
/// checks of the answer, and the same codec on the upgraded stream. `client`
/// is the tunnels' client for a public tunnel host.
pub(crate) async fn open_upstream(
    state: &ProxyState,
    client: Option<&reqwest::Client>,
    hs: UpstreamHandshake<'_>,
    cut: crate::cuts::CutHandle,
) -> Result<Upstreamed, ProxyError> {
    let UpstreamHandshake {
        profile,
        caller,
        host,
        path,
        query,
        url,
        mut headers,
        protocols,
    } = hs;
    if let Some(oauth) = &profile.oauth {
        let endpoint_hit = match &profile.bridge {
            Some(route) => oauth.matches_bridge(&route.target, path),
            None => oauth.matches_https(host, state.tunnel_port(), path),
        };
        if endpoint_hit {
            return Err(ProxyError::NotAllowed(NotAllowed::Policy));
        }
    }
    let (credential, granted) = crate::proxy::authorize(
        state,
        profile,
        caller,
        Asked {
            method: "GET",
            path,
            query,
            mcp: None,
            target: Target::Tunnel(host),
        },
        &cut,
    )
    .await?;
    let upstream_key = generate_key();
    headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    headers.insert(
        header::SEC_WEBSOCKET_VERSION,
        HeaderValue::from_static("13"),
    );
    headers.insert(
        header::SEC_WEBSOCKET_KEY,
        HeaderValue::from_str(&upstream_key)
            .map_err(|_| ProxyError::NotAllowed(NotAllowed::Malformed))?,
    );
    if !protocols.is_empty() {
        headers.insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            HeaderValue::from_str(&protocols.join(", "))
                .map_err(|_| ProxyError::NotAllowed(NotAllowed::Malformed))?,
        );
    }
    // A tunnel always carries a credential: a credential-less profile has
    // none (the grant's checks).
    let credential = credential.ok_or(ProxyError::NotAllowed(NotAllowed::Policy))?;
    headers.insert(profile.header.clone(), credential);
    let (started, expiry) = (granted.started, granted.expiry);
    let mut cut = cut;
    let res: crate::proxy::UpstreamResponse = match (&profile.bridge, client) {
        (Some(route), _) => {
            headers.insert(
                header::HOST,
                HeaderValue::from_str(host)
                    .map_err(|_| ProxyError::NotAllowed(NotAllowed::Malformed))?,
            );
            let target = match query {
                Some(q) => format!("{path}?{q}"),
                None => path.to_owned(),
            };
            let request = crate::bridge::ws_call(
                state,
                profile,
                route,
                caller.sandbox(),
                crate::bridge::HttpRequest {
                    method: Method::GET,
                    target,
                    headers,
                    body: crate::proxy::CountedBody::empty(),
                },
            );
            let answer = tokio::select! {
                biased;
                reason = cut.cut() => return Err(crate::proxy::cut_error(reason)),
                () = crate::proxy::sleep_until_or_never(expiry) => return Err(ProxyError::SandboxExpired),
                answer = tokio::time::timeout_at(started + state.request_timeout(), request) => answer,
            };
            match answer {
                Ok(Ok(res)) => crate::proxy::UpstreamResponse::Bridge(res),
                Ok(Err(e)) => return Err(e),
                Err(_) => return Err(ProxyError::UpstreamBlocked(Blocked::Unreachable)),
            }
        }
        (None, Some(client)) => {
            let request = client.get(url).headers(headers).send();
            let answer = tokio::select! {
                biased;
                reason = cut.cut() => return Err(crate::proxy::cut_error(reason)),
                () = crate::proxy::sleep_until_or_never(expiry) => return Err(ProxyError::SandboxExpired),
                answer = tokio::time::timeout_at(started + state.request_timeout(), request) => answer,
            };
            match answer {
                Ok(Ok(res)) => crate::proxy::UpstreamResponse::Public(res),
                Ok(Err(e)) => {
                    return Err(ProxyError::UpstreamBlocked(crate::proxy::send_error(&e)));
                }
                Err(_) => return Err(ProxyError::UpstreamBlocked(Blocked::Unreachable)),
            }
        }
        (None, None) => return Err(ProxyError::NotAllowed(NotAllowed::TunnelsOff)),
    };
    if res.status() != reqwest::StatusCode::SWITCHING_PROTOCOLS {
        return Ok(Upstreamed::Refused { res, granted, cut });
    }
    let chosen = check_answer(res.headers(), &upstream_key, protocols)?;
    let upgrade = async {
        match res {
            crate::proxy::UpstreamResponse::Public(res) => res
                .upgrade()
                .await
                .map(|up| Box::new(up) as UpstreamIo)
                .map_err(|_| ()),
            crate::proxy::UpstreamResponse::Bridge(res) => res
                .upgrade()
                .await
                .map(|up| Box::new(TokioIo::new(up)) as UpstreamIo)
                .map_err(|_| ()),
        }
    };
    let upgraded = tokio::select! {
        biased;
        reason = cut.cut() => return Err(crate::proxy::cut_error(reason)),
        up = tokio::time::timeout(UPGRADE_WAIT, upgrade) => match up {
            Ok(Ok(up)) => up,
            _ => return Err(ProxyError::UpstreamBlocked(Blocked::Unreachable)),
        },
    };
    let ws =
        Box::new(WebSocketStream::from_raw_socket(upgraded, Role::Client, Some(config())).await);
    Ok(Upstreamed::Open {
        ws,
        chosen,
        granted,
        cut,
    })
}

/// The provider's `101`, checked: `Upgrade: websocket`, `Connection` with
/// `upgrade`, the accept key of the proxy's own key, no extension, and at
/// most one protocol, one the tool offered. The chosen protocol.
fn check_answer(
    headers: &HeaderMap,
    key: &str,
    offered: &[String],
) -> Result<Option<HeaderValue>, ProxyError> {
    let bad = ProxyError::UpstreamBlocked(Blocked::Handshake);
    let upgrade = headers
        .get(header::UPGRADE)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"));
    let accept = headers
        .get(header::SEC_WEBSOCKET_ACCEPT)
        .is_some_and(|v| v.as_bytes() == derive_accept_key(key.as_bytes()).as_bytes());
    if !upgrade
        || !accept
        || !has_token(headers, header::CONNECTION, "upgrade")
        || headers.contains_key(header::SEC_WEBSOCKET_EXTENSIONS)
    {
        return Err(bad);
    }
    let mut chosen = headers.get_all(header::SEC_WEBSOCKET_PROTOCOL).iter();
    match (chosen.next(), chosen.next()) {
        (None, _) => Ok(None),
        (Some(p), None) if offered.iter().any(|o| o.as_bytes() == p.as_bytes()) => {
            Ok(Some(p.clone()))
        }
        _ => Err(bad),
    }
}

/// The codec's settings on both sides: the caps, and masking required of
/// the tool (the default for a server); the proxy masks toward the
/// provider (a client always does).
fn config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(MAX_MESSAGE))
        .max_frame_size(Some(MAX_MESSAGE))
        .accept_unmasked_frames(false)
}

/// Finds the injected value in what the provider sends through a tunnel,
/// across frames, without holding anything back (ADR 0052 §4, risk 115):
/// each payload is scanned after the last `longest − 1` bytes already
/// passed, with the redactor's encodings. No `Debug`: it holds the value.
pub(crate) struct Scanner {
    redactor: Redactor,
    tail: Zeroizing<Vec<u8>>,
    keep: usize,
}

impl Scanner {
    pub(crate) fn new(redactor: Redactor) -> Self {
        let keep = redactor.longest().saturating_sub(1);
        Self {
            redactor,
            tail: Zeroizing::new(Vec::new()),
            keep,
        }
    }

    /// Whether the value (or an encoding of it) completes in `payload`,
    /// counting the bytes before it. A match inside the tail alone was
    /// found by the payload that brought it.
    pub(crate) fn hits(&mut self, payload: &[u8]) -> bool {
        let mut window = Zeroizing::new(Vec::with_capacity(self.tail.len() + payload.len()));
        window.extend_from_slice(&self.tail);
        window.extend_from_slice(payload);
        let (_, replaced, _) = self.redactor.scan_bytes(&window);
        let from = window.len().saturating_sub(self.keep);
        self.tail = Zeroizing::new(window[from..].to_vec());
        replaced > 0
    }
}

/// A tunnel whose handshake both sides finished, waiting for the
/// connection that carries it ([`run`]). No `Debug`: its scanner holds the
/// value.
pub(crate) struct Relay {
    tool: hyper::upgrade::OnUpgrade,
    upstream: WebSocketStream<UpstreamIo>,
    scanner: Scanner,
    idle: Duration,
    deadline: tokio::time::Instant,
    /// Whether `deadline` is the sandbox's end (else the tunnel's own
    /// limit).
    at_expiry: bool,
    ping: Duration,
    cut: crate::cuts::CutHandle,
    _slots: LongLived,
    profile: String,
    sandbox: SandboxId,
    bytes: Option<Arc<dyn Fn(usize) + Send + Sync>>,
    counts: Arc<crate::counts::Counts>,
}

/// Why the connection that carries a tunnel closes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outside {
    /// Its sandbox ended (the channel's own check).
    Ended,
    /// The proxy is stopping.
    Stopping,
}

/// How a tunnel ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    /// A side closed or went away: the other has [`CLOSE_GRACE`] to finish.
    Closed,
    /// The proxy closes both sides with this code and reason.
    Cut(u16, &'static str),
}

/// The close reason of a tunnel cut because the provider sent the value.
const REDACTED_CUT: &str = "klav_redacted_cut";

/// What both directions of a tunnel share.
struct Ctl {
    stop: watch::Sender<Option<Stop>>,
    started: tokio::time::Instant,
    /// When a data frame last passed either way, in ms after `started`.
    last_data: AtomicU64,
    up: AtomicU64,
    down: AtomicU64,
    bytes: Option<Arc<dyn Fn(usize) + Send + Sync>>,
}

impl Ctl {
    /// Ends the tunnel for `why`, unless it already ends for another.
    fn stop(&self, why: Stop) {
        self.stop.send_if_modified(|was| {
            if was.is_some() {
                return false;
            }
            *was = Some(why);
            true
        });
    }

    fn data(&self, up: bool, n: usize) {
        let at = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_data.store(at, Ordering::Relaxed);
        let counter = if up { &self.up } else { &self.down };
        counter.fetch_add(n as u64, Ordering::Relaxed);
        if let Some(count) = &self.bytes {
            count(n);
        }
    }

    fn idle_until(&self, idle: Duration) -> tokio::time::Instant {
        self.started + Duration::from_millis(self.last_data.load(Ordering::Relaxed)) + idle
    }
}

/// Runs a tunnel to its end: both directions, the pings, the limits and
/// the cuts. `outside` says when the connection that carries it closes.
pub(crate) async fn run(relay: Relay, mut outside: watch::Receiver<Option<Outside>>) {
    let Relay {
        tool,
        upstream,
        mut scanner,
        idle,
        deadline,
        at_expiry,
        ping,
        mut cut,
        _slots,
        profile,
        sandbox,
        bytes,
        counts,
    } = relay;
    let tool = match tokio::time::timeout(UPGRADE_WAIT, tool).await {
        Ok(Ok(tool)) => tool,
        _ => {
            tracing::info!(profile, sandbox = %sandbox, "tunnel closed before it opened");
            return;
        }
    };
    let tool =
        WebSocketStream::from_raw_socket(TokioIo::new(tool), Role::Server, Some(config())).await;
    let (tool_tx, tool_rx) = tool.split();
    let (up_tx, up_rx) = upstream.split();
    let ctl = Ctl {
        stop: watch::channel(None).0,
        started: tokio::time::Instant::now(),
        last_data: AtomicU64::new(0),
        up: AtomicU64::new(0),
        down: AtomicU64::new(0),
        bytes,
    };
    let up = pump(tool_rx, up_tx, &ctl, ping, None);
    let down = pump(up_rx, tool_tx, &ctl, ping, Some(&mut scanner));
    let supervise = async {
        let mut stop = ctl.stop.subscribe();
        loop {
            if stop.borrow_and_update().is_some() {
                return;
            }
            let idle_at = ctl.idle_until(idle);
            tokio::select! {
                _ = stop.changed() => {}
                reason = cut.cut() => ctl.stop(Stop::Cut(1008, match reason {
                    crate::cuts::CutReason::SandboxEnded => "klav_sandbox_revoked",
                    crate::cuts::CutReason::Paused => "klav_agents_paused",
                    crate::cuts::CutReason::BridgeGone => "klav_bridge_offline",
                    crate::cuts::CutReason::CallerRevoked => "klav_caller_revoked",
                })),
                () = tokio::time::sleep_until(deadline) => ctl.stop(if at_expiry {
                    Stop::Cut(1008, "klav_sandbox_expired")
                } else {
                    Stop::Cut(1000, "klav_tunnel_max_time")
                }),
                () = tokio::time::sleep_until(idle_at) => {
                    if ctl.idle_until(idle) <= tokio::time::Instant::now() {
                        ctl.stop(Stop::Cut(1000, "klav_tunnel_idle"));
                    }
                }
                changed = outside.changed() => {
                    let why = if changed.is_err() { Some(Outside::Stopping) } else { *outside.borrow() };
                    match why {
                        Some(Outside::Ended) => ctl.stop(Stop::Cut(1008, "klav_sandbox_revoked")),
                        Some(Outside::Stopping) => ctl.stop(Stop::Cut(1001, "klav_proxy_stopping")),
                        None => {}
                    }
                }
            }
        }
    };
    tokio::join!(up, down, supervise);
    let end = match *ctl.stop.borrow() {
        Some(Stop::Cut(_, reason)) => reason,
        _ => "closed",
    };
    if end == REDACTED_CUT {
        let total = counts.add(&profile, 1, 0);
        tracing::warn!(
            profile,
            sandbox = %sandbox,
            total = total.redacted,
            "klav_redacted_cut: the provider's side of a WebSocket tunnel sent the injected value back, so the tunnel was cut before that frame"
        );
    }
    tracing::info!(
        profile,
        sandbox = %sandbox,
        end,
        secs = ctl.started.elapsed().as_secs(),
        up_bytes = ctl.up.load(Ordering::Relaxed),
        down_bytes = ctl.down.load(Ordering::Relaxed),
        "tunnel closed"
    );
}

/// One direction of a tunnel: frames from `rx` to `tx`, pings to `tx`,
/// and, toward the tool (`scan`), the value looked for in each payload.
async fn pump<R, W>(mut rx: R, mut tx: W, ctl: &Ctl, ping: Duration, mut scan: Option<&mut Scanner>)
where
    R: Stream<Item = Result<Message, WsError>> + Unpin,
    W: Sink<Message, Error = WsError> + Unpin,
{
    let up = scan.is_none();
    let mut stop = ctl.stop.subscribe();
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + ping, ping);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut grace: Option<tokio::time::Instant> = None;
    loop {
        let now = *stop.borrow_and_update();
        match now {
            Some(Stop::Cut(code, reason)) => {
                close(&mut tx, code, reason).await;
                return;
            }
            Some(Stop::Closed) if grace.is_none() => {
                grace = Some(tokio::time::Instant::now() + CLOSE_GRACE);
            }
            _ => {}
        }
        let next = tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() {
                    return;
                }
                continue;
            }
            () = crate::proxy::sleep_until_or_never(grace) => return,
            _ = tick.tick(), if grace.is_none() => {
                if send(&mut tx, Message::Ping(Bytes::new()), &mut stop).await.is_err() {
                    ctl.stop(Stop::Closed);
                    return;
                }
                continue;
            }
            next = rx.next() => next,
        };
        let message = match next {
            // The source went away without a close: the other side is told.
            None
            | Some(Err(WsError::ConnectionClosed | WsError::AlreadyClosed | WsError::Io(_))) => {
                ctl.stop(Stop::Closed);
                close(&mut tx, 1001, "").await;
                return;
            }
            // A protocol error, an unmasked frame from the tool, a message
            // over the cap: both sides close with 1002.
            Some(Err(_)) => {
                ctl.stop(Stop::Cut(1002, "klav_protocol_error"));
                close(&mut tx, 1002, "klav_protocol_error").await;
                return;
            }
            Some(Ok(message)) => message,
        };
        match message {
            Message::Text(_) | Message::Binary(_) => {
                let payload: &[u8] = match &message {
                    Message::Text(t) => t.as_str().as_bytes(),
                    Message::Binary(b) => b,
                    _ => &[],
                };
                if let Some(scanner) = scan.as_deref_mut()
                    && scanner.hits(payload)
                {
                    ctl.stop(Stop::Cut(1008, REDACTED_CUT));
                    close(&mut tx, 1008, REDACTED_CUT).await;
                    return;
                }
                ctl.data(up, payload.len());
                if send(&mut tx, message, &mut stop).await.is_err() {
                    ctl.stop(Stop::Closed);
                    return;
                }
            }
            // The codec answers a ping by itself; pongs are not activity.
            Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {}
            Message::Close(frame) => {
                // The code passes through; a reason that carries the value
                // is a cut like a frame that does.
                if let (Some(scanner), Some(f)) = (scan.as_deref_mut(), &frame)
                    && scanner.hits(f.reason.as_str().as_bytes())
                {
                    ctl.stop(Stop::Cut(1008, REDACTED_CUT));
                    close(&mut tx, 1008, REDACTED_CUT).await;
                    return;
                }
                let _ = send(&mut tx, Message::Close(frame), &mut stop).await;
                ctl.stop(Stop::Closed);
                return;
            }
        }
    }
}

/// Sends `m`, within [`SEND_WAIT`], and gives up as soon as the tunnel is
/// cut: a slow reader never holds a cut tunnel open.
async fn send<W: Sink<Message, Error = WsError> + Unpin>(
    tx: &mut W,
    m: Message,
    stop: &mut watch::Receiver<Option<Stop>>,
) -> Result<(), ()> {
    let cut = async {
        loop {
            if matches!(*stop.borrow_and_update(), Some(Stop::Cut(..))) {
                return;
            }
            if stop.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    };
    tokio::select! {
        biased;
        () = cut => Err(()),
        sent = tokio::time::timeout(SEND_WAIT, tx.send(m)) => match sent {
            Ok(Ok(())) => Ok(()),
            _ => Err(()),
        },
    }
}

async fn close<W: Sink<Message, Error = WsError> + Unpin>(
    tx: &mut W,
    code: u16,
    reason: &'static str,
) {
    let frame = CloseFrame {
        code: CloseCode::from(code),
        reason: Utf8Bytes::from_static(reason),
    };
    let _ = tokio::time::timeout(CLOSE_GRACE, tx.send(Message::Close(Some(frame)))).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALUE: &str = "tok_live_9f8e7d6c5b4a3210fedcba";

    fn scanner() -> Scanner {
        Scanner::new(Redactor::whole_values([VALUE]))
    }

    #[test]
    fn the_value_is_found_in_one_frame_and_across_frames() {
        let mut s = scanner();
        assert!(!s.hits(b"hello"));
        assert!(s.hits(format!("x{VALUE}y").as_bytes()));
        // Split anywhere across two frames, or three.
        for at in 1..VALUE.len() {
            let mut s = scanner();
            assert!(!s.hits(&VALUE.as_bytes()[..at]), "split at {at}");
            assert!(s.hits(&VALUE.as_bytes()[at..]), "split at {at}");
        }
        let mut s = scanner();
        assert!(!s.hits(&VALUE.as_bytes()[..5]));
        assert!(!s.hits(&VALUE.as_bytes()[5..20]));
        assert!(s.hits(&VALUE.as_bytes()[20..]));
        // An encoding the redactor knows, split too.
        let b64 = "dG9rX2xpdmVfOWY4ZTdkNmM1YjRhMzIxMGZlZGNiYQ==";
        let mut s = scanner();
        assert!(!s.hits(&b64.as_bytes()[..10]));
        assert!(s.hits(&b64.as_bytes()[10..]));
    }

    #[test]
    fn binary_around_the_value_and_long_streams_without_it_pass() {
        let mut s = scanner();
        for _ in 0..1000 {
            assert!(!s.hits(&[0u8, 0xff, 0x10, b'R', 0, 0, 0, 8]));
        }
        let mut framed = vec![0xffu8, 0x00, 0x80];
        framed.extend_from_slice(VALUE.as_bytes());
        framed.push(0xfe);
        assert!(s.hits(&framed));
        // A piece of the value is not the value.
        let mut s = scanner();
        assert!(!s.hits(&VALUE.as_bytes()[..VALUE.len() - 1]));
        assert!(!s.hits(b"#"));
    }

    #[test]
    fn a_handshake_is_well_formed_or_refused() {
        let mut h = HeaderMap::new();
        h.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        h.insert(
            header::CONNECTION,
            HeaderValue::from_static("keep-alive, Upgrade"),
        );
        h.insert(
            header::SEC_WEBSOCKET_VERSION,
            HeaderValue::from_static("13"),
        );
        h.insert(
            header::SEC_WEBSOCKET_KEY,
            HeaderValue::from_static("dGhlIHNhbXBsZSBub25jZQ=="),
        );
        assert_eq!(tool_key(&h).as_deref(), Some("dGhlIHNhbXBsZSBub25jZQ=="));
        let mut bad = h.clone();
        bad.insert(header::SEC_WEBSOCKET_VERSION, HeaderValue::from_static("8"));
        assert!(tool_key(&bad).is_none());
        let mut bad = h.clone();
        bad.insert(
            header::SEC_WEBSOCKET_KEY,
            HeaderValue::from_static("c2hvcnQ="),
        );
        assert!(tool_key(&bad).is_none());
        let mut bad = h.clone();
        bad.insert(header::CONTENT_LENGTH, HeaderValue::from_static("4"));
        assert!(tool_key(&bad).is_none());
        let mut bad = h.clone();
        bad.insert(header::CONNECTION, HeaderValue::from_static("keep-alive"));
        assert!(tool_key(&bad).is_none());
        let mut bad = h;
        bad.append(header::UPGRADE, HeaderValue::from_static("h2c"));
        assert!(tool_key(&bad).is_none());
    }

    #[test]
    fn the_providers_101_is_checked() {
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let mut h = HeaderMap::new();
        h.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        h.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
        h.insert(
            header::SEC_WEBSOCKET_ACCEPT,
            HeaderValue::from_static("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
        );
        assert_eq!(check_answer(&h, key, &[]), Ok(None));
        let offered = vec!["binary".to_owned()];
        let mut p = h.clone();
        p.insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            HeaderValue::from_static("binary"),
        );
        assert_eq!(
            check_answer(&p, key, &offered),
            Ok(Some(HeaderValue::from_static("binary")))
        );
        assert!(
            check_answer(&p, key, &[]).is_err(),
            "a protocol not offered"
        );
        let mut x = h.clone();
        x.insert(
            header::SEC_WEBSOCKET_EXTENSIONS,
            HeaderValue::from_static("permessage-deflate"),
        );
        assert!(check_answer(&x, key, &[]).is_err(), "an extension");
        assert!(check_answer(&h, "c2hvcnRrZXlzaG9ydGtleQ==", &[]).is_err());
    }

    #[test]
    fn host_must_name_the_connections_host() {
        let opened = Opened {
            host: "tunnel.example.com".into(),
            port: 443,
            profile: "p".into(),
            tunnel: true,
        };
        let with = |v: &'static str| {
            let mut h = HeaderMap::new();
            h.insert(header::HOST, HeaderValue::from_static(v));
            h
        };
        assert!(!misdirected(&with("tunnel.example.com"), &opened));
        assert!(!misdirected(&with("TUNNEL.example.com:443"), &opened));
        assert!(misdirected(&with("tunnel.example.com:8443"), &opened));
        assert!(misdirected(&with("api.example.com"), &opened));
        assert!(misdirected(&HeaderMap::new(), &opened));
        let mut two = with("tunnel.example.com");
        two.append(header::HOST, HeaderValue::from_static("tunnel.example.com"));
        assert!(misdirected(&two, &opened));
    }

    #[test]
    fn long_lived_places_hold_eight_per_sandbox_and_the_cap_in_all() {
        let slots = LongLivedSlots::new(MAX_LONG_LIVED);
        let (a, b) = (SandboxId::generate(), SandboxId::generate());
        let mut held: Vec<_> = (0..SANDBOX_LONG_LIVED)
            .map(|_| slots.take(a).expect("a place"))
            .collect();
        assert!(slots.take(a).is_none(), "a ninth for one sandbox");
        assert!(slots.take(b).is_some(), "another sandbox has its own");
        held.pop();
        assert!(slots.take(a).is_some(), "dropping frees a place");

        // The whole: 32 across sandboxes, then nobody.
        let slots = LongLivedSlots::new(MAX_LONG_LIVED);
        let held: Vec<_> = (0..MAX_LONG_LIVED / SANDBOX_LONG_LIVED)
            .flat_map(|_| {
                let s = SandboxId::generate();
                (0..SANDBOX_LONG_LIVED)
                    .map(|_| slots.take(s).expect("a place"))
                    .collect::<Vec<_>>()
            })
            .collect();
        assert_eq!(held.len(), MAX_LONG_LIVED);
        assert!(slots.take(SandboxId::generate()).is_none(), "the 33rd");
        drop(held);
        assert!(slots.take(SandboxId::generate()).is_some());

        // A smaller cap (Klav Cloud's per account) wins over the share.
        let slots = LongLivedSlots::new(2);
        let _one = slots.take(a).unwrap();
        let _two = slots.take(b).unwrap();
        assert!(slots.take(a).is_none());
    }

    fn tunnel_profile(name: &str, upstream: &str, hosts: &[&str], mcp: bool) -> Profile {
        Profile {
            name: name.into(),
            resource: crate::profiles::ProfileResource::Item(klav_core::ids::ItemId::generate()),
            bridge: None,
            field: None,
            header: header::AUTHORIZATION,
            prefix: "Bearer ".into(),
            upstream: crate::profiles::Upstream {
                host: upstream.into(),
                port: 443,
            },
            rate_per_minute: 60,
            mcp: mcp.then(|| crate::profiles::McpEndpoint {
                endpoint: "/mcp".into(),
                headers: Vec::new(),
            }),
            tunnel: (!hosts.is_empty()).then(|| crate::profiles::Tunnel {
                hosts: hosts
                    .iter()
                    .map(|h| klav_core::policy::TunnelHost::parse(h).unwrap())
                    .collect(),
                path_prefix: klav_core::policy::PathPrefix::parse("/ws").unwrap(),
                idle: Duration::from_secs(900),
                max: Duration::from_secs(3600),
            }),
            request_timeout: None,
            oauth: None,
            caller_only: false,
        }
    }

    #[test]
    fn a_connect_chooses_the_one_profile_its_host_names() {
        let profiles = crate::profiles::Profiles::from_list(vec![
            tunnel_profile("api", "api.example.com", &["*.stream.example.com"], false),
            tunnel_profile("other", "other.example.com", &["rt.example.com"], false),
            tunnel_profile("twin", "twin.example.com", &["rt.example.com"], false),
            tunnel_profile("mcp", "mcp.example.com", &[], true),
        ]);
        let names = |n: &[&str]| n.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let pick = |names: &[String], target: &str, tunnels: bool| {
            let uri: Uri = target.parse().unwrap();
            choose(&profiles, tunnels, names, &uri, &HeaderMap::new())
        };
        let mine = names(&["api", "other", "mcp"]);

        // The upstream itself, on its own port: not a tunnel.
        let o = pick(&mine, "api.example.com:443", true).unwrap();
        assert_eq!((o.profile.as_str(), o.tunnel), ("api", false));
        // A wildcard matches one label, only on 443.
        let o = pick(&mine, "eu.stream.example.com:443", true).unwrap();
        assert_eq!((o.profile.as_str(), o.tunnel), ("api", true));
        assert!(pick(&mine, "a.b.stream.example.com:443", true).is_err());
        assert!(pick(&mine, "stream.example.com:443", true).is_err());
        assert!(pick(&mine, "eu.stream.example.com:8443", true).is_err());
        assert!(pick(&mine, "API.example.com:8443", true).is_err());
        // Case does not matter; the host is kept lower case.
        let o = pick(&mine, "RT.Example.com:443", true).unwrap();
        assert_eq!(
            (o.host.as_str(), o.profile.as_str()),
            ("rt.example.com", "other")
        );
        // Only the sandbox's own profiles count.
        assert!(pick(&names(&["api"]), "rt.example.com:443", true).is_err());
        // Two of its profiles naming one host: refused, not guessed.
        let both = names(&["other", "twin"]);
        assert!(matches!(
            pick(&both, "rt.example.com:443", true),
            Err(ProxyError::NotAllowed(NotAllowed::AmbiguousHost))
        ));
        // An MCP profile's host goes through its base URL only.
        assert!(matches!(
            pick(&mine, "mcp.example.com:443", true),
            Err(ProxyError::NotAllowed(NotAllowed::McpBaseUrlOnly))
        ));
        // Tunnel hosts while tunnels are off; the upstream still opens.
        assert!(matches!(
            pick(&mine, "rt.example.com:443", false),
            Err(ProxyError::NotAllowed(NotAllowed::TunnelsOff))
        ));
        assert!(pick(&mine, "api.example.com:443", false).is_ok());
        // IP literals, no port, a scheme, user info: never.
        for bad in [
            "169.254.169.254:443",
            "rt.example.com",
            "rt.example.com.:443",
        ] {
            assert!(pick(&mine, bad, true).is_err(), "{bad}");
        }
        assert!(pick(&mine, "https://rt.example.com:443/", true).is_err());
    }

    /// ADR 0059 §5.1 (T360): a `caller_only` profile never opens for a
    /// sandbox's `CONNECT`, though the sandbox's signed list names it —
    /// neither its upstream nor one of its tunnel hosts.
    #[test]
    fn a_connect_never_opens_a_caller_only_profile() {
        let mut callers =
            tunnel_profile("callers", "callers.example.com", &["co.example.com"], false);
        callers.caller_only = true;
        let profiles = crate::profiles::Profiles::from_list(vec![
            tunnel_profile("api", "api.example.com", &[], false),
            callers,
        ]);
        let names: Vec<String> = ["api", "callers"].iter().map(|s| (*s).to_owned()).collect();
        let advertised = hosts(&profiles, &names);
        assert!(advertised.iter().any(|h| h == "api.example.com"));
        assert!(!advertised.iter().any(|h| h == "callers.example.com"));
        assert!(!advertised.iter().any(|h| h == "co.example.com"));
        let pick = |target: &str| {
            let uri: Uri = target.parse().unwrap();
            choose(&profiles, true, &names, &uri, &HeaderMap::new())
        };
        for target in ["callers.example.com:443", "co.example.com:443"] {
            assert!(pick(target).is_err(), "{target}");
        }
        let opened = pick("api.example.com:443").expect("api still opens");
        assert_eq!(opened.profile.as_str(), "api");
    }
}
