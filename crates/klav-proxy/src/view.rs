//! A sandbox's read-only view of its own grant (ADR 0053 §2, Q9; layer 5):
//! `GET /_klav/sandbox` on the channel, for `klav-forward mcp`'s
//! `sandbox_info` (layer 6). The same route serves Klav Cloud's enclave,
//! which runs this channel router for each account (ADR 0051 §19).
//!
//! - **Whose view.** The sandbox the connection's key is bound to
//!   ([`crate::claims::bound`]), never one the request names: the route
//!   takes no input.
//! - **What it lists.** Only that sandbox's own profiles (the list its
//!   calls are held to, `serve_call`), each with its kind, its local path,
//!   its upstream host, what makes it an MCP, tunnel or Postgres profile,
//!   and its signed rules ([`crate::profiles::ShownRule`]).
//! - **What it never lists** (T301, T302): an item ID, title or field; a
//!   vault, project or tag; another profile of the proxy or a host only
//!   another profile reaches; another sandbox; the issuer's identity or
//!   limits; the grant's version.
//! - **Guards.** A web page's request is refused before the sandbox is
//!   looked up (T303, [`crate::channel`]'s `from_a_page`). It is one of
//!   the channel's own routes, so it takes none of the sandbox's call
//!   slots or rate (Q10), and counts as activity, like `status`.
//! - **Local URLs.** The proxy does not know which port the forwarder
//!   listens on: it gives each profile's path (`/maple`), and the
//!   forwarder writes `http://127.0.0.1:<port>` in front (ADR 0053 §2).

use std::sync::Arc;

use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Response};
use klav_core::ids::SandboxId;
use serde::Serialize;

use crate::channel::Peer;
use crate::claims::Bound;
use crate::profiles::ShownRule;
use crate::proxy::ProxyState;

/// The route.
pub(crate) const ROUTE: &str = "/_klav/sandbox";
/// The version of its answer.
pub(crate) const VERSION: u8 = 1;

/// The answer.
#[derive(Debug, Serialize)]
pub(crate) struct View {
    /// [`VERSION`].
    pub v: u8,
    /// The sandbox.
    pub sandbox_id: SandboxId,
    /// The label its issuer gave it (T136: according to the issuer).
    pub label: String,
    /// When it ends (Unix ms).
    pub expires_at: i64,
    /// Whether the proxy's last grant refresh found the agents paused:
    /// no call goes through until the person resumes them.
    pub paused: bool,
    /// Its profiles, in the order it was started with, then those the
    /// person attached to it (ADR 0053 §5).
    pub profiles: Vec<ViewProfile>,
    /// Its own secret requests, newest first, as the proxy last read them
    /// (ADR 0053 §2, §3). Absent when it raised none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub pending_requests: Vec<crate::sandbox_requests::ViewRequest>,
}

/// What a profile is (ADR 0053 §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Kind {
    /// A base-URL profile that puts the credential in a header.
    Http,
    /// An MCP profile (ADR 0049).
    Mcp,
    /// A base-URL profile that also opens WebSocket tunnels (ADR 0052 §2).
    Tunnel,
    /// A Postgres profile (ADR 0052 §7).
    Pg,
}

/// One of the sandbox's profiles.
#[derive(Debug, Serialize)]
pub(crate) struct ViewProfile {
    /// Its name.
    pub name: String,
    /// What it is.
    pub kind: Kind,
    /// Its path on the forwarder's port (`/maple`); none for Postgres,
    /// whose sessions go to the forwarder's own listener.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_path: Option<String>,
    /// Where its calls go: `host`, or `host:port` off 443.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_host: Option<String>,
    /// An MCP profile's endpoint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp: Option<ViewMcp>,
    /// A tunnel profile's hosts and limits.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<ViewTunnel>,
    /// A Postgres profile's databases and transport.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pg: Option<ViewPg>,
    /// Its signed rules still in force.
    pub rules: Vec<ShownRule>,
    /// The person attached it to this sandbox from a secret request (ADR
    /// 0053 §5): it lasts until the sandbox ends.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub attached: bool,
    /// The request whose signed decision attached it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<klav_core::ids::SecretRequestId>,
}

/// An MCP profile's part of the view.
#[derive(Debug, Serialize)]
pub(crate) struct ViewMcp {
    /// The upstream's MCP endpoint path, served under the local path.
    pub endpoint: String,
}

/// A tunnel profile's part of the view.
#[derive(Debug, Serialize)]
pub(crate) struct ViewTunnel {
    /// The hosts it opens tunnels to, as signed (`*.base` for one label).
    pub hosts: Vec<String>,
    /// The path a handshake must be under.
    pub path_prefix: String,
    /// Seconds with no data frame before a tunnel closes.
    pub idle_secs: u64,
    /// Longest a tunnel lives, in seconds.
    pub max_secs: u64,
}

/// A Postgres profile's part of the view: what the claim and status
/// answers already give its forwarder, without the extensions.
#[derive(Debug, Serialize)]
pub(crate) struct ViewPg {
    /// The databases a session may open.
    pub databases: Vec<String>,
    /// How the proxy reaches it, for the person.
    pub transport: String,
}

/// The view of `bound` at `now_secs`, from the profiles in force. A
/// profile of the sandbox the grant no longer has is left out: its calls
/// fail as an unknown profile, and the sweeper ends the sandbox.
pub(crate) fn build(
    state: &ProxyState,
    bound: &Bound,
    ledger: &crate::sandbox_requests::Ledger,
    now_secs: u64,
) -> View {
    let profiles = state.profiles();
    let mut out = Vec::new();
    // The attached ones only while they are still base-URL profiles, as
    // the calls are held to.
    let attached: Vec<&String> = bound
        .attached
        .iter()
        .filter(|n| !bound.profiles.contains(n))
        .filter(|n| crate::sandbox_requests::attachable(&profiles, n))
        .collect();
    for name in bound.profiles.iter().chain(attached.iter().copied()) {
        let request_id = ledger.attached_by(bound.sandbox_id, name);
        let is_attached = !bound.profiles.contains(name);
        let rules = profiles
            .shown_rules(name)
            .iter()
            .filter(|r| r.in_force(now_secs))
            .cloned()
            .collect();
        // A `caller_only` profile is never a sandbox's (T360), as one the
        // grant no longer has: left out.
        if profiles.get(name).is_some_and(|p| p.caller_only) {
            continue;
        }
        if let Some(p) = profiles.get(name) {
            out.push(ViewProfile {
                name: name.clone(),
                kind: if p.mcp.is_some() {
                    Kind::Mcp
                } else if p.tunnel.is_some() {
                    Kind::Tunnel
                } else {
                    Kind::Http
                },
                local_path: Some(format!("/{name}")),
                upstream_host: Some(p.upstream_shown()),
                mcp: p.mcp.as_ref().map(|m| ViewMcp {
                    endpoint: m.endpoint.clone(),
                }),
                tunnel: p.tunnel.as_ref().map(|t| ViewTunnel {
                    hosts: t.hosts.iter().map(ToString::to_string).collect(),
                    path_prefix: t.path_prefix.to_string(),
                    idle_secs: t.idle.as_secs(),
                    max_secs: t.max.as_secs(),
                }),
                pg: None,
                rules,
                attached: is_attached,
                request_id: request_id.filter(|_| is_attached),
            });
        } else if let Some(pg) = state
            .pg()
            .listed(&profiles, std::slice::from_ref(name))
            .into_iter()
            .next()
        {
            out.push(ViewProfile {
                name: name.clone(),
                kind: Kind::Pg,
                local_path: None,
                upstream_host: None,
                mcp: None,
                tunnel: None,
                pg: Some(ViewPg {
                    databases: pg.databases,
                    transport: pg.transport,
                }),
                rules,
                attached: false,
                request_id: None,
            });
        }
    }
    View {
        v: VERSION,
        sandbox_id: bound.sandbox_id,
        label: bound.label.clone(),
        expires_at: bound.expires_at,
        paused: state.paused(),
        profiles: out,
        pending_requests: crate::sandbox_requests::view_requests(
            ledger,
            bound.sandbox_id,
            i64::try_from(now_secs.saturating_mul(1000)).unwrap_or(i64::MAX),
        ),
    }
}

/// `GET /_klav/sandbox`.
pub(crate) async fn serve(
    State(state): State<Arc<ProxyState>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    headers: HeaderMap,
) -> Response {
    // Before the sandbox is looked up: a page ends nothing, learns
    // nothing and counts as no activity (T303).
    if let Some(refused) = crate::channel::from_a_page(&headers) {
        return refused;
    }
    match crate::claims::bound(&state, &peer.key).await {
        Ok(bound) => {
            let now_secs = u64::try_from(state.sandboxes().now() / 1000).unwrap_or(0);
            let ledger = state.sandboxes().store.lock().await.requests.clone();
            let mut res = Json(build(&state, &bound, &ledger, now_secs)).into_response();
            res.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            res
        }
        Err(e) => crate::channel::refusal(e),
    }
}
