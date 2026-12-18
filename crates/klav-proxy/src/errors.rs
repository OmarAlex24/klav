//! The answers the proxy gives instead of the provider's (ADR 0036 §10):
//! an HTTP status, a `Klav-Error` header and a JSON body with `error`,
//! `message` and `next`. The texts are fixed: never the provider's body,
//! a header value, a path or anything decrypted.

use axum::Json;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use klav_core::ids::ApprovalId;
use serde_json::json;

/// The header that marks an answer as the proxy's.
pub const KLAV_ERROR: &str = "klav-error";

/// Seconds a sandbox over its tunnels waits before retrying.
const TUNNELS_FULL_RETRY: u64 = 5;
const TUNNELS_FULL_RETRY_TEXT: &str = "5";
/// Seconds a call waits before retrying a busy private bridge.
const BRIDGE_BUSY_RETRY: u64 = 2;
const BRIDGE_BUSY_RETRY_TEXT: &str = "2";

/// What went wrong, in the closed list of ADR 0036 §10
/// (`klav_proxy_unreachable` is the forwarder's).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyError {
    /// The proxy cannot reach the Klav server.
    ServerUnreachable,
    /// The person paused the agents (ADR 0033 §7).
    AgentsPaused,
    /// Outside the profile, refused by the policy, or the proxy was revoked.
    NotAllowed(NotAllowed),
    /// The path is not in its one canonical spelling: why, naming at most
    /// the one character or escape refused (`paths::path_problem`).
    PathRefused(String),
    /// The person has to decide first.
    ApprovalPending {
        /// The approval.
        approval_id: ApprovalId,
        /// Until when she can decide (Unix ms).
        expires_at: i64,
    },
    /// The person said no.
    ApprovalDenied,
    /// Too many calls through this profile.
    RateLimited {
        /// Seconds until a call fits again.
        retry_after: u64,
    },
    /// The provider's answer cannot go back as it is, or the provider
    /// could not be reached safely.
    UpstreamBlocked(Blocked),
    /// A sandbox's call: the server says the sandbox or its issuer is over
    /// (`403 sandbox_revoked`), or the proxy no longer has it.
    SandboxRevoked,
    /// A sandbox's call: the sandbox's time ran out while the call waited
    /// for the server.
    SandboxExpired,
    /// A sandbox's call: the proxy ended the sandbox while the call waited
    /// for the server, and says why ([`ended_message`]).
    SandboxEnded(klav_proto::sandbox::SandboxEnd),
    /// A call on the loopback listener to an MCP profile without a local
    /// client token the proxy's grant has (ADR 0049 §3.2).
    LocalClientUnknown,
    /// An `MCP-Session-Id` the proxy did not see this caller open (ADR 0049
    /// §5.2, T266): `404`, which makes an MCP client start a new session.
    McpSessionUnknown,
    /// A request to an MCP profile the proxy does not forward (ADR 0049
    /// §5.1): why, in fixed words.
    McpRefused(&'static str),
    /// Klav Cloud's proxy (ADR 0051 §3.3): a request body over the
    /// account's limit, also one sent in chunks without `Content-Length`.
    BodyTooLarge,
    /// Mode (b) (ADR 0052 §1): the request's `Host` is not the host its
    /// connection was opened to with `CONNECT` (`421`, T286).
    Misdirected,
    /// The sandbox, or the proxy (the account, on Klav Cloud's proxy),
    /// already holds as many WebSocket tunnels as it may at once (ADR 0052
    /// §4): `429 klav_rate_limited`.
    TunnelsFull,
    /// Klav Cloud's proxy (ADR 0051 §3.3): the account holds as many calls
    /// to providers, or as many bytes of request bodies, as it may at once.
    Backlog {
        /// Seconds to wait before trying again.
        retry_after: u64,
        /// Which of the two.
        why: Backlog,
    },
    /// The private bridge a profile goes through is not attached to this
    /// proxy now (ADR 0058 §2.5): `503 klav_bridge_offline`, at once.
    BridgeOffline,
    /// Every stream of the private bridge, or every one of this sandbox's
    /// share of it, is taken, and none came free within the open timeout
    /// (ADR 0058 §2.3, audit A11): `503 klav_bridge_busy`.
    BridgeBusy,
    /// The private bridge a profile goes through was revoked (the server's
    /// `403 bridge_revoked`, ADR 0058 §2.3).
    BridgeRevoked,
    /// The decrypted OAuth item does not byte-match the signed OAuth profile
    /// (ADR 0059 §2): `403 klav_oauth_config_mismatch`.
    OAuthConfigMismatch,
    /// The provider rejected the refresh token with `invalid_grant`, or the
    /// server says the item must be re-authenticated (ADR 0059 §4).
    OAuthReauthRequired,
    /// Another refresh lease for the same OAuth connection was still live
    /// after the bounded waits (ADR 0059 §3.3): transient, never a provider
    /// response problem.
    OAuthLeaseBusy,
    /// The item was reconnected under another OAuth epoch while a refresh
    /// was in flight. This is internal to one retried authorization; if it
    /// still reaches the caller it is the same failure as a config mismatch.
    OAuthEpochChanged,
    /// The orchestrator caller this key was bound to is out of the proxy's
    /// grant or revoked (ADR 0059 §5.2): `403 klav_caller_revoked`, the
    /// answer `klav caller up` stops retrying on.
    CallerRevoked,
}

/// Which per-account budget of Klav Cloud's proxy is full (ADR 0051 §3.3),
/// or the self-hosted proxy's own budget for bodies (ADR 0058 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backlog {
    /// Calls to providers at once: the call waited its turn and none came.
    Calls,
    /// Bytes of request bodies held in memory at once.
    Memory,
    /// A self-hosted proxy's bytes of request bodies held in memory at
    /// once, over all its calls.
    ProxyMemory,
}

/// What the key of an ended sandbox is told: why it ended, in fixed words
/// (papercut 4). A theft reads the same for both claimers.
pub fn ended_message(reason: klav_proto::sandbox::SandboxEnd) -> &'static str {
    use klav_proto::sandbox::SandboxEnd;
    match reason {
        SandboxEnd::Stop => {
            "This sandbox's access to Klav's credential proxy has ended: the agent that started it stopped it."
        }
        SandboxEnd::Ttl => "This sandbox's time with Klav's credential proxy is over.",
        SandboxEnd::Inactivity => {
            "This sandbox's access to Klav's credential proxy has ended: an hour went by without a connection from it."
        }
        SandboxEnd::Theft => {
            "This sandbox's access to Klav's credential proxy has ended: its one-time package was claimed a second time, from another forwarder, so the proxy ended it in case someone copied its environment. Neither forwarder is told which claim came first."
        }
        SandboxEnd::Released => {
            "This sandbox's access to Klav's credential proxy has ended: its forwarder released it (`klav-forward down`)."
        }
        SandboxEnd::IssuerRemoved => {
            "This sandbox's access to Klav's credential proxy has ended: the person removed or revoked the agent that started it."
        }
        SandboxEnd::Person | SandboxEnd::PersonLocal => {
            "This sandbox's access to Klav's credential proxy has ended: the person revoked it."
        }
    }
}

/// The `error` code of an ended sandbox: `klav_sandbox_expired` for its
/// time running out, `klav_sandbox_revoked` for every other end.
pub fn ended_code(reason: klav_proto::sandbox::SandboxEnd) -> &'static str {
    match reason {
        klav_proto::sandbox::SandboxEnd::Ttl => "klav_sandbox_expired",
        _ => "klav_sandbox_revoked",
    }
}

/// Why a call is not allowed (shown in `message`; none of them holds data
/// from the request beyond what the caller already knows).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotAllowed {
    /// No profile with that name in the proxy's grant.
    UnknownProfile,
    /// The policy refuses this method, host or path (checked here).
    Policy,
    /// The Klav server refused the call (`403`): its policy, the person
    /// revoked the proxy, or the account is being deleted; the server
    /// answers the first two alike.
    ServerDenied,
    /// The request is not one the proxy forwards as it is (absolute-form,
    /// a path the URL parser would re-encode, a body over the limit).
    Malformed,
    /// The Klav server did not accept the proxy's signature (`401`): an
    /// agent it does not know, or a clock off by more than 5 minutes.
    ProxyRefused,
    /// A request that carries a browser's `Origin` or `Sec-Fetch-Site`, or
    /// addressed to another host name than the proxy's own address (DNS
    /// rebinding).
    NotLocal,
    /// The query names a method (`_method` and the like), which the policy
    /// cannot judge.
    MethodInQuery,
    /// The server's answer did not check out (a rollback, another item, an
    /// approval the account did not sign for this request).
    Unverifiable,
    /// A call on the loopback listener of a proxy started with
    /// `--no-local-calls` (ADR 0042 §3): only sandboxes, through the
    /// channel, reach its profiles.
    LocalCallsOff,
    /// An MCP profile forwards only `POST`, `GET` and `DELETE` on its
    /// endpoint, without a query (ADR 0049 §2.1).
    McpEndpointOnly,
    /// The local client may not use this MCP profile (ADR 0049 §3.2).
    LocalClientProfile,
    /// The server refused the call, and the proxy's own copy of the grant
    /// says why: its rules for this credential and host allow other paths,
    /// never this one. Which paths is not said.
    OutsidePath,
    /// The same, for the method.
    OutsideMethod,
    /// The same: some rules allow this method, others this path, none
    /// both together.
    OutsideMethodOnPath,
    /// Mode (b) (ADR 0052 §1): a `CONNECT` to a host that is none of the
    /// sandbox's profiles' hosts (its upstreams and tunnel hosts), or to
    /// one on another port.
    NotSandboxHost,
    /// Mode (b): two of the sandbox's profiles name the `CONNECT` host, so
    /// the proxy cannot tell which credential goes there.
    AmbiguousHost,
    /// Mode (b): an MCP profile is served only at its base URL, mode (a).
    McpBaseUrlOnly,
    /// The account's `proxy_tunnels` switch is off, or this proxy has no
    /// way to open tunnels (ADR 0052 §10).
    TunnelsOff,
    /// A request to a tunnel host that is not a WebSocket handshake under
    /// its path: a tunnel host is never an API host (ADR 0052 §3).
    TunnelOnly,
    /// `Upgrade: websocket` to an API host: only a tunnel host takes one
    /// (ADR 0052 §3, T288).
    UpgradeRefused,
    /// A Postgres profile on the loopback listener: in v1 only a sandbox,
    /// through its pinned channel, opens Postgres sessions (ADR 0052 §6,
    /// §13 #6).
    PgSandboxOnly,
    /// The account's `pg_guard` switch is off, so no Postgres session opens
    /// (ADR 0052 §10).
    PgOff,
    /// A Postgres upgrade that is not one (`POST`, `Upgrade: klav-pg/1`,
    /// no body), or to a transport this proxy does not open yet.
    PgUpgradeOnly,
    /// A channel key on a route that is not its kind's (ADR 0058 §2.3): a
    /// private bridge's key on a sandbox's route, a sandbox's on the
    /// bridge's attach.
    KeyRoute,
    /// A caller route's channel key is not attached as a caller: either
    /// it never was, or its attachment ended operationally — idle, or
    /// retired for a newer key — while its caller remains granted (ADR
    /// 0059 §5.2). It may attach; this is never the permanent revocation
    /// signal.
    CallerKeyNotAttached,
}

/// Why the provider's answer was blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Blocked {
    /// The host resolved to a private, loopback, link-local or metadata
    /// address, or did not resolve.
    Address,
    /// A redirect (never followed).
    Redirect,
    /// A compressed or otherwise encoded body (not decompressed yet).
    Encoded,
    /// The provider did not answer in time, or the connection failed.
    Unreachable,
    /// The body could not be checked to the end (a redacted stretch too
    /// long to hold, or the stream broke).
    Body,
    /// An MCP server answered `401`: it wants an OAuth sign-in, which
    /// Klav doesn't support yet (ADR 0049 §4).
    OAuthOnly,
    /// A WebSocket handshake answer the proxy does not take (ADR 0052 §4):
    /// a wrong `Sec-WebSocket-Accept`, an extension, or a protocol the
    /// tool did not offer.
    Handshake,
    /// The private bridge refused to open the target (unknown, not this
    /// kind, an address it never dials) or could not reach it (ADR 0058
    /// §2.4). Never the bridge's own reason.
    BridgeRefused,
    /// The TLS toward a target through a private bridge did not verify: a
    /// certificate whose key is not the pinned one, or one the system's
    /// roots do not vouch for that name (ADR 0058 §3.1).
    Certificate,
}

impl ProxyError {
    /// The `error` code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::ServerUnreachable => "klav_server_unreachable",
            Self::AgentsPaused => "klav_agents_paused",
            Self::NotAllowed(_) | Self::PathRefused(_) => "klav_not_allowed",
            Self::ApprovalPending { .. } => "klav_approval_pending",
            Self::ApprovalDenied => "klav_approval_denied",
            Self::RateLimited { .. } => "klav_rate_limited",
            Self::UpstreamBlocked(_) => "klav_upstream_blocked",
            Self::SandboxRevoked => "klav_sandbox_revoked",
            Self::SandboxExpired => "klav_sandbox_expired",
            Self::SandboxEnded(reason) => ended_code(*reason),
            Self::LocalClientUnknown => "klav_local_client_unknown",
            Self::McpSessionUnknown => "klav_mcp_session_unknown",
            Self::McpRefused(_) => "klav_mcp_refused",
            Self::BodyTooLarge => "klav_upstream_blocked",
            Self::Backlog { .. } => "klav_proxy_backlog",
            Self::Misdirected => "klav_not_allowed",
            Self::TunnelsFull => "klav_rate_limited",
            Self::BridgeOffline => "klav_bridge_offline",
            Self::BridgeBusy => "klav_bridge_busy",
            Self::BridgeRevoked => "klav_bridge_revoked",
            Self::OAuthConfigMismatch => "klav_oauth_config_mismatch",
            Self::OAuthReauthRequired => "klav_oauth_reauth_required",
            Self::OAuthLeaseBusy => "klav_oauth_lease_busy",
            Self::OAuthEpochChanged => "klav_oauth_config_mismatch",
            Self::CallerRevoked => "klav_caller_revoked",
        }
    }

    /// The HTTP status.
    pub fn status(&self) -> StatusCode {
        match self {
            Self::ServerUnreachable => StatusCode::SERVICE_UNAVAILABLE,
            Self::AgentsPaused => StatusCode::LOCKED,
            Self::NotAllowed(_) | Self::PathRefused(_) | Self::ApprovalDenied => {
                StatusCode::FORBIDDEN
            }
            Self::ApprovalPending { .. } => StatusCode::CONFLICT,
            Self::RateLimited { .. } => StatusCode::TOO_MANY_REQUESTS,
            Self::UpstreamBlocked(_) => StatusCode::BAD_GATEWAY,
            Self::SandboxRevoked
            | Self::SandboxExpired
            | Self::SandboxEnded(_)
            | Self::LocalClientUnknown => StatusCode::UNAUTHORIZED,
            Self::McpSessionUnknown => StatusCode::NOT_FOUND,
            Self::McpRefused(_) => StatusCode::BAD_REQUEST,
            Self::BodyTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Backlog { .. } => StatusCode::SERVICE_UNAVAILABLE,
            Self::Misdirected => StatusCode::MISDIRECTED_REQUEST,
            Self::TunnelsFull => StatusCode::TOO_MANY_REQUESTS,
            Self::BridgeOffline | Self::BridgeBusy => StatusCode::SERVICE_UNAVAILABLE,
            Self::BridgeRevoked | Self::OAuthConfigMismatch | Self::OAuthEpochChanged => {
                StatusCode::FORBIDDEN
            }
            Self::OAuthReauthRequired | Self::OAuthLeaseBusy => StatusCode::SERVICE_UNAVAILABLE,
            Self::CallerRevoked => StatusCode::FORBIDDEN,
        }
    }

    pub(crate) fn message(&self) -> std::borrow::Cow<'static, str> {
        if let Self::SandboxEnded(reason) = self {
            return ended_message(*reason).into();
        }
        if let Self::McpRefused(why) = self {
            return format!("Klav's credential proxy refused this MCP request: {why}.").into();
        }
        if let Self::PathRefused(why) = self {
            return format!(
                "Klav's credential proxy only forwards a path in its one canonical spelling, and this one is not: {why}."
            )
            .into();
        }
        let text: &'static str = match self {
            Self::ServerUnreachable => {
                "Klav's credential proxy could not reach the Klav server, so it cannot check this call."
            }
            Self::AgentsPaused => {
                "The person paused Klav's agents: no call goes through until they resume them."
            }
            Self::NotAllowed(NotAllowed::UnknownProfile) => {
                "Klav's credential proxy has no profile with that name."
            }
            Self::NotAllowed(NotAllowed::Policy) => {
                "This call is outside what the person allowed for this credential (host, method or path)."
            }
            Self::NotAllowed(NotAllowed::Malformed) => {
                "Klav's credential proxy only forwards plain requests to its own address, with a path it can send exactly as received and a body within its limit."
            }
            Self::NotAllowed(NotAllowed::NotLocal) => {
                "Klav's credential proxy only takes requests addressed to 127.0.0.1 or localhost and its port, and refuses requests that carry a browser's Origin or Sec-Fetch-Site header."
            }
            Self::NotAllowed(NotAllowed::MethodInQuery) => {
                "Klav's credential proxy refuses a query that names the method (such as _method): the person's rules judge the request's own method."
            }
            Self::NotAllowed(NotAllowed::ServerDenied) => {
                "The Klav server refused this call: it is outside what the person allowed for this credential, the person revoked this credential proxy, or the account is being deleted."
            }
            Self::NotAllowed(NotAllowed::ProxyRefused) => {
                "The Klav server did not accept this credential proxy's signature: it does not know the proxy, or the proxy's clock is off by more than 5 minutes."
            }
            Self::NotAllowed(NotAllowed::LocalCallsOff) => {
                "Klav's credential proxy was started with --no-local-calls: it serves no calls from programs on its own machine, only sandboxes through their forwarder."
            }
            Self::NotAllowed(NotAllowed::OutsidePath) => {
                "This call's path is outside what the person allowed for this credential."
            }
            Self::NotAllowed(NotAllowed::OutsideMethod) => {
                "This call's method is outside what the person allowed for this credential."
            }
            Self::NotAllowed(NotAllowed::OutsideMethodOnPath) => {
                "This call's method on this path is outside what the person allowed for this credential."
            }
            Self::NotAllowed(NotAllowed::McpEndpointOnly) => {
                "This MCP profile only forwards POST, GET and DELETE to its MCP endpoint, without a query."
            }
            Self::NotAllowed(NotAllowed::LocalClientProfile) => {
                "This local client may not use this MCP profile: the person did not connect it to this server."
            }
            Self::LocalClientUnknown => {
                "Klav's credential proxy needs this MCP client's own local client token (Authorization: Bearer klc1_…) to use an MCP profile, and this request has none it knows."
            }
            Self::McpSessionUnknown => {
                "Klav's credential proxy does not know this MCP session for this caller: start a new session."
            }
            Self::NotAllowed(NotAllowed::NotSandboxHost) => {
                "This host is not one of this sandbox's credential hosts, so Klav's credential proxy does not open it."
            }
            Self::NotAllowed(NotAllowed::AmbiguousHost) => {
                "Two of this sandbox's credentials name this host, so Klav's credential proxy cannot tell which one goes there."
            }
            Self::NotAllowed(NotAllowed::McpBaseUrlOnly) => {
                "This host belongs to an MCP profile, which Klav's credential proxy serves only at its base URL (KLAV_FORWARD_<PROFILE>_URL), never through HTTPS_PROXY."
            }
            Self::NotAllowed(NotAllowed::TunnelsOff) => {
                "WebSocket tunnels are off: the person has not turned them on for this account, or this credential proxy cannot open them yet."
            }
            Self::NotAllowed(NotAllowed::TunnelOnly) => {
                "This host is a WebSocket tunnel host: Klav's credential proxy takes only a WebSocket handshake there (GET with Upgrade: websocket, no body) under the tunnel's path."
            }
            Self::NotAllowed(NotAllowed::PgSandboxOnly) => {
                "This is a Postgres profile: Klav's credential proxy opens Postgres sessions only for a sandbox, through its forwarder. On this machine, use klav run."
            }
            Self::NotAllowed(NotAllowed::PgOff) => {
                "Postgres sessions are off: the person has not turned the SQL guard on for this account, or this credential proxy cannot open them yet."
            }
            Self::NotAllowed(NotAllowed::PgUpgradeOnly) => {
                "Klav's credential proxy takes only a Postgres upgrade here (POST with Upgrade: klav-pg/1 and no body), to a profile whose transport it can open."
            }
            Self::NotAllowed(NotAllowed::KeyRoute) => {
                "This channel key belongs to a private bridge or to a sandbox, and this route is not for it."
            }
            Self::NotAllowed(NotAllowed::CallerKeyNotAttached) => {
                "This channel key is not attached as a caller: attach with a fresh nonce before calling; if it went idle or a newer key replaced it, attach it again."
            }
            Self::NotAllowed(NotAllowed::UpgradeRefused) => {
                "Klav's credential proxy opens a WebSocket only to a tunnel host the person signed, never to an API host."
            }
            Self::Misdirected => {
                "This request's Host is not the host its connection was opened to (CONNECT), so Klav's credential proxy refused it."
            }
            Self::TunnelsFull => {
                "This sandbox, or this credential proxy, already holds as many WebSocket tunnels as it may at once."
            }
            Self::UpstreamBlocked(Blocked::Handshake) => {
                "The provider's answer to the WebSocket handshake is not one Klav's credential proxy takes (an extension, a protocol the tool did not offer, or a wrong accept key)."
            }
            Self::UpstreamBlocked(Blocked::OAuthOnly) => {
                "This MCP server needs an OAuth sign-in, which Klav doesn't support yet; use an API key if the vendor offers one."
            }
            Self::NotAllowed(NotAllowed::Unverifiable) => {
                "Klav's credential proxy could not verify the Klav server's answer, so it did not use the credential."
            }
            Self::ApprovalPending { .. } => "This call needs the person's approval first.",
            Self::ApprovalDenied => "The person denied this call.",
            Self::RateLimited { .. } => {
                "Too many calls through this credential in the last minute."
            }
            Self::UpstreamBlocked(Blocked::Address) => {
                "The provider's address is private, local or a cloud metadata address, so Klav's credential proxy did not connect."
            }
            Self::UpstreamBlocked(Blocked::Redirect) => {
                "The provider answered with a redirect, which Klav's credential proxy never follows."
            }
            Self::UpstreamBlocked(Blocked::Encoded) => {
                "The provider sent a compressed or otherwise encoded answer that Klav's credential proxy cannot check yet."
            }
            Self::UpstreamBlocked(Blocked::Unreachable) => {
                "Klav's credential proxy could not reach the provider."
            }
            Self::UpstreamBlocked(Blocked::Body) => {
                "Klav's credential proxy could not check the provider's answer to the end, so it cut it."
            }
            Self::UpstreamBlocked(Blocked::BridgeRefused) => {
                "The private bridge this credential goes through could not open its service."
            }
            Self::UpstreamBlocked(Blocked::Certificate) => {
                "The service behind the private bridge presented a TLS certificate that does not match what the person signed for it."
            }
            Self::BridgeOffline => {
                "The private bridge this credential goes through is not connected to Klav's credential proxy right now."
            }
            Self::BridgeBusy => {
                "The private bridge this credential goes through is already carrying as many connections as it may at once."
            }
            Self::BridgeRevoked => {
                "The person revoked the private bridge this credential goes through."
            }
            Self::OAuthConfigMismatch => {
                "This OAuth credential no longer matches the OAuth profile the person signed; connect it again before Klav uses it."
            }
            Self::OAuthReauthRequired => {
                "This OAuth connection needs the person to sign in again before Klav can refresh it."
            }
            Self::OAuthLeaseBusy => {
                "Another refresh of this OAuth connection is still finishing; try the call again shortly."
            }
            Self::OAuthEpochChanged => {
                "This OAuth credential was connected again while Klav refreshed it; try the call again."
            }
            Self::CallerRevoked => {
                "This caller is out of the proxy's grant or was revoked: stop retrying, and check its standing with the person."
            }
            Self::SandboxRevoked => {
                "This sandbox's access to Klav's credential proxy has ended: it was stopped, revoked, or its issuer was removed or paused."
            }
            Self::SandboxExpired => "This sandbox's time with Klav's credential proxy is over.",
            Self::BodyTooLarge => {
                "This request's body is larger than Klav Cloud's proxy takes for this account."
            }
            Self::Backlog {
                why: Backlog::Calls,
                ..
            } => {
                "Klav Cloud's proxy is already making as many calls to providers for this account as it makes at once."
            }
            Self::Backlog {
                why: Backlog::Memory,
                ..
            } => {
                "Klav Cloud's proxy is already holding as much request data for this account as it holds at once."
            }
            Self::Backlog {
                why: Backlog::ProxyMemory,
                ..
            } => {
                "Klav's credential proxy is already holding as much request data as it holds at once."
            }
            Self::PathRefused(_) | Self::SandboxEnded(_) | Self::McpRefused(_) => {
                unreachable!("handled above")
            }
        };
        text.into()
    }

    pub(crate) fn next(&self) -> &'static str {
        match self {
            Self::UpstreamBlocked(Blocked::Unreachable) | Self::ServerUnreachable => {
                "This may be transient. Wait a few seconds and retry once only if the request is safe to repeat. If it fails again, tell the person this exact message and stop. Do not retry in a loop and do not look for the token elsewhere."
            }
            Self::ApprovalPending { .. } => {
                "Tell the person what you asked for and that it waits for their approval on their phone or Mac. Retry the same request once they approve; do not change it to get around the approval."
            }
            Self::RateLimited { .. } => {
                "Wait retry_after seconds before the next call. Do not retry in a loop."
            }
            Self::TunnelsFull => {
                "Close a WebSocket tunnel you no longer use, or wait retry_after seconds, then retry once. Do not retry in a loop."
            }
            Self::Backlog { .. } | Self::BridgeBusy => {
                "Wait retry_after seconds, then retry once. Do not retry in a loop."
            }
            Self::BridgeOffline => {
                "Tell the person the private bridge is offline (its machine is off, asleep or disconnected). Retry once later; do not retry in a loop."
            }
            Self::BodyTooLarge => "Send a smaller body. Do not retry the same request.",
            Self::PathRefused(_) => {
                "Send the same request with the path written as the message says (the character itself instead of its escape). If your HTTP client escapes it on its own, tell the person this message; do not look for the token elsewhere."
            }
            Self::SandboxRevoked | Self::SandboxExpired | Self::SandboxEnded(_) => {
                "Tell the person this exact message and stop. Only the person or the agent that started the sandbox can start another one. Do not retry and do not look for the token elsewhere."
            }
            Self::LocalClientUnknown => {
                "Tell the person to run `klav client connect` for this MCP client, which writes its token into the client's configuration. Do not look for the token elsewhere."
            }
            Self::McpSessionUnknown => {
                "Start a new MCP session (initialize again) without the old MCP-Session-Id."
            }
            Self::NotAllowed(NotAllowed::CallerKeyNotAttached) => {
                "Attach this caller with a fresh nonce, then retry the call; use backoff, and stop on klav_caller_revoked."
            }
            Self::ApprovalDenied | Self::NotAllowed(_) => {
                "Tell the person this exact message and stop. Do not retry another way and do not look for the token elsewhere."
            }
            _ => {
                "Tell the person this exact message and stop. Do not retry in a loop and do not look for the token elsewhere."
            }
        }
    }
}

impl IntoResponse for ProxyError {
    fn into_response(self) -> Response {
        let mut body = json!({
            "error": self.code(),
            "message": self.message(),
            "next": self.next(),
        });
        match &self {
            Self::ApprovalPending {
                approval_id,
                expires_at,
            } => {
                body["approval_id"] = json!(approval_id.to_string());
                body["expires_at"] = json!(expires_at);
            }
            Self::RateLimited { retry_after } | Self::Backlog { retry_after, .. } => {
                body["retry_after"] = json!(retry_after);
            }
            Self::TunnelsFull => body["retry_after"] = json!(TUNNELS_FULL_RETRY),
            Self::BridgeBusy => body["retry_after"] = json!(BRIDGE_BUSY_RETRY),
            _ => {}
        }
        let mut res = (self.status(), Json(body)).into_response();
        res.headers_mut()
            .insert(KLAV_ERROR, HeaderValue::from_static(self.code()));
        if let Self::RateLimited { retry_after } | Self::Backlog { retry_after, .. } = &self
            && let Ok(v) = HeaderValue::from_str(&retry_after.to_string())
        {
            res.headers_mut().insert("retry-after", v);
        }
        if self == ProxyError::BridgeBusy {
            res.headers_mut().insert(
                "retry-after",
                HeaderValue::from_static(BRIDGE_BUSY_RETRY_TEXT),
            );
        }
        if self == ProxyError::TunnelsFull {
            res.headers_mut().insert(
                "retry-after",
                HeaderValue::from_static(TUNNELS_FULL_RETRY_TEXT),
            );
        }
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_transient_transport_errors_suggest_a_safe_retry() {
        for error in [
            ProxyError::ServerUnreachable,
            ProxyError::UpstreamBlocked(Blocked::Unreachable),
        ] {
            let next = error.next();
            assert!(next.contains("retry once only if the request is safe to repeat"));
            assert!(
                next.contains("If it fails again, tell the person this exact message and stop")
            );
            assert!(
                next.contains("Do not retry in a loop and do not look for the token elsewhere")
            );
        }

        for error in [
            ProxyError::ApprovalDenied,
            ProxyError::NotAllowed(NotAllowed::Policy),
            ProxyError::UpstreamBlocked(Blocked::Address),
            ProxyError::UpstreamBlocked(Blocked::Certificate),
            ProxyError::UpstreamBlocked(Blocked::Redirect),
            ProxyError::UpstreamBlocked(Blocked::Encoded),
            ProxyError::UpstreamBlocked(Blocked::Body),
            ProxyError::UpstreamBlocked(Blocked::Handshake),
            ProxyError::UpstreamBlocked(Blocked::OAuthOnly),
            ProxyError::UpstreamBlocked(Blocked::BridgeRefused),
            ProxyError::SandboxExpired,
            ProxyError::SandboxRevoked,
        ] {
            assert!(
                error
                    .next()
                    .starts_with("Tell the person this exact message and stop.")
            );
            assert!(!error.next().contains("retry once"));
        }
    }

    #[test]
    fn every_error_carries_its_code_in_the_header_and_body() {
        let all = [
            ProxyError::ServerUnreachable,
            ProxyError::AgentsPaused,
            ProxyError::NotAllowed(NotAllowed::Policy),
            ProxyError::NotAllowed(NotAllowed::LocalCallsOff),
            ProxyError::ApprovalPending {
                approval_id: ApprovalId::generate(),
                expires_at: 1,
            },
            ProxyError::ApprovalDenied,
            ProxyError::RateLimited { retry_after: 3 },
            ProxyError::UpstreamBlocked(Blocked::Redirect),
            ProxyError::SandboxRevoked,
            ProxyError::SandboxExpired,
            ProxyError::BodyTooLarge,
            ProxyError::Backlog {
                retry_after: 1,
                why: Backlog::Calls,
            },
            ProxyError::Backlog {
                retry_after: 1,
                why: Backlog::Memory,
            },
            ProxyError::Backlog {
                retry_after: 1,
                why: Backlog::ProxyMemory,
            },
            ProxyError::Misdirected,
            ProxyError::TunnelsFull,
            ProxyError::NotAllowed(NotAllowed::TunnelOnly),
            ProxyError::UpstreamBlocked(Blocked::Handshake),
            ProxyError::BridgeOffline,
            ProxyError::BridgeBusy,
            ProxyError::BridgeRevoked,
            ProxyError::UpstreamBlocked(Blocked::BridgeRefused),
            ProxyError::UpstreamBlocked(Blocked::Certificate),
        ];
        let statuses = [
            503, 423, 403, 403, 409, 403, 429, 502, 401, 401, 413, 503, 503, 503, 421, 429, 403,
            502, 503, 503, 403, 502, 502,
        ];
        for (e, status) in all.into_iter().zip(statuses) {
            let code = e.code();
            let res = e.into_response();
            assert_eq!(res.status().as_u16(), status, "{code}");
            assert_eq!(res.headers()[KLAV_ERROR], code);
        }
    }
}
