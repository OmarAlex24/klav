//! Per-account quotas, enforced inside the enclave (ADR 0051 §3.3): the
//! parent sees only SNI and bytes, so it cannot attribute traffic to an
//! account.
//!
//! | Quota | Where | On excess |
//! |---|---|---|
//! | Live sandboxes (100) | [`crate::proxy::ProxyState::with_account_live_cap`] | `429 klav_rate_limited` on start |
//! | Requests per minute (300) | [`enforce`] | `429 klav_rate_limited` with `retry_after` |
//! | Request body (32 MiB) | [`enforce`] by `Content-Length`; the state's body limit for one sent in chunks | `413 klav_upstream_blocked` |
//! | Egress bytes per day (10 GiB in the beta, up and down; ADR 0058 §4), or the operator's limit for the account, `unlimited` included (ADR 0063) | [`enforce`] | `429 klav_rate_limited` on a call or a new Postgres session until the day rolls; an unlimited account is still counted |
//! | Concurrent SSE streams (24, each ≤ 1 h; ADR 0058 §4) | [`enforce`], before the provider is called | `429 klav_rate_limited`; an open stream is never closed for a new one |
//! | Concurrent WebSocket tunnels (32, ADR 0052 §4) | [`crate::proxy::ProxyState::with_long_lived_cap`] | `429 klav_rate_limited` on the handshake; their bytes count toward the egress |
//! | Concurrent upstream calls (64; ADR 0058 §4) | [`crate::proxy::ProxyState::with_account_budget`] | waits its turn up to `queue_wait` (5 s), then `503 klav_proxy_backlog` |
//! | Request bodies held in memory (64 MiB) | [`crate::proxy::ProxyState::with_account_budget`] | `503 klav_proxy_backlog` |
//! | Private bridges attached at once (4 distinct, ADR 0058 §4) | [`crate::proxy::ProxyState::with_bridge_cap`] | `429 klav_rate_limited` on a 5th bridge's attach; a reconnect of one of the 4 always fits. Every byte through a bridge's streams counts toward the egress |
//!
//! A stream's slot is taken before the provider is called (ADR 0058 §4,
//! audit A16), for a call whose `Accept` names `text/event-stream` or that
//! goes to a profile signed to wait longer than 120 s for its provider (an
//! LLM's): with every slot taken, the call is refused before it costs
//! anything, and the slot goes back as soon as the answer's headers say it
//! is not a stream. An answer that is a stream without a slot taken before
//! takes one then, or is refused (its provider was called; it is dropped
//! unread). An open stream is never closed to make room.
//!
//! Calls to a profile count toward the rate, the body and the egress. Of
//! the channel's own routes (`/_klav/…`), only the sandbox's view and its
//! secret requests (ADR 0053 §8) count toward the rate, and none toward the
//! body or the egress; the claim, status, release and issuer routes count
//! toward nothing. The pending secret requests (10, the server's cap per
//! proxy) and one wait per sandbox (ADR 0053 §8) are the proxy's own
//! ([`crate::sandbox_requests`]). The last two rows are taken
//! only once the call is known to come from a sandbox bound to its channel
//! key, so a connection that only knows the account's channel name and pin
//! (which are no secret) can't hold them. A call's slot is given back when
//! its answer ends or the caller goes away; its body's bytes once the body
//! has been sent ([`crate::proxy::CountedBody`]), so a stream never holds
//! them after its provider read the body.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;
use futures_util::StreamExt as _;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use klav_proto::hosted_traffic::{DEFAULT_DAILY_TRAFFIC_BYTES, HostedTrafficLimit};

use super::refuse;
use crate::proxy::ProxyState;

const DAY: Duration = Duration::from_secs(24 * 60 * 60);
const MINUTE: Duration = Duration::from_secs(60);

/// The limits of one account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaLimits {
    /// Live sandboxes, whatever their issuer.
    pub live_sandboxes: usize,
    /// Calls to a profile per minute.
    pub requests_per_minute: u32,
    /// Largest request body.
    pub max_body: usize,
    /// Bytes up and down per day, unless the operator set another limit
    /// for the account ([`Quotas::set_daily_traffic`]).
    pub egress_bytes_per_day: u64,
    /// Open SSE streams, counting the calls that may become one (admitted
    /// before the provider is called).
    pub sse_streams: usize,
    /// Open WebSocket tunnels (ADR 0052 §4): one over it is refused with
    /// `429 klav_rate_limited`; their bytes count toward the egress.
    pub tunnels: usize,
    /// Longest an SSE stream stays open.
    pub sse_max: Duration,
    /// Calls to providers at once.
    pub upstream_calls: usize,
    /// How long a call over `upstream_calls` waits for its turn.
    pub queue_wait: Duration,
    /// Bytes of request bodies held in memory at once.
    pub buffer_bytes: usize,
    /// Distinct private bridges attached at once (ADR 0058 §4).
    pub bridges: usize,
}

impl Default for QuotaLimits {
    fn default() -> Self {
        Self {
            live_sandboxes: klav_proto::agent::MAX_LIVE_SANDBOXES as usize,
            requests_per_minute: 300,
            max_body: 32 * 1024 * 1024,
            // The invite-only beta's ceilings (ADR 0058 §4, Q12 (a)).
            egress_bytes_per_day: DEFAULT_DAILY_TRAFFIC_BYTES,
            sse_streams: 24,
            tunnels: 32,
            sse_max: Duration::from_secs(60 * 60),
            upstream_calls: 64,
            queue_wait: Duration::from_secs(5),
            buffer_bytes: 64 * 1024 * 1024,
            bridges: 4,
        }
    }
}

/// The counters of one account.
pub struct Quotas {
    limits: QuotaLimits,
    rate: Mutex<(Instant, u32)>,
    egress: Mutex<(Instant, u64)>,
    /// The day's limit in force: [`QuotaLimits::egress_bytes_per_day`], or
    /// the operator's for the account (ADR 0063 §2).
    daily: Mutex<HostedTrafficLimit>,
    /// One permit per stream slot ([`QuotaLimits::sse_streams`]).
    streams: Arc<Semaphore>,
}

/// One account's traffic in the current window, for its usage report
/// (ADR 0063 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrafficSnapshot {
    /// Bytes counted in the window, up and down.
    pub used: u64,
    /// The limit in force.
    pub limit: HostedTrafficLimit,
    /// How long until the window rolls.
    pub resets_in: Duration,
}

impl Quotas {
    /// Fresh counters under `limits`.
    pub fn new(limits: QuotaLimits) -> Self {
        let now = Instant::now();
        Self {
            limits,
            rate: Mutex::new((now, 0)),
            egress: Mutex::new((now, 0)),
            daily: Mutex::new(HostedTrafficLimit::Bytes(limits.egress_bytes_per_day)),
            streams: Arc::new(Semaphore::new(
                limits.sse_streams.clamp(1, Semaphore::MAX_PERMITS),
            )),
        }
    }

    /// The limits.
    pub fn limits(&self) -> &QuotaLimits {
        &self.limits
    }

    /// Takes the operator's daily limit for the account, as the server
    /// said it (ADR 0063 §2): `None` (absent, or unreadable) is
    /// [`QuotaLimits::egress_bytes_per_day`]. Applies to the window under
    /// way: the bytes already counted stay counted. Whether it changed.
    pub fn set_daily_traffic(&self, policy: Option<HostedTrafficLimit>) -> bool {
        let limit = policy.unwrap_or(HostedTrafficLimit::Bytes(self.limits.egress_bytes_per_day));
        let mut daily = self
            .daily
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::replace(&mut *daily, limit) != limit
    }

    /// The day's limit in force.
    pub fn daily_traffic(&self) -> HostedTrafficLimit {
        *self
            .daily
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The window's bytes, the limit and when it rolls, at `now`. Rolls the
    /// window first when 24 hours have passed, as a call's check does, so
    /// it never reports yesterday's bytes.
    pub fn traffic(&self, now: Instant) -> TrafficSnapshot {
        let limit = self.daily_traffic();
        let mut egress = self
            .egress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if now.duration_since(egress.0) >= DAY {
            *egress = (now, 0);
        }
        TrafficSnapshot {
            used: egress.1,
            limit,
            resets_in: DAY.saturating_sub(now.duration_since(egress.0)),
        }
    }

    /// Counts a call against the minute's rate; the seconds to wait if it
    /// is over.
    fn admit_call(&self, now: Instant) -> Result<(), u64> {
        let mut rate = self
            .rate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if now.duration_since(rate.0) >= MINUTE {
            *rate = (now, 0);
        }
        if rate.1 >= self.limits.requests_per_minute {
            let left = MINUTE.saturating_sub(now.duration_since(rate.0));
            return Err(left.as_secs().max(1));
        }
        rate.1 += 1;
        Ok(())
    }

    /// Whether the day's egress has room; the seconds until it rolls if
    /// not. An unlimited account always has room, and is still counted.
    fn egress_left(&self, now: Instant) -> Result<(), u64> {
        let limit = self.daily_traffic();
        let mut egress = self
            .egress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if now.duration_since(egress.0) >= DAY {
            *egress = (now, 0);
        }
        if let HostedTrafficLimit::Bytes(cap) = limit
            && egress.1 >= cap
        {
            let left = DAY.saturating_sub(now.duration_since(egress.0));
            return Err(left.as_secs().max(1));
        }
        Ok(())
    }

    /// Counts `n` bytes of egress, whatever the limit.
    pub fn count_egress(&self, n: usize) {
        let mut egress = self
            .egress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        egress.1 = egress.1.saturating_add(n as u64);
    }

    /// The bytes counted today.
    pub fn egress_today(&self) -> u64 {
        self.egress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .1
    }

    /// A stream slot, held until the permit is dropped; `None` when every
    /// slot is taken. An open stream is never closed to make room.
    pub(crate) fn take_stream(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.streams).try_acquire_owned().ok()
    }

    /// Stream slots taken: open streams, and calls admitted as possible
    /// streams whose answer has not come yet.
    pub fn open_streams(&self) -> usize {
        self.limits
            .sse_streams
            .clamp(1, Semaphore::MAX_PERMITS)
            .saturating_sub(self.streams.available_permits())
    }
}

/// What the middleware reads: the account's counters, and its proxy, whose
/// profiles say which calls wait long for their provider.
#[derive(Clone)]
pub struct Gate {
    quotas: Arc<Quotas>,
    state: Option<Arc<ProxyState>>,
}

impl Gate {
    /// The middleware's state for `quotas` alone.
    pub(crate) fn new(quotas: Arc<Quotas>) -> Self {
        Self {
            quotas,
            state: None,
        }
    }

    /// With the account's proxy: a call to a profile signed to wait long
    /// takes a stream slot before its provider is called.
    pub(crate) fn with_state(mut self, state: Arc<ProxyState>) -> Self {
        self.state = Some(state);
        self
    }

    /// Whether a call may become a stream: its `Accept` names
    /// `text/event-stream`, or its profile waits long for its provider.
    fn may_stream(&self, req: &Request) -> bool {
        accepts_event_stream(req.headers())
            || self.state.as_ref().is_some_and(|state| {
                called_profile(req).is_some_and(|profile| state.waits_long(profile))
            })
    }
}

/// The profile a call goes to: mode (b) chose it by the connection's
/// `CONNECT` (its router sees `/`), mode (a) names it in the path's first
/// segment.
fn called_profile(req: &Request) -> Option<&str> {
    match req.extensions().get::<crate::tunnel::ModeB>() {
        Some(mode_b) => Some(mode_b.opened.profile.as_str()),
        None => {
            let path = req.uri().path();
            // A caller's `/_klav/caller/<profile>[/<path>]`: its first
            // segment is the profile, as mode (a)'s is.
            if let Some(rest) = caller_call(path) {
                return Some(rest.split('/').next().unwrap_or(rest));
            }
            crate::proxy::split_profile(path).map(|(name, _)| name)
        }
    }
}

/// Whether one of `headers`' `Accept` media ranges is exactly
/// `text/event-stream` (in any case, with any parameters but `q=0`).
fn accepts_event_stream(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|range| {
            let mut parts = range.split(';');
            let media = parts.next().unwrap_or_default().trim();
            media.eq_ignore_ascii_case("text/event-stream") && !parts.any(q_is_zero)
        })
}

/// Whether a media range's parameter is `q=0` (`0`, `0.0`, `0.000`): not
/// acceptable at all.
fn q_is_zero(param: &str) -> bool {
    param.split_once('=').is_some_and(|(name, value)| {
        let value = value.trim();
        name.trim().eq_ignore_ascii_case("q")
            && value.starts_with('0')
            && value.bytes().all(|b| b == b'0' || b == b'.')
    })
}

/// The refusal of a call when every stream slot is taken.
fn streams_full() -> Response {
    refuse(
        StatusCode::TOO_MANY_REQUESTS,
        "klav_rate_limited",
        "This account has as many streams open through Klav Cloud's proxy as it may at once.",
        "Wait retry_after seconds, or for one of your open streams to end, then retry once. Do not retry in a loop.",
        Some(STREAMS_FULL_RETRY_AFTER),
    )
}

/// The `retry_after` of [`streams_full`], in seconds.
const STREAMS_FULL_RETRY_AFTER: u64 = 5;

/// A body whose bytes count toward the day's egress. The size of a request
/// body is the proxy's to refuse: its state has the account's body limit
/// and answers `413 klav_upstream_blocked` past it, also for a body sent
/// in chunks without `Content-Length`.
fn counted(body: Body, quotas: Arc<Quotas>) -> Body {
    Body::from_stream(body.into_data_stream().map(move |chunk| {
        let chunk = chunk?;
        quotas.count_egress(chunk.len());
        Ok::<_, axum::Error>(chunk)
    }))
}

/// Whether a path is a call to a profile: not one of the channel's own
/// routes, except an orchestrator caller's `/_klav/caller/<profile>[...]`,
/// which is exactly such a call (ADR 0059 §5.2, audit A8). The attach
/// itself is not one.
fn is_call(path: &str) -> bool {
    !path.starts_with("/_klav/") || caller_call(path).is_some()
}

/// The `<profile>[/<path>]` of a caller's call, or `None` for the attach
/// and everything else under `/_klav/caller/`.
fn caller_call(path: &str) -> Option<&str> {
    let rest = path.strip_prefix(crate::callers::PREFIX)?;
    if rest.is_empty() || rest == "attach" {
        return None;
    }
    Some(rest)
}

/// Whether a path opens a Postgres session (`/_klav/pg/<profile>`): its
/// bytes count toward the egress, so an account past it opens none.
fn is_pg_session(path: &str) -> bool {
    path.strip_prefix("/_klav/pg/")
        .is_some_and(|profile| !profile.is_empty())
}

/// The refusal of a call, or a session, once the day's egress is spent.
fn egress_spent(retry_after: u64) -> Response {
    refuse(
        StatusCode::TOO_MANY_REQUESTS,
        "klav_rate_limited",
        "This account used its traffic for today through Klav Cloud's proxy.",
        "Wait until retry_after seconds have passed, then retry.",
        Some(retry_after),
    )
}

/// Whether a path is one of the channel's routes a sandbox's agent drives
/// (ADR 0053 §8): its view, exactly (`/_klav/sandboxes` is the issuer
/// API's), and its secret requests.
fn is_agent_control(path: &str) -> bool {
    path == crate::view::ROUTE
        || path == crate::sandbox_requests::ROUTE
        || path
            .strip_prefix(crate::sandbox_requests::ROUTE)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// The middleware on an account's channel routes.
pub async fn enforce(State(gate): State<Gate>, req: Request, next: Next) -> Response {
    let quotas = &gate.quotas;
    let now = Instant::now();
    let call = is_call(req.uri().path());
    let mut reserved = None;
    if is_agent_control(req.uri().path())
        && let Err(retry_after) = quotas.admit_call(now)
    {
        return refuse(
            StatusCode::TOO_MANY_REQUESTS,
            "klav_rate_limited",
            "Too many requests this minute for this account through Klav Cloud's proxy.",
            "Wait retry_after seconds, then retry.",
            Some(retry_after),
        );
    }
    // A Postgres session's bytes count toward the egress (audit A7): an
    // account that spent it opens no new one.
    if is_pg_session(req.uri().path())
        && let Err(retry_after) = quotas.egress_left(now)
    {
        return egress_spent(retry_after);
    }
    if call {
        if let Some(len) = req
            .headers()
            .get(axum::http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            && len > quotas.limits.max_body as u64
        {
            return refuse(
                StatusCode::PAYLOAD_TOO_LARGE,
                "klav_upstream_blocked",
                "This request's body is larger than Klav Cloud's proxy takes for this account.",
                "Send a smaller body. Do not retry the same request.",
                None,
            );
        }
        if let Err(retry_after) = quotas.egress_left(now) {
            return egress_spent(retry_after);
        }
        // Before the provider is called: a refused call costs nothing, and
        // no open stream is closed for it (ADR 0058 §4, audit A16). Taken
        // before the rate, so a refusal here never spends it; given back
        // if the rate refuses.
        if gate.may_stream(&req) {
            match quotas.take_stream() {
                Some(slot) => reserved = Some(slot),
                None => return streams_full(),
            }
        }
        if let Err(retry_after) = quotas.admit_call(now) {
            return refuse(
                StatusCode::TOO_MANY_REQUESTS,
                "klav_rate_limited",
                "Too many calls this minute for this account through Klav Cloud's proxy.",
                "Wait retry_after seconds, then retry.",
                Some(retry_after),
            );
        }
    }
    let req = req.map(|body| {
        if call {
            counted(body, Arc::clone(quotas))
        } else {
            body
        }
    });
    let res = next.run(req).await;
    if !call {
        return res;
    }
    let slot = match (crate::proxy::is_event_stream(res.headers()), reserved) {
        // Not a stream: the slot taken for it goes back now, before its
        // body is read.
        (false, reserved) => {
            drop(reserved);
            None
        }
        (true, Some(slot)) => Some(slot),
        // A stream nobody asked for: a slot now, or no stream. Its provider
        // was called; the answer is dropped unread, which cuts it.
        (true, None) => match quotas.take_stream() {
            Some(slot) => Some(slot),
            None => return streams_full(),
        },
    };
    let sse_max = quotas.limits.sse_max;
    let quotas = Arc::clone(quotas);
    res.map(|body| {
        let body = counted(body, quotas);
        let Some(slot) = slot else {
            return body;
        };
        Body::from_stream(
            body.into_data_stream()
                .take_until(tokio::time::sleep(sse_max))
                .map(move |chunk| {
                    // The slot lives as long as the stream.
                    let _ = &slot;
                    chunk
                }),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> QuotaLimits {
        QuotaLimits {
            live_sandboxes: 2,
            requests_per_minute: 3,
            max_body: 10,
            egress_bytes_per_day: 100,
            sse_streams: 2,
            sse_max: Duration::from_secs(5),
            ..QuotaLimits::default()
        }
    }

    #[test]
    fn the_hosted_defaults_match_the_beta_ceilings() {
        let defaults = QuotaLimits::default();
        // An issuer signed for the most it may have is never stopped short
        // by the account's own cap.
        assert_eq!(defaults.live_sandboxes, 100);
        assert_eq!(defaults.requests_per_minute, 300);
        assert_eq!(defaults.tunnels, 32);
    }

    /// ADR 0053 §8: the view and the secret requests count toward the
    /// account's rate; the issuer API, the claim and the status do not.
    #[test]
    fn only_the_agents_control_routes_count_toward_the_rate() {
        for counted in [
            "/_klav/sandbox",
            "/_klav/secret-requests",
            "/_klav/secret-requests/abc",
        ] {
            assert!(is_agent_control(counted), "{counted}");
            assert!(!is_call(counted), "{counted} is no profile call");
        }
        for not in [
            "/_klav/sandboxes",
            "/_klav/sandboxes/x/stop",
            "/_klav/status",
            "/_klav/claim",
            "/_klav/release",
            "/_klav/secret-requestsx",
            "/_klav/sandbox/x",
            "/northflank/v1",
        ] {
            assert!(!is_agent_control(not), "{not}");
        }
    }

    /// Audit A7: once the day's egress is spent, no new Postgres session
    /// opens; the channel's other routes are not refused for it.
    #[tokio::test]
    async fn a_spent_egress_refuses_a_new_postgres_session() {
        use hyper::service::Service;
        assert!(is_pg_session("/_klav/pg/app"));
        assert!(!is_pg_session("/_klav/pg/"));
        assert!(!is_pg_session("/_klav/pgx"));
        let quotas = Arc::new(Quotas::new(limits()));
        let router = axum::Router::new()
            .route(
                crate::pg::entry::ROUTE,
                axum::routing::post(|| async { "upgraded" }),
            )
            .route("/_klav/status", axum::routing::get(|| async { "status" }))
            .layer(axum::middleware::from_fn_with_state(
                Gate::new(Arc::clone(&quotas)),
                enforce,
            ));
        let service = hyper_util::service::TowerToHyperService::new(router);
        let send = |method: &str, path: &str| {
            let req = Request::builder()
                .method(method)
                .uri(path)
                .body(Body::empty())
                .expect("request");
            service.call(req)
        };
        let res = send("POST", "/_klav/pg/app").await.expect("answer");
        assert_eq!(res.status(), StatusCode::OK);
        quotas.count_egress(100);
        let res = send("POST", "/_klav/pg/app").await.expect("answer");
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            res.headers()
                .get(crate::errors::KLAV_ERROR)
                .and_then(|v| v.to_str().ok()),
            Some("klav_rate_limited")
        );
        let res = send("GET", "/_klav/status").await.expect("answer");
        assert_eq!(res.status(), StatusCode::OK);
    }

    /// ADR 0059 §5.2 (audit A8): a caller's profile calls are metered
    /// exactly as a sandbox's — the path is a call, its first segment the
    /// profile — while the attach never is.
    #[test]
    fn a_callers_calls_are_metered_and_its_attach_is_not() {
        for (path, profile) in [
            ("/_klav/caller/boat", "boat"),
            ("/_klav/caller/boat/v1/projects", "boat"),
            ("/_klav/caller/boat-restricted/x/y?q=1", "boat-restricted"),
        ] {
            assert!(is_call(path), "{path}");
            assert_eq!(
                caller_call(path).map(|rest| rest.split('/').next().unwrap_or(rest)),
                Some(profile),
                "{path}"
            );
        }
        for not in [
            "/_klav/caller/attach",
            "/_klav/caller/",
            "/_klav/caller",
            "/_klav/callers/boat",
        ] {
            assert!(!is_call(not) || not == "/_klav/caller", "{not}");
            assert_eq!(caller_call(not), None, "{not}");
        }
        // `/_klav/caller` without the trailing slash is no caller route at
        // all: nothing meters it because nothing serves it.
        assert!(!is_call("/_klav/caller"));
    }

    #[test]
    fn the_rate_rolls_each_minute() {
        let q = Quotas::new(limits());
        let now = Instant::now();
        for _ in 0..3 {
            assert_eq!(q.admit_call(now), Ok(()));
        }
        let retry = q.admit_call(now).expect_err("over");
        assert!((1..=60).contains(&retry));
        assert_eq!(q.admit_call(now + MINUTE), Ok(()));
    }

    #[test]
    fn egress_counts_until_the_day_rolls() {
        let q = Quotas::new(limits());
        let now = Instant::now();
        q.count_egress(99);
        assert_eq!(q.egress_left(now), Ok(()));
        q.count_egress(1);
        assert!(q.egress_left(now).is_err());
        assert_eq!(q.egress_left(now + DAY), Ok(()));
        assert_eq!(q.egress_today(), 0);
    }

    /// ADR 0063 §2–3: `unlimited` lifts only the daily limit; every byte is
    /// still counted, and the other quotas stay.
    #[test]
    fn an_unlimited_account_is_counted_and_never_refused_for_its_egress() {
        let q = Quotas::new(limits());
        let now = Instant::now();
        assert!(q.set_daily_traffic(Some(HostedTrafficLimit::Unlimited)));
        assert!(
            !q.set_daily_traffic(Some(HostedTrafficLimit::Unlimited)),
            "no change"
        );
        q.count_egress(1_000);
        q.count_egress(usize::MAX);
        assert_eq!(q.egress_left(now), Ok(()));
        assert_eq!(q.egress_today(), u64::MAX, "counted, saturating");
        let snap = q.traffic(now);
        assert_eq!(snap.used, u64::MAX);
        assert_eq!(snap.limit, HostedTrafficLimit::Unlimited);
        // The rate still applies.
        for _ in 0..3 {
            assert_eq!(q.admit_call(now), Ok(()));
        }
        assert!(q.admit_call(now).is_err());
        assert_eq!(q.limits().max_body, 10);
    }

    /// A limit applies to the window under way, both ways, and going back
    /// to "no word from the server" restores the default: nothing but an
    /// explicit `unlimited` lifts it.
    #[test]
    fn the_operators_limit_applies_to_the_window_under_way() {
        let q = Quotas::new(limits());
        let now = Instant::now();
        assert_eq!(q.daily_traffic(), HostedTrafficLimit::Bytes(100));
        q.count_egress(150);
        assert!(q.egress_left(now).is_err(), "over the default");
        q.set_daily_traffic(Some(HostedTrafficLimit::Bytes(200)));
        assert_eq!(
            q.egress_left(now),
            Ok(()),
            "a higher limit lets the next call through"
        );
        q.set_daily_traffic(Some(HostedTrafficLimit::Bytes(120)));
        assert!(q.egress_left(now).is_err(), "a lower one refuses it");
        q.set_daily_traffic(Some(HostedTrafficLimit::Unlimited));
        assert_eq!(q.egress_left(now), Ok(()));
        // The server stops saying anything (or says something unreadable):
        // back to the default, never left unlimited.
        assert!(q.set_daily_traffic(None));
        assert_eq!(q.daily_traffic(), HostedTrafficLimit::Bytes(100));
        assert!(q.egress_left(now).is_err());
        assert_eq!(q.egress_today(), 150, "the window kept its bytes");
    }

    /// The usage snapshot rolls the window as a call's check does (ADR 0063
    /// §3): it never reports yesterday's bytes.
    #[test]
    fn the_traffic_snapshot_rolls_the_day() {
        let q = Quotas::new(limits());
        let start = Instant::now();
        q.count_egress(40);
        let snap = q.traffic(start);
        assert_eq!(snap.used, 40);
        assert_eq!(snap.limit, HostedTrafficLimit::Bytes(100));
        assert!(snap.resets_in <= DAY && snap.resets_in > DAY - MINUTE);
        let later = q.traffic(start + DAY - MINUTE);
        assert_eq!(later.used, 40);
        assert!(later.resets_in <= MINUTE);
        let rolled = q.traffic(start + DAY);
        assert_eq!(rolled.used, 0);
        assert_eq!(rolled.resets_in, DAY);
        assert_eq!(q.egress_today(), 0, "the window itself rolled");
        q.count_egress(5);
        assert_eq!(q.traffic(start + DAY).used, 5);
    }

    /// A stream over the cap is refused; the open ones go on (ADR 0058 §4,
    /// audit A16).
    #[test]
    fn a_stream_over_the_cap_is_refused_and_the_open_ones_stay() {
        let q = Quotas::new(limits());
        let first = q.take_stream().expect("first");
        let _second = q.take_stream().expect("second");
        assert_eq!(q.open_streams(), 2);
        assert!(q.take_stream().is_none(), "the third is refused");
        assert_eq!(q.open_streams(), 2, "no stream was closed for it");
        drop(first);
        assert_eq!(q.open_streams(), 1);
        assert!(
            q.take_stream().is_some(),
            "a slot given back is taken again"
        );
    }

    #[test]
    fn the_beta_quotas_are_those_of_adr_0058() {
        let d = QuotaLimits::default();
        assert_eq!(d.egress_bytes_per_day, 10 * 1024 * 1024 * 1024);
        assert_eq!(d.sse_streams, 24);
        assert_eq!(d.upstream_calls, 64);
        assert_eq!(d.sse_max, Duration::from_secs(60 * 60));
        assert_eq!(d.max_body, 32 * 1024 * 1024);
        assert_eq!(d.buffer_bytes, 64 * 1024 * 1024);
        assert_eq!(d.bridges, 4);
    }

    #[test]
    fn a_call_accepts_a_stream_by_its_media_range() {
        let accepts = |values: &[&'static str]| {
            let mut h = HeaderMap::new();
            for v in values {
                h.append(header::ACCEPT, axum::http::HeaderValue::from_static(v));
            }
            accepts_event_stream(&h)
        };
        for yes in [
            &["text/event-stream"][..],
            &["TEXT/Event-Stream"],
            &["application/json, text/event-stream"],
            &["application/json", "text/event-stream;charset=utf-8"],
            &[" text/event-stream ; q=0.5"],
            &["text/event-stream;q=1"],
            &["text/event-stream;q=0.001"],
        ] {
            assert!(accepts(yes), "{yes:?}");
        }
        for no in [
            &[][..],
            &["*/*"],
            &["text/*"],
            &["application/json"],
            &["text/event-streams"],
            &["text/event-stream;q=0"],
            &["text/event-stream; Q=0.000"],
            &["application/x-text/event-stream"],
        ] {
            assert!(!accepts(no), "{no:?}");
        }
    }
}
