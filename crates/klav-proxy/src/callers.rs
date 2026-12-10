//! Orchestrator callers on the proxy's side (ADR 0059 §5.2, layer 4): a
//! caller agent on the orchestrator host (`klav caller up` in `klav-cli`,
//! never `klav-forward`) attaches its pinned-channel key with a signed
//! request, and from then on every connection with that key — pooled
//! connections included (audit A17) — calls the profiles its grant entry
//! names on `/_klav/caller/<profile>/*`.
//!
//! - **Attach** ([`attach`]): `POST /_klav/caller/attach?channel=<name>`
//!   with the signed JSON body, refused unless the key is neither a
//!   sandbox's nor a bridge's (nor another caller's), the caller is in the
//!   proxy's signed `callers` with the identity it signs with, the attach
//!   is fresh (±60 s), unseen and signed for this account, proxy, channel
//!   key and channel name, and neither the proxy nor the caller is paused
//!   or revoked. Unlike a bridge, a caller upgrades nothing: the attach is
//!   a plain answered POST, and every connection with the key is bound
//!   with [`Admission::bind_key`].
//! - **Calls** ([`call`]): default-deny everywhere else. The caller key
//!   reaches only `/_klav/caller/attach` and `/_klav/caller/<profile>/*`;
//!   sandbox and bridge keys are refused on both ([`crate::bridge::isolate`]).
//!   A call names a profile of the caller's signed grant entry, carries
//!   `AccessRequest.caller` to the server, and answers `423
//!   klav_agents_paused` while the caller (or the account) is paused and
//!   `403 klav_caller_revoked` once it is out of the grant.
//! - **The Caller Guard** ([`enforce`]): after every grant refresh, a
//!   caller the server says is gone, one the grant no longer lists, or one
//!   whose identity changed loses its binding at once; its pooled
//!   connections close within `bound_recheck` (the channel guard flips
//!   their key's state), its calls and streams in flight are cut
//!   ([`crate::cuts`]), and its key keeps a tombstone that answers `403
//!   klav_caller_revoked` — a revocation window of at most one refresh
//!   plus one recheck (≤ 35 s). A paused caller keeps its binding: its
//!   calls answer `423` locally, its streams in flight are cut as paused,
//!   and the RAM OAuth cache of the items behind its profiles is zeroed
//!   (T363).
//!
//! Nothing here is secret: the attach carries no key, and the grant names
//! callers and profiles by their IDs and names only.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use klav_core::crypto::identity::PublicIdentity;
use klav_core::ids::AgentId;
use klav_proto::caller::{
    ATTACH_VERSION, CallerAttachRequest, CallerAttached, MAX_ATTACH_BODY, PATH_ATTACH,
};

use crate::channel::{Admission, Peer, fixed};
use crate::errors::{NotAllowed, ProxyError};
use crate::proxy::ProxyState;

/// The route a caller attaches on.
pub const ROUTE_ATTACH: &str = PATH_ATTACH;
/// The route of a caller's call to a profile's root.
pub const ROUTE_PROFILE: &str = "/_klav/caller/{profile}";
/// The route of a caller's call to a path of a profile.
pub const ROUTE_PROFILE_REST: &str = "/_klav/caller/{profile}/{*rest}";
/// The caller path prefix, for the channel's isolation and the enclave's
/// quotas.
pub const PREFIX: &str = "/_klav/caller/";

/// How long reading an attach body may take.
const ATTACH_BODY_TIMEOUT: Duration = Duration::from_secs(10);
/// The nonce replay cache: entries per caller, and overall.
const MAX_NONCES_PER_CALLER: usize = 8;
const MAX_NONCES: usize = 4096;
/// How long a nonce stays single-use (an hour covers the clock skew).
const NONCE_TTL: Duration = Duration::from_secs(3600);
/// The tombstones of ended caller keys, bounded: a key attached and ended
/// more times than this in one proxy run answers `klav_not_allowed` in
/// the end, which denies it the same way.
const MAX_ENDED_KEYS: usize = 1024;
/// `Retry-After` of a paused caller's answers.
const PAUSED_RETRY_AFTER: &str = "60";

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Why a caller key's binding ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    /// Out of the grant, or revoked, or its identity there changed.
    Revoked,
}

/// An attached caller: its agent, its channel key, and the identity the
/// grant named when it attached (a later grant with another identity
/// ends it, as a removal does).
pub(crate) struct LiveCaller {
    /// The caller agent.
    pub(crate) caller: AgentId,
    /// SHA-256 of its channel key's SPKI.
    pub(crate) key: [u8; 32],
    /// The identity the grant named when it attached.
    identity: Vec<u8>,
}

/// The orchestrator callers attached to a proxy, by channel key: one
/// `klav caller up` holds one ephemeral key, whose pooled connections
/// share it.
#[derive(Default)]
pub struct Callers {
    live: Mutex<HashMap<[u8; 32], Arc<LiveCaller>>>,
    /// One attach decides at a time, so two of one key never both win.
    attaching: tokio::sync::Mutex<()>,
    nonces: Mutex<VecDeque<(AgentId, Vec<u8>, std::time::Instant)>>,
    /// The server's last `gone_callers` and `paused_callers`.
    states: Mutex<(Vec<AgentId>, Vec<AgentId>)>,
    /// The keys whose binding ended, newest last: their calls answer
    /// `klav_caller_revoked` rather than the wide `klav_not_allowed`.
    ended: Mutex<VecDeque<[u8; 32]>>,
}

impl Callers {
    /// What the server last said of its callers (`GET /v1/agent/me`).
    pub(crate) fn set_states(&self, gone: Vec<AgentId>, paused: Vec<AgentId>) {
        *lock(&self.states) = (gone, paused);
    }

    /// Whether the server last said `caller` is gone.
    pub(crate) fn gone(&self, caller: AgentId) -> bool {
        lock(&self.states).0.contains(&caller)
    }

    /// Whether the server last said `caller` is paused (itself or with
    /// every agent).
    pub(crate) fn paused(&self, caller: AgentId) -> bool {
        lock(&self.states).1.contains(&caller)
    }

    /// Whether an attached caller has the channel key `key`.
    pub(crate) fn has_key(&self, key: &[u8; 32]) -> bool {
        lock(&self.live).contains_key(key)
    }

    /// The caller attached with `key`, if one is.
    pub(crate) fn live_by_key(&self, key: &[u8; 32]) -> Option<Arc<LiveCaller>> {
        lock(&self.live).get(key).cloned()
    }

    /// The callers attached now, for the guard.
    pub(crate) fn all(&self) -> Vec<Arc<LiveCaller>> {
        lock(&self.live).values().cloned().collect()
    }

    /// Whether `key`'s binding ended: its calls answer
    /// `klav_caller_revoked`.
    pub(crate) fn ended_key(&self, key: &[u8; 32]) -> bool {
        lock(&self.ended).contains(key)
    }

    /// Single use of a nonce, once the signature holds: unsigned noise
    /// never fills the cache.
    fn take_nonce(&self, caller: AgentId, nonce: &[u8]) -> bool {
        let mut nonces = lock(&self.nonces);
        let now = std::time::Instant::now();
        while nonces
            .front()
            .is_some_and(|(_, _, at)| now.duration_since(*at) > NONCE_TTL)
        {
            nonces.pop_front();
        }
        if nonces
            .iter()
            .any(|(c, n, _)| *c == caller && n.as_slice() == nonce)
        {
            return false;
        }
        // A caller signing nonces without end never evicts another's:
        // its own oldest go first.
        let own = nonces.iter().filter(|(c, _, _)| *c == caller).count();
        if own >= MAX_NONCES_PER_CALLER
            && let Some(i) = nonces.iter().position(|(c, _, _)| *c == caller)
        {
            nonces.remove(i);
        }
        while nonces.len() >= MAX_NONCES {
            nonces.pop_front();
        }
        nonces.push_back((caller, nonce.to_vec(), now));
        true
    }

    /// Ends the binding of `live`'s key, if it is still this one's: its
    /// calls in flight are cut, its key keeps a tombstone that answers
    /// `klav_caller_revoked`, and its connections close within the
    /// channel's recheck (their key's state flips to unbound).
    pub(crate) fn end_live(&self, state: &ProxyState, live: &Arc<LiveCaller>, reason: End) {
        let key = live.key;
        {
            let mut map = lock(&self.live);
            if map.get(&key).is_some_and(|l| Arc::ptr_eq(l, live)) {
                map.remove(&key);
            } else {
                return;
            }
        }
        // The calls first, so each ends with its own reason, not with its
        // connection's error.
        state.cuts().cut_callers(&[live.caller]);
        {
            let mut ended = lock(&self.ended);
            while ended.len() >= MAX_ENDED_KEYS {
                ended.pop_front();
            }
            if !ended.contains(&key) {
                ended.push_back(key);
            }
        }
        debug_assert_eq!(reason, End::Revoked);
        tracing::info!(caller = %live.caller, "orchestrator caller binding ended");
    }
}

/// `403` with a code and a message, as the channel's own routes answer.
fn refused(status: StatusCode, code: &'static str, message: &str) -> Response {
    fixed(
        status,
        code,
        message,
        "klav caller up: retry with backoff, and stop on klav_caller_revoked.",
    )
}

fn not_allowed(message: &str) -> Response {
    refused(StatusCode::FORBIDDEN, "klav_not_allowed", message)
}

/// `403 klav_caller_revoked`: the answer `klav caller up` stops retrying
/// on (ADR 0059 §5.2).
fn caller_revoked() -> Response {
    refused(
        StatusCode::FORBIDDEN,
        "klav_caller_revoked",
        "This caller is out of the proxy's grant or was revoked: stop retrying, and check its standing with the person.",
    )
}

/// `423 klav_agents_paused` with `Retry-After`.
fn caller_paused() -> Response {
    let mut res = refused(
        StatusCode::LOCKED,
        "klav_agents_paused",
        "The person paused this caller or Klav's agents: calls resume when they resume them.",
    );
    res.headers_mut().insert(
        header::RETRY_AFTER,
        HeaderValue::from_static(PAUSED_RETRY_AFTER),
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

/// `POST /_klav/caller/attach?channel=<channel_name>` (ADR 0059 §5.2).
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
    // Only the outcome: never the body or a nonce.
    tracing::info!(
        status = res.status().as_u16(),
        error = code,
        "orchestrator caller attach"
    );
    res
}

async fn accept(
    state: &Arc<ProxyState>,
    peer: &Peer,
    admission: &Arc<Admission>,
    req: Request,
) -> Response {
    // A page never attaches anything.
    if from_a_browser(req.headers()) {
        return not_allowed(
            "Klav's credential proxy refuses a caller attach that carries a browser's Origin or Sec-Fetch-Site header.",
        );
    }
    // The name the caller dialed and signed: the channel's SNI, its Host
    // and its query, all the same (and the account's own on Klav Cloud).
    let Some(name) = peer.sni.as_deref() else {
        return not_allowed("A caller attaches only on a named channel.");
    };
    #[cfg(feature = "enclave")]
    if state.channel_name().is_some_and(|own| own != name) {
        return not_allowed("This is not this account's channel.");
    }
    let host_ok = only(req.headers(), &header::HOST).is_some_and(|h| h == name.as_bytes());
    if !host_ok || channel_of(req.uri().query()) != Some(name) {
        return not_allowed("The attach's Host and channel must be the channel's name.");
    }
    // Another role's key is never a caller's (route isolation): a live
    // sandbox's or bridge's key is refused; so is one already another
    // caller's key.
    match crate::claims::key_state(state, &peer.key).await {
        crate::claims::KeyState::LiveSandbox | crate::claims::KeyState::LiveBridge => {
            return not_allowed(
                "This channel key belongs to a sandbox or a bridge: it never attaches a caller.",
            );
        }
        crate::claims::KeyState::LiveCaller => {
            // A re-attach of the same caller with a fresh nonce is
            // accepted below; another caller's key never is.
        }
        _ => {}
    }
    let body = tokio::time::timeout(
        ATTACH_BODY_TIMEOUT,
        axum::body::to_bytes(req.into_body(), MAX_ATTACH_BODY),
    )
    .await;
    let bad = || {
        refused(
            StatusCode::BAD_REQUEST,
            "klav_bad_request",
            "The attach body is not a caller attach (strict JSON, at most 4 KiB).",
        )
    };
    let Ok(Ok(body)) = body else {
        return bad();
    };
    let Ok(attach) = serde_json::from_slice::<CallerAttachRequest>(&body) else {
        return bad();
    };
    if attach.check_format().is_err() || attach.v != ATTACH_VERSION {
        return bad();
    }
    let caller = attach.caller_agent_id;
    // Already another caller's key: refused before anything is checked.
    if let Some(live) = state.callers().live_by_key(&peer.key)
        && live.caller != caller
    {
        return not_allowed("This channel key belongs to another caller.");
    }
    let Some(grant) = state.caller_grant(caller).await else {
        return not_allowed("This caller is not a caller of this proxy's grant.");
    };
    let now_ms = u64::try_from(klav_core_now_ms()).unwrap_or(0);
    if !attach.fresh_at(now_ms) {
        return not_allowed(
            "The attach's time is more than a minute from the proxy's clock: check the caller's clock.",
        );
    }
    let (Ok(identity), Some((account, proxy))) = (
        PublicIdentity::decode(grant.public_identity.as_bytes()),
        state.ids().await,
    ) else {
        return not_allowed("This caller is not a caller of this proxy's grant.");
    };
    if attach
        .verify(&identity, account, proxy, peer.key, name)
        .is_err()
    {
        return not_allowed("The attach is not signed by this caller for this channel.");
    }
    // Single use, once the signature holds: unsigned noise never fills it.
    if !state.callers().take_nonce(caller, attach.nonce.as_bytes()) {
        return not_allowed(
            "This attach was already used: a caller signs a new nonce for each one.",
        );
    }
    // Pauses and revocations as the server last said them: a revoked
    // caller learns it here, halting its retries.
    if state.callers().gone(caller) {
        return caller_revoked();
    }
    if state.paused() || state.callers().paused(caller) {
        return caller_paused();
    }
    let live = Arc::new(LiveCaller {
        caller,
        key: peer.key,
        identity: grant.public_identity.as_bytes().to_vec(),
    });
    {
        // One attach at a time decides the key, so two never both win it.
        let _deciding = state.callers().attaching.lock().await;
        // A sandbox's key never becomes a caller's, nor a caller's a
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
                "This channel key belongs to a sandbox: it never attaches a caller.",
            );
        }
        if state.bridges().has_key(&peer.key) {
            return not_allowed(
                "This channel key belongs to a bridge: it never attaches a caller.",
            );
        }
        lock(&state.callers().live).insert(peer.key, Arc::clone(&live));
        // A re-attach clears the key's tombstone.
        lock(&state.callers().ended).retain(|k| *k != peer.key);
    }
    // Every pooled connection with this key stays bound, not only the
    // attach's own (audit A17).
    admission.bind_key(&peer.key);
    let attached = CallerAttached {
        caller_agent_id: caller,
        profiles: grant.profiles.clone(),
    };
    let mut res = Response::new(Body::from(
        serde_json::to_vec(&attached).unwrap_or_default(),
    ));
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    res
}

fn klav_core_now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Why the Caller Guard ends `live`'s binding now, if it does: the server
/// saying the caller is gone, or the grant no longer listing it, or
/// listing it with another identity than it attached with. A profile the
/// entry stops listing is refused per call instead (the entry's current
/// `profiles` judge every call), and a pause never ends the binding.
async fn check(state: &ProxyState, live: &Arc<LiveCaller>) -> Option<End> {
    if state.callers().gone(live.caller) {
        return Some(End::Revoked);
    }
    let Some(grant) = state.caller_grant(live.caller).await else {
        return Some(End::Revoked);
    };
    if grant.public_identity.as_bytes() != live.identity.as_slice() {
        return Some(End::Revoked);
    }
    None
}

/// The Caller Guard over every attached caller, at once (after a
/// refresh): ends the bindings that must end, cuts the paused callers'
/// streams in flight and zeroes the RAM OAuth cache of the items behind
/// their profiles (T363), within the same refresh.
pub(crate) async fn enforce(state: &ProxyState) {
    for live in state.callers().all() {
        if let Some(reason) = check(state, &live).await {
            state.callers().end_live(state, &live, reason);
            continue;
        }
        if state.paused() || state.callers().paused(live.caller) {
            state.cuts().pause_callers(&[live.caller]);
            evict_oauth_of(state, &live).await;
        }
    }
}

/// Zeroes the RAM OAuth cache of every OAuth item behind the caller's
/// granted profiles: a pause makes RAM plaintext unusable (T363), here
/// ahead of the first refused call, which would evict it anyway.
async fn evict_oauth_of(state: &ProxyState, live: &Arc<LiveCaller>) {
    let Some(grant) = state.caller_grant(live.caller).await else {
        return;
    };
    for name in &grant.profiles {
        if let Some(profile) = state.profiles().get(name)
            && profile.oauth.is_some()
            && let Some(item) = profile.item()
        {
            state.oauth_cache.evict_item(item, false);
        }
    }
}

/// A caller's call: `ANY /_klav/caller/{profile}` and
/// `/_klav/caller/{profile}/{*rest}` (ADR 0059 §5.2). The channel's
/// isolation already refused every sandbox and bridge key here; this key
/// must be an attached caller's, the caller must be live, unpaused and in
/// the grant with its identity, and the profile one of its entry's.
pub(crate) async fn call(
    State(state): State<Arc<ProxyState>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    req: Request,
) -> Response {
    match accept_call(&state, &peer, req).await {
        Ok((state, req, caller)) => crate::proxy::serve_call(&state, req, caller).await,
        Err(res) => *res,
    }
}

/// The checks of a caller's call before it is served; the request with
/// its path rewritten to the profile form `/<profile>/<path>` and its
/// [`crate::proxy::Caller`].
#[allow(clippy::type_complexity)]
async fn accept_call(
    state: &Arc<ProxyState>,
    peer: &Peer,
    req: Request,
) -> Result<(Arc<ProxyState>, Request, crate::proxy::Caller), Box<Response>> {
    accept_call_inner(state, peer, req).await.map_err(Box::new)
}

/// [`accept_call`], with its refusals unboxed. Its large `Err` is boxed
/// at once by the only caller, so the lint's cost never propagates.
#[allow(clippy::result_large_err)]
async fn accept_call_inner(
    state: &Arc<ProxyState>,
    peer: &Peer,
    mut req: Request,
) -> Result<(Arc<ProxyState>, Request, crate::proxy::Caller), Response> {
    let Some(live) = state.callers().live_by_key(&peer.key) else {
        return Err(if state.callers().ended_key(&peer.key) {
            caller_revoked()
        } else {
            not_allowed("This channel key is no caller's, or its caller's binding has ended.")
        });
    };
    // Live per the grant of the moment, not only per the guard: a removal
    // the refresh already took refuses here at once.
    let grant = match state.caller_grant(live.caller).await {
        Some(grant) if grant.public_identity.as_bytes() == live.identity.as_slice() => grant,
        _ => {
            state.callers().end_live(state, &live, End::Revoked);
            return Err(caller_revoked());
        }
    };
    if state.callers().gone(live.caller) {
        state.callers().end_live(state, &live, End::Revoked);
        return Err(caller_revoked());
    }
    if state.paused() || state.callers().paused(live.caller) {
        return Err(caller_paused());
    }
    // The profile and the upstream path, rewritten to the forwarder's own
    // form: `/_klav/caller/boat/api/x` becomes `/boat/api/x`, which
    // `forward` splits into profile `boat` and path `/api/x` exactly as a
    // sandbox's call. The query goes as received.
    let path = req.uri().path();
    let Some(rest) = path.strip_prefix(PREFIX) else {
        return Err(not_allowed(
            "A caller's calls are on its caller routes only.",
        ));
    };
    if rest.is_empty() {
        return Err(ProxyError::NotAllowed(NotAllowed::Malformed).into_response());
    }
    let mut rewritten = format!("/{rest}");
    if let Some(query) = req.uri().query() {
        rewritten.push('?');
        rewritten.push_str(query);
    }
    let Ok(uri) = rewritten.parse::<axum::http::Uri>() else {
        return Err(ProxyError::NotAllowed(NotAllowed::Malformed).into_response());
    };
    let Some((profile, _)) = crate::proxy::split_profile(uri.path()) else {
        return Err(ProxyError::NotAllowed(NotAllowed::Malformed).into_response());
    };
    if !grant.profiles.iter().any(|p| p == profile) {
        return Err(ProxyError::NotAllowed(NotAllowed::UnknownProfile).into_response());
    }
    *req.uri_mut() = uri;
    let caller = crate::proxy::Caller::Orchestrator {
        caller: live.caller,
        key: peer.key,
        profiles: Arc::new(grant.profiles.clone()),
        rate_per_minute: grant.rate_per_minute,
    };
    Ok((Arc::clone(state), req, caller))
}

/// Whether a path is a caller route's (`/_klav/caller/attach` or
/// `/_klav/caller/<profile>/*`), for the channel's isolation.
pub(crate) fn is_caller_route(path: &str) -> bool {
    path == ROUTE_ATTACH
        || path
            .strip_prefix(PREFIX)
            .is_some_and(|rest| !rest.is_empty())
}
