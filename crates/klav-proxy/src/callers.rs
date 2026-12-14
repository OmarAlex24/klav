//! Orchestrator callers on the proxy's side (ADR 0059 §5.2, layer 4): a
//! caller agent on the orchestrator host (`klav caller up` in `klav-cli`,
//! never `klav-forward`) attaches its pinned-channel key with a signed
//! request, and from then on every connection with that key — pooled
//! connections included (audit A17) — calls the profiles its grant entry
//! names on `/_klav/caller/<profile>/*`.
//!
//! - **Attach** ([`attach`]): `POST /_klav/caller/attach?channel=<name>`
//!   with the signed JSON body, over the channel's hybrid post-quantum key
//!   exchange, refused unless the key is neither a sandbox's nor a
//!   bridge's (nor another caller's), the caller is in the proxy's signed
//!   `callers` with the identity it signs with, the attach is fresh
//!   (±60 s), unseen and signed for this account, proxy, channel key and
//!   channel name, and neither the proxy nor the caller is paused or
//!   revoked. Unlike a bridge, a caller upgrades nothing: the attach is a
//!   plain answered POST, and every connection with the key is bound with
//!   [`Admission::bind_key`].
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
//!   plus one recheck (≤ 35 s). A caller also keeps a bounded tombstone
//!   of its last signed identity after it leaves the grant, so a restart
//!   on a fresh key gets the same halt signal only after its signature
//!   verifies. A paused caller keeps its binding: its calls answer `423`
//!   locally, its streams in flight are cut as paused, and the RAM OAuth
//!   cache of the items behind its profiles is zeroed (T363), whether or
//!   not the caller has a live key. Idle keys are reaped, so restarts
//!   never accumulate live keys for the proxy's lifetime. Reaping an idle
//!   key and retiring the oldest key for a newer attachment are
//!   operational key ends, never caller revocations: they neither cut the
//!   caller's other keys nor leave the permanent-halt tombstone, and the
//!   same key may attach again with a fresh nonce.
//!
//! Nothing here is secret: the attach carries no key, and the grant names
//! callers and profiles by their IDs and names only.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use klav_core::crypto::identity::PublicIdentity;
use klav_core::ids::AgentId;
use klav_proto::agent::ProxyCaller;
use klav_proto::caller::{
    ATTACH_CLOCK_SKEW_MS, CallerAttachRequest, CallerAttached, MAX_ATTACH_BODY, PATH_ATTACH,
};

use crate::attach::{AttachClient, channel_of, from_a_browser, lock, only};
use crate::channel::{Admission, Peer};
use crate::errors::{NotAllowed, ProxyError};
use crate::proxy::{ProxyState, now_ms};

/// The route a caller attaches on.
pub const ROUTE_ATTACH: &str = PATH_ATTACH;
/// The route of a caller's call to a profile's root.
pub const ROUTE_PROFILE: &str = "/_klav/caller/{profile}";
/// The route of a caller's call to a profile's upstream root.
pub const ROUTE_PROFILE_SLASH: &str = "/_klav/caller/{profile}/";
/// The route of a caller's call to a path of a profile.
pub const ROUTE_PROFILE_REST: &str = "/_klav/caller/{profile}/{*rest}";
/// The caller path prefix, for the channel's isolation and the enclave's
/// quotas.
pub const PREFIX: &str = "/_klav/caller/";

/// How long reading an attach body may take.
const ATTACH_BODY_TIMEOUT: Duration = Duration::from_secs(10);
/// Unexpired nonces one caller may hold in the ±60 s attach window before
/// more attaches wait for the oldest to expire. Generous for restarts,
/// small enough to bound memory.
const LIVE_NONCES_PER_CALLER: usize = 64;
/// The nonce replay cache's overall bound. Unexpired entries are never
/// evicted to make room; a full cache refuses more attaches instead.
const MAX_NONCES: usize = 4096;
/// The tombstones of removed callers and revoked caller keys, bounded:
/// churn beyond this in one proxy run answers `klav_not_allowed` in the
/// end, which denies the same way.
const MAX_TOMBSTONES: usize = 1024;
/// Live channel keys one caller may hold at once. Reattaching past it
/// retires the oldest key.
pub(crate) const MAX_LIVE_KEYS_PER_CALLER: usize = 4;
/// How long the newest key of a caller may have no channel connection
/// before the guard reaps it. A key superseded by a newer attach is reaped
/// as soon as it has none.
const IDLE_KEY_GRACE: Duration = Duration::from_secs(30);
/// The reserved name below the caller prefix: the attach route, never a
/// callable or advertised profile.
const RESERVED_ATTACH_PROFILE: &str = "attach";
/// `Retry-After` of a paused caller's answers.
const PAUSED_RETRY_AFTER: &str = "60";
/// `Retry-After` of a nonce-cap refusal: the oldest unexpired nonce leaves
/// within the attach window.
const NONCE_RETRY_AFTER: &str = "60";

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
    /// A monotonically increasing attach order, for key rotation.
    seq: u64,
    /// When the key first had no open channel connection.
    idle_since: Mutex<Option<Instant>>,
}

impl LiveCaller {
    fn mark_idle(&self, now: Instant) {
        let mut idle = lock(&self.idle_since);
        if idle.is_none() {
            *idle = Some(now);
        }
    }

    fn mark_connected(&self) {
        *lock(&self.idle_since) = None;
    }

    fn idle_for(&self, now: Instant) -> Option<Duration> {
        lock(&self.idle_since).map(|at| now.saturating_duration_since(at))
    }
}

/// A nonce still inside its freshness window.
struct LiveNonce {
    caller: AgentId,
    nonce: Vec<u8>,
    /// The last Unix millisecond whose freshness check still accepts the
    /// signature (`at_ms + ATTACH_CLOCK_SKEW_MS`, inclusive).
    valid_until_ms: u64,
}

/// Whether a signed nonce may attach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NonceUse {
    /// First use inside its freshness window.
    Fresh,
    /// Already used and still inside its freshness window.
    Replay,
    /// Too many unexpired nonces: refuse until the oldest expire rather
    /// than evicting one and making its replay possible.
    Busy,
}

/// A channel key whose caller was revoked or left the grant while bound,
/// with the identity it last proved. The identity never leaves memory in
/// a log; it is public, and only verifies a later attach before the halt
/// signal.
struct EndedKey {
    key: [u8; 32],
    caller: AgentId,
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
    nonces: Mutex<VecDeque<LiveNonce>>,
    /// The server's last `gone_callers` and `paused_callers`.
    states: Mutex<(Vec<AgentId>, Vec<AgentId>)>,
    /// The keys whose caller was revoked or left the grant while bound,
    /// newest last: their calls answer `klav_caller_revoked` rather than
    /// the wide `klav_not_allowed`. Operationally ended keys are absent.
    ended: Mutex<VecDeque<EndedKey>>,
    /// Callers the grant once listed and no longer does, newest last:
    /// `(caller, last public identity)`. The identity verifies a restart's
    /// signature before the proxy answers `klav_caller_revoked`; without
    /// that proof the answer stays the wide `klav_not_allowed`.
    removed: Mutex<VecDeque<(AgentId, Vec<u8>)>>,
    /// Attach order, for key rotation and bounded live keys.
    next_seq: AtomicU64,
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

    /// Whether `key` was bound when its caller was revoked or left the
    /// grant: its calls answer `klav_caller_revoked`.
    pub(crate) fn ended_key(&self, key: &[u8; 32]) -> bool {
        lock(&self.ended).iter().any(|ended| ended.key == *key)
    }

    /// The identity `key` last proved for `caller`, if its caller was
    /// revoked or left the grant while bound.
    fn ended_identity(&self, key: &[u8; 32], caller: AgentId) -> Option<Vec<u8>> {
        lock(&self.ended)
            .iter()
            .rev()
            .find(|ended| ended.key == *key && ended.caller == caller)
            .map(|ended| ended.identity.clone())
    }

    /// The last identity the grant listed for a caller it no longer lists.
    fn removed_identity(&self, caller: AgentId) -> Option<Vec<u8>> {
        lock(&self.removed)
            .iter()
            .rev()
            .find(|(id, _)| *id == caller)
            .map(|(_, identity)| identity.clone())
    }

    /// Remembers that the grant no longer lists `caller` with `identity`.
    /// One caller keeps only its latest tombstone; the map stays bounded.
    fn note_removed(&self, caller: AgentId, identity: Vec<u8>) {
        let mut removed = lock(&self.removed);
        removed.retain(|(id, _)| *id != caller);
        while removed.len() >= MAX_TOMBSTONES {
            removed.pop_front();
        }
        removed.push_back((caller, identity));
    }

    /// A caller back in the grant has no removed-caller tombstone.
    fn clear_removed(&self, caller: AgentId) {
        lock(&self.removed).retain(|(id, _)| *id != caller);
    }

    /// Compares the grant before and after a refresh: every caller the new
    /// grant drops, or relists with another identity, leaves a tombstone
    /// with the last signed identity. A caller still listed with the same
    /// identity is not tombstoned.
    pub(crate) fn note_grant_callers(&self, before: &[ProxyCaller], after: &[ProxyCaller]) {
        for old in before {
            let still = after.iter().find(|new| new.agent_id == old.agent_id);
            match still {
                Some(new) if new.public_identity.as_bytes() == old.public_identity.as_bytes() => {
                    self.clear_removed(old.agent_id);
                }
                _ => self.note_removed(old.agent_id, old.public_identity.as_bytes().to_vec()),
            }
        }
    }

    /// Single use of a nonce, once the signature holds: unsigned noise
    /// never fills the cache. Entries live exactly as long as the signed
    /// attach can still verify (up to twice the skew for a signature at
    /// the future edge); unexpired entries are never evicted for space.
    fn take_nonce(&self, caller: AgentId, nonce: &[u8], at_ms: u64, now_ms: u64) -> NonceUse {
        let mut nonces = lock(&self.nonces);
        nonces.retain(|live| live.valid_until_ms >= now_ms);
        if nonces
            .iter()
            .any(|live| live.caller == caller && live.nonce.as_slice() == nonce)
        {
            return NonceUse::Replay;
        }
        let own = nonces.iter().filter(|live| live.caller == caller).count();
        if own >= LIVE_NONCES_PER_CALLER || nonces.len() >= MAX_NONCES {
            return NonceUse::Busy;
        }
        // `at_ms` may sit anywhere in the ±60 s freshness window. A
        // signature already 59 s old has one second left; one 59 s in the
        // future stays acceptable for almost two minutes. The freshness
        // check includes both boundary milliseconds, so the replay cache
        // lives through the whole last valid millisecond too, never a
        // fixed hour and never less.
        nonces.push_back(LiveNonce {
            caller,
            nonce: nonce.to_vec(),
            valid_until_ms: at_ms.saturating_add(ATTACH_CLOCK_SKEW_MS),
        });
        NonceUse::Fresh
    }

    /// Marks `live` as having already used its whole idle grace, so a
    /// test exercises the guard's real reaper without waiting it out.
    #[cfg(test)]
    pub(crate) fn force_idle_past_grace_for_test(&self, live: &Arc<LiveCaller>) {
        let at = Instant::now()
            .checked_sub(IDLE_KEY_GRACE)
            .unwrap_or_else(Instant::now);
        live.mark_idle(at);
    }

    /// Removes `live`'s binding if it is still this one's.
    fn remove_live(&self, live: &Arc<LiveCaller>) -> bool {
        let mut map = lock(&self.live);
        if map.get(&live.key).is_some_and(|l| Arc::ptr_eq(l, live)) {
            map.remove(&live.key);
            true
        } else {
            false
        }
    }

    /// Ends `live`'s key because its caller is gone: out of the grant,
    /// revoked, or relisted with another identity. Its calls in flight are
    /// cut caller-wide, its key keeps a tombstone that answers
    /// `klav_caller_revoked`, and its connections close within the
    /// channel's recheck (their key's state flips to unbound).
    pub(crate) fn revoke_live(&self, state: &ProxyState, live: &Arc<LiveCaller>) {
        let was_live = lock(&self.live)
            .get(&live.key)
            .is_some_and(|l| Arc::ptr_eq(l, live));
        if !was_live {
            return;
        }
        // The tombstone goes before the removal, so a call in the gap never
        // reads a real revocation as an operational key end. Winning the
        // removal race with rotation is still a revocation: the caller is
        // gone either way.
        self.tombstone_key(live);
        self.remove_live(live);
        // The calls first, so each ends with its own reason, not with its
        // connection's error.
        state.cuts().cut_callers(&[live.caller]);
        tracing::info!(caller = %live.caller, "orchestrator caller binding revoked");
    }

    /// Ends `live`'s key operationally: idle, or retired for a newer key
    /// of the same still-granted caller. This is never a caller revocation
    /// and never cuts the caller's other keys. The ended key's own
    /// connections close at the channel's recheck because its state flips
    /// to unbound; its calls already in flight were authorized for the
    /// same caller and need no caller-wide cut.
    fn end_key(&self, live: &Arc<LiveCaller>) {
        if self.remove_live(live) {
            tracing::debug!(caller = %live.caller, "orchestrator caller key ended");
        }
    }

    /// Ends an idle binding operationally. The key has no open channel
    /// connection, so it has no call in flight to cut.
    fn end_idle(&self, live: &Arc<LiveCaller>) {
        if self.remove_live(live) {
            tracing::debug!(caller = %live.caller, "idle orchestrator caller key reaped");
        }
    }

    /// Records `live`'s ended key with the public identity it proved.
    fn tombstone_key(&self, live: &LiveCaller) {
        let mut ended = lock(&self.ended);
        ended.retain(|e| e.key != live.key);
        while ended.len() >= MAX_TOMBSTONES {
            ended.pop_front();
        }
        ended.push_back(EndedKey {
            key: live.key,
            caller: live.caller,
            identity: live.identity.clone(),
        });
    }

    /// Reaps keys with no open channel connection. A key superseded by a
    /// newer attach goes as soon as it is idle; the newest key gets a
    /// short grace, so a brief reconnect gap is not a revocation storm.
    pub(crate) fn reap_idle(&self, state: &ProxyState) {
        let all = self.all();
        let mut newest: HashMap<AgentId, u64> = HashMap::new();
        for live in &all {
            newest
                .entry(live.caller)
                .and_modify(|seq| *seq = (*seq).max(live.seq))
                .or_insert(live.seq);
        }
        let now = Instant::now();
        let admission = state.channel_admission();
        let mut end = Vec::new();
        for live in all {
            if admission.open_of(&live.key) > 0 {
                live.mark_connected();
                continue;
            }
            live.mark_idle(now);
            let grace = if live.seq < newest.get(&live.caller).copied().unwrap_or(live.seq) {
                Duration::ZERO
            } else {
                IDLE_KEY_GRACE
            };
            if live.idle_for(now).is_some_and(|idle| idle >= grace) {
                end.push(live);
            }
        }
        for live in end {
            self.end_idle(&live);
        }
    }
}

/// `403 klav_caller_revoked`: the answer `klav caller up` stops retrying
/// on (ADR 0059 §5.2).
fn caller_revoked() -> Response {
    AttachClient::Caller.refused(
        StatusCode::FORBIDDEN,
        "klav_caller_revoked",
        "This caller is out of the proxy's grant or was revoked: stop retrying, and check its standing with the person.",
    )
}

/// `423 klav_agents_paused` with `Retry-After`.
fn caller_paused() -> Response {
    let mut res = AttachClient::Caller.refused(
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

/// `429 klav_rate_limited` while every nonce slot is unexpired. Evicting
/// one instead would make its replay possible inside its own window.
fn nonces_busy() -> Response {
    let mut res = AttachClient::Caller.refused(
        StatusCode::TOO_MANY_REQUESTS,
        "klav_rate_limited",
        "This caller has too many live attaches: wait for their freshness window to pass, then sign a new nonce.",
    );
    res.headers_mut().insert(
        header::RETRY_AFTER,
        HeaderValue::from_static(NONCE_RETRY_AFTER),
    );
    res
}

/// Any method but `POST` on the attach route: the channel's coded
/// refusal, never axum's bare `405`.
pub(crate) async fn attach_wrong_method() -> Response {
    AttachClient::Caller.not_allowed("A caller attaches with POST only.")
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
        return AttachClient::Caller.not_allowed(
            "Klav's credential proxy refuses a caller attach that carries a browser's Origin or Sec-Fetch-Site header.",
        );
    }
    // The name the caller dialed and signed: the channel's SNI, its Host
    // and its query, all the same (and the account's own on Klav Cloud).
    let Some(name) = peer.sni.as_deref() else {
        return AttachClient::Caller.not_allowed("A caller attaches only on a named channel.");
    };
    #[cfg(feature = "enclave")]
    if state.channel_name().is_some_and(|own| own != name) {
        return AttachClient::Caller.not_allowed("This is not this account's channel.");
    }
    let host_ok = only(req.headers(), &header::HOST).is_some_and(|h| h == name.as_bytes());
    if !host_ok || channel_of(req.uri().query()) != Some(name) {
        return AttachClient::Caller
            .not_allowed("The attach's Host and channel must be the channel's name.");
    }
    // New caller software starts after the channel's post-quantum
    // migration: like a bridge, it never attaches over a classical-only
    // key exchange.
    if peer.kx != Some(klav_forward::channel::HYBRID_KX_GROUP) {
        return AttachClient::Caller.refused(
            StatusCode::UPGRADE_REQUIRED,
            "klav_pq_required",
            "This caller attach needs the channel's hybrid post-quantum key exchange: update klav caller up.",
        );
    }
    // Another role's key is never a caller's (route isolation): a live
    // sandbox's or bridge's key is refused; so is one already another
    // caller's key.
    match crate::claims::key_state(state, &peer.key).await {
        crate::claims::KeyState::LiveSandbox | crate::claims::KeyState::LiveBridge => {
            return AttachClient::Caller.not_allowed(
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
        AttachClient::Caller.refused(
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
    if attach.check_format().is_err() {
        return bad();
    }
    let caller = attach.caller_agent_id;
    // Already another caller's key: refused before anything is checked.
    if let Some(live) = state.callers().live_by_key(&peer.key)
        && live.caller != caller
    {
        return AttachClient::Caller.not_allowed("This channel key belongs to another caller.");
    }
    let grant = state.caller_grant(caller).await;
    let now_ms = u64::try_from(now_ms()).unwrap_or(0);
    if !attach.fresh_at(now_ms) {
        return AttachClient::Caller.not_allowed(
            "The attach's time is more than a minute from the proxy's clock: check the caller's clock.",
        );
    }
    // A caller in the grant proves itself against the identity the grant
    // names now. One the grant no longer lists must still prove itself —
    // against its removed-caller tombstone, or the identity its own
    // tombstoned key last proved — before it learns the halt signal. An
    // unknown or badly signed caller gets only the wide refusal.
    let identity_bytes = match &grant {
        Some(grant) => Some(grant.public_identity.as_bytes().to_vec()),
        None => state
            .callers()
            .removed_identity(caller)
            .or_else(|| state.callers().ended_identity(&peer.key, caller)),
    };
    let (Some(identity_bytes), Some((account, proxy))) = (identity_bytes, state.ids().await) else {
        return AttachClient::Caller
            .not_allowed("This caller is not a caller of this proxy's grant.");
    };
    let Ok(identity) = PublicIdentity::decode(&identity_bytes) else {
        return AttachClient::Caller
            .not_allowed("This caller is not a caller of this proxy's grant.");
    };
    if attach
        .verify(&identity, account, proxy, peer.key, name)
        .is_err()
    {
        return AttachClient::Caller
            .not_allowed("The attach is not signed by this caller for this channel.");
    }
    // Single use, once the signature holds: unsigned noise never fills it.
    match state
        .callers()
        .take_nonce(caller, attach.nonce.as_bytes(), attach.at_ms, now_ms)
    {
        NonceUse::Fresh => {}
        NonceUse::Replay => {
            return AttachClient::Caller.not_allowed(
                "This attach was already used: a caller signs a new nonce for each one.",
            );
        }
        NonceUse::Busy => return nonces_busy(),
    }
    // Pauses and revocations as the server last said them: a revoked
    // caller learns it here, halting its retries. The signature has
    // already verified, so the answer never enumerates strangers.
    if state.callers().gone(caller) || grant.is_none() {
        return caller_revoked();
    }
    if state.paused() || state.callers().paused(caller) {
        return caller_paused();
    }
    let Some(grant) = grant else {
        return AttachClient::Caller
            .not_allowed("This caller is not a caller of this proxy's grant.");
    };
    let live = Arc::new(LiveCaller {
        caller,
        key: peer.key,
        identity: grant.public_identity.as_bytes().to_vec(),
        seq: state.callers().next_seq.fetch_add(1, Ordering::Relaxed),
        idle_since: Mutex::new(None),
    });
    let mut retire = Vec::new();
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
            return AttachClient::Caller
                .not_allowed("This channel key belongs to a sandbox: it never attaches a caller.");
        }
        if state.bridges().has_key(&peer.key) {
            return AttachClient::Caller
                .not_allowed("This channel key belongs to a bridge: it never attaches a caller.");
        }
        let mut live_by_key = lock(&state.callers().live);
        live_by_key.insert(peer.key, Arc::clone(&live));
        let mut of_caller: Vec<Arc<LiveCaller>> = live_by_key
            .values()
            .filter(|other| other.caller == caller)
            .cloned()
            .collect();
        of_caller.sort_by_key(|other| other.seq);
        if of_caller.len() > MAX_LIVE_KEYS_PER_CALLER {
            let extra = of_caller.len() - MAX_LIVE_KEYS_PER_CALLER;
            retire.extend(of_caller.into_iter().take(extra));
        }
        drop(live_by_key);
        // A re-attach clears the key's tombstone; a caller back in the
        // grant clears its removed-caller tombstone.
        lock(&state.callers().ended).retain(|ended| ended.key != peer.key);
        state.callers().clear_removed(caller);
    }
    // Bound the keys one restart can leave live. Retiring the oldest is
    // operational key rotation, never a revocation of the caller; idle
    // zero-connection rotation keys usually go earlier through the reaper.
    for old in retire {
        state.callers().end_key(&old);
    }
    state.callers().reap_idle(state);
    // Every pooled connection with this key stays bound, not only the
    // attach's own (audit A17).
    admission.bind_key(&peer.key);
    let attached = CallerAttached {
        caller_agent_id: caller,
        // `attach` is the reserved route below the caller prefix, never a
        // callable profile name, even if an older or handcrafted grant
        // carries one. Advertising it would promise a route the calls
        // themselves refuse.
        profiles: grant
            .profiles
            .iter()
            .filter(|profile| profile.as_str() != RESERVED_ATTACH_PROFILE)
            .cloned()
            .collect(),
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

/// Whether the Caller Guard ends `live`'s binding now: the server says
/// the caller is gone, or the grant no longer lists it, or lists it with
/// another identity than it attached with. A profile the entry stops
/// listing is refused per call instead (the entry's current `profiles`
/// judge every call), and a pause never ends the binding.
async fn is_out(state: &ProxyState, live: &Arc<LiveCaller>) -> bool {
    if state.callers().gone(live.caller) {
        return true;
    }
    let Some(grant) = state.caller_grant(live.caller).await else {
        return true;
    };
    grant.public_identity.as_bytes() != live.identity.as_slice()
}

/// The Caller Guard over every attached caller, at once (after a
/// refresh): ends the bindings that must end, cuts the paused callers'
/// streams in flight and zeroes the RAM OAuth cache of the items behind
/// their profiles (T363), within the same refresh, and reaps idle keys.
pub(crate) async fn enforce(state: &ProxyState) {
    for live in state.callers().all() {
        if is_out(state, &live).await {
            state.callers().revoke_live(state, &live);
            continue;
        }
        if state.paused() || state.callers().paused(live.caller) {
            state.cuts().pause_callers(&[live.caller]);
        }
    }
    // A paused caller's plaintext goes even when it has no live key: the
    // cache is the proxy's, not the binding's, and a pause makes it
    // unusable whoever filled it.
    for grant in state.caller_grants().await {
        if state.paused() || state.callers().paused(grant.agent_id) {
            evict_oauth_of(state, &grant);
        }
    }
    state.callers().reap_idle(state);
}

/// Zeroes the RAM OAuth cache of every OAuth item behind the caller's
/// granted profiles: a pause makes RAM plaintext unusable (T363), here
/// ahead of the first refused call, which would evict it anyway.
pub(crate) fn evict_oauth_of(state: &ProxyState, grant: &ProxyCaller) {
    let profiles = state.profiles();
    for name in &grant.profiles {
        if let Some(profile) = profiles.get(name)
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

/// A call accepted for the forwarder: the shared state, the request in
/// the forwarder's own profile form, and its orchestrator caller.
type AcceptedCall = (Arc<ProxyState>, Request, crate::proxy::Caller);

/// The checks of a caller's call before it is served; the request with
/// its path rewritten to the profile form `/<profile>/<path>` and its
/// [`crate::proxy::Caller`]. The large refusal is boxed at the boundary,
/// not carried by value through every check.
async fn accept_call(
    state: &Arc<ProxyState>,
    peer: &Peer,
    mut req: Request,
) -> Result<AcceptedCall, Box<Response>> {
    // Absolute-form URIs are never rewritten into innocent-looking
    // origin-form ones. `forward` refuses them too, but here the rewrite
    // would erase the evidence first.
    if req.uri().scheme().is_some() || req.uri().authority().is_some() {
        return Err(Box::new(AttachClient::Caller.not_allowed(
            "A caller's calls use origin-form paths only, never an absolute URI.",
        )));
    }
    let Some(live) = state.callers().live_by_key(&peer.key) else {
        return Err(Box::new(if state.callers().ended_key(&peer.key) {
            caller_revoked()
        } else {
            ProxyError::NotAllowed(NotAllowed::CallerKeyNotAttached).into_response()
        }));
    };
    // Live per the grant of the moment, not only per the guard: a removal
    // the refresh already took refuses here at once.
    let grant = match state.caller_grant(live.caller).await {
        Some(grant) if grant.public_identity.as_bytes() == live.identity.as_slice() => grant,
        _ => {
            state.callers().revoke_live(state, &live);
            return Err(Box::new(caller_revoked()));
        }
    };
    if state.callers().gone(live.caller) {
        state.callers().revoke_live(state, &live);
        return Err(Box::new(caller_revoked()));
    }
    if state.paused() || state.callers().paused(live.caller) {
        evict_oauth_of(state, &grant);
        return Err(Box::new(caller_paused()));
    }
    // The profile and the upstream path, rewritten to the forwarder's own
    // form: `/_klav/caller/boat/api/x` becomes `/boat/api/x`, which
    // `forward` splits into profile `boat` and path `/api/x` exactly as a
    // sandbox's call. The query goes as received.
    let path = req.uri().path();
    let Some(rest) = path.strip_prefix(PREFIX) else {
        return Err(Box::new(
            AttachClient::Caller.not_allowed("A caller's calls are on its caller routes only."),
        ));
    };
    if rest.is_empty() {
        return Err(Box::new(
            ProxyError::NotAllowed(NotAllowed::Malformed).into_response(),
        ));
    }
    let mut rewritten = format!("/{rest}");
    if let Some(query) = req.uri().query() {
        rewritten.push('?');
        rewritten.push_str(query);
    }
    let Ok(uri) = rewritten.parse::<axum::http::Uri>() else {
        return Err(Box::new(
            ProxyError::NotAllowed(NotAllowed::Malformed).into_response(),
        ));
    };
    let Some((profile, _)) = crate::proxy::split_profile(uri.path()) else {
        return Err(Box::new(
            ProxyError::NotAllowed(NotAllowed::Malformed).into_response(),
        ));
    };
    if profile == RESERVED_ATTACH_PROFILE || !grant.profiles.iter().any(|p| p == profile) {
        return Err(Box::new(
            ProxyError::NotAllowed(NotAllowed::UnknownProfile).into_response(),
        ));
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
/// `/_klav/caller/<profile>/*`), for the channel's isolation. The reserved
/// `attach` name below the prefix is a caller route too, so it can never
/// fall through to the sandbox fallback.
pub(crate) fn is_caller_route(path: &str) -> bool {
    path == ROUTE_ATTACH
        || path
            .strip_prefix(PREFIX)
            .is_some_and(|rest| !rest.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nonce(byte: u8) -> Vec<u8> {
        vec![byte; 16]
    }

    /// Used nonces stay single-use for their whole freshness window: the
    /// cache reaches its live cap and refuses more attaches instead of
    /// evicting one whose replay would then pass.
    #[test]
    fn nonce_replay_survives_the_cache_cap() {
        let callers = Callers::default();
        let caller = AgentId::generate();
        let now = 1_800_000_000_000;
        for n in 0..LIVE_NONCES_PER_CALLER {
            assert_eq!(
                callers.take_nonce(caller, &nonce(n as u8), now, now),
                NonceUse::Fresh
            );
        }
        assert_eq!(
            callers.take_nonce(caller, &nonce(0), now, now),
            NonceUse::Replay
        );
        assert_eq!(
            callers.take_nonce(caller, &nonce(250), now, now),
            NonceUse::Busy
        );
    }

    /// A nonce signed at the oldest millisecond the freshness check still
    /// accepts remains single-use through that millisecond: eviction never
    /// opens a replay edge at the boundary.
    #[test]
    fn an_oldest_edge_nonce_is_single_use_through_its_last_valid_ms() {
        let callers = Callers::default();
        let caller = AgentId::generate();
        let now = 1_800_000_000_000;
        let oldest = now - ATTACH_CLOCK_SKEW_MS;
        let n = nonce(8);
        assert_eq!(callers.take_nonce(caller, &n, oldest, now), NonceUse::Fresh);
        assert_eq!(
            callers.take_nonce(caller, &n, oldest, now),
            NonceUse::Replay
        );
    }

    /// A nonce signed near the future edge of the skew window remains
    /// single-use until it stops being acceptable, almost two skew windows
    /// after it was first used.
    #[test]
    fn a_future_edge_nonce_lives_for_its_whole_signature_window() {
        let callers = Callers::default();
        let caller = AgentId::generate();
        let now = 1_800_000_000_000;
        let future = now + ATTACH_CLOCK_SKEW_MS;
        let n = nonce(7);
        assert_eq!(callers.take_nonce(caller, &n, future, now), NonceUse::Fresh);
        assert_eq!(
            callers.take_nonce(caller, &n, future, now),
            NonceUse::Replay
        );
    }
}
