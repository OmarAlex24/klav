//! OAuth2 access-token refresh for OAuth proxy profiles (ADR 0059 §4).
//!
//! Access tokens live only in RAM, behind a per-item single-flight lock.
//! A rotating refresh token is never rewritten locally: its newest value is
//! sealed as blob kind `0x17` and committed through the server's three-state
//! lease. Secrets in this module are zeroizing values, never logged and never
//! part of a `Debug` implementation.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use axum::http::{HeaderValue, header};
use klav_client::{ClientError, ClientResult};
use klav_core::crypto::oauth;
use klav_core::crypto::oauth::OAuthTokenState;
use klav_core::ids::ItemId;
use klav_core::model::Item;
use klav_core::model::item::ItemKind;
use klav_core::model::oauth::{OAuthGrantType, OAuthTokenAuthMethod, OAuthTokenUrl};
use klav_proto::agent::{
    OAuthCommitRequest, OAuthEpoch, OAuthLeaseRequest, OAuthReauthRequiredRequest,
    OAuthReleaseRequest, OAuthStateBlob,
};
use klav_sdk::{OAuthLeaseAnswer, Redactor, Session};
use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroizing;

use crate::errors::{Blocked, NotAllowed, ProxyError};
use crate::profiles::{HeaderBytes, Profile, shared_header};
use crate::proxy::ProxyState;

/// Largest body a token endpoint may answer.
const MAX_TOKEN_RESPONSE: usize = 64 * 1024;
/// Longest access token the proxy puts in a header.
const MAX_ACCESS_TOKEN: usize = 16 * 1024;
/// The lease TTL of the reference flow.
const LEASE_TTL_SECS: u32 = 30;
/// Previous access tokens stay redacted for this overlap after rotation.
const PREVIOUS_OVERLAP_MS: i64 = 60_000;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn denied(message: &'static str) -> ProxyError {
    let _ = message;
    ProxyError::NotAllowed(NotAllowed::Unverifiable)
}

fn server_failure() -> ProxyError {
    ProxyError::ServerUnreachable
}

fn token_failure() -> ProxyError {
    ProxyError::UpstreamBlocked(Blocked::Unreachable)
}

fn field(item: &Item, name: &str) -> ClientResult<Zeroizing<String>> {
    let (_, value) = klav_sdk::session::field_value(item, name)?;
    Ok(Zeroizing::new(value.expose().to_owned()))
}

fn optional_field(item: &Item, name: &str) -> ClientResult<Option<Zeroizing<String>>> {
    match field(item, name) {
        Ok(v) => Ok(Some(v)),
        Err(ClientError::NotFound(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

struct ItemOAuth {
    grant_type: Zeroizing<String>,
    token_url: Zeroizing<String>,
    token_auth_method: Zeroizing<String>,
    client_id: Zeroizing<String>,
    client_secret: Option<Zeroizing<String>>,
    refresh_token: Option<Zeroizing<String>>,
    oauth_epoch: Option<Zeroizing<String>>,
    scopes: Option<Zeroizing<String>>,
}

impl ItemOAuth {
    fn of(item: &Item) -> ClientResult<Self> {
        if item.kind() != ItemKind::OAuth {
            return Err(ClientError::Denied(
                "an OAuth profile only takes an OAuth item".into(),
            ));
        }
        Ok(Self {
            grant_type: field(item, "grant_type")?,
            token_url: field(item, "token_url")?,
            token_auth_method: field(item, "token_auth_method")?,
            client_id: field(item, "client_id")?,
            client_secret: optional_field(item, "client_secret")?,
            refresh_token: optional_field(item, "refresh_token")?,
            oauth_epoch: optional_field(item, "oauth_epoch")?,
            scopes: optional_field(item, "scopes")?,
        })
    }

    fn matches(&self, profile: &Profile) -> bool {
        let Some(oauth) = &profile.oauth else {
            return false;
        };
        self.grant_type.as_str() == oauth.signed.grant_type.as_str()
            && self.token_url.as_str() == oauth.signed.token_url
            && self.token_auth_method.as_str() == oauth.signed.token_auth_method.as_str()
    }
}

struct Cached {
    access_token: SecretBox<String>,
    previous_access_token: Option<SecretBox<String>>,
    previous_until_ms: i64,
    refresh_token: Option<SecretBox<String>>,
    client_secret: Option<SecretBox<String>>,
    issued_at_ms: i64,
    expires_at_ms: i64,
    ttl_secs: u64,
    oauth_epoch: Option<String>,
    item_version: u64,
}

impl Cached {
    fn fresh(&self, now: i64) -> bool {
        if self.expires_at_ms <= now {
            return false;
        }
        let elapsed = now.saturating_sub(self.issued_at_ms).max(0) as u64;
        let used = elapsed.saturating_mul(5) >= self.ttl_secs.saturating_mul(4);
        let close = self.expires_at_ms.saturating_sub(now) <= 60_000;
        !(used || close)
    }

    fn redactions(&self, now: i64) -> Vec<SecretBox<String>> {
        let mut out = vec![SecretBox::new(Box::new(
            self.access_token.expose_secret().to_owned(),
        ))];
        if now < self.previous_until_ms
            && let Some(previous) = &self.previous_access_token
        {
            out.push(SecretBox::new(Box::new(
                previous.expose_secret().to_owned(),
            )));
        }
        if let Some(refresh) = &self.refresh_token {
            out.push(SecretBox::new(Box::new(refresh.expose_secret().to_owned())));
        }
        if let Some(secret) = &self.client_secret {
            out.push(SecretBox::new(Box::new(secret.expose_secret().to_owned())));
        }
        out
    }
}

struct Entry {
    flight: tokio::sync::Mutex<()>,
    cached: Mutex<Option<Cached>>,
    pending_commit: Mutex<Vec<PendingCommit>>,
}

/// A commit whose sealed blob must not be lost. It carries no plaintext
/// refresh token; the access expiry is metadata the server already receives.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PendingCommit {
    pub(crate) item_id: ItemId,
    pub(crate) lease_id: klav_core::ids::OAuthLeaseId,
    pub(crate) oauth_epoch: OAuthEpoch,
    pub(crate) seq: u64,
    pub(crate) blob: klav_proto::Blob,
    pub(crate) access_expires_at: i64,
}

/// The OAuth RAM cache and its per-item watermarks. No secret is `Debug`.
type ForcedRefresh = (i64, u32, Vec<i64>);

pub(crate) struct OAuthCache {
    entries: Mutex<HashMap<ItemId, Arc<Entry>>>,
    watermarks: Mutex<HashMap<ItemId, (String, u64)>>,
    reauth: Mutex<HashSet<(ItemId, String)>>,
    forced: Mutex<HashMap<ItemId, ForcedRefresh>>,
}

impl Default for OAuthCache {
    fn default() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            watermarks: Mutex::new(HashMap::new()),
            reauth: Mutex::new(HashSet::new()),
            forced: Mutex::new(HashMap::new()),
        }
    }
}

impl OAuthCache {
    fn entry(&self, item: ItemId) -> Arc<Entry> {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(item)
            .or_insert_with(|| {
                Arc::new(Entry {
                    flight: tokio::sync::Mutex::new(()),
                    cached: Mutex::new(None),
                    pending_commit: Mutex::new(Vec::new()),
                })
            })
            .clone()
    }

    /// Drops every token. Called when the grant is refreshed: item expiry,
    /// revocation, pause and epoch changes are then judged anew by the next
    /// per-call access, and no stale secret survives them.
    pub(crate) fn clear(&self) {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    fn watermark(&self, item: ItemId, epoch: &str) -> u64 {
        self.watermarks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&item)
            .filter(|(e, _)| e == epoch)
            .map(|(_, seq)| *seq)
            .unwrap_or(0)
    }

    fn note_watermark(&self, item: ItemId, epoch: &str, seq: u64) {
        let mut all = self.watermarks.lock().unwrap_or_else(|e| e.into_inner());
        let entry = all.entry(item).or_insert_with(|| (epoch.to_owned(), 0));
        if entry.0 != epoch {
            *entry = (epoch.to_owned(), seq);
        } else {
            entry.1 = entry.1.max(seq);
        }
    }

    /// The watermark snapshot carried by an enclave hand-off.
    #[cfg(feature = "enclave")]
    pub(crate) fn watermarks_snapshot(&self) -> HashMap<ItemId, (OAuthEpoch, u64)> {
        self.watermarks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter_map(|(item, (epoch, seq))| OAuthEpoch::parse(epoch).map(|e| (*item, (e, *seq))))
            .collect()
    }

    /// Installs hand-off watermarks, never moving one backwards.
    #[cfg(feature = "enclave")]
    pub(crate) fn install_watermarks(&self, watermarks: HashMap<ItemId, (OAuthEpoch, u64)>) {
        for (item, (epoch, seq)) in watermarks {
            self.note_watermark(item, epoch.as_str(), seq);
        }
    }

    /// Pending sealed commits across all items (no plaintext token).
    #[cfg(feature = "enclave")]
    pub(crate) fn pending_snapshot(&self) -> Vec<PendingCommit> {
        let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        for entry in entries.values() {
            out.extend(
                entry
                    .pending_commit
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .iter()
                    .cloned(),
            );
        }
        out
    }

    /// Installs pending sealed commits handed off by another enclave.
    #[cfg(feature = "enclave")]
    pub(crate) fn install_pending(&self, pending: Vec<PendingCommit>) {
        for commit in pending {
            let entry = self.entry(commit.item_id);
            entry
                .pending_commit
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(commit);
        }
    }

    fn reauth_latched(&self, item: ItemId, epoch: &str) -> bool {
        self.reauth
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&(item, epoch.to_owned()))
    }

    fn latch_reauth(&self, item: ItemId, epoch: &str) {
        self.reauth
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((item, epoch.to_owned()));
    }

    /// Ages the cached token of `item` for proactive-refresh tests.
    #[cfg(test)]
    pub(crate) fn age_cached_for_test(&self, item: ItemId, millis: i64) -> bool {
        let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = entries.get(&item) else {
            return false;
        };
        let mut cached = entry.cached.lock().unwrap_or_else(|e| e.into_inner());
        let Some(cached) = cached.as_mut() else {
            return false;
        };
        cached.issued_at_ms -= millis;
        true
    }

    /// Whether a forced refresh after an upstream `401` is inside its
    /// cooldown, backoff and ten-per-hour cap.
    pub(crate) fn forced_allowed(&self, item: ItemId) -> bool {
        let now = now_ms();
        let mut all = self.forced.lock().unwrap_or_else(|e| e.into_inner());
        let (last, backoff, times) = all.entry(item).or_insert((0, 60_000, Vec::new()));
        times.retain(|t| now.saturating_sub(*t) < 3_600_000);
        times.len() < 10 && now.saturating_sub(*last) >= i64::from(*backoff)
    }

    /// Records one forced refresh.
    pub(crate) fn forced_done(&self, item: ItemId) {
        let now = now_ms();
        let mut all = self.forced.lock().unwrap_or_else(|e| e.into_inner());
        let (last, backoff, times) = all.entry(item).or_insert((0, 60_000, Vec::new()));
        *last = now;
        *backoff = match *backoff {
            60_000 => 120_000,
            _ => 300_000,
        };
        times.push(now);
    }
}

/// What injection needs: the sensitive header and every secret the response
/// redactor must know. No `Debug`.
pub(crate) struct OAuthMaterial {
    header: HeaderValue,
    redactions: Vec<SecretBox<String>>,
}

impl OAuthMaterial {
    /// The credential header.
    pub(crate) fn header(&self) -> HeaderValue {
        self.header.clone()
    }

    /// A whole-value redactor for the current/previous access token,
    /// refresh token and client secret.
    pub(crate) fn redactor(&self) -> Redactor {
        let values: Vec<&str> = self
            .redactions
            .iter()
            .map(|v| v.expose_secret().as_str())
            .collect();
        Redactor::whole_values(values)
    }
}

fn valid_access_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_ACCESS_TOKEN
        && token
            .bytes()
            .all(|b| matches!(b, b'\t' | b' '..=b'~' | 0x80..=0xff))
        && !token.bytes().any(|b| b == b'\r' || b == b'\n')
}

fn form_encode(pairs: &[(String, String)]) -> String {
    let mut out = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in pairs {
        out.append_pair(key, value);
    }
    out.finish()
}

fn basic64(text: &str) -> Zeroizing<String> {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().fold(0u32, |n, b| (n << 8) | u32::from(*b));
        let pad = 3 - chunk.len();
        let n = n << (pad * 8);
        for i in 0..4 {
            if i + pad >= 4 {
                out.push('=');
            } else {
                out.push(ABC[((n >> (18 - i * 6)) & 63) as usize] as char);
            }
        }
    }
    Zeroizing::new(out)
}

struct TokenAnswer {
    access_token: Zeroizing<String>,
    refresh_token: Option<Zeroizing<String>>,
    ttl_secs: u64,
}

fn parse_token_json(bytes: &[u8], profile: &Profile) -> Result<TokenAnswer, ProxyError> {
    let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| token_failure())?;
    if value.get("error").and_then(|v| v.as_str()) == Some("invalid_grant") {
        return Err(ProxyError::OAuthReauthRequired);
    }
    let access = value
        .get("access_token")
        .and_then(|v| v.as_str())
        .filter(|v| valid_access_token(v))
        .ok_or_else(token_failure)?;
    let oauth = profile.oauth.as_ref().ok_or_else(|| denied(""))?;
    let raw_ttl = value
        .get("expires_in")
        .and_then(|v| v.as_u64())
        .unwrap_or(3600)
        .min(oauth.signed.max_ttl_secs);
    let ttl = raw_ttl.clamp(oauth.signed.min_ttl_secs, oauth.signed.max_ttl_secs);
    Ok(TokenAnswer {
        access_token: Zeroizing::new(access.to_owned()),
        refresh_token: value
            .get("refresh_token")
            .and_then(|v| v.as_str())
            .filter(|v| !v.is_empty())
            .map(|v| Zeroizing::new(v.to_owned())),
        ttl_secs: ttl,
    })
}

fn token_form(
    profile: &Profile,
    fields: &ItemOAuth,
    refresh_token: Option<&str>,
) -> (Zeroizing<String>, Option<Zeroizing<String>>) {
    let oauth = profile.oauth.as_ref().expect("OAuth profile");
    let mut pairs = vec![
        (
            "grant_type".to_owned(),
            oauth.signed.grant_type.as_str().to_owned(),
        ),
        ("client_id".to_owned(), fields.client_id.to_string()),
    ];
    match oauth.signed.grant_type {
        OAuthGrantType::RefreshToken => {
            if let Some(rt) = refresh_token {
                pairs.push(("refresh_token".to_owned(), rt.to_owned()));
            }
        }
        OAuthGrantType::ClientCredentials => {}
    }
    if let Some(scopes) = &fields.scopes {
        pairs.push(("scope".to_owned(), scopes.to_string()));
    }
    for (key, value) in &oauth.signed.extra_params {
        pairs.push((key.clone(), value.clone()));
    }
    let mut basic = None;
    match oauth.signed.token_auth_method {
        OAuthTokenAuthMethod::ClientSecretPost => {
            if let Some(secret) = &fields.client_secret {
                pairs.push(("client_secret".to_owned(), secret.to_string()));
            }
        }
        OAuthTokenAuthMethod::ClientSecretBasic => {
            if let Some(secret) = &fields.client_secret {
                basic = Some(basic64(&format!(
                    "{}:{}",
                    url::form_urlencoded::byte_serialize(fields.client_id.as_bytes())
                        .collect::<String>(),
                    url::form_urlencoded::byte_serialize(secret.as_bytes()).collect::<String>()
                )));
            }
        }
        OAuthTokenAuthMethod::None => {}
    }
    (Zeroizing::new(form_encode(&pairs)), basic)
}

async fn token_exchange_https(
    client: &reqwest::Client,
    host: &str,
    port: u16,
    path: &str,
    form: &str,
    basic: Option<&str>,
) -> Result<Vec<u8>, ProxyError> {
    let url = if port == 443 {
        format!("https://{host}{path}")
    } else {
        format!("https://{host}:{port}{path}")
    };
    let mut req = client
        .post(url)
        .header(header::ACCEPT, "application/json")
        .header(header::ACCEPT_ENCODING, "identity")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(form.to_owned());
    if let Some(basic) = basic {
        req = req.header(header::AUTHORIZATION, format!("Basic {basic}"));
    }
    let res = req.send().await.map_err(|_| token_failure())?;
    if res.status().is_redirection() {
        return Err(ProxyError::UpstreamBlocked(Blocked::Redirect));
    }
    let json = res
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|t| t.trim() == "application/json")
        });
    if !json {
        return Err(token_failure());
    }
    let bytes = res.bytes().await.map_err(|_| token_failure())?;
    if bytes.len() > MAX_TOKEN_RESPONSE {
        return Err(ProxyError::UpstreamBlocked(Blocked::Body));
    }
    Ok(bytes.to_vec())
}

fn open_state(
    session: &Session,
    item: ItemId,
    state: &OAuthStateBlob,
) -> Result<(u64, Zeroizing<String>), ProxyError> {
    let key = session.grant().items.get(&item).ok_or_else(|| denied(""))?;
    let epoch = klav_core::crypto::oauth::parse_oauth_epoch(state.oauth_epoch.as_str())
        .ok_or_else(|| denied(""))?;
    let opened =
        oauth::open_token_state(&key.key, &key.ctx, &epoch, state.seq, state.blob.as_bytes())
            .map_err(|_| denied(""))?;
    Ok((state.seq, Zeroizing::new(opened.refresh_token().to_owned())))
}

fn cache_material(
    cached: &Cached,
    profile: &Profile,
    now: i64,
) -> Result<OAuthMaterial, ProxyError> {
    let bytes = HeaderBytes::new(
        profile.prefix.as_bytes(),
        cached.access_token.expose_secret().as_bytes(),
    );
    let mut header = shared_header(bytes).map_err(|_| denied(""))?;
    header.set_sensitive(true);
    Ok(OAuthMaterial {
        header,
        redactions: cached.redactions(now),
    })
}

/// Retries this item's pending sealed commits once, in the item's own
/// single-flight. A commit whose state the server already reports is done:
/// that is exactly the slow-commit case in which the first answer was lost.
async fn drain_pending_commits(
    state: &ProxyState,
    entry: &Arc<Entry>,
    item_id: ItemId,
    current: Option<&OAuthStateBlob>,
) {
    let pending: Vec<PendingCommit> = entry
        .pending_commit
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    for commit in pending {
        let already = current.is_some_and(|state_blob| {
            state_blob.oauth_epoch == commit.oauth_epoch
                && state_blob.seq == commit.seq
                && state_blob.blob.as_bytes() == commit.blob.as_bytes()
        });
        let done = if already {
            true
        } else {
            let req = OAuthCommitRequest {
                lease_id: commit.lease_id,
                oauth_epoch: commit.oauth_epoch.clone(),
                seq: commit.seq,
                blob: commit.blob.clone(),
                access_expires_at: commit.access_expires_at,
            };
            state
                .session()
                .await
                .oauth_commit(item_id, &req)
                .await
                .is_ok()
        };
        if done {
            entry
                .pending_commit
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|p| p.lease_id != commit.lease_id || p.seq != commit.seq);
            state
                .oauth_cache
                .note_watermark(item_id, commit.oauth_epoch.as_str(), commit.seq);
        }
    }
}

/// A proactively or forcibly refreshed access token for one upstream call.
pub(crate) async fn access_token(
    state: &ProxyState,
    profile: &Profile,
    item_id: ItemId,
    item: &Item,
    item_version: u64,
    server_state: Option<&OAuthStateBlob>,
    force: bool,
) -> Result<OAuthMaterial, ProxyError> {
    let oauth = profile.oauth.as_ref().ok_or_else(|| denied(""))?;
    let fields = ItemOAuth::of(item).map_err(|_| ProxyError::OAuthConfigMismatch)?;
    if !fields.matches(profile) {
        return Err(ProxyError::OAuthConfigMismatch);
    }
    let epoch = fields.oauth_epoch.as_ref().map(|v| v.to_string());
    if let Some(epoch) = &epoch
        && state.oauth_cache.reauth_latched(item_id, epoch)
    {
        return Err(ProxyError::OAuthReauthRequired);
    }
    let entry = state.oauth_cache.entry(item_id);
    let _flight = entry.flight.lock().await;
    drain_pending_commits(state, &entry, item_id, server_state).await;
    let now = now_ms();
    if !force
        && let Some(cached) = entry
            .cached
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        && cached.oauth_epoch == epoch
        && cached.item_version == item_version
        && cached.fresh(now)
    {
        return cache_material(cached, profile, now);
    }

    // A changed epoch or item version zeroes the previous RAM secrets simply
    // by replacing the cache entry; `SecretBox` zeroes on drop.
    {
        let mut cached = entry.cached.lock().unwrap_or_else(|e| e.into_inner());
        if cached
            .as_ref()
            .is_some_and(|c| c.oauth_epoch != epoch || c.item_version != item_version)
        {
            *cached = None;
        }
    }

    let mut refresh_token = fields.refresh_token.clone();
    if let Some(server) = server_state
        && Some(server.oauth_epoch.as_str()) == epoch.as_deref()
    {
        state
            .oauth_cache
            .note_watermark(item_id, epoch.as_deref().unwrap_or_default(), server.seq);
        let (_, rt) = open_state(&*state.session().await, item_id, server)?;
        refresh_token = Some(rt);
    }

    let rotating =
        oauth.signed.rotating_refresh && oauth.signed.grant_type == OAuthGrantType::RefreshToken;
    let mut commit = None;
    if rotating {
        let Some(epoch_text) = epoch.clone() else {
            return Err(ProxyError::OAuthConfigMismatch);
        };
        let mut newest_seq = state.oauth_cache.watermark(item_id, &epoch_text);
        let mut current_blob = server_state.cloned();
        let mut lease = None;
        for _ in 0..4 {
            let current_access_expires_at = entry
                .cached
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .map(|c| c.expires_at_ms);
            let response = {
                let session = state.session().await;
                session
                    .oauth_lease(
                        item_id,
                        &OAuthLeaseRequest {
                            oauth_epoch: OAuthEpoch::parse(&epoch_text)
                                .ok_or_else(|| denied(""))?,
                            expected_seq: newest_seq,
                            ttl_secs: LEASE_TTL_SECS,
                            current_access_expires_at,
                        },
                    )
                    .await
            };
            match response {
                Ok(OAuthLeaseAnswer::Acquired(answer)) => {
                    if let Some(current) = answer.current.clone() {
                        newest_seq = newest_seq.max(current.seq);
                        current_blob = Some(current);
                    }
                    lease = answer.lease_id;
                    break;
                }
                Ok(OAuthLeaseAnswer::Conflict(answer)) => {
                    if let Some(current) = answer.current {
                        if current.oauth_epoch.as_str() != epoch_text {
                            return Err(denied(""));
                        }
                        let (seq, rt) = open_state(&*state.session().await, item_id, &current)?;
                        newest_seq = newest_seq.max(seq);
                        refresh_token = Some(rt);
                        state
                            .oauth_cache
                            .note_watermark(item_id, &epoch_text, newest_seq);
                        continue;
                    }
                    return Err(ProxyError::OAuthReauthRequired);
                }
                Ok(OAuthLeaseAnswer::Locked(answer)) => {
                    let wait = answer.retry_after_secs.unwrap_or(1).min(10);
                    tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
                    continue;
                }
                Ok(OAuthLeaseAnswer::ReauthRequired) => {
                    state.oauth_cache.latch_reauth(item_id, &epoch_text);
                    return Err(ProxyError::OAuthReauthRequired);
                }
                Err(_) => return Err(server_failure()),
            }
        }
        let Some(lease_id) = lease else {
            return Err(ProxyError::UpstreamBlocked(Blocked::Body));
        };
        if let Some(blob) = current_blob
            && blob.oauth_epoch.as_str() == epoch_text
        {
            let (_, rt) = open_state(&*state.session().await, item_id, &blob)?;
            refresh_token = Some(rt);
            newest_seq = newest_seq.max(blob.seq);
        }
        commit = Some((lease_id, epoch_text, newest_seq));
    }

    // Direct server authorization of the token endpoint for HTTPS OAuth
    // profiles. Bridge endpoints are already confined by their lease and by
    // the signed bridge attachment; the server has no host claim for them.
    if let OAuthTokenUrl::Https { host, port, path } = &oauth.endpoint {
        let domain = if *port == 443 {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        state
            .session()
            .await
            .oauth_refresh_access(item_id, &domain, path, item_version)
            .await
            .map_err(|_| server_failure())?;
    }

    let (form, basic) = token_form(
        profile,
        &fields,
        refresh_token.as_deref().map(|v| v.as_str()),
    );
    let bytes = match &oauth.endpoint {
        OAuthTokenUrl::Https { host, port, path } => {
            token_exchange_https(
                state.upstream_client(),
                host,
                *port,
                path,
                form.as_str(),
                basic.as_deref().map(|v| v.as_str()),
            )
            .await?
        }
        OAuthTokenUrl::Bridge { target, path, .. } => {
            let Some(token_bridge) = &oauth.signed.token_bridge else {
                return Err(ProxyError::OAuthConfigMismatch);
            };
            let Some(tls) = crate::profiles::RouteTls::of(&token_bridge.tls) else {
                return Err(ProxyError::UpstreamBlocked(Blocked::Certificate));
            };
            let route = crate::profiles::BridgeRoute {
                bridge: token_bridge.bridge_agent_id,
                target: token_bridge.target.clone(),
                tls: Some(tls),
            };
            if route.target != *target {
                return Err(ProxyError::OAuthConfigMismatch);
            }
            crate::bridge::token_call(
                state,
                &route,
                path,
                form.as_str(),
                basic.as_deref().map(|v| v.as_str()),
            )
            .await?
        }
    };
    let answer = match parse_token_json(&bytes, profile) {
        Ok(answer) => answer,
        Err(ProxyError::OAuthReauthRequired) => {
            if let Some(epoch_text) = epoch.clone() {
                state.oauth_cache.latch_reauth(item_id, &epoch_text);
                if let Some(epoch) = OAuthEpoch::parse(&epoch_text) {
                    let _ = state
                        .session()
                        .await
                        .oauth_reauth_required(
                            item_id,
                            &OAuthReauthRequiredRequest { oauth_epoch: epoch },
                        )
                        .await;
                }
            }
            return Err(ProxyError::OAuthReauthRequired);
        }
        Err(e) => return Err(e),
    };

    let now = now_ms();
    let expires =
        now.saturating_add(i64::try_from(answer.ttl_secs.saturating_mul(1000)).unwrap_or(i64::MAX));
    if let Some((lease_id, epoch_text, seq)) = commit {
        let session = state.session().await;
        let key = session
            .grant()
            .items
            .get(&item_id)
            .ok_or_else(|| denied(""))?;
        let epoch_bytes = oauth::parse_oauth_epoch(&epoch_text).ok_or_else(|| denied(""))?;
        let new_rt = answer.refresh_token.as_ref().or(refresh_token.as_ref());
        let rotated = answer
            .refresh_token
            .as_ref()
            .is_some_and(|new| Some(new.as_str()) != refresh_token.as_deref().map(|v| v.as_str()));
        if rotated {
            let rt = new_rt.ok_or_else(|| denied(""))?;
            let state_plain = OAuthTokenState::new(
                rt.to_string(),
                u64::try_from(now).unwrap_or(0),
                fields.scopes.as_ref().map(|s| s.to_string()),
            )
            .map_err(|_| denied(""))?;
            let blob =
                oauth::seal_token_state(&key.key, &key.ctx, &epoch_bytes, seq + 1, &state_plain)
                    .map_err(|_| denied(""))?;
            let epoch_wire = OAuthEpoch::parse(&epoch_text).ok_or_else(|| denied(""))?;
            let req = OAuthCommitRequest {
                lease_id,
                oauth_epoch: epoch_wire.clone(),
                seq: seq + 1,
                blob: klav_proto::Blob::new(blob),
                access_expires_at: expires,
            };
            let pending = PendingCommit {
                item_id,
                lease_id,
                oauth_epoch: epoch_wire,
                seq: seq + 1,
                blob: req.blob.clone(),
                access_expires_at: expires,
            };
            entry
                .pending_commit
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(pending);
            let mut committed = false;
            for attempt in 0..3 {
                if session.oauth_commit(item_id, &req).await.is_ok() {
                    committed = true;
                    break;
                }
                if attempt < 2 {
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                }
            }
            if committed {
                entry
                    .pending_commit
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .retain(|p| !(p.lease_id == lease_id && p.seq == seq + 1));
                state
                    .oauth_cache
                    .note_watermark(item_id, &epoch_text, seq + 1);
            } else {
                // The sealed refresh token stays in `sync_pending` and is retried
                // by a future access or by a joining enclave. Never discard it.
                return Err(server_failure());
            }
        } else {
            let _ = session
                .oauth_release(
                    item_id,
                    &OAuthReleaseRequest {
                        lease_id,
                        oauth_epoch: OAuthEpoch::parse(&epoch_text).ok_or_else(|| denied(""))?,
                    },
                )
                .await;
        }
    }

    let previous = entry
        .cached
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .and_then(|old| {
            (old.expires_at_ms > now).then(|| old.access_token.expose_secret().to_owned())
        });
    let cached = Cached {
        access_token: SecretBox::new(Box::new(answer.access_token.to_string())),
        previous_access_token: previous.map(|v| SecretBox::new(Box::new(v))),
        previous_until_ms: now.saturating_add(PREVIOUS_OVERLAP_MS),
        refresh_token: answer
            .refresh_token
            .as_ref()
            .or(refresh_token.as_ref())
            .map(|v| SecretBox::new(Box::new(v.to_string()))),
        client_secret: fields
            .client_secret
            .as_ref()
            .map(|v| SecretBox::new(Box::new(v.to_string()))),
        issued_at_ms: now,
        expires_at_ms: expires,
        ttl_secs: answer.ttl_secs,
        oauth_epoch: epoch,
        item_version,
    };
    let material = cache_material(&cached, profile, now)?;
    *entry.cached.lock().unwrap_or_else(|e| e.into_inner()) = Some(cached);
    Ok(material)
}

/// Retries every sealed commit carried in `sync_pending` with its original
/// lease. A success removes it and moves the watermark; a conflict leaves
/// it for a later access, which resynchronizes through the lease machine.
#[cfg(feature = "enclave")]
pub(crate) async fn retry_pending_commits(state: Arc<ProxyState>) {
    let pending = state.oauth_cache.pending_snapshot();
    for commit in pending {
        let req = OAuthCommitRequest {
            lease_id: commit.lease_id,
            oauth_epoch: commit.oauth_epoch.clone(),
            seq: commit.seq,
            blob: commit.blob.clone(),
            access_expires_at: commit.access_expires_at,
        };
        for attempt in 0..5 {
            let done = {
                let session = state.session().await;
                session.oauth_commit(commit.item_id, &req).await.is_ok()
            };
            if done {
                if let Some(entry) = state
                    .oauth_cache
                    .entries
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&commit.item_id)
                {
                    entry
                        .pending_commit
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .retain(|p| p.lease_id != commit.lease_id || p.seq != commit.seq);
                }
                state.oauth_cache.note_watermark(
                    commit.item_id,
                    commit.oauth_epoch.as_str(),
                    commit.seq,
                );
                break;
            }
            if attempt < 4 {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_encoding_is_percent_encoded() {
        assert_eq!(
            form_encode(&[("a b".into(), "x/y+z".into())]),
            "a+b=x%2Fy%2Bz"
        );
    }

    #[test]
    fn header_tokens_refuse_controls() {
        assert!(valid_access_token("abc123"));
        assert!(!valid_access_token("abc\r\nSet-Cookie: x"));
        assert!(!valid_access_token(""));
    }

    #[test]
    fn basic64_is_rfc4648() {
        assert_eq!(basic64("client:secret").as_str(), "Y2xpZW50OnNlY3JldA==");
    }
}
