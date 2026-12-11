//! OAuth2 access-token refresh for OAuth proxy profiles (ADR 0059 §4).
//!
//! Access tokens live only in RAM, behind a per-item single-flight lock.
//! A rotating refresh token is never rewritten locally: its newest value is
//! sealed as blob kind `0x17` and committed through the server's three-state
//! lease. Secrets in this module are zeroizing values, never logged and never
//! part of a `Debug` implementation.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::{HeaderValue, header};
use klav_client::{ClientError, ClientResult};
use klav_core::crypto::oauth;
use klav_core::crypto::oauth::OAuthTokenState;
use klav_core::ids::{ItemId, OAuthLeaseId};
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
use crate::proxy::{ProxyState, now_ms};

/// Longest access token the proxy puts in a header.
const MAX_ACCESS_TOKEN: usize = 16 * 1024;
/// The lease TTL of the reference flow.
const LEASE_TTL_SECS: u32 = 30;
/// Previous access tokens stay redacted for this overlap after rotation.
const PREVIOUS_OVERLAP_MS: i64 = 60_000;
/// The whole token exchange's hard deadline, safely inside the lease TTL.
pub(crate) const EXCHANGE_DEADLINE: Duration = Duration::from_secs(15);
/// One commit, release or reauthentication notice never waits on the server
/// indefinitely. A sealed token stays in `sync_pending` and the background
/// retry owns recovery.
pub(crate) const SERVER_WRITE_WAIT: Duration = Duration::from_secs(3);
/// Background retry steps of a transiently uncommitted sealed token. The last
/// step repeats until a terminal outcome: committed, permanently refused,
/// evicted, replaced by another epoch, or proxy shutdown.
const RETRY_BACKOFF_SECS: [u64; 4] = [2, 5, 15, 30];
/// How long a transient proactive-refresh failure suppresses another proactive
/// attempt while the still-valid cached token is served.
const PROACTIVE_FAILURE_BACKOFF_MS: i64 = 15_000;

fn denied() -> ProxyError {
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
    generation: u64,
    issued_at_ms: i64,
    expires_at_ms: i64,
    ttl_secs: u64,
    oauth_epoch: Option<String>,
    item_version: u64,
}

impl Cached {
    fn unexpired(&self, now: i64) -> bool {
        self.expires_at_ms > now
    }

    fn fresh(&self, now: i64) -> bool {
        if !self.unexpired(now) {
            return false;
        }
        let elapsed_ms = now.saturating_sub(self.issued_at_ms).max(0) as u64;
        let ttl_ms = self.ttl_secs.saturating_mul(1000);
        elapsed_ms < ttl_ms.saturating_mul(80) / 100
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

struct RefreshBounds {
    last_refresh_at: i64,
    last_forced_at: i64,
    proactive_failed_at: i64,
    backoff_ms: u32,
    forced_times: Vec<i64>,
}

impl Default for RefreshBounds {
    fn default() -> Self {
        Self {
            last_refresh_at: 0,
            last_forced_at: 0,
            proactive_failed_at: 0,
            backoff_ms: 60_000,
            forced_times: Vec::new(),
        }
    }
}

impl RefreshBounds {
    /// Checks the 10-per-hour forced-refresh cap and the cooldown measured from
    /// the last successful refresh (of any kind), returning the effective
    /// backoff on success or `retry_after` seconds on refusal.
    fn check_forced(&self, now: i64) -> Result<u32, u64> {
        let mut recent_count = 0usize;
        let mut oldest_recent = None;
        for &at in &self.forced_times {
            if now.saturating_sub(at) < 3_600_000 {
                recent_count += 1;
                if oldest_recent.is_none() {
                    oldest_recent = Some(at);
                }
            }
        }
        let backoff_ms =
            if recent_count == 0 && now.saturating_sub(self.last_forced_at) >= 3_600_000 {
                60_000
            } else {
                self.backoff_ms
            };
        let cooldown = i64::from(backoff_ms).max(60_000);
        let since_refresh = now.saturating_sub(self.last_refresh_at);
        if recent_count >= 10 {
            let oldest = oldest_recent.unwrap_or(now);
            let retry = oldest.saturating_add(3_600_000).saturating_sub(now);
            return Err(u64::try_from((retry + 999) / 1000).unwrap_or(3600).max(1));
        }
        if since_refresh < cooldown {
            let retry = cooldown - since_refresh;
            return Err(u64::try_from((retry + 999) / 1000).unwrap_or(300).max(1));
        }
        Ok(backoff_ms)
    }
}

/// The OAuth RAM cache and its per-item watermarks. No secret is `Debug`.
pub(crate) struct OAuthCache {
    entries: Mutex<HashMap<ItemId, Arc<Entry>>>,
    watermarks: Mutex<HashMap<ItemId, (String, u64)>>,
    /// Latched `(item_id, oauth_epoch)` pairs mapped to whether `/reauth-required`
    /// has already been delivered to `klav-server`.
    reauth: Mutex<HashMap<(ItemId, String), bool>>,
    forced: Mutex<HashMap<ItemId, RefreshBounds>>,
    retrying: Mutex<HashSet<ItemId>>,
    retry_backoff_ms: Mutex<Vec<u64>>,
    generations: std::sync::atomic::AtomicU64,
}

impl Default for OAuthCache {
    fn default() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            watermarks: Mutex::new(HashMap::new()),
            reauth: Mutex::new(HashMap::new()),
            forced: Mutex::new(HashMap::new()),
            retrying: Mutex::new(HashSet::new()),
            retry_backoff_ms: Mutex::new(Vec::new()),
            generations: std::sync::atomic::AtomicU64::new(1),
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

    /// Drops RAM access-token secrets when the grant changes. OAuth state of
    /// an item no longer actively granted is pruned too: keeping watermarks
    /// forever would eventually exceed the bounded enclave hand-off for every
    /// tenant. State of an item still actively granted is preserved; in
    /// particular a sealed commit is the only copy of its rotated refresh
    /// token and is never collateral damage of a profile reload.
    pub(crate) fn clear_for_grant(&self, granted: &HashSet<ItemId>) {
        self.prune_ungranted(granted);
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        entries.retain(|item, _| granted.contains(item));
        for entry in entries.values() {
            *entry.cached.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
    }

    /// Removes non-secret anti-rollback state and sealed pending commits for
    /// items no longer actively granted as OAuth profiles. Dropping a sealed
    /// pending commit is data loss for that rotation, so it is logged; it is
    /// still required once the grant no longer carries the item, both to
    /// honor revocation and to keep every hand-off inside its bounded format.
    pub(crate) fn prune_ungranted(&self, granted: &HashSet<ItemId>) {
        let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        for (item, entry) in entries.iter() {
            if granted.contains(item) {
                continue;
            }
            let dropped = std::mem::take(
                &mut *entry
                    .pending_commit
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()),
            );
            for commit in dropped {
                warn_dropped_pending(*item, commit.seq, "item left the OAuth grant");
            }
        }
        drop(entries);
        self.watermarks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|item, _| granted.contains(item));
        self.reauth
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(item, _), _| granted.contains(item));
        self.forced
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|item, _| granted.contains(item));
        self.retrying
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|item| granted.contains(item));
    }

    /// Evicts and zeroizes every RAM plaintext OAuth secret of every item,
    /// keeping every sealed pending commit intact. A pause makes plaintext
    /// unusable; a sealed commit is still the only copy of a rotated
    /// refresh token and must survive it.
    pub(crate) fn evict_all_plaintext(&self) {
        let entries: Vec<_> = self
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        for entry in entries {
            *entry.cached.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
    }

    /// Evicts and zeroizes every RAM plaintext secret of `item`. When the
    /// item itself is gone (trash, expiry, revocation or a new epoch), its
    /// sealed pending commits go too: the server will never accept them, or
    /// the person explicitly replaced that OAuth connection.
    pub(crate) fn evict_item(&self, item: ItemId, clear_pending: bool) {
        if let Some(entry) = self
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&item)
            .cloned()
        {
            *entry.cached.lock().unwrap_or_else(|e| e.into_inner()) = None;
            if clear_pending {
                let dropped = std::mem::take(
                    &mut *entry
                        .pending_commit
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()),
                );
                for commit in dropped {
                    warn_dropped_pending(item, commit.seq, "item evicted or epoch replaced");
                }
            }
        }
        if clear_pending {
            self.reauth
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|(seen, _), _| *seen != item);
            self.forced
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&item);
        }
    }

    fn drop_pending_of_other_epochs(&self, item: ItemId, epoch: &str) {
        self.reauth
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(seen, seen_epoch), _| *seen != item || seen_epoch == epoch);
        if let Some(entry) = self
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&item)
            .cloned()
        {
            let mut pending = entry
                .pending_commit
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let kept = std::mem::take(&mut *pending)
                .into_iter()
                .inspect(|commit| {
                    if commit.oauth_epoch.as_str() != epoch {
                        warn_dropped_pending(item, commit.seq, "OAuth epoch replaced");
                    }
                })
                .filter(|commit| commit.oauth_epoch.as_str() == epoch)
                .collect();
            *pending = kept;
        }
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

    fn highest_seq(&self, item: ItemId, epoch: &str) -> u64 {
        let pending = self
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&item)
            .map(|entry| {
                entry
                    .pending_commit
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .iter()
                    .filter(|pending| pending.oauth_epoch.as_str() == epoch)
                    .map(|pending| pending.seq)
                    .max()
                    .unwrap_or(0)
            })
            .unwrap_or(0);
        self.watermark(item, epoch).max(pending)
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

    /// Fails closed when the server rolls back the newest sealed OAuth state
    /// this proxy already saw for `(item, epoch)`. A missing state after a
    /// nonzero watermark is a rollback too, not a fresh start.
    fn validate_incoming(
        &self,
        item: ItemId,
        epoch: &str,
        state: Option<&OAuthStateBlob>,
    ) -> Result<(), ProxyError> {
        let watermark = self.highest_seq(item, epoch);
        match state {
            Some(blob) if blob.oauth_epoch.as_str() != epoch => Err(denied()),
            Some(blob) if blob.seq < watermark => {
                tracing::warn!(
                    item = %item,
                    watermark,
                    incoming_seq = blob.seq,
                    "refusing a rolled-back OAuth token state"
                );
                Err(denied())
            }
            Some(_) => Ok(()),
            None if watermark > 0 => {
                tracing::warn!(
                    item = %item,
                    watermark,
                    "refusing a missing OAuth token state after a sealed state was seen"
                );
                Err(denied())
            }
            None => Ok(()),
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

    /// Prunes OAuth state no longer granted, then snapshots exactly what an
    /// enclave hand-off may carry for the active OAuth items.
    #[cfg(feature = "enclave")]
    pub(crate) fn handoff_snapshot(
        &self,
        granted: &HashSet<ItemId>,
    ) -> (HashMap<ItemId, (OAuthEpoch, u64)>, Vec<PendingCommit>) {
        self.prune_ungranted(granted);
        (self.watermarks_snapshot(), self.pending_snapshot())
    }

    /// Installs pending sealed commits handed off by another enclave.
    #[cfg(feature = "enclave")]
    pub(crate) fn install_pending(&self, pending: Vec<PendingCommit>) {
        for commit in pending {
            let entry = self.entry(commit.item_id);
            let mut pending = entry
                .pending_commit
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if !pending
                .iter()
                .any(|p| p.lease_id == commit.lease_id && p.seq == commit.seq)
            {
                pending.push(commit);
            }
        }
    }

    fn reauth_state(&self, item: ItemId, epoch: &str) -> Option<bool> {
        self.reauth
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(item, epoch.to_owned()))
            .copied()
    }

    fn latch_reauth(&self, item: ItemId, epoch: &str, notified: bool) {
        let mut all = self.reauth.lock().unwrap_or_else(|e| e.into_inner());
        let key = (item, epoch.to_owned());
        match all.get_mut(&key) {
            Some(was_notified) => {
                *was_notified |= notified;
            }
            None => {
                all.insert(key, notified);
                tracing::warn!(item = %item, "OAuth provider re-authentication is required");
            }
        }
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
        cached.expires_at_ms -= millis;
        true
    }

    /// Ages the proactive-failure backoff of `item` for lease-classification
    /// tests, so the next call really re-enters the lease machine.
    #[cfg(test)]
    pub(crate) fn age_proactive_failure_for_test(&self, item: ItemId, millis: i64) {
        let mut all = self.forced.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(bounds) = all.get_mut(&item) {
            bounds.proactive_failed_at -= millis;
        }
    }

    /// Ages the last successful refresh of `item` for forced-refresh tests.
    #[cfg(test)]
    pub(crate) fn age_refresh_for_test(&self, item: ItemId, millis: i64) {
        let mut all = self.forced.lock().unwrap_or_else(|e| e.into_inner());
        let bounds = all.entry(item).or_default();
        bounds.last_refresh_at -= millis;
        bounds.last_forced_at -= millis;
        for at in &mut bounds.forced_times {
            *at -= millis;
        }
    }

    /// The forced-refresh state of `item` (tests).
    #[cfg(test)]
    pub(crate) fn forced_state_for_test(&self, item: ItemId) -> (i64, u32, usize) {
        let all = self.forced.lock().unwrap_or_else(|e| e.into_inner());
        let Some(bounds) = all.get(&item) else {
            return (0, 60_000, 0);
        };
        (
            bounds.last_refresh_at,
            bounds.backoff_ms,
            bounds.forced_times.len(),
        )
    }

    /// Whether `item` still has RAM plaintext cached (tests).
    #[cfg(test)]
    pub(crate) fn has_cached_for_test(&self, item: ItemId) -> bool {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&item)
            .is_some_and(|entry| {
                entry
                    .cached
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_some()
            })
    }

    /// How many sealed commits of `item` still wait (tests).
    #[cfg(test)]
    pub(crate) fn pending_count_for_test(&self, item: ItemId) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&item)
            .map(|entry| {
                entry
                    .pending_commit
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .len()
            })
            .unwrap_or(0)
    }

    /// Atomically checks and consumes one forced refresh. This runs only
    /// under the item's single-flight lock: the cooldown, backoff and cap are
    /// never a check-then-act race. `last_refresh_at` is every successful
    /// refresh, not only a forced one.
    fn forced_begin(&self, item: ItemId, now: i64) -> Result<(), u64> {
        let mut all = self.forced.lock().unwrap_or_else(|e| e.into_inner());
        let bounds = all.entry(item).or_default();
        bounds
            .forced_times
            .retain(|at| now.saturating_sub(*at) < 3_600_000);
        let backoff_ms = bounds.check_forced(now)?;
        bounds.last_forced_at = now;
        bounds.backoff_ms = match backoff_ms {
            60_000 => 120_000,
            _ => 300_000,
        };
        bounds.forced_times.push(now);
        Ok(())
    }

    /// Records a successful refresh. A healthy non-forced cycle decays the
    /// forced-refresh backoff to its 60 s floor.
    fn note_refresh(&self, item: ItemId, forced: bool) {
        let now = now_ms();
        let mut all = self.forced.lock().unwrap_or_else(|e| e.into_inner());
        let bounds = all.entry(item).or_default();
        bounds.last_refresh_at = now;
        if !forced {
            bounds.backoff_ms = 60_000;
        }
    }

    /// Whether a forced refresh would pass the cooldown/cap now, without
    /// consuming it. This is only a pre-flight check; `forced_begin` decides
    /// atomically inside the item single-flight. A refresh already holding
    /// that single-flight always passes the pre-flight: the caller must be
    /// allowed to wait behind it and reuse its newer generation rather than
    /// being turned away by the cooldown that same in-flight attempt just
    /// escalated.
    pub(crate) fn forced_would_begin(&self, item: ItemId, now: i64) -> Result<(), u64> {
        if let Some(entry) = self
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&item)
            .cloned()
            && entry.flight.try_lock().is_err()
        {
            return Ok(());
        }
        let all = self.forced.lock().unwrap_or_else(|e| e.into_inner());
        let Some(bounds) = all.get(&item) else {
            return Ok(());
        };
        bounds.check_forced(now).map(|_| ())
    }

    /// Whether an unexpired cached token is newer than the generation a
    /// provider rejected, without contacting the server again.
    pub(crate) fn has_newer_generation(&self, item: ItemId, failed: u64) -> bool {
        let now = now_ms();
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&item)
            .and_then(|entry| {
                entry
                    .cached
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                    .map(|cached| (cached.generation, cached.expires_at_ms))
            })
            .is_some_and(|(generation, expires_at)| generation > failed && expires_at > now)
    }

    /// Whether a transient proactive-refresh failure is still suppressing
    /// another proactive exchange for `item`.
    fn proactive_backoff_active(&self, item: ItemId, now: i64) -> bool {
        self.forced
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&item)
            .is_some_and(|bounds| {
                now.saturating_sub(bounds.proactive_failed_at) < PROACTIVE_FAILURE_BACKOFF_MS
            })
    }

    fn note_proactive_failure(&self, item: ItemId, now: i64) {
        let mut all = self.forced.lock().unwrap_or_else(|e| e.into_inner());
        all.entry(item).or_default().proactive_failed_at = now;
    }

    fn next_generation(&self) -> u64 {
        self.generations.fetch_add(1, Ordering::SeqCst)
    }

    fn retry_backoffs(&self) -> Vec<u64> {
        let configured = self
            .retry_backoff_ms
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if configured.is_empty() {
            RETRY_BACKOFF_SECS
                .iter()
                .map(|secs| secs.saturating_mul(1000))
                .collect()
        } else {
            configured
        }
    }

    /// Another background retry schedule (tests).
    #[cfg(test)]
    pub(crate) fn set_retry_backoff_ms_for_test(&self, backoff_ms: &[u64]) {
        *self
            .retry_backoff_ms
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = backoff_ms.to_vec();
    }

    fn mark_retrying(&self, item: ItemId) -> bool {
        self.retrying
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(item)
    }

    fn finish_retrying(&self, item: ItemId) {
        self.retrying
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&item);
    }
}

/// What injection needs: the sensitive header and every secret the response
/// redactor must know. No `Debug`.
pub(crate) struct OAuthMaterial {
    header: HeaderValue,
    redactions: Vec<SecretBox<String>>,
    generation: u64,
}

impl OAuthMaterial {
    /// The credential header.
    pub(crate) fn header(&self) -> HeaderValue {
        self.header.clone()
    }

    /// The token generation this header carries.
    pub(crate) fn generation(&self) -> u64 {
        self.generation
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

fn form_encode(pairs: &[(String, Zeroizing<String>)]) -> Zeroizing<String> {
    // Percent-encoding triples a byte at most; separators need one byte each.
    // Reserving the upper bound keeps the secret form out of reallocations.
    let capacity = pairs
        .iter()
        .map(|(key, value)| key.len().saturating_mul(3) + value.len().saturating_mul(3) + 2)
        .sum::<usize>()
        .saturating_add(1);
    let mut out = url::form_urlencoded::Serializer::new(String::with_capacity(capacity));
    for (key, value) in pairs {
        out.append_pair(key, value.as_str());
    }
    Zeroizing::new(out.finish())
}

fn form_component(text: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(text.len().saturating_mul(3)));
    for piece in url::form_urlencoded::byte_serialize(text.as_bytes()) {
        out.push_str(piece);
    }
    out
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

fn basic_credentials(client_id: &str, secret: &str) -> Zeroizing<String> {
    let capacity = client_id
        .len()
        .saturating_add(secret.len())
        .saturating_mul(3)
        .saturating_add(1);
    let mut joined = Zeroizing::new(String::with_capacity(capacity));
    joined.push_str(&form_component(client_id));
    joined.push(':');
    joined.push_str(&form_component(secret));
    basic64(&joined)
}

struct TokenAnswer {
    access_token: Zeroizing<String>,
    refresh_token: Option<Zeroizing<String>>,
    ttl_secs: u64,
}

#[derive(serde::Deserialize)]
struct WireTokenAnswer {
    #[serde(default)]
    access_token: Option<Zeroizing<String>>,
    #[serde(default)]
    refresh_token: Option<Zeroizing<String>>,
    #[serde(default)]
    expires_in: Option<serde_json::Value>,
    #[serde(default)]
    error: Option<String>,
}

fn parse_token_json(bytes: &[u8], profile: &Profile) -> Result<TokenAnswer, ProxyError> {
    let value: WireTokenAnswer = serde_json::from_slice(bytes).map_err(|_| token_failure())?;
    if value.error.as_deref() == Some("invalid_grant") {
        return Err(ProxyError::OAuthReauthRequired);
    }
    let access = value
        .access_token
        .filter(|v| valid_access_token(v))
        .ok_or_else(token_failure)?;
    let oauth = profile.oauth.as_ref().ok_or_else(denied)?;
    let raw_ttl = match value.expires_in {
        None | Some(serde_json::Value::Null) => 3600,
        Some(serde_json::Value::Number(number)) => number
            .as_u64()
            .ok_or_else(token_failure)?
            .min(oauth.signed.max_ttl_secs),
        Some(_) => return Err(token_failure()),
    };
    let ttl = raw_ttl.clamp(oauth.signed.min_ttl_secs, oauth.signed.max_ttl_secs);
    Ok(TokenAnswer {
        access_token: access,
        refresh_token: value.refresh_token.filter(|v| !v.is_empty()),
        ttl_secs: ttl,
    })
}

fn secret_text(text: impl Into<String>) -> Zeroizing<String> {
    Zeroizing::new(text.into())
}

fn sensitive_header_text(text: Zeroizing<String>) -> Result<HeaderValue, ProxyError> {
    let mut value =
        shared_header(crate::token_http::ZeroedText(text)).map_err(|_| token_failure())?;
    value.set_sensitive(true);
    Ok(value)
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
            secret_text(oauth.signed.grant_type.as_str()),
        ),
        ("client_id".to_owned(), fields.client_id.clone()),
    ];
    match oauth.signed.grant_type {
        OAuthGrantType::RefreshToken => {
            if let Some(rt) = refresh_token {
                pairs.push(("refresh_token".to_owned(), secret_text(rt)));
            }
        }
        OAuthGrantType::ClientCredentials => {}
    }
    if let Some(scopes) = &fields.scopes
        && !scopes.trim().is_empty()
    {
        pairs.push(("scope".to_owned(), scopes.clone()));
    }
    for (key, value) in &oauth.signed.extra_params {
        pairs.push((key.clone(), secret_text(value.clone())));
    }
    let mut basic = None;
    match oauth.signed.token_auth_method {
        OAuthTokenAuthMethod::ClientSecretPost => {
            if let Some(secret) = &fields.client_secret {
                pairs.push(("client_secret".to_owned(), secret.clone()));
            }
        }
        OAuthTokenAuthMethod::ClientSecretBasic => {
            if let Some(secret) = &fields.client_secret {
                basic = Some(basic_credentials(&fields.client_id, secret));
            }
        }
        OAuthTokenAuthMethod::None => {}
    }
    (form_encode(&pairs), basic)
}

struct TokenHttpAnswer {
    status: axum::http::StatusCode,
    body: Zeroizing<Vec<u8>>,
}

/// How a token exchange ended when it did. The distinction decides whether
/// the server lease may be released: only a response (even an error response)
/// or a failure before the request went out is definite. A transport cut or
/// deadline after sending is genuinely ambiguous and stays indeterminate.
enum ExchangeFailure {
    Definite(ProxyError),
    Ambiguous(ProxyError),
    InvalidGrant,
}

impl ExchangeFailure {
    fn definite(error: ProxyError) -> Self {
        Self::Definite(error)
    }

    fn ambiguous(error: ProxyError) -> Self {
        Self::Ambiguous(error)
    }

    fn error(self) -> ProxyError {
        match self {
            Self::Definite(error) | Self::Ambiguous(error) => error,
            Self::InvalidGrant => ProxyError::OAuthReauthRequired,
        }
    }
}

async fn token_exchange_https(
    client: &reqwest::Client,
    host: &str,
    port: u16,
    path: &str,
    form: Zeroizing<String>,
    basic: Option<&Zeroizing<String>>,
) -> Result<TokenHttpAnswer, ExchangeFailure> {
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
        .body(crate::token_http::zeroed_bytes(form));
    if let Some(basic) = basic {
        let mut credentials = Zeroizing::new(String::with_capacity(6 + basic.len()));
        credentials.push_str("Basic ");
        credentials.push_str(basic.as_str());
        let value = sensitive_header_text(credentials).map_err(ExchangeFailure::definite)?;
        req = req.header(header::AUTHORIZATION, value);
    }
    let res = req.send().await.map_err(|e| {
        if e.is_connect() {
            ExchangeFailure::definite(token_failure())
        } else {
            ExchangeFailure::ambiguous(token_failure())
        }
    })?;
    let status = res.status();
    if status.is_redirection() {
        return Err(ExchangeFailure::definite(ProxyError::UpstreamBlocked(
            Blocked::Redirect,
        )));
    }
    let json = crate::token_http::json_content_type(res.headers());
    if !json {
        return Err(ExchangeFailure::definite(token_failure()));
    }
    let mut res = res;
    let mut out = Zeroizing::new(Vec::with_capacity(crate::token_http::MAX_TOKEN_RESPONSE));
    loop {
        let chunk = res
            .chunk()
            .await
            .map_err(|_| ExchangeFailure::ambiguous(ProxyError::UpstreamBlocked(Blocked::Body)))?;
        let Some(chunk) = chunk else {
            break;
        };
        if out.len().saturating_add(chunk.len()) > crate::token_http::MAX_TOKEN_RESPONSE {
            return Err(ExchangeFailure::definite(ProxyError::UpstreamBlocked(
                Blocked::Body,
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(TokenHttpAnswer { status, body: out })
}

fn bridge_send_failure(error: crate::bridge::TokenCallError) -> ExchangeFailure {
    match error {
        crate::bridge::TokenCallError::BeforeSend(error)
        | crate::bridge::TokenCallError::AfterResponse(error) => ExchangeFailure::definite(error),
        crate::bridge::TokenCallError::InFlight(error) => ExchangeFailure::ambiguous(error),
    }
}

async fn token_exchange(
    state: &ProxyState,
    profile: &Profile,
    form: Zeroizing<String>,
    basic: Option<&Zeroizing<String>>,
) -> Result<TokenHttpAnswer, ExchangeFailure> {
    let oauth = profile.oauth.as_ref().expect("OAuth profile");
    let exchange = async {
        match &oauth.endpoint {
            OAuthTokenUrl::Https { host, port, path } => {
                token_exchange_https(state.upstream_client(), host, *port, path, form, basic).await
            }
            OAuthTokenUrl::Bridge { target, path, .. } => {
                let Some(token_bridge) = &oauth.signed.token_bridge else {
                    return Err(ExchangeFailure::definite(ProxyError::OAuthConfigMismatch));
                };
                let Some(tls) = crate::profiles::RouteTls::of(&token_bridge.tls) else {
                    return Err(ExchangeFailure::definite(ProxyError::UpstreamBlocked(
                        Blocked::Certificate,
                    )));
                };
                let route = crate::profiles::BridgeRoute {
                    bridge: token_bridge.bridge_agent_id,
                    target: token_bridge.target.clone(),
                    tls: Some(tls),
                };
                if route.target != *target {
                    return Err(ExchangeFailure::definite(ProxyError::OAuthConfigMismatch));
                }
                crate::bridge::token_call(state, &route, path, form, basic)
                    .await
                    .map(|(status, body)| TokenHttpAnswer { status, body })
                    .map_err(bridge_send_failure)
            }
        }
    };
    tokio::time::timeout(state.oauth_exchange_deadline(), exchange)
        .await
        .map_err(|_| ExchangeFailure::ambiguous(token_failure()))?
}

fn open_state(
    session: &Session,
    item: ItemId,
    state: &OAuthStateBlob,
) -> Result<(u64, Zeroizing<String>), ProxyError> {
    let key = session.grant().items.get(&item).ok_or_else(denied)?;
    let epoch = klav_core::crypto::oauth::parse_oauth_epoch(state.oauth_epoch.as_str())
        .ok_or_else(denied)?;
    let opened =
        oauth::open_token_state(&key.key, &key.ctx, &epoch, state.seq, state.blob.as_bytes())
            .map_err(|_| denied())?;
    Ok((state.seq, Zeroizing::new(opened.refresh_token().to_owned())))
}

fn open_checked_state(
    cache: &OAuthCache,
    session: &Session,
    item: ItemId,
    epoch: &str,
    state: &OAuthStateBlob,
) -> Result<(u64, Zeroizing<String>), ProxyError> {
    cache.validate_incoming(item, epoch, Some(state))?;
    let opened = open_state(session, item, state)?;
    cache.note_watermark(item, epoch, opened.0);
    Ok(opened)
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
    let mut header = shared_header(bytes).map_err(|_| denied())?;
    header.set_sensitive(true);
    Ok(OAuthMaterial {
        header,
        redactions: cached.redactions(now),
        generation: cached.generation,
    })
}

/// The unexpired cached token when it is newer than the generation a
/// provider rejected. Using it for a replay needs no second server access:
/// the first access already authorized this same call, and the token is
/// already in this proxy's memory.
pub(crate) fn cached_newer_material(
    state: &ProxyState,
    profile: &Profile,
    item: ItemId,
    failed_generation: u64,
) -> Option<OAuthMaterial> {
    let now = now_ms();
    let entries = state
        .oauth_cache
        .entries
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let entry = entries.get(&item)?;
    let cached = entry.cached.lock().unwrap_or_else(|e| e.into_inner());
    let cached = cached.as_ref()?;
    if cached.generation <= failed_generation || !cached.unexpired(now) {
        return None;
    }
    cache_material(cached, profile, now).ok()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CommitOutcome {
    Committed,
    Transient,
    Permanent,
}

fn permanent_write_error(error: &ClientError) -> bool {
    matches!(
        error,
        ClientError::Denied(_)
            | ClientError::NotFound(_)
            | ClientError::AccountDeleting(_)
            | ClientError::Api {
                status: 401 | 403 | 404,
                ..
            }
    )
}

async fn commit_once(state: &ProxyState, item: ItemId, req: &OAuthCommitRequest) -> CommitOutcome {
    let call = async {
        let session = state.session().await;
        session.oauth_commit(item, req).await
    };
    match tokio::time::timeout(state.oauth_server_write_wait(), call).await {
        Ok(Ok(())) => CommitOutcome::Committed,
        Ok(Err(error)) if permanent_write_error(&error) => CommitOutcome::Permanent,
        Ok(Err(_)) | Err(_) => CommitOutcome::Transient,
    }
}

async fn release_lease(state: &ProxyState, item: ItemId, lease: OAuthLeaseId, epoch: &str) {
    let Some(epoch) = OAuthEpoch::parse(epoch) else {
        return;
    };
    let req = OAuthReleaseRequest {
        lease_id: lease,
        oauth_epoch: epoch,
    };
    let call = async {
        let session = state.session().await;
        session.oauth_release(item, &req).await
    };
    let _ = tokio::time::timeout(state.oauth_server_write_wait(), call).await;
}

async fn notify_reauth(state: &ProxyState, item: ItemId, epoch: &str) -> bool {
    let Some(epoch) = OAuthEpoch::parse(epoch) else {
        return false;
    };
    let req = OAuthReauthRequiredRequest { oauth_epoch: epoch };
    let call = async {
        let session = state.session().await;
        session.oauth_reauth_required(item, &req).await
    };
    matches!(
        tokio::time::timeout(state.oauth_server_write_wait(), call).await,
        Ok(Ok(()))
    )
}

fn same_pending_state(state: &OAuthStateBlob, commit: &PendingCommit) -> bool {
    state.oauth_epoch == commit.oauth_epoch
        && state.seq == commit.seq
        && state.blob.as_bytes() == commit.blob.as_bytes()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PendingProbe {
    /// The server proved it already stores exactly this sealed state.
    OnServer,
    /// The server gave a definite answer that it does not (or that the item
    /// or epoch is gone), so the sealed state is truly unrecoverable there.
    Absent,
    /// The probe itself did not answer. That must never be treated as proof
    /// of loss: the sealed state can be the only copy of a rotated token.
    Unknown,
}

/// Probes whether the server already has exactly this sealed commit. The
/// probe uses `expected_seq = seq - 1`: if the server is ahead it answers
/// `409` without touching the lease machine. In the rarer case that it is
/// still behind and idle, the probe may acquire a one-second probe lease; it
/// is released at once and no token exchange ever uses it.
async fn probe_pending(state: &ProxyState, commit: &PendingCommit) -> PendingProbe {
    let req = OAuthLeaseRequest {
        oauth_epoch: commit.oauth_epoch.clone(),
        expected_seq: commit.seq.saturating_sub(1),
        ttl_secs: 1,
        current_access_expires_at: None,
    };
    let call = async {
        let session = state.session().await;
        session.oauth_lease(commit.item_id, &req).await
    };
    let Ok(answer) = tokio::time::timeout(state.oauth_server_write_wait(), call).await else {
        return PendingProbe::Unknown;
    };
    match answer {
        Ok(OAuthLeaseAnswer::Conflict(answer)) | Ok(OAuthLeaseAnswer::Locked(answer)) => {
            if answer
                .current
                .as_ref()
                .is_some_and(|current| same_pending_state(current, commit))
            {
                PendingProbe::OnServer
            } else {
                PendingProbe::Absent
            }
        }
        Ok(OAuthLeaseAnswer::Acquired(answer)) => {
            let found = answer
                .current
                .as_ref()
                .is_some_and(|current| same_pending_state(current, commit));
            if let Some(lease) = answer.lease_id {
                release_lease(state, commit.item_id, lease, commit.oauth_epoch.as_str()).await;
            }
            if found {
                PendingProbe::OnServer
            } else {
                PendingProbe::Absent
            }
        }
        Ok(OAuthLeaseAnswer::EpochMismatch | OAuthLeaseAnswer::ReauthRequired) => {
            PendingProbe::Absent
        }
        Err(error) if permanent_write_error(&error) => PendingProbe::Absent,
        Err(_) => PendingProbe::Unknown,
    }
}

/// Finishes a permanently refused pending commit when the server proved its
/// outcome. Returns whether the entry was removed. An inconclusive probe
/// keeps the sealed state and leaves the caller to retry it: dropping it then
/// could lose the only copy of a rotated refresh token.
async fn finish_permanent_pending(
    state: &ProxyState,
    entry: &Arc<Entry>,
    item: ItemId,
    commit: &PendingCommit,
) -> bool {
    match probe_pending(state, commit).await {
        PendingProbe::OnServer => {
            state
                .oauth_cache
                .note_watermark(item, commit.oauth_epoch.as_str(), commit.seq);
            remove_pending(entry, commit);
            true
        }
        PendingProbe::Absent => {
            warn_dropped_pending(item, commit.seq, "permanently refused by the server");
            remove_pending(entry, commit);
            true
        }
        PendingProbe::Unknown => false,
    }
}

fn warn_dropped_pending(item: ItemId, seq: u64, why: &'static str) {
    tracing::warn!(
        item = %item,
        seq,
        why,
        "dropping a sealed OAuth token-state commit"
    );
}

fn remove_pending(entry: &Entry, commit: &PendingCommit) {
    entry
        .pending_commit
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|p| !(p.lease_id == commit.lease_id && p.seq == commit.seq));
}

/// One background pass over an item's pending sealed commits. A permanent
/// rejection drops the commit only when the server proves whether it already
/// stored that state (the lost-answer case) or definitely does not hold it.
/// An inconclusive probe keeps the sealed commit for the next retry.
async fn retry_pending_item(state: &ProxyState, item: ItemId) -> CommitOutcome {
    let Some(entry) = state
        .oauth_cache
        .entries
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&item)
        .cloned()
    else {
        return CommitOutcome::Permanent;
    };
    let pending: Vec<PendingCommit> = entry
        .pending_commit
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let mut transient = false;
    for commit in pending {
        let req = OAuthCommitRequest {
            lease_id: commit.lease_id,
            oauth_epoch: commit.oauth_epoch.clone(),
            seq: commit.seq,
            blob: commit.blob.clone(),
            access_expires_at: commit.access_expires_at,
        };
        match commit_once(state, item, &req).await {
            CommitOutcome::Committed => {
                remove_pending(&entry, &commit);
                state
                    .oauth_cache
                    .note_watermark(item, commit.oauth_epoch.as_str(), commit.seq);
            }
            CommitOutcome::Permanent => {
                if !finish_permanent_pending(state, &entry, item, &commit).await {
                    transient = true;
                }
            }
            CommitOutcome::Transient => transient = true,
        }
    }
    if transient {
        CommitOutcome::Transient
    } else {
        CommitOutcome::Committed
    }
}

async fn retry_item_with_backoff(
    state: std::sync::Weak<ProxyState>,
    item: ItemId,
    first_wait: Option<Duration>,
) {
    let backoffs = match state.upgrade() {
        Some(state) => state.oauth_cache.retry_backoffs(),
        None => return,
    };
    let mut first = true;
    let mut step = 0usize;
    loop {
        let millis = backoffs[step.min(backoffs.len() - 1)];
        let wait = if first {
            first_wait.unwrap_or(Duration::from_millis(millis))
        } else {
            Duration::from_millis(millis)
        };
        first = false;
        step = step.saturating_add(1);
        tokio::time::sleep(wait).await;
        let Some(shared) = state.upgrade() else {
            // The proxy state is gone: recovery must not keep it, its session
            // or its plaintext cache alive after shutdown.
            return;
        };
        if retry_pending_item(&shared, item).await != CommitOutcome::Transient {
            shared.oauth_cache.finish_retrying(item);
            return;
        }
    }
}

fn spawn_pending_retry(state: Arc<ProxyState>, item: ItemId) {
    if !state.oauth_cache.mark_retrying(item) {
        return;
    }
    tokio::spawn(async move {
        let weak = Arc::downgrade(&state);
        drop(state);
        retry_item_with_backoff(weak, item, None).await;
    });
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
    let mut transient = false;
    for commit in pending {
        let already = current.is_some_and(|state_blob| same_pending_state(state_blob, &commit));
        let outcome = if already {
            CommitOutcome::Committed
        } else {
            let req = OAuthCommitRequest {
                lease_id: commit.lease_id,
                oauth_epoch: commit.oauth_epoch.clone(),
                seq: commit.seq,
                blob: commit.blob.clone(),
                access_expires_at: commit.access_expires_at,
            };
            commit_once(state, item_id, &req).await
        };
        match outcome {
            CommitOutcome::Committed => {
                remove_pending(entry, &commit);
                state
                    .oauth_cache
                    .note_watermark(item_id, commit.oauth_epoch.as_str(), commit.seq);
            }
            CommitOutcome::Permanent => {
                if !finish_permanent_pending(state, entry, item_id, &commit).await {
                    transient = true;
                }
            }
            CommitOutcome::Transient => transient = true,
        }
    }
    if transient && let Some(shared) = state.shared() {
        spawn_pending_retry(shared, item_id);
    }
}

#[derive(Clone)]
struct HeldLease {
    lease_id: klav_core::ids::OAuthLeaseId,
    epoch_text: String,
    seq: u64,
    current_blob: Option<OAuthStateBlob>,
}

struct Refreshed {
    cached: Cached,
}

/// The part after a lease is acquired. Every error here is classified: a
/// definite error releases the lease, while only a post-send transport cut or
/// deadline leaves it to the server's indeterminate recovery.
#[allow(clippy::too_many_arguments)]
async fn perform_exchange(
    state: &ProxyState,
    profile: &Profile,
    entry: &Arc<Entry>,
    item_id: ItemId,
    fields: &ItemOAuth,
    item_version: u64,
    epoch: Option<String>,
    mut refresh_token: Option<Zeroizing<String>>,
    lease: Option<HeldLease>,
    force: bool,
) -> Result<Refreshed, ExchangeFailure> {
    let mut newest_seq = 0;
    if let Some(held) = &lease {
        newest_seq = held.seq;
        if let Some(blob) = &held.current_blob {
            let (seq, rt) = {
                let session = state.session().await;
                open_checked_state(
                    &state.oauth_cache,
                    &session,
                    item_id,
                    &held.epoch_text,
                    blob,
                )
            }
            .map_err(ExchangeFailure::definite)?;
            newest_seq = newest_seq.max(seq);
            refresh_token = Some(rt);
        }
    }

    let (form, basic) = token_form(
        profile,
        fields,
        refresh_token.as_deref().map(|v| v.as_str()),
    );
    let response = token_exchange(state, profile, form, basic.as_ref()).await?;
    let parsed = parse_token_json(&response.body, profile);
    let mut answer = match parsed {
        Ok(answer) if response.status.is_success() => answer,
        Err(ProxyError::OAuthReauthRequired) => return Err(ExchangeFailure::InvalidGrant),
        Ok(_) | Err(_) => return Err(ExchangeFailure::definite(token_failure())),
    };

    let now = now_ms();
    let expires =
        now.saturating_add(i64::try_from(answer.ttl_secs.saturating_mul(1000)).unwrap_or(i64::MAX));
    let response_refresh = answer.refresh_token.take();
    if let Some(held) = &lease {
        let rotated = response_refresh
            .as_ref()
            .is_some_and(|new| Some(new.as_str()) != refresh_token.as_deref().map(|v| v.as_str()));
        if rotated {
            let Some(epoch_bytes) = oauth::parse_oauth_epoch(&held.epoch_text) else {
                return Err(ExchangeFailure::definite(denied()));
            };
            let Some(rt) = response_refresh.as_ref().or(refresh_token.as_ref()) else {
                return Err(ExchangeFailure::definite(denied()));
            };
            let state_plain = OAuthTokenState::new(
                rt.to_string(),
                u64::try_from(now).unwrap_or(0),
                fields.scopes.as_ref().map(|s| s.to_string()),
            )
            .map_err(|_| ExchangeFailure::definite(denied()))?;
            let blob = {
                let session = state.session().await;
                let Some(granted) = session.grant().items.get(&item_id) else {
                    return Err(ExchangeFailure::definite(denied()));
                };
                oauth::seal_token_state(
                    &granted.key,
                    &granted.ctx,
                    &epoch_bytes,
                    newest_seq + 1,
                    &state_plain,
                )
                .map_err(|_| ExchangeFailure::definite(denied()))?
            };
            let Some(epoch_wire) = OAuthEpoch::parse(&held.epoch_text) else {
                return Err(ExchangeFailure::definite(denied()));
            };
            let req = OAuthCommitRequest {
                lease_id: held.lease_id,
                oauth_epoch: epoch_wire.clone(),
                seq: newest_seq + 1,
                blob: klav_proto::Blob::new(blob),
                access_expires_at: expires,
            };
            let pending = PendingCommit {
                item_id,
                lease_id: held.lease_id,
                oauth_epoch: epoch_wire,
                seq: newest_seq + 1,
                blob: req.blob.clone(),
                access_expires_at: expires,
            };
            entry
                .pending_commit
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(pending.clone());
            match commit_once(state, item_id, &req).await {
                CommitOutcome::Committed => {
                    remove_pending(entry, &pending);
                    state
                        .oauth_cache
                        .note_watermark(item_id, &held.epoch_text, newest_seq + 1);
                }
                CommitOutcome::Transient => {
                    if let Some(shared) = state.shared() {
                        spawn_pending_retry(shared, item_id);
                    }
                    return Err(ExchangeFailure::ambiguous(server_failure()));
                }
                CommitOutcome::Permanent => {
                    let finished = finish_permanent_pending(state, entry, item_id, &pending).await;
                    return Err(if finished {
                        ExchangeFailure::definite(server_failure())
                    } else {
                        if let Some(shared) = state.shared() {
                            spawn_pending_retry(shared, item_id);
                        }
                        ExchangeFailure::ambiguous(server_failure())
                    });
                }
            }
        } else {
            release_lease(state, item_id, held.lease_id, &held.epoch_text).await;
        }
    }

    let now = now_ms();
    let previous = entry
        .cached
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .and_then(|old| old.unexpired(now).then_some(old.access_token));
    let cached = Cached {
        access_token: SecretBox::new(Box::new(answer.access_token.to_string())),
        previous_access_token: previous,
        previous_until_ms: now.saturating_add(PREVIOUS_OVERLAP_MS),
        refresh_token: response_refresh
            .as_ref()
            .or(refresh_token.as_ref())
            .map(|v| SecretBox::new(Box::new(v.to_string()))),
        client_secret: fields
            .client_secret
            .as_ref()
            .map(|v| SecretBox::new(Box::new(v.to_string()))),
        generation: state.oauth_cache.next_generation(),
        issued_at_ms: now,
        expires_at_ms: expires,
        ttl_secs: answer.ttl_secs,
        oauth_epoch: epoch,
        item_version,
    };
    state.oauth_cache.note_refresh(item_id, force);
    Ok(Refreshed { cached })
}

fn transient_failure(error: &ProxyError) -> bool {
    matches!(
        error,
        ProxyError::ServerUnreachable
            | ProxyError::UpstreamBlocked(_)
            | ProxyError::RateLimited { .. }
            | ProxyError::OAuthLeaseBusy
    )
}

/// Takes the rotating refresh lease, resynchronizing sequence conflicts and
/// never accepting a rolled-back `0x17` blob.
async fn take_refresh_lease(
    state: &ProxyState,
    entry: &Arc<Entry>,
    item_id: ItemId,
    epoch_text: &str,
    mut refresh_token: Option<Zeroizing<String>>,
    fail_fast_on_lock: bool,
) -> Result<(HeldLease, Option<Zeroizing<String>>), ProxyError> {
    let mut newest_seq = state.oauth_cache.watermark(item_id, epoch_text);
    let mut current_blob = None;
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
                        oauth_epoch: OAuthEpoch::parse(epoch_text).ok_or_else(denied)?,
                        expected_seq: newest_seq,
                        ttl_secs: LEASE_TTL_SECS,
                        current_access_expires_at,
                    },
                )
                .await
        };
        match response {
            Ok(OAuthLeaseAnswer::Acquired(answer)) => {
                let Some(lease_id) = answer.lease_id else {
                    return Err(denied());
                };
                let bad_state = state
                    .oauth_cache
                    .validate_incoming(item_id, epoch_text, answer.current.as_ref())
                    .is_err()
                    || (answer.current.is_none()
                        && state.oauth_cache.watermark(item_id, epoch_text) > 0);
                if bad_state {
                    // The provider has not been contacted: this is a definite
                    // pre-send failure, so the just-acquired lease goes back.
                    release_lease(state, item_id, lease_id, epoch_text).await;
                    return Err(denied());
                }
                current_blob = answer.current.clone();
                lease = Some(lease_id);
                break;
            }
            Ok(OAuthLeaseAnswer::Conflict(answer)) => {
                state.oauth_cache.validate_incoming(
                    item_id,
                    epoch_text,
                    answer.current.as_ref(),
                )?;
                let Some(current) = answer.current else {
                    return Err(denied());
                };
                let (seq, rt) = {
                    let session = state.session().await;
                    open_checked_state(&state.oauth_cache, &session, item_id, epoch_text, &current)?
                };
                newest_seq = newest_seq.max(seq);
                refresh_token = Some(rt);
                continue;
            }
            Ok(OAuthLeaseAnswer::Locked(answer)) => {
                state.oauth_cache.validate_incoming(
                    item_id,
                    epoch_text,
                    answer.current.as_ref(),
                )?;
                if fail_fast_on_lock {
                    return Err(ProxyError::OAuthLeaseBusy);
                }
                let wait = answer.retry_after_secs.unwrap_or(1).min(10);
                tokio::time::sleep(Duration::from_secs(wait)).await;
                continue;
            }
            Ok(OAuthLeaseAnswer::EpochMismatch) => {
                // This is still only the server's claim. Plaintext is stale,
                // but sealed pending commits are dropped solely after the
                // freshly decrypted item proves the epoch really changed.
                state.oauth_cache.evict_item(item_id, false);
                return Err(ProxyError::OAuthEpochChanged);
            }
            Ok(OAuthLeaseAnswer::ReauthRequired) => {
                let notified = notify_reauth(state, item_id, epoch_text).await;
                state
                    .oauth_cache
                    .latch_reauth(item_id, epoch_text, notified);
                return Err(ProxyError::OAuthReauthRequired);
            }
            Err(_) => return Err(server_failure()),
        }
    }
    let Some(lease_id) = lease else {
        return Err(ProxyError::OAuthLeaseBusy);
    };
    Ok((
        HeldLease {
            lease_id,
            epoch_text: epoch_text.to_owned(),
            seq: newest_seq,
            current_blob,
        },
        refresh_token,
    ))
}

/// Refreshes the token. The caller holds the item's single-flight lock.
#[allow(clippy::too_many_arguments)]
async fn refresh_access_token(
    state: &ProxyState,
    profile: &Profile,
    entry: &Arc<Entry>,
    item_id: ItemId,
    mut item: Item,
    mut item_version: u64,
    mut server_state: Option<OAuthStateBlob>,
    force: bool,
    fail_fast_on_lock: bool,
) -> Result<OAuthMaterial, ProxyError> {
    let oauth = profile.oauth.as_ref().ok_or_else(denied)?;
    let mut fields = ItemOAuth::of(&item).map_err(|_| ProxyError::OAuthConfigMismatch)?;
    if !fields.matches(profile) {
        return Err(ProxyError::OAuthConfigMismatch);
    }

    // HTTPS token endpoints are authorized directly against their signed URL.
    // A `bridge://` token endpoint is never a direct `oauth_refresh` access
    // (docs/api.md): the signed bridge attachment confines the target, and the
    // lease machine authorizes rotating state separately.
    if let OAuthTokenUrl::Https { host, port, path } = &oauth.endpoint {
        let domain = if *port == 443 {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        let direct = {
            let session = state.session().await;
            session
                .oauth_refresh_access(item_id, &domain, path, item_version)
                .await
        };
        match direct {
            Ok(fresh) => {
                item = *fresh.item;
                item_version = fresh.version;
                server_state = fresh.oauth_state;
                fields = ItemOAuth::of(&item).map_err(|_| ProxyError::OAuthConfigMismatch)?;
                if !fields.matches(profile) {
                    return Err(ProxyError::OAuthConfigMismatch);
                }
            }
            Err(error) => {
                let gone = matches!(
                    error,
                    ClientError::NotFound(_)
                        | ClientError::AccountDeleting(_)
                        | ClientError::Api {
                            status: 401 | 404,
                            ..
                        }
                );
                let paused = matches!(error, ClientError::Paused(_));
                if gone || paused || matches!(error, ClientError::Denied(_)) {
                    // Plaintext goes on every refusal. Sealed pending state
                    // goes only when the item or proxy is definitely gone;
                    // a policy or OAuth-switch denial is not a reconnection.
                    state.oauth_cache.evict_item(item_id, gone);
                }
                return Err(match error {
                    ClientError::Network(_) => server_failure(),
                    ClientError::Paused(_) => ProxyError::AgentsPaused,
                    _ => ProxyError::NotAllowed(NotAllowed::ServerDenied),
                });
            }
        }
    }

    let epoch = fields.oauth_epoch.as_ref().map(|v| v.to_string());
    if let Some(epoch) = &epoch
        && let Some(notified) = state.oauth_cache.reauth_state(item_id, epoch)
    {
        if !notified && notify_reauth(state, item_id, epoch).await {
            state.oauth_cache.latch_reauth(item_id, epoch, true);
        }
        return Err(ProxyError::OAuthReauthRequired);
    }
    if let Some(epoch) = &epoch {
        state
            .oauth_cache
            .drop_pending_of_other_epochs(item_id, epoch);
    }
    let rotating =
        oauth.signed.rotating_refresh && oauth.signed.grant_type == OAuthGrantType::RefreshToken;
    let mut refresh_token = fields.refresh_token.clone();
    let mut lease = None;
    if rotating {
        let Some(epoch_text) = epoch.clone() else {
            return Err(ProxyError::OAuthConfigMismatch);
        };
        state
            .oauth_cache
            .validate_incoming(item_id, &epoch_text, server_state.as_ref())?;
        if let Some(server) = server_state.as_ref()
            && server.oauth_epoch.as_str() == epoch_text
        {
            let (_, rt) = {
                let session = state.session().await;
                open_checked_state(&state.oauth_cache, &session, item_id, &epoch_text, server)?
            };
            refresh_token = Some(rt);
        }
        let (held, rt) = take_refresh_lease(
            state,
            entry,
            item_id,
            &epoch_text,
            refresh_token,
            fail_fast_on_lock,
        )
        .await?;
        refresh_token = rt;
        lease = Some(held);
    }

    let outcome = perform_exchange(
        state,
        profile,
        entry,
        item_id,
        &fields,
        item_version,
        epoch,
        refresh_token,
        lease.clone(),
        force,
    )
    .await;
    let refreshed = match outcome {
        Ok(refreshed) => refreshed,
        Err(failure) => {
            let invalid_grant = matches!(failure, ExchangeFailure::InvalidGrant);
            let definite = matches!(failure, ExchangeFailure::Definite(_)) || invalid_grant;
            if definite && let Some(held) = &lease {
                release_lease(state, item_id, held.lease_id, &held.epoch_text).await;
            }
            if invalid_grant
                && oauth.signed.grant_type == OAuthGrantType::RefreshToken
                && let Some(epoch_text) = lease
                    .as_ref()
                    .map(|held| held.epoch_text.clone())
                    .or_else(|| fields.oauth_epoch.as_ref().map(|epoch| epoch.to_string()))
            {
                let notified = notify_reauth(state, item_id, &epoch_text).await;
                state
                    .oauth_cache
                    .latch_reauth(item_id, &epoch_text, notified);
            }
            return Err(failure.error());
        }
    };

    let now = now_ms();
    let material = cache_material(&refreshed.cached, profile, now)?;
    *entry.cached.lock().unwrap_or_else(|e| e.into_inner()) = Some(refreshed.cached);
    Ok(material)
}

/// The inner OAuth authorization, detached by [`access_token`].
#[allow(clippy::too_many_arguments)]
async fn access_token_inner(
    state: Arc<ProxyState>,
    profile: Profile,
    item_id: ItemId,
    item: Item,
    item_version: u64,
    server_state: Option<OAuthStateBlob>,
    force: bool,
    failed_generation: Option<u64>,
) -> Result<OAuthMaterial, ProxyError> {
    let fields = ItemOAuth::of(&item).map_err(|_| ProxyError::OAuthConfigMismatch)?;
    if !fields.matches(&profile) {
        return Err(ProxyError::OAuthConfigMismatch);
    }
    let epoch = fields.oauth_epoch.as_ref().map(|v| v.to_string());
    if let Some(epoch) = &epoch
        && state.oauth_cache.reauth_state(item_id, epoch) == Some(true)
    {
        return Err(ProxyError::OAuthReauthRequired);
    }
    let entry = state.oauth_cache.entry(item_id);
    let _flight = entry.flight.lock().await;
    if let Some(epoch) = &epoch
        && let Some(notified) = state.oauth_cache.reauth_state(item_id, epoch)
    {
        if !notified && notify_reauth(&state, item_id, epoch).await {
            state.oauth_cache.latch_reauth(item_id, epoch, true);
        }
        return Err(ProxyError::OAuthReauthRequired);
    }
    drain_pending_commits(&state, &entry, item_id, server_state.as_ref()).await;
    let now = now_ms();
    {
        let cached = entry.cached.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cached) = cached.as_ref()
            && cached.oauth_epoch == epoch
            && cached.item_version == item_version
        {
            if !force && cached.fresh(now) {
                return cache_material(cached, &profile, now);
            }
            if !force
                && cached.unexpired(now)
                && state.oauth_cache.proactive_backoff_active(item_id, now)
            {
                return cache_material(cached, &profile, now);
            }
            if force
                && cached.unexpired(now)
                && failed_generation.is_some_and(|failed| cached.generation > failed)
            {
                return cache_material(cached, &profile, now);
            }
        }
    }
    if force && let Err(retry_after) = state.oauth_cache.forced_begin(item_id, now) {
        return Err(ProxyError::RateLimited { retry_after });
    }

    // A changed epoch or item version zeroes the previous RAM secrets simply
    // by replacing the cache entry; `SecretBox` zeroes on drop.
    let fail_fast_on_lock = {
        let mut cached = entry.cached.lock().unwrap_or_else(|e| e.into_inner());
        if cached
            .as_ref()
            .is_some_and(|c| c.oauth_epoch != epoch || c.item_version != item_version)
        {
            *cached = None;
        }
        !force
            && cached.as_ref().is_some_and(|c| {
                c.oauth_epoch == epoch && c.item_version == item_version && c.unexpired(now)
            })
    };

    let outcome = refresh_access_token(
        &state,
        &profile,
        &entry,
        item_id,
        item,
        item_version,
        server_state,
        force,
        fail_fast_on_lock,
    )
    .await;
    match outcome {
        Ok(material) => Ok(material),
        Err(error) if !force && transient_failure(&error) => {
            let now = now_ms();
            let cached = entry.cached.lock().unwrap_or_else(|e| e.into_inner());
            let Some(cached) = cached.as_ref() else {
                return Err(error);
            };
            if cached.oauth_epoch == epoch
                && cached.item_version == item_version
                && cached.unexpired(now)
            {
                state.oauth_cache.note_proactive_failure(item_id, now);
                cache_material(cached, &profile, now)
            } else {
                Err(error)
            }
        }
        Err(error) => Err(error),
    }
}

/// A proactively or forcibly refreshed access token for one upstream call.
///
/// The exchange runs in a detached task even though the caller awaits its
/// answer through a one-shot channel. Dropping the caller's request future
/// (a disconnect, a sandbox cut, a timeout above us) therefore never cancels
/// an in-flight provider exchange or drops a rotated `RT_{n+1}` before its
/// `0x17` seal and commit/release path have run.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn access_token(
    state: &ProxyState,
    profile: &Profile,
    item_id: ItemId,
    item: &Item,
    item_version: u64,
    server_state: Option<&OAuthStateBlob>,
    force: bool,
    failed_generation: Option<u64>,
) -> Result<OAuthMaterial, ProxyError> {
    let Some(shared) = state.shared() else {
        return Err(server_failure());
    };
    let profile = profile.clone();
    let item = item.clone();
    let server_state = server_state.cloned();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let result = access_token_inner(
            shared,
            profile,
            item_id,
            item,
            item_version,
            server_state,
            force,
            failed_generation,
        )
        .await;
        let _ = tx.send(result);
    });
    rx.await.unwrap_or_else(|_| Err(server_failure()))
}

/// Retries every sealed commit carried in `sync_pending` with its original
/// lease. A success removes it and moves the watermark; a conflict leaves
/// it for a later access, which resynchronizes through the lease machine.
#[cfg(feature = "enclave")]
pub(crate) async fn retry_pending_commits(state: Arc<ProxyState>) {
    let mut items = HashSet::new();
    for commit in state.oauth_cache.pending_snapshot() {
        items.insert(commit.item_id);
    }
    for item in items {
        if state.oauth_cache.mark_retrying(item) {
            let shared = Arc::clone(&state);
            tokio::spawn(async move {
                let weak = Arc::downgrade(&shared);
                drop(shared);
                retry_item_with_backoff(weak, item, Some(Duration::ZERO)).await;
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(key: &str, value: &str) -> (String, Zeroizing<String>) {
        (key.to_owned(), Zeroizing::new(value.to_owned()))
    }

    #[test]
    fn form_encoding_is_percent_encoded() {
        assert_eq!(
            form_encode(&[pair("a b", "x/y+z")]).as_str(),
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

    #[test]
    fn freshness_uses_milliseconds_against_milliseconds() {
        let cached = Cached {
            access_token: SecretBox::new(Box::new("access".to_owned())),
            previous_access_token: None,
            previous_until_ms: 0,
            refresh_token: None,
            client_secret: None,
            generation: 1,
            issued_at_ms: 1_000_000,
            expires_at_ms: 1_000_000 + 3_600_000,
            ttl_secs: 3600,
            oauth_epoch: None,
            item_version: 1,
        };
        assert!(cached.fresh(1_005_000), "five seconds old is fresh");
        assert!(cached.fresh(1_000_000 + 2_879_999));
        assert!(!cached.fresh(1_000_000 + 2_880_000), "80% is stale");

        let short = Cached {
            expires_at_ms: 1_000_000 + 60_000,
            ttl_secs: 60,
            ..cached
        };
        assert!(short.fresh(1_000_000), "a fresh 60 s token is usable");
        assert!(short.fresh(1_000_000 + 47_999));
        assert!(!short.fresh(1_000_000 + 48_000), "80% of 60 s is stale");
    }

    #[test]
    fn expires_in_must_be_numeric_when_present() {
        let signed = klav_proto::agent::OAuthProfile {
            grant_type: OAuthGrantType::RefreshToken,
            token_url: "https://upstream.test/oauth/token".into(),
            token_bridge: None,
            token_auth_method: OAuthTokenAuthMethod::None,
            rotating_refresh: false,
            extra_params: Default::default(),
            min_ttl_secs: 60,
            max_ttl_secs: 3600,
        };
        let profile = Profile {
            name: "oauth".into(),
            resource: crate::profiles::ProfileResource::Item(ItemId::generate()),
            field: None,
            header: header::AUTHORIZATION,
            prefix: "Bearer ".into(),
            upstream: crate::profiles::Upstream {
                host: "upstream.test".into(),
                port: 443,
            },
            rate_per_minute: 60,
            mcp: None,
            tunnel: None,
            request_timeout: None,
            bridge: None,
            oauth: Some(crate::profiles::OAuthRuntime {
                endpoint: OAuthTokenUrl::Https {
                    host: "upstream.test".into(),
                    port: 443,
                    path: "/oauth/token".into(),
                },
                signed,
            }),
            caller_only: false,
        };
        let parse = |json: &str| parse_token_json(json.as_bytes(), &profile);
        assert!(parse(r#"{"access_token":"ok","expires_in":null}"#).is_ok());
        assert!(parse(r#"{"access_token":"ok","expires_in":300}"#).is_ok());
        assert!(parse(r#"{"access_token":"ok","expires_in":"300"}"#).is_err());
        assert!(parse(r#"{"access_token":"ok","expires_in":true}"#).is_err());
        assert!(parse(r#"{"access_token":"ok","expires_in":300.5}"#).is_err());
    }

    #[test]
    fn oauth_watermarks_move_only_after_authentication_and_never_back() {
        let cache = OAuthCache::default();
        let item = ItemId::generate();
        let epoch_text = "0123456789abcdef0123456789abcdef";
        let epoch = OAuthEpoch::parse(epoch_text).expect("epoch");
        let blob = |seq| OAuthStateBlob {
            oauth_epoch: epoch.clone(),
            seq,
            blob: klav_proto::Blob::new(vec![0x17]),
        };

        // Validation alone is pre-authentication and therefore does not
        // advance the watermark: a forged high sequence must not poison an
        // honest lower one. `open_checked_state` calls `note_watermark` only
        // after AEAD verification succeeds, which the second part models.
        assert!(
            cache
                .validate_incoming(item, epoch_text, Some(&blob(1_000_000)))
                .is_ok()
        );
        assert!(
            cache
                .validate_incoming(item, epoch_text, Some(&blob(1)))
                .is_ok(),
            "the unauthenticated high sequence left no watermark"
        );
        cache.note_watermark(item, epoch_text, 2);
        assert!(
            cache
                .validate_incoming(item, epoch_text, Some(&blob(1)))
                .is_err()
        );
        assert!(cache.validate_incoming(item, epoch_text, None).is_err());

        // A reconnect's new epoch starts its own sequence, while the old
        // epoch's watermark remains behind it.
        let other = "fedcba9876543210fedcba9876543210";
        let other_epoch = OAuthEpoch::parse(other).expect("epoch");
        let reset = OAuthStateBlob {
            oauth_epoch: other_epoch,
            seq: 1,
            blob: klav_proto::Blob::new(vec![0x17]),
        };
        assert!(cache.validate_incoming(item, other, Some(&reset)).is_ok());
    }
}
