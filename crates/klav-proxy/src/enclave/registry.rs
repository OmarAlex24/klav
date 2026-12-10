//! The enclave's enrollments and each account's live sandbox state (ADR
//! 0051 §3.2, §4.3, §6.1): which accounts it serves, under which agent and
//! generation, pinned to which account identity, and, from version 2, each
//! account's sandbox store, its heartbeat's epoch and `seq`, and how far
//! it read the person's revocations. With the seed, this is all a hand-off
//! carries; grants, items and profiles the receiver reads again from the
//! server under the same derived keys.
//!
//! An enrollment holds no secret, but it names an account and its e-mail;
//! a store holds the SHA-256 of each sandbox's secret and channel key,
//! never a secret or a key. None of it is logged, and none has a `Debug`.

use klav_core::ids::{AccountId, AgentId, ItemId};
use klav_proto::Blob;
use klav_proto::agent::OAuthEpoch;
use serde::{Deserialize, Serialize};

use crate::heartbeat::HeartbeatFile;
use crate::sandboxes::StoreSnapshot;

/// The format of [`SharedState`] a holder writes.
pub const STATE_VERSION: u32 = 3;
/// Layer 3's format: the enrollments only. A joiner still reads it, from a
/// holder of the previous image during a rolling upgrade; its accounts
/// start with empty stores.
pub const STATE_VERSION_ENROLLMENTS_ONLY: u32 = 1;
/// Version 2: sandbox stores, heartbeats and revocation cursors, without
/// OAuth refresh state.
pub const STATE_VERSION_BEFORE_OAUTH: u32 = 2;
/// Rollback watermarks plus sealed pending OAuth commits one account's
/// hand-off state may carry.
pub(crate) const MAX_OAUTH_HANDOFF_ENTRIES: usize = 1024;

/// One account the enclave serves.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    /// The account.
    pub account_id: AccountId,
    /// Its hosted proxy agent.
    pub agent_id: AgentId,
    /// The generation of the agent's keys (§3.2).
    pub generation: u32,
    /// The account's e-mail, for the agent's registration.
    pub email: String,
    /// The account identity (kind `0x05`) that signed the enroll request:
    /// the agent refuses any other (ADR 0014, point 4).
    pub account_public_identity: Blob,
    /// When it enrolled (Unix ms).
    pub enrolled_at_ms: u64,
}

/// One account's live sandbox state (version 2).
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccountState {
    /// The account; one of the enrollments.
    pub(crate) account_id: AccountId,
    /// Whether its agent ever opened a session (the person approved it):
    /// an enroll with another account identity is refused from then on.
    pub(crate) served: bool,
    /// Its sandbox store and channel keys.
    pub(crate) store: StoreSnapshot,
    /// Its heartbeat; absent for an account never served.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) heartbeat: Option<HeartbeatFile>,
    /// The position in the account's log of the last revocation by the
    /// person its proxy acted on.
    pub(crate) revocation_cursor: u64,
    /// Newest OAuth token-state sequence seen per item (version 3).
    #[serde(default, skip_serializing_if = "std::collections::HashMap::is_empty")]
    pub(crate) oauth_watermarks: std::collections::HashMap<ItemId, (OAuthEpoch, u64)>,
    /// Sealed OAuth token states whose `/commit` did not finish. They carry
    /// no plaintext refresh token.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) oauth_sync_pending: Vec<crate::oauth::PendingCommit>,
}

impl AccountState {
    /// Truncates OAuth state to the hand-off's entry cap. Pending sealed
    /// commits come first because they can be the only copy of a rotated
    /// refresh token; rollback watermarks fill the rest. This only truncates
    /// a pathological grant whose OAuth state exceeds 1024 entries: smaller
    /// honest states pass through unchanged, and the holder never emits bytes
    /// the joiner's decoder refuses. The caller logs the count; no token or
    /// ciphertext is exposed here.
    pub(crate) fn enforce_oauth_entry_cap(&mut self) -> usize {
        let before = self.oauth_watermarks.len() + self.oauth_sync_pending.len();
        if before <= MAX_OAUTH_HANDOFF_ENTRIES {
            return 0;
        }
        if self.oauth_sync_pending.len() > MAX_OAUTH_HANDOFF_ENTRIES {
            self.oauth_sync_pending.truncate(MAX_OAUTH_HANDOFF_ENTRIES);
        }
        let watermark_capacity = MAX_OAUTH_HANDOFF_ENTRIES - self.oauth_sync_pending.len();
        let keep: std::collections::BTreeSet<ItemId> = self
            .oauth_watermarks
            .keys()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .take(watermark_capacity)
            .collect();
        self.oauth_watermarks.retain(|item, _| keep.contains(item));
        before - self.oauth_watermarks.len() - self.oauth_sync_pending.len()
    }
}

/// What a hand-off carries besides the seed.
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedState {
    /// [`STATE_VERSION`].
    pub v: u32,
    /// Every enrollment.
    pub enrollments: Vec<Enrollment>,
    /// Each account's live sandbox state (version 2), at most one per
    /// enrollment.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) accounts: Vec<AccountState>,
}

impl SharedState {
    /// The JSON a hand-off seals.
    pub fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("the state serializes")
    }

    /// Reads a hand-off's state: version 1, 2 or 3, every account's state
    /// for an enrolled account, and none twice. A version 2 state carrying
    /// version 3's OAuth fields is malformed, never silently accepted.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        let state: Self =
            serde_json::from_slice(bytes).map_err(|_| "the hand-off state is malformed")?;
        match state.v {
            STATE_VERSION => {}
            STATE_VERSION_BEFORE_OAUTH
                if state.accounts.iter().all(|account| {
                    account.oauth_watermarks.is_empty() && account.oauth_sync_pending.is_empty()
                }) => {}
            STATE_VERSION_ENROLLMENTS_ONLY if state.accounts.is_empty() => {}
            v => return Err(format!("hand-off state version {v}")),
        }
        let mut seen = std::collections::HashSet::new();
        for account in &state.accounts {
            if !state
                .enrollments
                .iter()
                .any(|e| e.account_id == account.account_id)
                || !seen.insert(account.account_id)
                || account.oauth_watermarks.len() + account.oauth_sync_pending.len()
                    > MAX_OAUTH_HANDOFF_ENTRIES
            {
                return Err("the hand-off state is malformed".into());
            }
        }
        Ok(state)
    }

    /// Takes the state of `account` out, if the holder sent one.
    pub(crate) fn take_account(&mut self, account: AccountId) -> Option<AccountState> {
        let at = self.accounts.iter().position(|a| a.account_id == account)?;
        Some(self.accounts.swap_remove(at))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enrollment(n: u8) -> String {
        format!(
            r#"{{"account_id":"{}","agent_id":"{}","generation":0,"email":"p{n}@example.com","account_public_identity":"AQ","enrolled_at_ms":1}}"#,
            AccountId::from_bytes([n; 16]),
            AgentId::from_bytes([n + 100; 16])
        )
    }

    /// A joiner reads a layer 3 holder's state (a rolling upgrade from it)
    /// and this layer's; it refuses another version, an account's state
    /// for an account not enrolled, and one account twice.
    #[test]
    fn a_joiner_reads_versions_1_2_and_3_and_nothing_else() {
        let v1 = format!(r#"{{"v":1,"enrollments":[{}]}}"#, enrollment(1));
        let state = SharedState::decode(v1.as_bytes()).expect("v1");
        assert_eq!(state.enrollments.len(), 1);
        assert!(state.accounts.is_empty());

        let account = |n: u8| {
            format!(
                r#"{{"account_id":"{}","served":true,"store":{{"sandboxes":[],"outbox":[],"channels":[],"unconfirmed_thefts":[]}},"revocation_cursor":7}}"#,
                AccountId::from_bytes([n; 16])
            )
        };
        let v2 = format!(
            r#"{{"v":2,"enrollments":[{}],"accounts":[{}]}}"#,
            enrollment(1),
            account(1)
        );
        let mut state = SharedState::decode(v2.as_bytes()).expect("v2");
        let one = state
            .take_account(AccountId::from_bytes([1; 16]))
            .expect("account");
        assert!(one.served);
        assert_eq!(one.revocation_cursor, 7);

        for bad in [
            format!(r#"{{"v":4,"enrollments":[{}]}}"#, enrollment(1)),
            format!(
                r#"{{"v":1,"enrollments":[{}],"accounts":[{}]}}"#,
                enrollment(1),
                account(1)
            ),
            format!(
                r#"{{"v":2,"enrollments":[{}],"accounts":[{}]}}"#,
                enrollment(1),
                account(2)
            ),
            format!(
                r#"{{"v":2,"enrollments":[{}],"accounts":[{},{}]}}"#,
                enrollment(1),
                account(1),
                account(1)
            ),
            format!(r#"{{"v":2,"enrollments":[{}],"extra":1}}"#, enrollment(1)),
        ] {
            assert!(SharedState::decode(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    /// Version 3 carries OAuth watermarks and sealed pending commits; a
    /// version 2 hand-off that nevertheless carries either is malformed.
    #[test]
    fn version_3_carries_oauth_state_and_version_2_rejects_it() {
        let enrollment: Enrollment = serde_json::from_str(&enrollment(1)).expect("enrollment json");
        let item = ItemId::from_bytes([7; 16]);
        let epoch = OAuthEpoch::parse("0123456789abcdef0123456789abcdef").expect("epoch");
        let pending = crate::oauth::PendingCommit {
            item_id: item,
            lease_id: klav_core::ids::OAuthLeaseId::generate(),
            oauth_epoch: epoch.clone(),
            seq: 43,
            blob: Blob::new(vec![0x01, 0x17, 42]),
            access_expires_at: 1_796_603_600_000,
        };
        let account = AccountState {
            account_id: AccountId::from_bytes([1; 16]),
            served: true,
            store: StoreSnapshot::default(),
            heartbeat: None,
            revocation_cursor: 9,
            oauth_watermarks: [(item, (epoch, 42))].into_iter().collect(),
            oauth_sync_pending: vec![pending],
        };
        let state = SharedState {
            v: STATE_VERSION,
            enrollments: vec![enrollment],
            accounts: vec![account],
        };
        let bytes = state.encode();
        let decoded = SharedState::decode(&bytes).expect("v3 decodes");
        let carried = decoded
            .accounts
            .first()
            .expect("account")
            .oauth_watermarks
            .get(&item)
            .map(|(_, seq)| *seq);
        assert_eq!(carried, Some(42));
        assert_eq!(decoded.accounts[0].oauth_sync_pending.len(), 1);

        let mut v2: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        v2["v"] = serde_json::json!(STATE_VERSION_BEFORE_OAUTH);
        assert!(SharedState::decode(&serde_json::to_vec(&v2).expect("json")).is_err());
    }

    /// OAuth state of items that left the active grant is pruned before a
    /// hand-off. Even after 1_025 rotating items cycled through each of two
    /// accounts, neither account exports an unbounded watermark set and the
    /// joiner's strict decoder accepts both hand-off accounts.
    #[test]
    fn ungranted_oauth_watermarks_are_pruned_before_handoff() {
        let epoch = OAuthEpoch::parse("0123456789abcdef0123456789abcdef").expect("epoch");
        let item = |n: u32| {
            let mut bytes = [0u8; 16];
            bytes[..4].copy_from_slice(&n.to_be_bytes());
            ItemId::from_bytes(bytes)
        };
        let enrollment_at =
            |n: u8| serde_json::from_str::<Enrollment>(&enrollment(n)).expect("enrollment json");
        let mut accounts = Vec::new();
        for account_n in 1..=2u8 {
            let cache = crate::oauth::OAuthCache::default();
            let mut watermarks = std::collections::HashMap::new();
            let mut pending = Vec::new();
            for n in 0..(MAX_OAUTH_HANDOFF_ENTRIES as u32 + 1) {
                let item = item(n);
                watermarks.insert(item, (epoch.clone(), 7));
                pending.push(crate::oauth::PendingCommit {
                    item_id: item,
                    lease_id: klav_core::ids::OAuthLeaseId::generate(),
                    oauth_epoch: epoch.clone(),
                    seq: 8,
                    blob: Blob::new(vec![0x01, 0x17, n as u8]),
                    access_expires_at: 1_796_603_600_000,
                });
            }
            cache.install_watermarks(watermarks);
            cache.install_pending(pending);
            let (watermarks, pending) = cache.handoff_snapshot(&std::collections::HashSet::new());
            assert!(watermarks.is_empty());
            assert!(pending.is_empty());
            accounts.push(AccountState {
                account_id: AccountId::from_bytes([account_n; 16]),
                served: true,
                store: StoreSnapshot::default(),
                heartbeat: None,
                revocation_cursor: 0,
                oauth_watermarks: watermarks,
                oauth_sync_pending: pending,
            });
        }
        let state = SharedState {
            v: STATE_VERSION,
            enrollments: vec![enrollment_at(1), enrollment_at(2)],
            accounts,
        };
        let decoded = SharedState::decode(&state.encode()).expect("both pruned accounts decode");
        assert_eq!(decoded.accounts.len(), 2);

        // The format cap is enforced explicitly if a live grant itself ever
        // exceeds it: pending commits are prioritized and the emitted state
        // remains one a joiner accepts.
        let mut over = AccountState {
            account_id: AccountId::from_bytes([1; 16]),
            served: true,
            store: StoreSnapshot::default(),
            heartbeat: None,
            revocation_cursor: 0,
            oauth_watermarks: (0..(MAX_OAUTH_HANDOFF_ENTRIES as u32 + 1))
                .map(|n| (item(n), (epoch.clone(), 7)))
                .collect(),
            oauth_sync_pending: Vec::new(),
        };
        assert_eq!(over.enforce_oauth_entry_cap(), 1);
        let state = SharedState {
            v: STATE_VERSION,
            enrollments: vec![enrollment_at(1)],
            accounts: vec![over],
        };
        assert!(SharedState::decode(&state.encode()).is_ok());

        // At the same cap, a sealed pending commit is kept before rollback
        // watermarks because it can be the only copy of a rotated refresh token.
        let mut over = AccountState {
            account_id: AccountId::from_bytes([1; 16]),
            served: true,
            store: StoreSnapshot::default(),
            heartbeat: None,
            revocation_cursor: 0,
            oauth_watermarks: (0..MAX_OAUTH_HANDOFF_ENTRIES as u32)
                .map(|n| (item(n), (epoch.clone(), 7)))
                .collect(),
            oauth_sync_pending: vec![crate::oauth::PendingCommit {
                item_id: item(9),
                lease_id: klav_core::ids::OAuthLeaseId::generate(),
                oauth_epoch: epoch.clone(),
                seq: 8,
                blob: Blob::new(vec![0x01, 0x17, 9]),
                access_expires_at: 1_796_603_600_000,
            }],
        };
        assert_eq!(over.enforce_oauth_entry_cap(), 1);
        assert_eq!(over.oauth_sync_pending.len(), 1);
        assert_eq!(over.oauth_watermarks.len(), MAX_OAUTH_HANDOFF_ENTRIES - 1);
        let state = SharedState {
            v: STATE_VERSION,
            enrollments: vec![enrollment_at(1)],
            accounts: vec![over],
        };
        assert!(SharedState::decode(&state.encode()).is_ok());
    }

    /// ADR 0053 §13: an account's store carries the profiles attached to
    /// its sandboxes and the requests raised for them, and a store with
    /// none is the bytes an image before layer 7 writes and reads.
    #[test]
    fn a_store_carries_its_attachments_and_one_without_is_unchanged() {
        use crate::sandbox_requests::{Attached, Ledger};
        let empty = AccountState {
            account_id: AccountId::from_bytes([1; 16]),
            served: true,
            store: StoreSnapshot::default(),
            heartbeat: None,
            revocation_cursor: 0,
            oauth_watermarks: Default::default(),
            oauth_sync_pending: Vec::new(),
        };
        let text = serde_json::to_string(&empty).expect("json");
        assert!(!text.contains("requests"), "{text}");
        let sandbox = klav_core::ids::SandboxId::generate();
        let mut with = empty.clone();
        with.store.requests = Ledger {
            attached: vec![Attached {
                sandbox_id: sandbox,
                profile: "vercel".into(),
                request_id: klav_core::ids::SecretRequestId::generate(),
                at: 1,
            }],
            raised: Vec::new(),
        };
        let state = SharedState {
            v: STATE_VERSION,
            enrollments: Vec::new(),
            accounts: Vec::new(),
        };
        let mut bytes: serde_json::Value = serde_json::from_slice(&state.encode()).expect("json");
        bytes["enrollments"] = serde_json::from_str(&format!("[{}]", enrollment(1))).expect("e");
        bytes["accounts"] = serde_json::json!([with]);
        let mut back =
            SharedState::decode(&serde_json::to_vec(&bytes).expect("json")).expect("decode");
        let account = back
            .take_account(AccountId::from_bytes([1; 16]))
            .expect("account");
        assert_eq!(account.store.requests.attached_to(sandbox), ["vercel"]);
    }
}
