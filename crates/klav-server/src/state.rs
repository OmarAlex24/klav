//! Shared application state.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use klav_core::ids::{AccountId, ApprovalId, SecretRequestId, TaskId, VaultId};
use klav_proto::secret_request::SecretRequestState;
use tokio::sync::broadcast;

use crate::config::Config;
use crate::db::Db;
use crate::deletion::DeletionLimits;
use crate::keys::ServerKeys;
use crate::logins::PendingLogins;
use crate::push::{Phone, PushKind, Pusher};
use crate::ratelimit::RateLimiter;
use crate::storage::AttachmentStore;

/// Cheaply clonable handle to everything handlers need.
#[derive(Clone)]
pub(crate) struct AppState(Arc<Inner>);

struct Inner {
    config: Config,
    db: Db,
    limiter: RateLimiter,
    keys: ServerKeys,
    logins: PendingLogins,
    changes: broadcast::Sender<VaultChange>,
    /// Approvals the person just decided (wakes agents' long-polls).
    approvals: broadcast::Sender<ApprovalId>,
    /// Tasks the person just decided or someone ended (wakes long-polls).
    tasks: broadcast::Sender<TaskId>,
    /// Secret requests created, decided or expired (wakes long-polls and SSE).
    secret_requests: broadcast::Sender<SecretRequestChange>,
    /// Accounts just deleted (closes their event streams, ADR 0037 §5.2).
    deleted_accounts: broadcast::Sender<AccountId>,
    /// Device-link slots whose package just arrived (wakes claim long-polls).
    link_payloads: broadcast::Sender<String>,
    /// Live claim long-polls, by slot ID.
    link_waiters: Mutex<HashMap<String, usize>>,
    deletion_limits: DeletionLimits,
    attachments: AttachmentStore,
    pusher: Pusher,
}

/// A committed change: `vault` reached `revision`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct VaultChange {
    pub(crate) vault: VaultId,
    pub(crate) revision: u64,
}

/// A secret request created, decided or expired (ADR 0046).
#[derive(Debug, Clone, Copy)]
pub(crate) struct SecretRequestChange {
    pub(crate) account: AccountId,
    pub(crate) request_id: SecretRequestId,
    pub(crate) status: SecretRequestState,
}

impl AppState {
    pub(crate) fn new(config: Config, db: Db, keys: ServerKeys, pusher: Pusher) -> Self {
        let attachments = AttachmentStore::new(&config.data_dir);
        Self(Arc::new(Inner {
            attachments,
            config,
            db,
            limiter: RateLimiter::default(),
            keys,
            logins: PendingLogins::default(),
            changes: broadcast::channel(1024).0,
            approvals: broadcast::channel(256).0,
            tasks: broadcast::channel(256).0,
            secret_requests: broadcast::channel(256).0,
            deleted_accounts: broadcast::channel(64).0,
            link_payloads: broadcast::channel(256).0,
            link_waiters: Mutex::new(HashMap::new()),
            deletion_limits: DeletionLimits::default(),
            pusher,
        }))
    }

    pub(crate) fn keys(&self) -> &ServerKeys {
        &self.0.keys
    }

    pub(crate) fn logins(&self) -> &PendingLogins {
        &self.0.logins
    }

    /// Announces a committed change (fan-out to change subscribers).
    pub(crate) fn notify(&self, vault: VaultId, revision: u64) {
        // No subscribers is not an error.
        let _ = self.0.changes.send(VaultChange { vault, revision });
    }

    /// Announces a decision on an approval to the agents waiting on it.
    pub(crate) fn approval_decided(&self, id: ApprovalId) {
        let _ = self.0.approvals.send(id);
    }

    /// Subscribes to decisions on approvals (this instance only: waiters
    /// also re-read the database).
    pub(crate) fn subscribe_approvals(&self) -> broadcast::Receiver<ApprovalId> {
        self.0.approvals.subscribe()
    }

    /// Announces that a task changed (decided, revised or ended).
    pub(crate) fn task_changed(&self, id: TaskId) {
        let _ = self.0.tasks.send(id);
    }

    /// Subscribes to task changes (this instance only: waiters also re-read
    /// the database).
    pub(crate) fn subscribe_tasks(&self) -> broadcast::Receiver<TaskId> {
        self.0.tasks.subscribe()
    }

    /// Announces that a secret request was created, decided or expired.
    pub(crate) fn secret_request_changed(
        &self,
        account: AccountId,
        request_id: SecretRequestId,
        status: SecretRequestState,
    ) {
        let _ = self.0.secret_requests.send(SecretRequestChange {
            account,
            request_id,
            status,
        });
    }

    /// Subscribes to secret request changes (this instance only: waiters also
    /// re-read the database).
    pub(crate) fn subscribe_secret_requests(&self) -> broadcast::Receiver<SecretRequestChange> {
        self.0.secret_requests.subscribe()
    }

    /// Announces that a device-link package is ready (this instance only;
    /// waiters also re-read the database).
    pub(crate) fn link_payload_ready(&self, link_id: &str) {
        let _ = self.0.link_payloads.send(link_id.to_owned());
    }

    /// Subscribes to device-link package arrivals.
    pub(crate) fn subscribe_link_payloads(&self) -> broadcast::Receiver<String> {
        self.0.link_payloads.subscribe()
    }

    /// Marks a claim long-poll as waiting until the returned guard drops.
    pub(crate) fn link_waiting(&self, link_id: &str) -> LinkWaiter {
        self.0
            .link_waiters
            .lock()
            .expect("link waiters poisoned")
            .entry(link_id.to_owned())
            .and_modify(|n| *n += 1)
            .or_insert(1);
        LinkWaiter {
            inner: Arc::clone(&self.0),
            link_id: link_id.to_owned(),
        }
    }

    /// Whether a claim long-poll is open for this slot right now.
    pub(crate) fn link_is_waiting(&self, link_id: &str) -> bool {
        self.0
            .link_waiters
            .lock()
            .expect("link waiters poisoned")
            .get(link_id)
            .is_some_and(|n| *n > 0)
    }

    /// Tells the account's phones (APNs), in the background. No-op when
    /// pushes are not configured.
    pub(crate) fn push(&self, account: AccountId, kind: PushKind, id: String) {
        self.0.pusher.notify(&self.0.db, account, kind, id);
    }

    /// Tells the account's other phones (APNs), in the background.
    pub(crate) fn push_except(
        &self,
        account: AccountId,
        kind: PushKind,
        id: String,
        except_device: klav_core::ids::DeviceId,
    ) {
        self.0
            .pusher
            .notify_except(&self.0.db, account, kind, id, except_device.to_string());
    }

    /// Tells `phones`, read before they were deleted, in the background.
    pub(crate) fn push_to(&self, account: AccountId, kind: PushKind, phones: Vec<Phone>) {
        self.0
            .pusher
            .notify_phones(&self.0.db, account, kind, phones);
    }

    /// Limits of asking for a deletion of the account.
    pub(crate) fn deletion_limits(&self) -> &DeletionLimits {
        &self.0.deletion_limits
    }

    /// Announces that `account` was deleted (its event streams close).
    pub(crate) fn account_deleted(&self, account: AccountId) {
        let _ = self.0.deleted_accounts.send(account);
    }

    /// Subscribes to deleted accounts (this instance only: streams also
    /// re-check their session every 30 s).
    pub(crate) fn subscribe_deleted_accounts(&self) -> broadcast::Receiver<AccountId> {
        self.0.deleted_accounts.subscribe()
    }

    pub(crate) fn attachments(&self) -> &AttachmentStore {
        &self.0.attachments
    }

    /// Subscribes to committed changes of every vault.
    pub(crate) fn subscribe(&self) -> broadcast::Receiver<VaultChange> {
        self.0.changes.subscribe()
    }

    pub(crate) fn config(&self) -> &Config {
        &self.0.config
    }

    pub(crate) fn db(&self) -> &Db {
        &self.0.db
    }

    pub(crate) fn limiter(&self) -> &RateLimiter {
        &self.0.limiter
    }
}

/// Keeps one live claim long-poll counted in [`AppState::link_is_waiting`].
pub(crate) struct LinkWaiter {
    inner: Arc<Inner>,
    link_id: String,
}

impl Drop for LinkWaiter {
    fn drop(&mut self) {
        let mut waiters = self
            .inner
            .link_waiters
            .lock()
            .expect("link waiters poisoned");
        if let Some(n) = waiters.get_mut(&self.link_id) {
            *n -= 1;
            if *n == 0 {
                waiters.remove(&self.link_id);
            }
        }
    }
}
