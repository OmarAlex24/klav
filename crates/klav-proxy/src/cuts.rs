//! The calls in flight, so that an answer still on its way can be cut
//! when its sandbox ends or the person pauses the agents (ADR 0036 §7,
//! note of 2026-11-19, step M3). A stream (`text/event-stream`) may stay
//! open for minutes; without this it would go on until the channel's next
//! check of its connection.
//!
//! Every call registers before it asks the server for the item, so an end
//! or a pause that comes after that is never missed: one that came before
//! is the server's refusal, or the proxy's check of the sandbox after the
//! access.
//!
//! A call through a private bridge (ADR 0058 §2.3) registers with that
//! bridge and its target too: when the bridge is revoked, paused, removed
//! from the grant, cloned or found dead, every call, stream, tunnel and
//! Postgres session through it is cut at once ([`Cuts::cut_bridges`]);
//! when the grant only stops listing one of its targets, only the calls to
//! that target are ([`Cuts::cut_bridge_targets`]).

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use klav_core::ids::{AgentId, SandboxId};
use tokio::sync::watch;

/// Why a call in flight was cut.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CutReason {
    /// Its sandbox ended, for whatever reason.
    SandboxEnded,
    /// The person paused the agents.
    Paused,
    /// The private bridge it goes through is gone: revoked, paused, out of
    /// the grant, cloned or dead (ADR 0058 §2.3).
    BridgeGone,
    /// The orchestrator caller it comes from is out of the proxy's grant
    /// or revoked (ADR 0059 §5.2).
    CallerRevoked,
}

/// A private bridge and one of its targets.
pub(crate) type BridgeTarget = (AgentId, String);

/// One registered call: its sandbox (`None`: this machine or an
/// orchestrator caller), the private bridge and target it goes through,
/// if any, its orchestrator caller, if any, and where its cut is said.
struct Entry {
    sandbox: Option<SandboxId>,
    bridge: Option<BridgeTarget>,
    caller: Option<AgentId>,
    tx: watch::Sender<Option<CutReason>>,
}

/// The calls in flight, by registration.
#[derive(Default)]
pub(crate) struct Cuts {
    next: AtomicU64,
    open: Mutex<HashMap<u64, Entry>>,
}

impl Cuts {
    /// Registers a call from `sandbox` (`None`: a program on this
    /// machine). It stays registered until the handle drops.
    pub(crate) fn register(self: &Arc<Self>, sandbox: Option<SandboxId>) -> CutHandle {
        self.register_on(sandbox, None)
    }

    /// [`Cuts::register`] for a call through a private bridge's target
    /// (`None`: one that goes through none).
    pub(crate) fn register_on(
        self: &Arc<Self>,
        sandbox: Option<SandboxId>,
        bridge: Option<BridgeTarget>,
    ) -> CutHandle {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = watch::channel(None);
        self.lock().insert(
            id,
            Entry {
                sandbox,
                bridge,
                caller: None,
                tx,
            },
        );
        CutHandle {
            id,
            cuts: Arc::clone(self),
            rx,
        }
    }

    /// [`Cuts::register_on`] for a call from orchestrator caller `caller`
    /// (ADR 0059 §5.2): cut when the caller is revoked or leaves the
    /// grant, when the person pauses it, and with the bridge it goes
    /// through, as every call.
    pub(crate) fn register_caller(
        self: &Arc<Self>,
        caller: AgentId,
        bridge: Option<BridgeTarget>,
    ) -> CutHandle {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = watch::channel(None);
        self.lock().insert(
            id,
            Entry {
                sandbox: None,
                bridge,
                caller: Some(caller),
                tx,
            },
        );
        CutHandle {
            id,
            cuts: Arc::clone(self),
            rx,
        }
    }

    /// Cuts every call of these orchestrator callers: they are out of the
    /// grant or revoked.
    pub(crate) fn cut_callers(&self, callers: &[AgentId]) {
        if callers.is_empty() {
            return;
        }
        for e in self.lock().values() {
            if e.caller.is_some_and(|c| callers.contains(&c)) {
                say(&e.tx, CutReason::CallerRevoked);
            }
        }
    }

    /// Cuts every call of these orchestrator callers with the pause
    /// reason: the person paused them or the account. They answer as
    /// paused, not as revoked.
    pub(crate) fn pause_callers(&self, callers: &[AgentId]) {
        if callers.is_empty() {
            return;
        }
        for e in self.lock().values() {
            if e.caller.is_some_and(|c| callers.contains(&c)) {
                say(&e.tx, CutReason::Paused);
            }
        }
    }

    /// Cuts every call of these sandboxes: they ended.
    pub(crate) fn cut_sandboxes(&self, ended: &[SandboxId]) {
        self.cut_of(ended, CutReason::SandboxEnded);
    }

    /// Cuts every call of these sandboxes: the person paused their issuer.
    /// They have not ended, and their calls answer as paused.
    pub(crate) fn pause_sandboxes(&self, paused: &[SandboxId]) {
        self.cut_of(paused, CutReason::Paused);
    }

    /// Cuts the calls of `sandboxes` for `reason`, keeping the reason of a
    /// call cut before.
    fn cut_of(&self, sandboxes: &[SandboxId], reason: CutReason) {
        if sandboxes.is_empty() {
            return;
        }
        for e in self.lock().values() {
            if e.sandbox.is_some_and(|s| sandboxes.contains(&s)) {
                say(&e.tx, reason);
            }
        }
    }

    /// Cuts every call through these private bridges: they are gone.
    pub(crate) fn cut_bridges(&self, bridges: &[AgentId]) {
        if bridges.is_empty() {
            return;
        }
        for e in self.lock().values() {
            if e.bridge.as_ref().is_some_and(|(b, _)| bridges.contains(b)) {
                say(&e.tx, CutReason::BridgeGone);
            }
        }
    }

    /// Cuts every call to these targets of `bridge`: the grant no longer
    /// lists them, while the bridge itself stays for its other targets.
    pub(crate) fn cut_bridge_targets(&self, bridge: AgentId, targets: &[String]) {
        if targets.is_empty() {
            return;
        }
        for e in self.lock().values() {
            if e.bridge
                .as_ref()
                .is_some_and(|(b, t)| *b == bridge && targets.contains(t))
            {
                say(&e.tx, CutReason::BridgeGone);
            }
        }
    }

    /// Cuts every call, a sandbox's or this machine's: the person paused
    /// the agents.
    pub(crate) fn cut_all_paused(&self) {
        for e in self.lock().values() {
            say(&e.tx, CutReason::Paused);
        }
    }

    /// Calls registered now (tests).
    #[cfg(test)]
    pub(crate) fn open(&self) -> usize {
        self.lock().len()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u64, Entry>> {
        self.open.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Says `reason` to a call, keeping the reason of a call cut before.
fn say(tx: &watch::Sender<Option<CutReason>>, reason: CutReason) {
    tx.send_if_modified(|was| {
        if was.is_some() {
            return false;
        }
        *was = Some(reason);
        true
    });
}

/// One call's registration: says when the call is cut, and takes it out
/// of [`Cuts`] when dropped.
pub(crate) struct CutHandle {
    id: u64,
    cuts: Arc<Cuts>,
    rx: watch::Receiver<Option<CutReason>>,
}

impl CutHandle {
    /// Why the call was cut, if it was.
    pub(crate) fn reason(&self) -> Option<CutReason> {
        *self.rx.borrow()
    }

    /// Waits until the call is cut, and says why. Cancel safe.
    pub(crate) async fn cut(&mut self) -> CutReason {
        loop {
            if let Some(reason) = *self.rx.borrow_and_update() {
                return reason;
            }
            if self.rx.changed().await.is_err() {
                // The sender lives in the registry while this handle does:
                // never closed first. Wait forever rather than spin.
                std::future::pending::<()>().await;
            }
        }
    }
}

impl Drop for CutHandle {
    fn drop(&mut self) {
        self.cuts.lock().remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_call_is_cut_only_for_its_own_sandbox_or_a_pause() {
        let cuts = Arc::new(Cuts::default());
        let (a, b) = (SandboxId::generate(), SandboxId::generate());
        let mut of_a = cuts.register(Some(a));
        let of_b = cuts.register(Some(b));
        let local = cuts.register(None);
        assert_eq!(cuts.open(), 3);
        cuts.cut_sandboxes(&[a]);
        assert_eq!(of_a.cut().await, CutReason::SandboxEnded);
        assert_eq!(of_b.reason(), None);
        assert_eq!(local.reason(), None);
        cuts.cut_all_paused();
        assert_eq!(of_b.reason(), Some(CutReason::Paused));
        assert_eq!(local.reason(), Some(CutReason::Paused));
        // A pause never rewrites an end that came first.
        assert_eq!(of_a.reason(), Some(CutReason::SandboxEnded));
        // An issuer's pause answers as a pause, not an end.
        let paused = SandboxId::generate();
        let of_paused = cuts.register(Some(paused));
        cuts.pause_sandboxes(&[paused]);
        assert_eq!(of_paused.reason(), Some(CutReason::Paused));
        drop((of_a, of_b, local, of_paused));
        assert_eq!(cuts.open(), 0);
    }

    /// A call through a bridge is cut with it, and only with it.
    #[tokio::test]
    async fn a_call_through_a_bridge_is_cut_with_it() {
        let cuts = Arc::new(Cuts::default());
        let (one, two) = (AgentId::generate(), AgentId::generate());
        let a = SandboxId::generate();
        let mut through_one = cuts.register_on(Some(a), Some((one, "qwen4".into())));
        let through_two = cuts.register_on(Some(a), Some((two, "qwen4".into())));
        let direct = cuts.register(Some(a));
        cuts.cut_bridges(&[one]);
        assert_eq!(through_one.cut().await, CutReason::BridgeGone);
        assert_eq!(through_two.reason(), None);
        assert_eq!(direct.reason(), None);
        cuts.cut_sandboxes(&[a]);
        assert_eq!(through_one.reason(), Some(CutReason::BridgeGone));
        assert_eq!(through_two.reason(), Some(CutReason::SandboxEnded));
    }

    /// A target the grant stops listing cuts only the calls to it: the
    /// bridge's other targets, and the same target of another bridge, go
    /// on (ADR 0058 §2.3).
    #[tokio::test]
    async fn a_target_taken_off_the_grant_cuts_only_its_calls() {
        let cuts = Arc::new(Cuts::default());
        let (one, two) = (AgentId::generate(), AgentId::generate());
        let mut spare = cuts.register_on(None, Some((one, "spare".into())));
        let qwen = cuts.register_on(None, Some((one, "qwen4".into())));
        let other = cuts.register_on(None, Some((two, "spare".into())));
        cuts.cut_bridge_targets(one, &["spare".into()]);
        assert_eq!(spare.cut().await, CutReason::BridgeGone);
        assert_eq!(qwen.reason(), None);
        assert_eq!(other.reason(), None);
        cuts.cut_bridges(&[one]);
        assert_eq!(qwen.reason(), Some(CutReason::BridgeGone));
        assert_eq!(other.reason(), None);
    }

    /// A handle registered after a cut is not cut by it.
    #[tokio::test]
    async fn a_later_call_starts_uncut() {
        let cuts = Arc::new(Cuts::default());
        let a = SandboxId::generate();
        cuts.cut_sandboxes(&[a]);
        cuts.cut_all_paused();
        let mut later = cuts.register(Some(a));
        assert_eq!(later.reason(), None);
        let waited = tokio::time::timeout(std::time::Duration::from_millis(50), later.cut()).await;
        assert!(waited.is_err());
    }
}
