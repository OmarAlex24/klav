//! `klav-bridge serve`'s loop (ADR 0058 §2.5, audit A6 and A15, T349).
//!
//! - **Attach and serve.** Each connection is a new `conn_seq` of this
//!   process's `instance_id`, with a fresh channel key. Once attached, the
//!   bridge serves streams until the connection ends.
//! - **Backoff.** A failed attach waits, with full jitter, between the
//!   floor (`5 s`) and a ceiling that doubles from it (`5 → 10 → 20 →
//!   60 s`), so four bridges of a paused account never burn the enclave's
//!   `SERVES_PER_MINUTE`. The proxy's `Retry-After` (`423`, `429`, `503`)
//!   is honoured instead, kept between the floor and `5 min`. A connection
//!   that served for at least a minute dials again at once when it ends (a
//!   drain or a failover is not a fault), and backs off if that fails. Only
//!   such a connection starts the backoff over: one that attaches and ends
//!   sooner counts as a failure, so attach-then-cut backs off like any.
//! - **Stop for good** on `403 klav_bridge_revoked` and on `409`
//!   (`klav_bridge_conflict`): another live instance of this bridge holds
//!   its key, and retrying would make the two cut each other forever.
//! - **Make-before-break.** Every 10 minutes the bridge asks the proxy's
//!   boot ID on a new connection (`GET /_klav/bridge/boot`). The same ID
//!   leaves the live connection alone; another one means the NLB now sends
//!   new connections to another enclave: the bridge attaches there first,
//!   then drains the old connection (`GOAWAY`, its streams get the drain
//!   grace).
//! - **Stop** (`SIGTERM`, `SIGINT`): `GOAWAY`, in-flight streams get the
//!   drain grace, then it returns.

use std::sync::Arc;
use std::time::Duration;

use klav_core::crypto::identity::IdentityKeyPair;
use klav_core::ids::BridgeInstanceId;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::status::{Reporter, State, now_ms};
use crate::streams::{self, ConnEnd, ConnTiming, Served, until_true};
use crate::tunnel::{Attached, Failure, Proxy};

/// The timings of the loop. Only tests shorten them.
#[derive(Debug, Clone, Copy)]
pub struct Timing {
    /// The shortest wait before dialing again (`5 s`, audit A15).
    pub backoff_floor: Duration,
    /// The longest backoff (`60 s`).
    pub backoff_cap: Duration,
    /// The longest `Retry-After` honoured.
    pub retry_after_max: Duration,
    /// How often the boot ID is probed (`10 min`).
    pub probe_every: Duration,
    /// How long a connection must have served to dial again at once when
    /// it ends.
    pub stable: Duration,
    /// Each connection's timings.
    pub conn: ConnTiming,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            backoff_floor: Duration::from_secs(5),
            backoff_cap: Duration::from_secs(60),
            retry_after_max: Duration::from_secs(5 * 60),
            probe_every: Duration::from_secs(10 * 60),
            stable: Duration::from_secs(60),
            conn: ConnTiming::default(),
        }
    }
}

impl Timing {
    /// The wait after the `attempt`-th failure in a row (0 for the first):
    /// uniform between the floor and `floor × (1, 2, 4, 12)`, at most the
    /// cap (`5 → 10 → 20 → 60 s` by default).
    pub fn backoff(&self, attempt: u32) -> Duration {
        let factor = [1u32, 2, 4, 12][attempt.min(3) as usize];
        let ceiling = self
            .backoff_floor
            .saturating_mul(factor)
            .min(self.backoff_cap)
            .max(self.backoff_floor);
        let spread = ceiling.saturating_sub(self.backoff_floor);
        let random = u64::from_be_bytes(klav_core::crypto::random::array::<8>());
        let spread_ms = u64::try_from(spread.as_millis()).unwrap_or(u64::MAX);
        let jitter = if spread_ms == 0 {
            0
        } else {
            random % (spread_ms + 1)
        };
        self.backoff_floor + Duration::from_millis(jitter)
    }

    /// The proxy's `Retry-After`, kept between the floor and the most it
    /// honours.
    pub fn retry_after(&self, asked: Duration) -> Duration {
        asked.max(self.backoff_floor).min(self.retry_after_max)
    }
}

/// How `serve` ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Asked to stop.
    Stopped,
    /// The person revoked the bridge.
    Revoked,
    /// Another live instance of the bridge is attached.
    Conflict,
}

impl Outcome {
    /// Its exit code ([`crate::exit`]).
    pub fn exit_code(self) -> u8 {
        match self {
            Self::Stopped => 0,
            Self::Revoked => crate::exit::REVOKED,
            Self::Conflict => crate::exit::CONFLICT,
        }
    }
}

/// What a bridge serves with.
pub struct Bridge {
    /// Its identity: signs its attaches, nothing else.
    pub keys: IdentityKeyPair,
    /// The proxy, from its descriptor.
    pub proxy: Proxy,
    /// Its targets.
    pub served: Arc<Served>,
    /// The loop's timings.
    pub timing: Timing,
    /// Where `status.json` goes (or nowhere).
    pub status: Option<std::path::PathBuf>,
}

/// One live connection: its task, the switch that drains it, its boot.
struct Live {
    task: JoinHandle<ConnEnd>,
    drain: watch::Sender<bool>,
    boot: String,
    conn_seq: u64,
}

impl Live {
    fn start(attached: Attached, conn_seq: u64, served: &Arc<Served>, timing: ConnTiming) -> Self {
        let (drain, drained) = watch::channel(false);
        let task = tokio::spawn(streams::serve_connection(
            attached.io,
            Arc::clone(served),
            drained,
            timing,
        ));
        Self {
            task,
            drain,
            boot: attached.boot,
            conn_seq,
        }
    }

    /// `GOAWAY`, then its streams get the drain grace; returns once it
    /// ended (or a little after the grace).
    async fn drain_and_wait(self, grace: Duration) {
        self.drain.send_replace(true);
        let mut task = self.task;
        if tokio::time::timeout(grace + Duration::from_secs(1), &mut task)
            .await
            .is_err()
        {
            task.abort();
        }
    }
}

/// Why a session ended.
enum SessionEnd {
    Stopped,
    Terminal(Failure),
    Ended(ConnEnd),
}

/// The loop's own state: the instance, its connection numbers, the report.
struct Run<'a> {
    bridge: &'a Bridge,
    instance: BridgeInstanceId,
    seq: u64,
    names: Vec<String>,
    reporter: Reporter,
    stop: watch::Receiver<bool>,
}

impl Run<'_> {
    fn stopping(&self) -> bool {
        *self.stop.borrow()
    }

    async fn attach(&mut self) -> (u64, Result<Attached, Failure>) {
        self.seq += 1;
        let seq = self.seq;
        let attached = self
            .bridge
            .proxy
            .attach(&self.bridge.keys, self.instance, seq, &self.names)
            .await;
        (seq, attached)
    }

    /// Serves `first` until it ends, moving to a new boot when the probe
    /// sees one.
    async fn session(&mut self, first: Attached, seq: u64) -> SessionEnd {
        let timing = self.bridge.timing;
        let mut live = Live::start(first, seq, &self.bridge.served, timing.conn);
        tracing::info!(conn_seq = seq, boot = %live.boot, targets = ?self.names, "attached: serving the proxy's streams");
        self.reporter
            .set(State::Attached, Some(seq), Some(&live.boot), None, None);
        let start = tokio::time::Instant::now() + timing.probe_every;
        let mut probe = tokio::time::interval_at(start, timing.probe_every);
        probe.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut stop = self.stop.clone();
        loop {
            tokio::select! {
                end = &mut live.task => {
                    let end = end.unwrap_or_else(|e| ConnEnd::Failed(e.to_string()));
                    tracing::info!(conn_seq = live.conn_seq, end = ?end, "the connection to the proxy ended");
                    return SessionEnd::Ended(end);
                }
                _ = probe.tick() => {
                    let mut stop_probe = self.stop.clone();
                    let moved = tokio::select! {
                        moved = self.probe_and_move(&mut live) => moved,
                        () = until_true(&mut stop_probe) => None,
                    };
                    if let Some(terminal) = moved {
                        live.drain_and_wait(timing.conn.drain_grace).await;
                        return SessionEnd::Terminal(terminal);
                    }
                    if self.stopping() {
                        live.drain_and_wait(timing.conn.drain_grace).await;
                        return SessionEnd::Stopped;
                    }
                }
                () = until_true(&mut stop) => {
                    tracing::info!("stopping: draining the connection to the proxy");
                    live.drain_and_wait(timing.conn.drain_grace).await;
                    return SessionEnd::Stopped;
                }
            }
        }
    }

    /// The probe of §2.5 step 3. A new boot ID: attach there first, then
    /// drain the old connection. Returns a terminal refusal of the new
    /// attach, if any.
    async fn probe_and_move(&mut self, live: &mut Live) -> Option<Failure> {
        let boot = match self.bridge.proxy.probe().await {
            Ok(boot) => boot,
            Err(e) => {
                tracing::debug!(error = %e, "boot probe failed; keeping the connection");
                return None;
            }
        };
        if boot == live.boot {
            tracing::debug!(boot = %boot, "boot probe: same proxy");
            return None;
        }
        tracing::info!(old = %live.boot, new = %boot, "the proxy's boot changed: attaching to the new one before leaving the old");
        let (seq, attached) = self.attach().await;
        match attached {
            Ok(attached) => {
                let fresh =
                    Live::start(attached, seq, &self.bridge.served, self.bridge.timing.conn);
                let old = std::mem::replace(live, fresh);
                tracing::info!(conn_seq = seq, boot = %live.boot, old_conn_seq = old.conn_seq, "moved to the new proxy; draining the old connection");
                self.reporter
                    .set(State::Attached, Some(seq), Some(&live.boot), None, None);
                let grace = self.bridge.timing.conn.drain_grace;
                tokio::spawn(old.drain_and_wait(grace));
                None
            }
            Err(f) if f.is_terminal() => Some(f),
            Err(f) => {
                tracing::warn!(error = %f, "could not attach to the new proxy; keeping the current connection");
                None
            }
        }
    }
}

/// Runs the bridge until `stop` turns true, it is revoked, or a clone of it
/// is attached.
pub async fn run(bridge: Bridge, stop: watch::Receiver<bool>) -> Outcome {
    let instance = BridgeInstanceId::generate();
    let names = bridge.served.names();
    let reporter = Reporter::new(
        bridge.status.clone(),
        instance,
        bridge.proxy.channel_name(),
        names.clone(),
    );
    let mut run = Run {
        bridge: &bridge,
        instance,
        seq: 0,
        names,
        reporter,
        stop,
    };
    tracing::info!(instance = %instance, channel = %bridge.proxy.channel_name(), "klav-bridge serving");
    let timing = bridge.timing;
    let mut attempt: u32 = 0;
    loop {
        if run.stopping() {
            run.reporter.set(State::Stopped, None, None, None, None);
            return Outcome::Stopped;
        }
        run.reporter
            .set(State::Connecting, Some(run.seq + 1), None, None, None);
        let mut stop = run.stop.clone();
        let (seq, attached) = tokio::select! {
            attached = run.attach() => attached,
            () = until_true(&mut stop) => {
                run.reporter.set(State::Stopped, None, None, None, None);
                return Outcome::Stopped;
            }
        };
        let (delay, why) = match attached {
            Ok(attached) => {
                // A `101` alone proves nothing: `attempt` starts over only
                // once the connection served for `stable`, so a proxy that
                // attaches and cuts at once still gets a growing backoff.
                let since = tokio::time::Instant::now();
                match run.session(attached, seq).await {
                    SessionEnd::Stopped => {
                        run.reporter.set(State::Stopped, None, None, None, None);
                        return Outcome::Stopped;
                    }
                    SessionEnd::Terminal(f) => return terminal(&run.reporter, &f),
                    SessionEnd::Ended(end) => {
                        if since.elapsed() >= timing.stable {
                            attempt = 0;
                            continue;
                        }
                        let delay = timing.backoff(attempt);
                        attempt = attempt.saturating_add(1);
                        (delay, format!("the connection ended: {end:?}"))
                    }
                }
            }
            Err(f) if f.is_terminal() => return terminal(&run.reporter, &f),
            Err(f) => {
                let delay = match &f {
                    Failure::Wait {
                        retry_after: Some(asked),
                        ..
                    } if !asked.is_zero() => timing.retry_after(*asked),
                    _ => timing.backoff(attempt),
                };
                attempt = attempt.saturating_add(1);
                match &f {
                    Failure::PqRequired(_) => {
                        tracing::error!(conn_seq = seq, error = %f, "refused a classical connection to the proxy");
                    }
                    _ => tracing::warn!(conn_seq = seq, error = %f, "attach failed"),
                }
                (delay, f.to_string())
            }
        };
        let retry_at = now_ms() + u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
        tracing::info!(
            wait_ms = delay.as_millis() as u64,
            "dialing the proxy again later"
        );
        run.reporter
            .set(State::Waiting, None, None, Some(retry_at), Some(why));
        let mut stop = run.stop.clone();
        tokio::select! {
            () = tokio::time::sleep(delay) => {}
            () = until_true(&mut stop) => {
                run.reporter.set(State::Stopped, None, None, None, None);
                return Outcome::Stopped;
            }
        }
    }
}

fn terminal(reporter: &Reporter, f: &Failure) -> Outcome {
    let (state, outcome) = match f {
        Failure::Revoked => (State::Revoked, Outcome::Revoked),
        _ => (State::Conflict, Outcome::Conflict),
    };
    tracing::error!(error = %f, "stopping for good: klav-bridge does not retry");
    reporter.set(state, None, None, None, Some(f.to_string()));
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Audit A15: the floor is 5 s and the ceiling grows 5 → 10 → 20 → 60 s.
    #[test]
    fn the_backoff_has_a_floor_and_full_jitter_up_to_its_ceiling() {
        let t = Timing::default();
        for (attempt, ceiling) in [(0, 5), (1, 10), (2, 20), (3, 60), (9, 60)] {
            for _ in 0..200 {
                let d = t.backoff(attempt);
                assert!(d >= Duration::from_secs(5), "{attempt}: {d:?}");
                assert!(d <= Duration::from_secs(ceiling), "{attempt}: {d:?}");
            }
        }
        // Jitter: not always the same wait.
        let waits: std::collections::BTreeSet<_> = (0..50).map(|_| t.backoff(3)).collect();
        assert!(waits.len() > 1);
        assert_eq!(
            t.retry_after(Duration::from_secs(1)),
            Duration::from_secs(5)
        );
        assert_eq!(
            t.retry_after(Duration::from_secs(30)),
            Duration::from_secs(30)
        );
        assert_eq!(
            t.retry_after(Duration::from_secs(86_400)),
            Duration::from_secs(300)
        );
    }

    #[test]
    fn terminal_outcomes_have_their_own_exit_codes() {
        assert_eq!(Outcome::Stopped.exit_code(), 0);
        assert_eq!(Outcome::Revoked.exit_code(), 5);
        assert_eq!(Outcome::Conflict.exit_code(), 3);
    }
}
