//! Each account's daily traffic, reported to the server (ADR 0063 §4).
//!
//! From the account's existing refresh task, never from a call: the first
//! tick after its proxy starts, then every [`REPORT_EVERY`], and sooner (at
//! most every [`REPORT_SOONEST`]) when the limit changes or the account
//! crosses 80 % or 100 % of it. A failed report is dropped: the next one
//! goes at its time, so a server that doesn't know the route (`404`) gets
//! one every [`REPORT_EVERY`].
//!
//! The report carries a byte count, the limit and how long until the window
//! rolls: no profile, host, path, sandbox or body. The enclave never reads
//! it back; it enforces only its own counters ([`super::quota`]).

use std::time::{Duration, Instant};

use klav_core::ids::{AccountId, AgentId};
use klav_proto::hosted_traffic::{HostedTrafficLimit, HostedTrafficReport, PATH_HOSTED_TRAFFIC};

use super::quota::{Quotas, TrafficSnapshot};
use crate::proxy::ProxyState;

/// A report at least this often while the account's proxy runs.
pub const REPORT_EVERY: Duration = Duration::from_secs(5 * 60);
/// A change of [`Band`] is reported no sooner than this after the last.
pub const REPORT_SOONEST: Duration = Duration::from_secs(60);

/// What makes a report worth sending sooner: the limit, and how much of a
/// finite one is used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Band {
    limit: HostedTrafficLimit,
    /// 0 under 80 %, 1 from 80 %, 2 from 100 % (always 0 when unlimited).
    level: u8,
}

impl Band {
    fn of(snap: &TrafficSnapshot) -> Self {
        let level = match snap.limit {
            HostedTrafficLimit::Unlimited => 0,
            HostedTrafficLimit::Bytes(cap) => {
                let used = u128::from(snap.used);
                let cap = u128::from(cap);
                if used >= cap {
                    2
                } else if used * 100 >= cap * 80 {
                    1
                } else {
                    0
                }
            }
        };
        Self {
            limit: snap.limit,
            level,
        }
    }
}

/// When one account's last report went, and what it said.
#[derive(Debug, Default)]
pub struct Reporter {
    last: Option<(Instant, Band)>,
}

impl Reporter {
    /// Whether a report of `snap` is due at `now`.
    fn due(&self, snap: &TrafficSnapshot, now: Instant) -> bool {
        match self.last {
            None => true,
            Some((at, band)) => {
                let since = now.saturating_duration_since(at);
                since >= REPORT_EVERY || (Band::of(snap) != band && since >= REPORT_SOONEST)
            }
        }
    }

    /// Sends the account's report if it is due at `now`. Never fails: a
    /// failure is logged by kind and the next report goes at its time.
    pub async fn tick(
        &mut self,
        state: &ProxyState,
        quotas: &Quotas,
        account: AccountId,
        agent: AgentId,
        now: Instant,
    ) {
        let snap = quotas.traffic(now);
        if !self.due(&snap, now) {
            return;
        }
        self.last = Some((now, Band::of(&snap)));
        send(state, account, agent, &snap).await;
    }
}

/// Sends `snap` as the account's report, signed by its hosted agent.
pub(crate) async fn send(
    state: &ProxyState,
    account: AccountId,
    agent: AgentId,
    snap: &TrafficSnapshot,
) {
    let report = HostedTrafficReport::new(
        account,
        agent,
        snap.used,
        snap.limit,
        u64::try_from(snap.resets_in.as_millis()).unwrap_or(u64::MAX),
    );
    if let Err(e) = state.put_signed(PATH_HOSTED_TRAFFIC, &report).await {
        tracing::debug!(
            kind = crate::proxy::redacted_kind(&e),
            "could not report an account's traffic; the next report goes at its time"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(used: u64, limit: HostedTrafficLimit) -> TrafficSnapshot {
        TrafficSnapshot {
            used,
            limit,
            resets_in: Duration::from_secs(3600),
        }
    }

    #[test]
    fn bands_follow_the_finite_limit_only() {
        let cap = HostedTrafficLimit::Bytes(100);
        assert_eq!(Band::of(&snap(79, cap)).level, 0);
        assert_eq!(Band::of(&snap(80, cap)).level, 1);
        assert_eq!(Band::of(&snap(99, cap)).level, 1);
        assert_eq!(Band::of(&snap(100, cap)).level, 2);
        assert_eq!(Band::of(&snap(u64::MAX, cap)).level, 2);
        let huge = HostedTrafficLimit::Bytes(u64::MAX);
        assert_eq!(Band::of(&snap(u64::MAX / 2, huge)).level, 0, "no overflow");
        let none = HostedTrafficLimit::Unlimited;
        assert_eq!(Band::of(&snap(u64::MAX, none)).level, 0);
    }

    /// The first tick reports; then every five minutes, and a crossing or a
    /// new limit sooner, but never twice within a minute.
    #[test]
    fn reports_are_paced() {
        let cap = HostedTrafficLimit::Bytes(100);
        let t0 = Instant::now();
        let mut r = Reporter::default();
        assert!(r.due(&snap(0, cap), t0));
        r.last = Some((t0, Band::of(&snap(0, cap))));
        let half_minute = t0 + Duration::from_secs(30);
        assert!(!r.due(&snap(10, cap), half_minute), "nothing changed");
        assert!(
            !r.due(&snap(90, cap), half_minute),
            "a crossing waits a minute"
        );
        let minute = t0 + REPORT_SOONEST;
        assert!(!r.due(&snap(10, cap), minute));
        assert!(r.due(&snap(90, cap), minute), "crossed 80 %");
        assert!(r.due(&snap(100, cap), minute), "spent");
        assert!(
            r.due(&snap(0, HostedTrafficLimit::Unlimited), minute),
            "a new limit"
        );
        assert!(
            r.due(&snap(10, cap), t0 + REPORT_EVERY),
            "the regular report"
        );
    }
}
