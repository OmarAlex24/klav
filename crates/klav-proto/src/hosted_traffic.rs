//! Daily traffic of Klav Cloud Sentinel (ADR 0063): the limit the operator
//! set for an account, the enclave's usage report and what the person's
//! devices read back. Never content: a byte count, a limit and the end of
//! the window.
//!
//! - The limit reaches only the account's hosted agent, in
//!   [`crate::agent::HostedProxyStatus::daily_traffic`] of `GET
//!   /v1/agent/me`. Anything the enclave can't read counts as absent, which
//!   is the enclave's default (10 GiB): unreadable input never raises it.
//! - The enclave reports with `PUT` [`PATH_HOSTED_TRAFFIC`]
//!   ([`HostedTrafficReport`]), signed like every agent request.
//! - The person's devices read the last report of each active hosted agent
//!   in [`crate::agent::HostedProxyStatus::traffic`] of `GET
//!   /v1/account/hosted-proxy` ([`HostedTrafficUsage`]).
//!
//! The usage is advisory: nothing reads it to allow or refuse anything.

use klav_core::ids::{AccountId, AgentId};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// `PUT`: the enclave's usage report of one account.
pub const PATH_HOSTED_TRAFFIC: &str = "/v1/agent/hosted-proxy/traffic";
/// The daily limit of an account the operator set none for, and of every
/// account when the server says nothing or something unreadable (10 GiB,
/// ADR 0058 §4).
pub const DEFAULT_DAILY_TRAFFIC_BYTES: u64 = 10 * 1024 * 1024 * 1024;
/// Version of [`HostedTrafficReport`].
pub const HOSTED_TRAFFIC_REPORT_VERSION: u32 = 1;
/// The window the enclave counts in (24 hours).
pub const TRAFFIC_WINDOW_MS: u64 = 24 * 60 * 60 * 1000;
/// A device shows no usage older than this (four missed reports).
pub const TRAFFIC_REPORT_MAX_AGE_MS: i64 = 20 * 60 * 1000;
/// How far ahead of the device's clock a report may be (the log
/// verifier's skew).
pub const TRAFFIC_REPORT_SKEW_MS: i64 = crate::audit::CLOCK_SKEW_MS;
/// Most reports `GET /v1/account/hosted-proxy` lists (one per active hosted
/// agent; an account has one, two while a reset is under way).
pub const MAX_TRAFFIC_REPORTS: usize = 8;
/// Largest byte count on the wire: the server keeps them as `BIGINT`.
pub const MAX_TRAFFIC_BYTES: u64 = i64::MAX as u64;

/// A daily traffic limit: a number of bytes, or none at all. On the wire,
/// `{"limit_bytes": N}` with `N > 0`, or `{"unlimited": true}`; never both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostedTrafficLimit {
    /// At most this many bytes, up and down, per window (never 0).
    Bytes(u64),
    /// No daily limit. Every other quota stays, and the enclave keeps
    /// counting.
    Unlimited,
}

impl HostedTrafficLimit {
    /// A finite limit, if `n` is one: greater than zero and at most
    /// [`MAX_TRAFFIC_BYTES`].
    #[must_use]
    pub fn bytes(n: u64) -> Option<Self> {
        (n > 0 && n <= MAX_TRAFFIC_BYTES).then_some(Self::Bytes(n))
    }

    /// The limit two wire fields name, if exactly one of them does.
    #[must_use]
    pub fn from_parts(limit_bytes: Option<u64>, unlimited: bool) -> Option<Self> {
        match (limit_bytes, unlimited) {
            (Some(n), false) => Self::bytes(n),
            (None, true) => Some(Self::Unlimited),
            _ => None,
        }
    }

    /// The bytes, or `None` when unlimited.
    #[must_use]
    pub fn limit_bytes(self) -> Option<u64> {
        match self {
            Self::Bytes(n) => Some(n),
            Self::Unlimited => None,
        }
    }

    /// Whether there is no daily limit.
    #[must_use]
    pub fn is_unlimited(self) -> bool {
        self == Self::Unlimited
    }
}

/// [`HostedTrafficLimit`]'s wire form.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitWire {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    limit_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    unlimited: bool,
}

impl Serialize for HostedTrafficLimit {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        LimitWire {
            limit_bytes: self.limit_bytes(),
            unlimited: self.is_unlimited(),
        }
        .serialize(s)
    }
}

impl<'de> Deserialize<'de> for HostedTrafficLimit {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let wire = LimitWire::deserialize(d)?;
        Self::from_parts(wire.limit_bytes, wire.unlimited).ok_or_else(|| {
            serde::de::Error::custom(
                "a daily traffic limit is {\"limit_bytes\": N} with N > 0, or {\"unlimited\": true}",
            )
        })
    }
}

/// One value read on its own: what doesn't parse as `T` is `Other`, so it
/// never makes the document around it unreadable.
#[derive(Deserialize)]
#[serde(untagged)]
enum Lenient<T> {
    Read(T),
    Other(serde::de::IgnoredAny),
}

impl<T> Lenient<T> {
    fn ok(self) -> Option<T> {
        match self {
            Self::Read(t) => Some(t),
            Self::Other(_) => None,
        }
    }
}

/// `deserialize_with` of [`crate::agent::HostedProxyStatus::daily_traffic`]:
/// never fails. A value that isn't exactly a [`HostedTrafficLimit`] reads as
/// absent, which the enclave enforces as its default.
pub(crate) fn lenient_limit<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<HostedTrafficLimit>, D::Error> {
    Ok(Lenient::<HostedTrafficLimit>::deserialize(d)?.ok())
}

/// `deserialize_with` of [`crate::agent::HostedProxyStatus::traffic`]: never
/// fails. An entry that doesn't parse is dropped, as is a value that isn't
/// an array, so a device always reads `entitled`.
pub(crate) fn lenient_usages<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Vec<HostedTrafficUsage>, D::Error> {
    Ok(Lenient::<Vec<Lenient<HostedTrafficUsage>>>::deserialize(d)?
        .ok()
        .unwrap_or_default()
        .into_iter()
        .filter_map(Lenient::ok)
        .take(MAX_TRAFFIC_REPORTS)
        .collect())
}

/// `PUT /v1/agent/hosted-proxy/traffic`: the enclave's report of one
/// account's usage, signed by the account's hosted agent. `account_id` and
/// `proxy_id` must be the account and the agent the signature authenticated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostedTrafficReport {
    /// [`HOSTED_TRAFFIC_REPORT_VERSION`].
    pub v: u32,
    /// The account.
    pub account_id: AccountId,
    /// Its hosted agent, which signs the request.
    pub proxy_id: AgentId,
    /// Bytes counted in the current window, up and down.
    pub used_bytes: u64,
    /// The limit enforced, absent only with `unlimited`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_bytes: Option<u64>,
    /// No daily limit is enforced.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unlimited: bool,
    /// How long until the window rolls (ms, `1..=`[`TRAFFIC_WINDOW_MS`]):
    /// relative, so the enclave's wall clock doesn't matter.
    pub resets_in_ms: u64,
}

impl HostedTrafficReport {
    /// A report of `used_bytes` under `limit`, rolling in `resets_in_ms`.
    #[must_use]
    pub fn new(
        account_id: AccountId,
        proxy_id: AgentId,
        used_bytes: u64,
        limit: HostedTrafficLimit,
        resets_in_ms: u64,
    ) -> Self {
        Self {
            v: HOSTED_TRAFFIC_REPORT_VERSION,
            account_id,
            proxy_id,
            used_bytes: used_bytes.min(MAX_TRAFFIC_BYTES),
            limit_bytes: limit.limit_bytes(),
            unlimited: limit.is_unlimited(),
            resets_in_ms: resets_in_ms.clamp(1, TRAFFIC_WINDOW_MS),
        }
    }

    /// The limit it reports, once [`Self::check_format`] accepts it.
    ///
    /// # Errors
    ///
    /// Why the server refuses it (`400`): another version, both or neither
    /// of `limit_bytes` and `unlimited`, a limit of zero, a byte count over
    /// [`MAX_TRAFFIC_BYTES`], or a window that isn't `1..=24 h`.
    pub fn check_format(&self) -> Result<HostedTrafficLimit, String> {
        if self.v != HOSTED_TRAFFIC_REPORT_VERSION {
            return Err(format!(
                "v must be {HOSTED_TRAFFIC_REPORT_VERSION}, not {}",
                self.v
            ));
        }
        if self.used_bytes > MAX_TRAFFIC_BYTES {
            return Err(format!("used_bytes must be at most {MAX_TRAFFIC_BYTES}"));
        }
        let limit = HostedTrafficLimit::from_parts(self.limit_bytes, self.unlimited).ok_or(
            "exactly one of limit_bytes (1 to 9223372036854775807) and unlimited: true is required",
        )?;
        if !(1..=TRAFFIC_WINDOW_MS).contains(&self.resets_in_ms) {
            return Err(format!(
                "resets_in_ms must be between 1 and {TRAFFIC_WINDOW_MS}"
            ));
        }
        Ok(limit)
    }
}

/// The last report of one hosted agent, as the server kept it, in
/// [`crate::agent::HostedProxyStatus::traffic`]. Advisory only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostedTrafficUsage {
    /// The account it is about; a device keeps only its session's.
    pub account_id: AccountId,
    /// The hosted agent that reported; a device keeps only the one its
    /// account's preferences name.
    pub proxy_id: AgentId,
    /// Bytes counted in the window, up and down.
    pub used_bytes: u64,
    /// The limit enforced, absent only with `unlimited`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_bytes: Option<u64>,
    /// No daily limit is enforced.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unlimited: bool,
    /// When the window rolls (Unix ms, the server's clock).
    pub resets_at_ms: i64,
    /// When the server received the report (Unix ms, its clock).
    pub reported_at_ms: i64,
}

impl HostedTrafficUsage {
    /// The limit it names, or `None` if it names both or neither.
    #[must_use]
    pub fn limit(&self) -> Option<HostedTrafficLimit> {
        HostedTrafficLimit::from_parts(self.limit_bytes, self.unlimited)
    }

    /// Whether a device may show it at `now_ms`: well formed, its window
    /// at most 24 hours after the report and not ended, received at most
    /// `max_age_ms` ago and not more than [`TRAFFIC_REPORT_SKEW_MS`] ahead
    /// of `now_ms`. Anything else is unknown, never zero.
    #[must_use]
    pub fn current_at(&self, now_ms: i64, max_age_ms: i64) -> bool {
        let window = self.resets_at_ms.saturating_sub(self.reported_at_ms);
        self.limit().is_some()
            && self.used_bytes <= MAX_TRAFFIC_BYTES
            && window > 0
            && window <= TRAFFIC_WINDOW_MS as i64
            && self.resets_at_ms > now_ms
            && self.reported_at_ms <= now_ms.saturating_add(TRAFFIC_REPORT_SKEW_MS)
            && now_ms.saturating_sub(self.reported_at_ms) <= max_age_ms
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_limit_is_bytes_or_unlimited_and_never_both() {
        let ten = HostedTrafficLimit::Bytes(10);
        assert_eq!(
            serde_json::to_value(ten).expect("json"),
            json!({"limit_bytes": 10})
        );
        assert_eq!(
            serde_json::to_value(HostedTrafficLimit::Unlimited).expect("json"),
            json!({"unlimited": true})
        );
        for good in [
            (json!({"limit_bytes": 10}), ten),
            (json!({"limit_bytes": 10, "unlimited": false}), ten),
            (json!({"unlimited": true}), HostedTrafficLimit::Unlimited),
        ] {
            assert_eq!(
                serde_json::from_value::<HostedTrafficLimit>(good.0.clone()).expect("reads"),
                good.1,
                "{}",
                good.0
            );
        }
        for bad in [
            json!({}),
            json!({"unlimited": false}),
            json!({"limit_bytes": 0}),
            json!({"limit_bytes": 10, "unlimited": true}),
            json!({"limit_bytes": -1}),
            json!({"limit_bytes": 1.5}),
            json!({"limit_bytes": "10"}),
            json!({"limit_bytes": u64::MAX}),
            json!({"unlimited": "true"}),
            json!({"unlimited": true, "plan": "x"}),
            json!("unlimited"),
            json!(null),
            json!(10),
        ] {
            assert!(
                serde_json::from_value::<HostedTrafficLimit>(bad.clone()).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_report_checks_its_format() {
        let account = AccountId::generate();
        let proxy = AgentId::generate();
        let report = HostedTrafficReport::new(
            account,
            proxy,
            5,
            HostedTrafficLimit::Bytes(10),
            TRAFFIC_WINDOW_MS,
        );
        assert_eq!(report.check_format(), Ok(HostedTrafficLimit::Bytes(10)));
        let wire = serde_json::to_value(&report).expect("json");
        assert_eq!(
            wire,
            json!({
                "v": 1, "account_id": account, "proxy_id": proxy, "used_bytes": 5,
                "limit_bytes": 10, "resets_in_ms": TRAFFIC_WINDOW_MS,
            })
        );
        let unlimited =
            HostedTrafficReport::new(account, proxy, 5, HostedTrafficLimit::Unlimited, 0);
        assert_eq!(unlimited.resets_in_ms, 1, "clamped into the window");
        assert_eq!(unlimited.check_format(), Ok(HostedTrafficLimit::Unlimited));
        assert_eq!(
            serde_json::to_value(&unlimited).expect("json")["unlimited"],
            json!(true)
        );
        let mut extra = wire.clone();
        extra["route"] = json!("/x");
        assert!(serde_json::from_value::<HostedTrafficReport>(extra).is_err());
        for broken in [
            HostedTrafficReport {
                v: 2,
                ..report.clone()
            },
            HostedTrafficReport {
                unlimited: true,
                ..report.clone()
            },
            HostedTrafficReport {
                limit_bytes: None,
                ..report.clone()
            },
            HostedTrafficReport {
                limit_bytes: Some(0),
                ..report.clone()
            },
            HostedTrafficReport {
                used_bytes: MAX_TRAFFIC_BYTES + 1,
                ..report.clone()
            },
            HostedTrafficReport {
                resets_in_ms: 0,
                ..report.clone()
            },
            HostedTrafficReport {
                resets_in_ms: TRAFFIC_WINDOW_MS + 1,
                ..report.clone()
            },
        ] {
            assert!(broken.check_format().is_err(), "{broken:?}");
        }
    }

    #[test]
    fn a_device_shows_only_a_current_well_formed_usage() {
        let now = 1_800_000_000_000_i64;
        let usage = HostedTrafficUsage {
            account_id: AccountId::generate(),
            proxy_id: AgentId::generate(),
            used_bytes: 7,
            limit_bytes: Some(10),
            unlimited: false,
            resets_at_ms: now + 3_600_000,
            reported_at_ms: now - 60_000,
        };
        assert!(usage.current_at(now, TRAFFIC_REPORT_MAX_AGE_MS));
        let unlimited = HostedTrafficUsage {
            limit_bytes: None,
            unlimited: true,
            ..usage.clone()
        };
        assert!(unlimited.current_at(now, TRAFFIC_REPORT_MAX_AGE_MS));
        for stale in [
            // Too old.
            HostedTrafficUsage {
                reported_at_ms: now - TRAFFIC_REPORT_MAX_AGE_MS - 1,
                ..usage.clone()
            },
            // Its window ended.
            HostedTrafficUsage {
                resets_at_ms: now,
                ..usage.clone()
            },
            // From the future.
            HostedTrafficUsage {
                reported_at_ms: now + TRAFFIC_REPORT_SKEW_MS + 1,
                resets_at_ms: now + TRAFFIC_REPORT_SKEW_MS + 2,
                ..usage.clone()
            },
            // A window longer than a day.
            HostedTrafficUsage {
                resets_at_ms: usage.reported_at_ms + TRAFFIC_WINDOW_MS as i64 + 1,
                ..usage.clone()
            },
            // No limit named, or both.
            HostedTrafficUsage {
                limit_bytes: None,
                ..usage.clone()
            },
            HostedTrafficUsage {
                unlimited: true,
                ..usage.clone()
            },
            HostedTrafficUsage {
                limit_bytes: Some(0),
                ..usage.clone()
            },
        ] {
            assert!(
                !stale.current_at(now, TRAFFIC_REPORT_MAX_AGE_MS),
                "{stale:?}"
            );
        }
    }
}
