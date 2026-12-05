//! Expiry of temporary items (ADR 0056).
//!
//! `expires_at_ms` is a Unix timestamp in milliseconds. It is authenticated
//! inside the item's encrypted overview and details JSON; these helpers are
//! pure and contain no clock of their own, so tests and callers decide what
//! "now" is.

use thiserror::Error;

/// Shortest lifetime of a temporary item: one minute, in milliseconds.
pub const MIN_ITEM_TTL_MS: i64 = 60_000;
/// Longest lifetime of a temporary item: 365 days, in milliseconds.
pub const MAX_ITEM_TTL_MS: i64 = 365 * 24 * 60 * 60 * 1000;

/// Why an item expiry or TTL is not valid.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ItemExpiryError {
    /// The duration text does not parse.
    #[error("invalid TTL {0:?}: use 30m, 1h, 24h or 7d")]
    Ttl(String),
    /// The lifetime is outside the accepted bounds.
    #[error("a temporary item lasts from 1 minute to 365 days")]
    TtlRange,
    /// The expiry is not in the future.
    #[error("expires_at_ms must be after now")]
    NotInFuture,
    /// The plaintext expiry reported by the server is not exactly the
    /// expiry authenticated inside the item.
    #[error(
        "server expiry {server_reported:?} does not match the authenticated item expiry {authenticated:?}"
    )]
    ServerMismatch {
        /// `expires_at_ms` decrypted from the item (`None` for permanent).
        authenticated: Option<i64>,
        /// Plaintext `expires_at` reported by the server (`None` for NULL).
        server_reported: Option<i64>,
    },
}

/// Parses a human TTL for a temporary item (`30m`, `1h`, `24h`, `7d`, or
/// combinations such as `1d12h`) into milliseconds.
///
/// Units are `s`, `m`, `h` and `d`. The result must already be inside
/// [`MIN_ITEM_TTL_MS`]–[`MAX_ITEM_TTL_MS`]: parsing and range checking stay
/// together so no caller can accidentally accept `30s` or `400d`.
pub fn parse_ttl_ms(text: &str) -> Result<i64, ItemExpiryError> {
    let seconds =
        crate::duration::parse_seconds(text, &[('s', 1), ('m', 60), ('h', 3600), ('d', 86_400)])
            .ok_or_else(|| ItemExpiryError::Ttl(text.to_owned()))?;
    let millis = seconds
        .checked_mul(1000)
        .and_then(|ms| i64::try_from(ms).ok())
        .ok_or(ItemExpiryError::TtlRange)?;
    if (MIN_ITEM_TTL_MS..=MAX_ITEM_TTL_MS).contains(&millis) {
        Ok(millis)
    } else {
        Err(ItemExpiryError::TtlRange)
    }
}

/// Validates an expiry timestamp at creation or edit time.
///
/// The expiry must be strictly after `now_ms` and no more than 365 days
/// after it. An expiry exactly equal to `now_ms` is already expired and is
/// rejected.
pub fn validate_item_expiry(expires_at_ms: i64, now_ms: i64) -> Result<(), ItemExpiryError> {
    if expires_at_ms <= now_ms {
        return Err(ItemExpiryError::NotInFuture);
    }
    let ttl = i128::from(expires_at_ms) - i128::from(now_ms);
    if (i128::from(MIN_ITEM_TTL_MS)..=i128::from(MAX_ITEM_TTL_MS)).contains(&ttl) {
        Ok(())
    } else {
        Err(ItemExpiryError::TtlRange)
    }
}

/// Computes and validates the expiry timestamp for `ttl` counted from `now_ms`.
pub fn expiry_from_ttl(now_ms: i64, ttl: &str) -> Result<i64, ItemExpiryError> {
    let ttl_ms = parse_ttl_ms(ttl)?;
    let expires_at = now_ms
        .checked_add(ttl_ms)
        .ok_or(ItemExpiryError::TtlRange)?;
    validate_item_expiry(expires_at, now_ms)?;
    Ok(expires_at)
}

/// Whether an item with this authenticated expiry is expired at `now_ms`.
///
/// The boundary is inclusive: at `now_ms == expires_at_ms` the item is
/// expired. `None` is a permanent item and never expires.
pub fn is_expired(expires_at_ms: Option<i64>, now_ms: i64) -> bool {
    expires_at_ms.is_some_and(|expires| now_ms >= expires)
}

/// Checks that the server's plaintext expiry column exactly matches the
/// expiry authenticated inside the item.
///
/// Call this only with a server that implements ADR 0056 layer 2. On such a
/// server `None` means the SQL `NULL` of a permanent item, never omission of
/// the column; for a temporary item, `None` is a stripped expiry and fails.
pub fn check_server_expiry(
    authenticated: Option<i64>,
    server_reported: Option<i64>,
) -> Result<(), ItemExpiryError> {
    if authenticated == server_reported {
        Ok(())
    } else {
        Err(ItemExpiryError::ServerMismatch {
            authenticated,
            server_reported,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttl_strings_parse_in_range() {
        assert_eq!(parse_ttl_ms("30m"), Ok(1_800_000));
        assert_eq!(parse_ttl_ms("1h"), Ok(3_600_000));
        assert_eq!(parse_ttl_ms("8h"), Ok(28_800_000));
        assert_eq!(parse_ttl_ms("24h"), Ok(86_400_000));
        assert_eq!(parse_ttl_ms("7d"), Ok(604_800_000));
        assert_eq!(parse_ttl_ms("1d12h"), Ok(129_600_000));
        assert_eq!(parse_ttl_ms(" 90s "), Ok(90_000));
    }

    #[test]
    fn ttl_strings_reject_bad_syntax_and_range() {
        for bad in ["", "0", "1", "h", "1w", "1.5h", "-1h", "1h30"] {
            assert!(
                matches!(parse_ttl_ms(bad), Err(ItemExpiryError::Ttl(_))),
                "{bad}"
            );
        }
        for out_of_range in ["30s", "59s", "366d"] {
            assert_eq!(parse_ttl_ms(out_of_range), Err(ItemExpiryError::TtlRange));
        }
    }

    #[test]
    fn expiry_validation_bounds() {
        let now = 1_800_000_000_000;
        assert_eq!(validate_item_expiry(now + 60_000, now), Ok(()));
        assert_eq!(validate_item_expiry(now + MAX_ITEM_TTL_MS, now), Ok(()));
        assert_eq!(
            validate_item_expiry(now, now),
            Err(ItemExpiryError::NotInFuture)
        );
        assert_eq!(
            validate_item_expiry(now - 1, now),
            Err(ItemExpiryError::NotInFuture)
        );
        assert_eq!(
            validate_item_expiry(now + 59_999, now),
            Err(ItemExpiryError::TtlRange)
        );
        assert_eq!(
            validate_item_expiry(now + MAX_ITEM_TTL_MS + 1, now),
            Err(ItemExpiryError::TtlRange)
        );
    }

    #[test]
    fn expiry_from_ttl_composes_parse_and_validation() {
        let now = 1_800_000_000_000;
        assert_eq!(expiry_from_ttl(now, "1h"), Ok(now + 3_600_000));
        assert_eq!(
            expiry_from_ttl(i64::MAX - 10, "1h"),
            Err(ItemExpiryError::TtlRange)
        );
    }

    #[test]
    fn expired_boundary_is_inclusive() {
        let expires = 1_800_000_000_000;
        assert!(!is_expired(Some(expires), expires - 1));
        assert!(is_expired(Some(expires), expires));
        assert!(is_expired(Some(expires), expires + 1));
        assert!(!is_expired(None, i64::MAX));
    }

    #[test]
    fn server_expiry_must_match_exactly() {
        let expires = 1_800_000_000_000;
        assert_eq!(check_server_expiry(Some(expires), Some(expires)), Ok(()));
        assert_eq!(check_server_expiry(None, None), Ok(()));
        for (authenticated, server) in [
            (Some(expires), None),
            (Some(expires), Some(expires + 1)),
            (None, Some(expires)),
        ] {
            assert_eq!(
                check_server_expiry(authenticated, server),
                Err(ItemExpiryError::ServerMismatch {
                    authenticated,
                    server_reported: server,
                })
            );
        }
    }
}
