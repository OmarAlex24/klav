//! Shared checks and refusals of the channel's signed attaches (private
//! bridges, ADR 0058 §2.3, and orchestrator callers, ADR 0059 §5.2).
//!
//! The role keeps its own client guidance; the parsing and answer shapes
//! live here once.

use axum::http::{HeaderMap, StatusCode, header};
use axum::response::Response;

use crate::channel::fixed;

/// A lock that keeps its contents after a panic, as the rest of the
/// proxy's in-memory state does.
pub(crate) fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Whether `headers` carry a browser's `Origin` or `Sec-Fetch-Site`.
pub(crate) fn from_a_browser(headers: &HeaderMap) -> bool {
    headers.contains_key(header::ORIGIN) || headers.contains_key("sec-fetch-site")
}

/// The one value of a header, if it has exactly one.
pub(crate) fn only<'a>(headers: &'a HeaderMap, name: &header::HeaderName) -> Option<&'a [u8]> {
    let mut all = headers.get_all(name).iter();
    match (all.next(), all.next()) {
        (Some(v), None) => Some(v.as_bytes()),
        _ => None,
    }
}

/// The `channel` of a query that names exactly that.
pub(crate) fn channel_of(query: Option<&str>) -> Option<&str> {
    query?.strip_prefix("channel=").filter(|v| !v.contains('&'))
}

/// Which client a signed attach belongs to. Only its retry guidance
/// differs; the refusals' shape is shared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttachClient {
    /// `klav-bridge`.
    Bridge,
    /// `klav caller up`.
    Caller,
}

impl AttachClient {
    fn next(self) -> &'static str {
        match self {
            Self::Bridge => "klav-bridge: retry with backoff, and stop on klav_bridge_revoked.",
            Self::Caller => "klav caller up: retry with backoff, and stop on klav_caller_revoked.",
        }
    }

    /// A coded attach refusal with this client's next step.
    pub(crate) fn refused(self, status: StatusCode, code: &'static str, message: &str) -> Response {
        fixed(status, code, message, self.next())
    }

    /// The wide `403 klav_not_allowed` attach refusal.
    pub(crate) fn not_allowed(self, message: &str) -> Response {
        self.refused(StatusCode::FORBIDDEN, "klav_not_allowed", message)
    }
}
