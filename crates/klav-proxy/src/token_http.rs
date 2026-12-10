//! Shared zeroizing pieces of OAuth token-endpoint HTTP calls.

use axum::http::HeaderMap;
use zeroize::Zeroizing;

/// Largest body a token endpoint may answer.
pub(crate) const MAX_TOKEN_RESPONSE: usize = 64 * 1024;

/// A zeroizing owner for a token form or credential header inside `Bytes` /
/// `HeaderValue`. Cloning those byte handles clones only the reference: the
/// plaintext buffer is zeroed when the last handle goes.
pub(crate) struct ZeroedText(pub(crate) Zeroizing<String>);

impl AsRef<[u8]> for ZeroedText {
    fn as_ref(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

/// Shared bytes whose plaintext is zeroed when their last handle goes.
pub(crate) fn zeroed_bytes(text: Zeroizing<String>) -> bytes::Bytes {
    bytes::Bytes::from_owner(ZeroedText(text))
}

/// Whether a response's content type is JSON, parameters aside.
pub(crate) fn json_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/json"))
        })
}
