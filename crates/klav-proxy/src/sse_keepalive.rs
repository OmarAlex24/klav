//! Keepalives for a stream (`text/event-stream`) whose caller gets nothing
//! (ADR 0058 §4, T340): a comment, `: \n\n`, every
//! [`crate::proxy::SSE_KEEPALIVE`] without bytes for the caller, so every
//! hop on the way (the forwarder, a load balancer, NAT) sees bytes while a
//! model thinks.
//!
//! A comment goes out only between two events. [`Tracker`] follows the
//! bytes as they leave the proxy, after the redactor and after an MCP
//! profile's transform, so a keepalive never lands inside an event or a
//! line those emitted, whatever the provider's chunks or line ends. Bytes
//! the redactor still holds (a line not ended yet) have not left: a
//! keepalive before them is still between two events of what the caller
//! reads.
//!
//! Line ends are those of the WHATWG event stream format: CR LF, LF or CR
//! alone, with a CR LF split across two chunks still one line end. An event
//! ends at an empty line.

/// What a keepalive sends: an empty comment line and the empty line that
/// closes it, which dispatches nothing.
pub(crate) const KEEPALIVE: &[u8] = b": \n\n";

/// Where the bytes sent so far stand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    /// Before the first byte, or right after the empty line that ends an
    /// event: a comment may go out.
    AtBoundary,
    /// Inside an event (a field line sent, its empty line not yet) or
    /// inside a line: nothing may go out.
    InEvent,
}

/// Follows the bytes of a stream as they are sent, to say when a
/// keepalive may go out.
#[derive(Debug, Clone)]
pub(crate) struct Tracker {
    at: At,
    /// The last byte was a CR: an LF right after it is the same line end.
    after_cr: bool,
}

/// Where in a line the bytes stand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum At {
    /// At the start of a line that would be empty, so its line end would
    /// end nothing: no event is open.
    Boundary,
    /// At the start of a line, with an event open (the last line was not
    /// empty).
    LineStart,
    /// Inside a line.
    InLine,
}

impl Default for Tracker {
    fn default() -> Self {
        Self::new()
    }
}

impl Tracker {
    /// Before the first byte of a body.
    pub(crate) fn new() -> Self {
        Self {
            at: At::Boundary,
            after_cr: false,
        }
    }

    /// Takes the next bytes sent.
    pub(crate) fn push(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if std::mem::take(&mut self.after_cr) && b == b'\n' {
                // The LF of a CR LF: the line already ended at the CR.
                continue;
            }
            match b {
                b'\r' | b'\n' => {
                    self.at = match self.at {
                        At::InLine => At::LineStart,
                        // An empty line ends the open event, or ends nothing.
                        At::LineStart | At::Boundary => At::Boundary,
                    };
                    self.after_cr = b == b'\r';
                }
                _ => self.at = At::InLine,
            }
        }
    }

    /// Whether a keepalive may go out now.
    pub(crate) fn state(&self) -> State {
        match self.at {
            At::Boundary => State::AtBoundary,
            At::LineStart | At::InLine => State::InEvent,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn after(pieces: &[&[u8]]) -> State {
        let mut t = Tracker::new();
        for p in pieces {
            t.push(p);
        }
        t.state()
    }

    #[test]
    fn the_start_of_a_body_is_a_boundary() {
        assert_eq!(Tracker::new().state(), State::AtBoundary);
        assert_eq!(after(&[b""]), State::AtBoundary);
    }

    #[test]
    fn an_event_ends_with_an_empty_line_in_any_line_end() {
        for done in [
            &b"data: x\n\n"[..],
            b"data: x\r\n\r\n",
            b"data: x\r\r",
            b"data: x\r\n\n",
            b"data: x\n\r\n",
            b"data: x\n\r",
            b"data: x\r\n\r",
            b"event: message\ndata: x\nid: 1\n\n",
            b": comment\n\n",
            b"data: x\n\n\n\n",
        ] {
            assert_eq!(after(&[done]), State::AtBoundary, "{done:?}");
        }
    }

    #[test]
    fn inside_an_event_or_a_line_is_no_boundary() {
        for open in [
            &b"data: partial"[..],
            b"event: message\n",
            b"event: message\r\n",
            b"event: message\r",
            b"data: x\n\ndata: y",
            b"data: x\n\nevent: message\n",
            b"data: x\r\n\r\nid: 2\r\n",
            b":",
            b"\n\ndata",
        ] {
            assert_eq!(after(&[open]), State::InEvent, "{open:?}");
        }
    }

    /// A CR LF split across chunks is one line end: after `data: x\r`, the
    /// next chunk's LF does not make an empty line.
    #[test]
    fn a_split_cr_lf_is_one_line_end() {
        assert_eq!(after(&[b"data: x\r", b"\n"]), State::InEvent);
        assert_eq!(
            after(&[b"data: x\r", b"\n", b"\r", b"\n"]),
            State::AtBoundary
        );
        assert_eq!(after(&[b"data: x\r\n\r", b"\n"]), State::AtBoundary);
        assert_eq!(after(&[b"data: x\r\n", b"\r\n"]), State::AtBoundary);
        // A CR, then a CR in the next chunk: an empty line.
        assert_eq!(after(&[b"data: x\r", b"\r"]), State::AtBoundary);
        // The CR LF ends, then the next line starts.
        assert_eq!(after(&[b"data: x\r", b"\ndata: y"]), State::InEvent);
    }

    /// Every way of cutting a stream into chunks gives the same state as
    /// the whole stream at each cut.
    #[test]
    fn the_state_never_depends_on_the_chunks() {
        let stream: &[u8] =
            b"event: a\r\ndata: 1\r\n\r\n: c\n\ndata: 2\r\rid: 3\n\r\ndata: x\r\n\n\rdata";
        for cut in 0..=stream.len() {
            for cut2 in cut..=stream.len() {
                let mut chunked = Tracker::new();
                chunked.push(&stream[..cut]);
                chunked.push(&stream[cut..cut2]);
                let mut whole = Tracker::new();
                whole.push(&stream[..cut2]);
                assert_eq!(chunked.state(), whole.state(), "{cut} {cut2}");
                assert_eq!(chunked.after_cr, whole.after_cr, "{cut} {cut2}");
            }
        }
    }

    /// A keepalive at a boundary leaves the stream at a boundary, also
    /// after a lone CR whose LF may still come.
    #[test]
    fn a_keepalive_keeps_the_boundary() {
        for before in [&b""[..], b"data: x\n\n", b"data: x\r\r", b"data: x\r\n\r"] {
            let mut t = Tracker::new();
            t.push(before);
            assert_eq!(t.state(), State::AtBoundary);
            t.push(KEEPALIVE);
            assert_eq!(t.state(), State::AtBoundary);
            // An LF the provider sends next is an empty line there: still
            // between two events.
            t.push(b"\n");
            assert_eq!(t.state(), State::AtBoundary);
        }
    }
}
