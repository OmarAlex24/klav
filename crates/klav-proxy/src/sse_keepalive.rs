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
//!
//! A parser drops a UTF-8 byte order mark only as the stream's very first
//! bytes. When a keepalive went out before the stream's own first byte, a
//! BOM the provider starts with would land mid-stream and spoil the first
//! field line, so [`Tracker::outgoing`] drops it then (also split across
//! chunks).

use bytes::Bytes;

/// What a keepalive sends: an empty comment line and the empty line that
/// closes it, which dispatches nothing.
pub(crate) const KEEPALIVE: &[u8] = b": \n\n";

/// The UTF-8 byte order mark.
const BOM: &[u8] = b"\xEF\xBB\xBF";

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
    lead: Lead,
}

/// Whether the stream's own bytes started, for its BOM.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Lead {
    /// Nothing sent yet: a BOM would still be the first bytes.
    Nothing,
    /// Only keepalives sent: the stream's first bytes so far, held while
    /// they may still be a BOM.
    AfterKeepalive(Vec<u8>),
    /// The stream's own bytes went out.
    Started,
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
            lead: Lead::Nothing,
        }
    }

    /// A keepalive went out.
    pub(crate) fn keepalive(&mut self) {
        self.push(KEEPALIVE);
        if self.lead == Lead::Nothing {
            self.lead = Lead::AfterKeepalive(Vec::new());
        }
    }

    /// The stream's next bytes, as they go out: after a keepalive that went
    /// first, without the BOM they start with. Empty while what came may
    /// still be a BOM (held until it is known).
    pub(crate) fn outgoing(&mut self, bytes: Bytes) -> Bytes {
        let out = match &mut self.lead {
            Lead::Started => bytes,
            Lead::Nothing => {
                if !bytes.is_empty() {
                    self.lead = Lead::Started;
                }
                bytes
            }
            Lead::AfterKeepalive(held) => {
                held.extend_from_slice(&bytes);
                if held.len() < BOM.len() && BOM.starts_with(held) {
                    return Bytes::new();
                }
                let mut held = std::mem::take(held);
                if held.starts_with(BOM) {
                    held.drain(..BOM.len());
                }
                self.lead = Lead::Started;
                Bytes::from(held)
            }
        };
        self.push(&out);
        out
    }

    /// The stream's last bytes: [`Tracker::outgoing`], and any it still
    /// held because they might have been a BOM.
    pub(crate) fn finish(&mut self, last: Vec<u8>) -> Vec<u8> {
        let mut out = Vec::from(self.outgoing(Bytes::from(last)));
        if let Lead::AfterKeepalive(held) = std::mem::replace(&mut self.lead, Lead::Started) {
            self.push(&held);
            out.extend_from_slice(&held);
        }
        out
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

    /// What the caller reads: `pieces` from the provider, after a keepalive
    /// when `early`.
    fn read(early: bool, pieces: &[&[u8]]) -> Vec<u8> {
        let mut t = Tracker::new();
        let mut out = Vec::new();
        if early {
            t.keepalive();
            out.extend_from_slice(KEEPALIVE);
        }
        let (last, rest) = pieces.split_last().expect("pieces");
        for p in rest {
            out.extend_from_slice(&t.outgoing(Bytes::copy_from_slice(p)));
        }
        out.extend_from_slice(&t.finish(last.to_vec()));
        out
    }

    /// Review of layer 4, A7: a stream that starts with a BOM, after a
    /// keepalive that went out before its first byte, parses as it does
    /// with no keepalive, whether the BOM comes whole or a byte a chunk.
    #[test]
    fn a_bom_after_an_early_keepalive_parses_as_without_it() {
        let stream: &[u8] = b"\xEF\xBB\xBFevent: message_start\ndata: {\"n\":1}\n\ndata: two\n\n";
        let events = crate::proxy::tests::sse_events;
        let plain = events(&read(false, &[stream]));
        assert_eq!(
            plain,
            vec![
                ("message_start".to_owned(), r#"{"n":1}"#.to_owned()),
                (String::new(), "two".to_owned()),
            ]
        );
        assert_eq!(read(false, &[stream]), stream, "no keepalive: untouched");
        let whole = read(true, &[stream]);
        assert_eq!(whole.strip_prefix(KEEPALIVE), Some(&stream[3..]));
        assert_eq!(events(&whole), plain);
        let bytewise: Vec<&[u8]> = stream.chunks(1).collect();
        assert_eq!(read(true, &bytewise), whole);
        let split = [&stream[..2], &stream[2..4], &stream[4..]];
        assert_eq!(read(true, &split), whole);
        // Only one BOM goes, and nothing that merely starts like one.
        assert_eq!(
            read(true, &[b"\xEF\xBB\xBF\xEF\xBB\xBFdata: x\n\n"]),
            b": \n\n\xEF\xBB\xBFdata: x\n\n"
        );
        assert_eq!(read(true, &[b"\xEF\xBB", b"x\n\n"]), b": \n\n\xEF\xBBx\n\n");
        // A stream that ends inside what might have been a BOM keeps it.
        assert_eq!(read(true, &[b"\xEF", b""]), b": \n\n\xEF");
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
