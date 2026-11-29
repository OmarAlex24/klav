//! Protocol 3.0's framing, by hand (ADR 0052 §9): a type byte and a
//! 32-bit big-endian length that counts itself, or, before startup, a
//! length and a code. Readers cap every message before reading its body;
//! builders write only what the proxy itself says. No `Debug` on a message:
//! bodies carry SQL, rows and, toward the database, the password.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt};

/// Largest message either way (ADR 0052 §13 #13): a `Bind` with its
/// parameters, a row. Larger closes the session.
pub(crate) const MAX_MESSAGE: usize = 16 << 20;
/// Largest startup packet, as PostgreSQL's own `MAX_STARTUP_PACKET_LENGTH`.
pub(crate) const MAX_STARTUP: usize = 10_000;

/// `SSLRequest`'s code.
pub(crate) const SSL_REQUEST: u32 = 80_877_103;
/// `GSSENCRequest`'s code.
pub(crate) const GSSENC_REQUEST: u32 = 80_877_104;
/// `CancelRequest`'s code.
pub(crate) const CANCEL_REQUEST: u32 = 80_877_102;
/// Protocol 3.0.
pub(crate) const PROTOCOL_3_0: u32 = 196_608;

/// One framed message: its type byte and its body (without the length).
pub(crate) struct Msg {
    pub(crate) tag: u8,
    pub(crate) body: Vec<u8>,
}

impl Msg {
    pub(crate) fn new(tag: u8, body: Vec<u8>) -> Self {
        Self { tag, body }
    }

    /// The bytes on the wire.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.body.len() + 5);
        out.push(self.tag);
        out.extend_from_slice(&((self.body.len() + 4) as u32).to_be_bytes());
        out.extend_from_slice(&self.body);
        out
    }
}

/// Why a read failed.
#[derive(Debug)]
pub(crate) enum ReadError {
    /// The other side closed or the transport failed.
    Io,
    /// A length below 4, or above the cap.
    Malformed,
    /// Over the cap.
    TooLarge,
}

impl From<io::Error> for ReadError {
    fn from(_: io::Error) -> Self {
        Self::Io
    }
}

/// Reads one framed message of at most `max` bytes of body.
pub(crate) async fn read_msg<R: AsyncRead + Unpin>(
    r: &mut R,
    max: usize,
) -> Result<Msg, ReadError> {
    let mut head = [0u8; 5];
    r.read_exact(&mut head).await?;
    let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    if len < 4 {
        return Err(ReadError::Malformed);
    }
    let body_len = len - 4;
    if body_len > max {
        return Err(ReadError::TooLarge);
    }
    let mut body = vec![0u8; body_len];
    r.read_exact(&mut body).await?;
    Ok(Msg { tag: head[0], body })
}

/// Reads one startup-phase packet (no type byte): its code and the rest.
pub(crate) async fn read_startup<R: AsyncRead + Unpin>(
    r: &mut R,
) -> Result<(u32, Vec<u8>), ReadError> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await?;
    let len = u32::from_be_bytes(len) as usize;
    if len < 8 {
        return Err(ReadError::Malformed);
    }
    if len > MAX_STARTUP {
        return Err(ReadError::TooLarge);
    }
    let mut rest = vec![0u8; len - 4];
    r.read_exact(&mut rest).await?;
    let code = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
    Ok((code, rest[4..].to_vec()))
}

/// A startup-phase packet: the length, the code and the body.
pub(crate) fn startup_packet(code: u32, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 8);
    out.extend_from_slice(&((body.len() + 8) as u32).to_be_bytes());
    out.extend_from_slice(&code.to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// A `StartupMessage` (3.0) with these parameters.
pub(crate) fn startup_message(params: &[(&str, &str)]) -> Vec<u8> {
    let mut body = Vec::new();
    for (k, v) in params {
        body.extend_from_slice(k.as_bytes());
        body.push(0);
        body.extend_from_slice(v.as_bytes());
        body.push(0);
    }
    body.push(0);
    startup_packet(PROTOCOL_3_0, &body)
}

/// Reads the `key\0value\0…\0` list of a `StartupMessage`. `None` when it
/// is not one: a missing terminator, a key without a value, a repeated
/// key, or a key or value that is not UTF-8.
pub(crate) fn startup_params(body: &[u8]) -> Option<Vec<(String, String)>> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut rest = body;
    loop {
        let (key, after) = cstr(rest)?;
        if key.is_empty() {
            return after.is_empty().then_some(out);
        }
        let (value, after) = cstr(after)?;
        let key = std::str::from_utf8(key).ok()?.to_owned();
        let value = std::str::from_utf8(value).ok()?.to_owned();
        if out.iter().any(|(k, _)| *k == key) {
            return None;
        }
        out.push((key, value));
        rest = after;
    }
}

/// A NUL-terminated string at the start of `b`, and what follows it.
pub(crate) fn cstr(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let end = b.iter().position(|&c| c == 0)?;
    Some((&b[..end], &b[end + 1..]))
}

/// A cursor over a message body.
pub(crate) struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(b: &'a [u8]) -> Self {
        Self { b }
    }

    pub(crate) fn cstr(&mut self) -> Option<&'a [u8]> {
        let (s, rest) = cstr(self.b)?;
        self.b = rest;
        Some(s)
    }

    pub(crate) fn u8(&mut self) -> Option<u8> {
        let (&v, rest) = self.b.split_first()?;
        self.b = rest;
        Some(v)
    }

    pub(crate) fn i16(&mut self) -> Option<i16> {
        let v = self.b.get(..2)?;
        let v = i16::from_be_bytes([v[0], v[1]]);
        self.b = &self.b[2..];
        Some(v)
    }

    pub(crate) fn i32(&mut self) -> Option<i32> {
        let v = self.b.get(..4)?;
        let v = i32::from_be_bytes([v[0], v[1], v[2], v[3]]);
        self.b = &self.b[4..];
        Some(v)
    }

    pub(crate) fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let v = self.b.get(..n)?;
        self.b = &self.b[n..];
        Some(v)
    }

    pub(crate) fn rest(&self) -> &'a [u8] {
        self.b
    }

    pub(crate) fn done(&self) -> bool {
        self.b.is_empty()
    }
}

/// A `Parse`: the statement's name, its text and the parameter types.
pub(crate) struct Parse<'a> {
    pub(crate) name: &'a [u8],
    pub(crate) sql: &'a [u8],
}

pub(crate) fn parse_parse(body: &[u8]) -> Option<Parse<'_>> {
    let mut r = Reader::new(body);
    let name = r.cstr()?;
    let sql = r.cstr()?;
    let n = usize::try_from(r.i16()?).ok()?;
    r.bytes(n.checked_mul(4)?)?;
    r.done().then_some(Parse { name, sql })
}

/// A `Bind`: the portal, the statement, the parameter format codes and
/// values (`None` for NULL).
pub(crate) struct Bind<'a> {
    pub(crate) portal: &'a [u8],
    pub(crate) statement: &'a [u8],
    pub(crate) formats: Vec<i16>,
    pub(crate) params: Vec<Option<&'a [u8]>>,
}

pub(crate) fn parse_bind(body: &[u8]) -> Option<Bind<'_>> {
    let mut r = Reader::new(body);
    let portal = r.cstr()?;
    let statement = r.cstr()?;
    let nf = usize::try_from(r.i16()?).ok()?;
    let mut formats = Vec::with_capacity(nf.min(1024));
    for _ in 0..nf {
        formats.push(r.i16()?);
    }
    let np = usize::try_from(r.i16()?).ok()?;
    let mut params = Vec::with_capacity(np.min(1024));
    for _ in 0..np {
        let len = r.i32()?;
        params.push(match len {
            -1 => None,
            n if n >= 0 => Some(r.bytes(usize::try_from(n).ok()?)?),
            _ => return None,
        });
    }
    let nr = usize::try_from(r.i16()?).ok()?;
    for _ in 0..nr {
        r.i16()?;
    }
    if !r.done() || formats.iter().any(|f| !matches!(f, 0 | 1)) {
        return None;
    }
    if !(formats.len() <= 1 || formats.len() == params.len()) {
        return None;
    }
    Some(Bind {
        portal,
        statement,
        formats,
        params,
    })
}

/// An `Execute`'s portal; `Describe`'s and `Close`'s kind and name.
pub(crate) fn parse_execute(body: &[u8]) -> Option<&[u8]> {
    let mut r = Reader::new(body);
    let portal = r.cstr()?;
    r.i32()?;
    r.done().then_some(portal)
}

pub(crate) fn parse_target(body: &[u8]) -> Option<(u8, &[u8])> {
    let mut r = Reader::new(body);
    let kind = r.u8()?;
    let name = r.cstr()?;
    (r.done() && matches!(kind, b'S' | b'P')).then_some((kind, name))
}

/// A `Query`'s text, without its NUL.
pub(crate) fn parse_query(body: &[u8]) -> Option<&[u8]> {
    let (sql, rest) = cstr(body)?;
    rest.is_empty().then_some(sql)
}

/// A `ParameterStatus`'s name and value.
pub(crate) fn parse_parameter_status(body: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut r = Reader::new(body);
    let name = r.cstr()?;
    let value = r.cstr()?;
    r.done().then_some((name, value))
}

/// The SQLSTATE of an `ErrorResponse` or `NoticeResponse`.
pub(crate) fn error_code(body: &[u8]) -> Option<String> {
    let mut r = Reader::new(body);
    loop {
        let field = r.u8()?;
        if field == 0 {
            return None;
        }
        let value = r.cstr()?;
        if field == b'C' {
            return std::str::from_utf8(value).ok().map(str::to_owned);
        }
    }
}

/// A `Query` the proxy sends itself.
pub(crate) fn query(sql: &str) -> Msg {
    let mut body = sql.as_bytes().to_vec();
    body.push(0);
    Msg::new(b'Q', body)
}

/// An `ErrorResponse` (or `NoticeResponse`) the proxy writes: severity,
/// SQLSTATE, message and an optional hint. Its texts are fixed strings
/// and names the person chose, never the database's words.
pub(crate) fn error_response(severity: &str, code: &str, message: &str, hint: Option<&str>) -> Msg {
    let mut body = Vec::new();
    let mut field = |tag: u8, text: &str| {
        body.push(tag);
        body.extend(text.bytes().filter(|&b| b != 0));
        body.push(0);
    };
    field(b'S', severity);
    field(b'V', severity);
    field(b'C', code);
    field(b'M', message);
    if let Some(h) = hint {
        field(b'H', h);
    }
    body.push(0);
    Msg::new(b'E', body)
}

/// `ReadyForQuery` with this transaction status (`I`, `T` or `E`).
pub(crate) fn ready(status: u8) -> Msg {
    Msg::new(b'Z', vec![status])
}

/// `AuthenticationOk`.
pub(crate) fn auth_ok() -> Msg {
    Msg::new(b'R', 0i32.to_be_bytes().to_vec())
}

/// `BackendKeyData`.
pub(crate) fn backend_key(pid: i32, key: i32) -> Msg {
    let mut body = pid.to_be_bytes().to_vec();
    body.extend_from_slice(&key.to_be_bytes());
    Msg::new(b'K', body)
}

/// `ParameterStatus`.
pub(crate) fn parameter_status(name: &[u8], value: &[u8]) -> Msg {
    let mut body = name.to_vec();
    body.push(0);
    body.extend_from_slice(value);
    body.push(0);
    Msg::new(b'S', body)
}

/// `NegotiateProtocolVersion`: 3.0, and the options it did not recognise.
pub(crate) fn negotiate(unrecognised: &[String]) -> Msg {
    let mut body = 0i32.to_be_bytes().to_vec();
    body.extend_from_slice(&(unrecognised.len() as i32).to_be_bytes());
    for o in unrecognised {
        body.extend_from_slice(o.as_bytes());
        body.push(0);
    }
    Msg::new(b'v', body)
}

/// A `PasswordMessage` or SASL message (`p`).
pub(crate) fn password_message(body: Vec<u8>) -> Msg {
    Msg::new(b'p', body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn frames_round_trip_and_caps_hold() {
        let m = Msg::new(b'Q', b"SELECT 1\0".to_vec());
        let bytes = m.encode();
        let got = read_msg(&mut bytes.as_slice(), 64).await.unwrap();
        assert_eq!((got.tag, got.body), (b'Q', b"SELECT 1\0".to_vec()));
        assert!(matches!(
            read_msg(&mut bytes.as_slice(), 4).await,
            Err(ReadError::TooLarge)
        ));
        let short = [b'Q', 0, 0, 0, 3];
        assert!(matches!(
            read_msg(&mut short.as_slice(), 64).await,
            Err(ReadError::Malformed)
        ));
    }

    #[tokio::test]
    async fn startup_packets_parse_strictly() {
        let pkt = startup_message(&[("user", "klav"), ("database", "app")]);
        let (code, body) = read_startup(&mut pkt.as_slice()).await.unwrap();
        assert_eq!(code, PROTOCOL_3_0);
        let params = startup_params(&body).unwrap();
        assert_eq!(params[1], ("database".into(), "app".into()));
        assert!(
            startup_params(b"user\0a\0user\0b\0\0").is_none(),
            "repeated key"
        );
        assert!(startup_params(b"user\0a\0").is_none(), "no terminator");
        assert!(
            startup_params(b"user\0\0\0").is_some(),
            "an empty value is a value"
        );
        assert!(
            startup_params(b"user\0\0").is_none(),
            "a value without the end"
        );
        assert!(
            startup_params(b"user\0a\0\0x").is_none(),
            "bytes after the end"
        );
        let huge = startup_packet(PROTOCOL_3_0, &vec![b'a'; MAX_STARTUP]);
        assert!(matches!(
            read_startup(&mut huge.as_slice()).await,
            Err(ReadError::TooLarge)
        ));
    }

    #[test]
    fn bind_and_parse_are_read_exactly() {
        let mut b = b"p\0s\0".to_vec();
        b.extend_from_slice(&1i16.to_be_bytes());
        b.extend_from_slice(&0i16.to_be_bytes());
        b.extend_from_slice(&2i16.to_be_bytes());
        b.extend_from_slice(&3i32.to_be_bytes());
        b.extend_from_slice(b"abc");
        b.extend_from_slice(&(-1i32).to_be_bytes());
        b.extend_from_slice(&0i16.to_be_bytes());
        let bind = parse_bind(&b).unwrap();
        assert_eq!(bind.portal, b"p");
        assert_eq!(bind.statement, b"s");
        assert_eq!(bind.formats, vec![0]);
        assert_eq!(bind.params, vec![Some(&b"abc"[..]), None]);
        let mut extra = b.clone();
        extra.push(0);
        assert!(parse_bind(&extra).is_none());
        let mut bad_len = b"p\0s\0".to_vec();
        bad_len.extend_from_slice(&0i16.to_be_bytes());
        bad_len.extend_from_slice(&1i16.to_be_bytes());
        bad_len.extend_from_slice(&(-2i32).to_be_bytes());
        assert!(parse_bind(&bad_len).is_none());

        let mut p = b"s1\0SELECT $1\0".to_vec();
        p.extend_from_slice(&1i16.to_be_bytes());
        p.extend_from_slice(&23i32.to_be_bytes());
        let parsed = parse_parse(&p).unwrap();
        assert_eq!((parsed.name, parsed.sql), (&b"s1"[..], &b"SELECT $1"[..]));
        assert!(parse_parse(&p[..p.len() - 1]).is_none());
    }

    #[test]
    fn error_responses_carry_their_code() {
        let e = error_response("ERROR", "42501", "no", Some("hint"));
        assert_eq!(e.tag, b'E');
        assert_eq!(error_code(&e.body).as_deref(), Some("42501"));
    }
}
