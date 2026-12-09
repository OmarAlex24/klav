//! The database side of a Postgres session (ADR 0052 §8 `direct`, §9.2):
//! TCP to the signed host after the proxy's own address check (or through
//! Klav Cloud's parent), `SSLRequest` and TLS with the host name checked,
//! SCRAM in `klav-core`, and the session's settings checked before the
//! sandbox sees a byte.
//!
//! The password goes only into SCRAM (or, with the profile's signed
//! opt-in, a cleartext answer inside verified TLS). It is never logged,
//! never in an error, and its buffers are zeroed.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use klav_core::crypto::scram::{Mechanism, ScramClient, tls_server_end_point};
use secrecy::{ExposeSecret, SecretString};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::rustls;
use zeroize::Zeroizing;

use super::wire::{self, Msg, ReadError};
use crate::channel::ChannelIo;
use crate::net::GuardedResolver;

/// How long connecting, TLS and authentication may take in all.
pub(crate) const OPEN_TIMEOUT: Duration = Duration::from_secs(30);
/// `statement_timeout`, pinned below the parent's 300 s relay idle
/// (ADR 0052 §9.2, §13 #7).
pub(crate) const STATEMENT_TIMEOUT_MS: u32 = 240_000;
/// The value `search_path` is pinned to: PostgreSQL's default.
pub(crate) const SEARCH_PATH: &str = "\"$user\",public";

/// A database role and its password, from a vault item. No `Debug`.
pub(crate) struct Credential {
    pub(crate) role: String,
    pub(crate) password: SecretString,
}

/// A Postgres profile's way to its database through a private bridge (ADR
/// 0058 §2.4): one `pg` stream to its target for each connection. The
/// bridge, not the host name, decides where the bytes go.
pub(crate) trait BridgeDial: Send + Sync {
    /// A new stream to the target.
    fn open(
        &self,
    ) -> futures_util::future::BoxFuture<'_, Result<Box<dyn ChannelIo>, UpstreamError>>;
}

/// How the proxy reaches a database host.
#[derive(Clone)]
pub(crate) enum Dialer {
    /// TCP to the addresses the proxy's own resolver checked: public only
    /// (ADR 0036 §6, the SSRF defence).
    Direct(Arc<GuardedResolver>),
    /// An HTTP `CONNECT host:port` through this address: Klav Cloud's
    /// bridge to `klav-nitro-parent`'s egress, which resolves the name and
    /// refuses every address that is not public (ADR 0051 §1.2).
    #[cfg_attr(not(feature = "enclave"), allow(dead_code))]
    Egress(SocketAddr),
    /// Through a private bridge to the profile's target (`PgTransport::
    /// Bridge`, ADR 0058 §2.4): never resolved or dialed here.
    Bridge(Arc<dyn BridgeDial>),
}

/// Where and how a session goes upstream.
#[derive(Clone)]
pub(crate) struct Upstream {
    pub(crate) dialer: Dialer,
    /// The TLS configuration for `verify-full`: TLS 1.3 or 1.2, aws-lc-rs,
    /// the system's roots (or a test CA).
    pub(crate) tls: Arc<rustls::ClientConfig>,
}

/// Why the database side failed. Never the database's own words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UpstreamError {
    /// The host resolved to a non-public address, or not at all.
    Address,
    /// TCP, the parent's egress or TLS failed, or it took too long.
    Unreachable,
    /// The database answered `N` to `SSLRequest` on a `verify-full` profile.
    NoTls,
    /// TLS failed: the certificate or the host name did not verify.
    Tls,
    /// It asked for MD5.
    Md5,
    /// It asked for cleartext without the profile's opt-in over verified TLS.
    Cleartext,
    /// It asked for a method Klav does not speak (GSS, SSPI, Kerberos).
    Method,
    /// SCRAM failed: no mechanism, iterations off the cap, a bad server
    /// signature.
    Scram,
    /// It refused the credential (its SQLSTATE).
    Refused(String),
    /// A setting the proxy pins was not as pinned after authentication.
    Settings,
    /// A message out of protocol.
    Protocol,
    /// `northflank-addon`: the info call was refused, failed, or its answer
    /// did not parse.
    Discovery,
    /// `northflank-addon`: the info call named a tunnel host the Northflank
    /// profile's signed `tunnel.hosts` do not match (T286), or not a bare
    /// host name.
    TunnelHost,
    /// `northflank-addon`: no running instance exposes the signed port.
    NoInstance,
    /// `northflank-addon` with `verify-full`: the info call gave no valid
    /// internal host name for the pod, so there is no name to check the
    /// addon's certificate for inside the tunnel. Fails closed, never in
    /// plaintext.
    TunnelTls,
    /// `northflank-addon`: the tunnel did not open (the refusal's code).
    Tunnel(&'static str),
}

impl UpstreamError {
    /// SQLSTATE and message toward the sandbox.
    pub(crate) fn answer(&self) -> (&'static str, String) {
        match self {
            Self::Address => (
                "08001",
                "Klav: the database's host name resolves to an address the proxy never connects to (private, loopback or metadata)".into(),
            ),
            Self::Unreachable => ("08001", "Klav: the database did not answer".into()),
            Self::NoTls => (
                "08001",
                "Klav: the database refused TLS, and this profile requires verify-full".into(),
            ),
            Self::Tls => (
                "08001",
                "Klav: the database's TLS certificate did not verify for its host name".into(),
            ),
            Self::Md5 => (
                "28000",
                "Klav: the database asks for MD5; switch the role to SCRAM".into(),
            ),
            Self::Cleartext => (
                "28000",
                "Klav: the database asks for a cleartext password, which this profile does not allow".into(),
            ),
            Self::Method => (
                "28000",
                "Klav: the database asks for an authentication method Klav does not use; use SCRAM-SHA-256".into(),
            ),
            Self::Scram => (
                "28000",
                "Klav: SCRAM authentication with the database failed".into(),
            ),
            Self::Refused(code) => (
                "28000",
                format!("Klav: the database refused the profile's credential (SQLSTATE {code})"),
            ),
            Self::Settings => (
                "55000",
                "Klav: the database session did not keep the settings Klav pins (read-only, UTF8, standard strings)".into(),
            ),
            Self::Protocol => (
                "08P01",
                "Klav: the database broke the protocol".into(),
            ),
            Self::Discovery => (
                "08001",
                "Klav: Northflank's port-forwarding info call for the addon failed or was refused".into(),
            ),
            Self::TunnelHost => (
                "08001",
                "Klav: Northflank named a tunnel host that the Northflank profile's signed tunnel hosts do not include; re-sign the grant with that host to use it".into(),
            ),
            Self::NoInstance => (
                "08001",
                "Klav: no running instance of the Northflank addon exposes the profile's port".into(),
            ),
            Self::TunnelTls => (
                "08001",
                "Klav: Northflank's info call gave no valid internal host name for the addon's instance, so its TLS certificate cannot be checked (verify-full); the session was not opened".into(),
            ),
            Self::Tunnel(code) => (
                "08001",
                format!("Klav: the Northflank addon's tunnel did not open ({code})"),
            ),
        }
    }
}

/// The settings every session starts with (ADR 0052 §9.2, §9.3): the
/// approved-write role's connection alone leaves read-only off.
fn options(read_only: bool) -> String {
    format!(
        "-c default_transaction_read_only={} -c statement_timeout={STATEMENT_TIMEOUT_MS} -c search_path={SEARCH_PATH} -c standard_conforming_strings=on",
        if read_only { "on" } else { "off" }
    )
}

/// The `SET LOCAL`s that pin a transaction's settings when the session's
/// own cannot be (a transaction-mode pooler): the values `options` asks
/// for, so a session reads the same either way.
fn set_local() -> String {
    format!(
        "SET LOCAL statement_timeout = {STATEMENT_TIMEOUT_MS}; SET LOCAL search_path = {SEARCH_PATH}"
    )
}

/// The proxy's own start of a read-only transaction, in per-transaction
/// mode (ADR 0052 §9.3): `READ ONLY` and the pinned settings.
pub(crate) fn begin_read_only() -> String {
    format!("BEGIN TRANSACTION READ ONLY; {}", set_local())
}

/// Makes the transaction the sandbox's own `BEGIN` opened the proxy's, in
/// per-transaction mode: `READ ONLY` and the pinned settings, before any
/// statement of the sandbox's runs in it.
pub(crate) fn pin_read_only_transaction() -> String {
    format!("SET TRANSACTION READ ONLY; {}", set_local())
}

/// The proxy's own start of an approved write's transaction, in
/// per-transaction mode: the same settings as a read.
pub(crate) fn begin_read_write() -> String {
    format!("BEGIN TRANSACTION READ WRITE; {}", set_local())
}

/// How Layer A holds on a read-only connection (ADR 0052 §9.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadOnlyMode {
    /// The session's default is `READ ONLY` (startup `options` took): every
    /// transaction is read-only at PostgreSQL itself.
    Session,
    /// The startup `options` did not take (a transaction-mode pooler, such
    /// as Northflank's Postgres addon or PgBouncer): the proxy runs every
    /// read in its own `BEGIN TRANSACTION READ ONLY` with `SET LOCAL`.
    PerTransaction,
}

/// An authenticated database connection, settings checked.
pub(crate) struct Opened {
    pub(crate) io: Box<dyn ChannelIo>,
    /// The `ParameterStatus` values it reported, in order.
    pub(crate) params: Vec<(Vec<u8>, Vec<u8>)>,
    /// Its `BackendKeyData`, for cancels.
    pub(crate) key: Option<(i32, i32)>,
    /// Whether it reports `default_transaction_read_only` (PostgreSQL 14
    /// and later): else the proxy asks with `SHOW` (ADR 0052 §15).
    pub(crate) reports_read_only: bool,
    /// How read-only holds on it. Always [`ReadOnlyMode::Session`] for the
    /// approved-write role's connection.
    pub(crate) mode: ReadOnlyMode,
    /// `dblink` and `postgres_fdw`, if installed (risk 117).
    pub(crate) remote_extensions: Vec<String>,
}

/// How a connection reaches its database.
pub(crate) enum Via<'a> {
    /// `direct`: TCP (or the parent's egress), `SSLRequest` and TLS with
    /// the host name checked.
    Direct { host: &'a str, port: u16 },
    /// `northflank-addon`: a tunnel already open, whose WebSocket TLS was
    /// verified for the signed tunnel host. With `tls_host` (`verify-full`),
    /// `SSLRequest` and TLS run inside it, the certificate checked for that
    /// name (the pod's internal host name); with `None` (`tls: none`), the
    /// startup goes in the tunnel as is.
    Tunnel {
        io: Box<dyn ChannelIo>,
        tls_host: Option<String>,
    },
}

/// What a connection needs.
pub(crate) struct OpenAsk<'a> {
    pub(crate) via: Via<'a>,
    pub(crate) database: &'a str,
    pub(crate) credential: &'a Credential,
    pub(crate) allow_cleartext: bool,
    /// `false` only for the approved-write role's own connection.
    pub(crate) read_only: bool,
    /// The client's `DateStyle`, `TimeZone` and `extra_float_digits`.
    pub(crate) extra: &'a [(String, String)],
}

/// Opens, authenticates and checks a connection, within [`OPEN_TIMEOUT`].
pub(crate) async fn open(up: &Upstream, ask: OpenAsk<'_>) -> Result<Opened, UpstreamError> {
    tokio::time::timeout(OPEN_TIMEOUT, open_inner(up, ask))
        .await
        .unwrap_or(Err(UpstreamError::Unreachable))
}

async fn open_inner(up: &Upstream, ask: OpenAsk<'_>) -> Result<Opened, UpstreamError> {
    let (mut io, end_point) = match ask.via {
        Via::Direct { host, port } => connect_tls(up, host, port).await?,
        Via::Tunnel {
            io,
            tls_host: Some(host),
        } => upgrade_tls(up, io, &host).await?,
        // No channel binding: SCRAM-SHA-256 without `-PLUS`.
        Via::Tunnel { io, tls_host: None } => (io, None),
    };
    let opts = options(ask.read_only);
    let mut params: Vec<(&str, &str)> = vec![
        ("user", ask.credential.role.as_str()),
        ("database", ask.database),
        ("application_name", "klav-proxy"),
        ("client_encoding", "UTF8"),
        ("options", opts.as_str()),
    ];
    for (k, v) in ask.extra {
        params.push((k.as_str(), v.as_str()));
    }
    io.write_all(&wire::startup_message(&params))
        .await
        .map_err(|_| UpstreamError::Unreachable)?;
    authenticate(
        &mut io,
        ask.credential,
        end_point.as_deref(),
        ask.allow_cleartext,
    )
    .await?;
    let (params, key) = until_ready(&mut io).await?;
    let get = |name: &[u8]| {
        params
            .iter()
            .find(|(k, _)| k.as_slice() == name)
            .map(|(_, v)| v.as_slice())
    };
    if get(b"standard_conforming_strings") != Some(b"on")
        || get(b"client_encoding") != Some(b"UTF8")
    {
        return Err(UpstreamError::Settings);
    }
    let want: &[u8] = if ask.read_only { b"on" } else { b"off" };
    let reported = get(b"default_transaction_read_only").map(<[u8]>::to_vec);
    let reports_read_only = reported.is_some();
    let session_holds = match reported {
        Some(v) => v == want,
        // Before PostgreSQL 14 it is not reported (ADR 0052 §15).
        None => show_read_only(&mut io).await?.as_deref() == Some(want),
    };
    let mode = match (session_holds, ask.read_only) {
        (true, _) => ReadOnlyMode::Session,
        // The approved-write role's connection has no other way.
        (false, false) => return Err(UpstreamError::Settings),
        // The startup `options` were dropped on the way (a transaction-mode
        // pooler): read-only holds per transaction, once proved here.
        (false, true) => ReadOnlyMode::PerTransaction,
    };
    let rows = match mode {
        ReadOnlyMode::Session => simple(&mut io, REMOTE_EXTENSIONS).await?,
        ReadOnlyMode::PerTransaction => probe_per_transaction(&mut io).await?,
    };
    let remote_extensions = rows
        .into_iter()
        .filter_map(|r| r.into_iter().next().flatten())
        .filter_map(|v| String::from_utf8(v).ok())
        .collect();
    Ok(Opened {
        io,
        params,
        key,
        reports_read_only,
        mode,
        remote_extensions,
    })
}

const REMOTE_EXTENSIONS: &str = "SELECT extname FROM pg_catalog.pg_extension WHERE extname IN ('dblink', 'postgres_fdw') ORDER BY 1";

/// Proves, fail-closed, that the proxy's own transaction holds Layer A on
/// a connection whose startup `options` did not take (ADR 0052 §9.3): in
/// one `BEGIN TRANSACTION READ ONLY` with the `SET LOCAL`s, PostgreSQL
/// must say the transaction is read-only with the pinned values, and the
/// remote-extension query runs there too; then `ROLLBACK`, idle again.
/// The extension query's rows.
async fn probe_per_transaction(
    io: &mut Box<dyn ChannelIo>,
) -> Result<Vec<Vec<Option<Vec<u8>>>>, UpstreamError> {
    let settings = |_| UpstreamError::Settings;
    let (_, status) = own(io, &begin_read_only()).await.map_err(settings)?;
    if status != b'T' {
        return Err(UpstreamError::Settings);
    }
    let (rows, _) = own(
        io,
        "SELECT pg_catalog.current_setting('transaction_read_only'), pg_catalog.current_setting('standard_conforming_strings'), pg_catalog.current_setting('statement_timeout'), pg_catalog.current_setting('search_path')",
    )
    .await
    .map_err(settings)?;
    // PostgreSQL shows 240000 ms as `4min` and the path with a space.
    let want: [&[u8]; 4] = [b"on", b"on", b"4min", b"\"$user\", public"];
    let row = rows.first().ok_or(UpstreamError::Settings)?;
    if rows.len() != 1
        || row.len() != want.len()
        || row
            .iter()
            .zip(want)
            .any(|(got, w)| got.as_deref() != Some(w))
    {
        return Err(UpstreamError::Settings);
    }
    let (extensions, status) = own(io, REMOTE_EXTENSIONS).await.map_err(settings)?;
    if status != b'T' {
        return Err(UpstreamError::Settings);
    }
    let (_, status) = own(io, "ROLLBACK").await.map_err(settings)?;
    if status != b'I' {
        return Err(UpstreamError::Settings);
    }
    Ok(extensions)
}

/// One simple query of the proxy's own: its rows and the `ReadyForQuery`
/// status. An `ErrorResponse` is `Err(None)`; a broken connection or
/// protocol `Err(Some(_))`.
async fn own(
    io: &mut Box<dyn ChannelIo>,
    sql: &str,
) -> Result<(Vec<Vec<Option<Vec<u8>>>>, u8), Option<UpstreamError>> {
    io.write_all(&wire::query(sql).encode())
        .await
        .map_err(|_| Some(UpstreamError::Unreachable))?;
    let mut rows = Vec::new();
    let mut failed = false;
    loop {
        let m = read(io).await.map_err(Some)?;
        match m.tag {
            b'T' | b'C' | b'N' | b'I' | b'S' => {}
            b'D' => rows.push(data_row(&m.body).ok_or(Some(UpstreamError::Protocol))?),
            b'E' => failed = true,
            b'Z' => {
                return match (failed, m.body.first()) {
                    (false, Some(&s)) => Ok((rows, s)),
                    _ => Err(None),
                };
            }
            _ => return Err(Some(UpstreamError::Protocol)),
        }
    }
}

/// `SHOW default_transaction_read_only` on an idle connection.
pub(crate) async fn show_read_only(
    io: &mut Box<dyn ChannelIo>,
) -> Result<Option<Vec<u8>>, UpstreamError> {
    let rows = simple(io, "SHOW default_transaction_read_only").await?;
    Ok(rows
        .into_iter()
        .next()
        .and_then(|r| r.into_iter().next().flatten()))
}

/// TCP (or the parent's egress), then `SSLRequest` and TLS with the host
/// name checked. The `tls-server-end-point` data of the certificate, when
/// its signature algorithm defines one.
async fn connect_tls(
    up: &Upstream,
    host: &str,
    port: u16,
) -> Result<(Box<dyn ChannelIo>, Option<Vec<u8>>), UpstreamError> {
    let io = dial_io(&up.dialer, host, port).await?;
    upgrade_tls(up, io, host).await
}

/// A connection to `host:port` through `dialer`: TCP, or a private
/// bridge's stream (where `host` and `port` only name the database).
pub(crate) async fn dial_io(
    dialer: &Dialer,
    host: &str,
    port: u16,
) -> Result<Box<dyn ChannelIo>, UpstreamError> {
    match dialer {
        Dialer::Bridge(bridge) => bridge.open().await,
        _ => Ok(Box::new(dial(dialer, host, port).await?)),
    }
}

/// `SSLRequest` on `io`, a fresh connection (TCP, or a Northflank tunnel),
/// then TLS with the certificate checked for `host` against `up.tls`'s
/// roots. The `tls-server-end-point` data of the certificate, when its
/// signature algorithm defines one. `N` is [`UpstreamError::NoTls`]: never
/// a fallback to plaintext.
pub(crate) async fn upgrade_tls(
    up: &Upstream,
    mut io: Box<dyn ChannelIo>,
    host: &str,
) -> Result<(Box<dyn ChannelIo>, Option<Vec<u8>>), UpstreamError> {
    io.write_all(&wire::startup_packet(wire::SSL_REQUEST, &[]))
        .await
        .map_err(|_| UpstreamError::Unreachable)?;
    let mut answer = [0u8; 1];
    io.read_exact(&mut answer)
        .await
        .map_err(|_| UpstreamError::Unreachable)?;
    match answer[0] {
        b'S' => {}
        b'N' => return Err(UpstreamError::NoTls),
        _ => return Err(UpstreamError::Protocol),
    }
    let name =
        rustls::pki_types::ServerName::try_from(host.to_owned()).map_err(|_| UpstreamError::Tls)?;
    let tls = tokio_rustls::TlsConnector::from(Arc::clone(&up.tls))
        .connect(name, io)
        .await
        .map_err(|_| UpstreamError::Tls)?;
    let end_point = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .and_then(|c| tls_server_end_point(c.as_ref()));
    Ok((Box::new(tls), end_point))
}

/// A TCP connection to `host:port` through `dialer`.
pub(crate) async fn dial(
    dialer: &Dialer,
    host: &str,
    port: u16,
) -> Result<tokio::net::TcpStream, UpstreamError> {
    match dialer {
        Dialer::Direct(resolver) => {
            let addrs = resolver
                .resolve_checked(host)
                .await
                .map_err(|_| UpstreamError::Address)?;
            for ip in addrs {
                if let Ok(Ok(s)) = tokio::time::timeout(
                    crate::net::CONNECT_TIMEOUT,
                    tokio::net::TcpStream::connect(SocketAddr::new(ip, port)),
                )
                .await
                {
                    let _ = s.set_nodelay(true);
                    return Ok(s);
                }
            }
            Err(UpstreamError::Unreachable)
        }
        Dialer::Egress(bridge) => {
            let mut s = tokio::time::timeout(
                crate::net::CONNECT_TIMEOUT,
                tokio::net::TcpStream::connect(bridge),
            )
            .await
            .map_err(|_| UpstreamError::Unreachable)?
            .map_err(|_| UpstreamError::Unreachable)?;
            let head = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
            s.write_all(head.as_bytes())
                .await
                .map_err(|_| UpstreamError::Unreachable)?;
            // Byte by byte up to the blank line: nothing after it is read.
            let mut got = Vec::new();
            while !got.ends_with(b"\r\n\r\n") {
                if got.len() > 4096 {
                    return Err(UpstreamError::Unreachable);
                }
                let mut b = [0u8; 1];
                s.read_exact(&mut b)
                    .await
                    .map_err(|_| UpstreamError::Unreachable)?;
                got.push(b[0]);
            }
            let status = got.split(|b| *b == b' ').nth(1).unwrap_or_default();
            if status == b"200" {
                let _ = s.set_nodelay(true);
                return Ok(s);
            }
            // The parent names its refusal (`klav-egress: address_refused`).
            if got
                .windows(b"address_refused".len())
                .any(|w| w == b"address_refused")
            {
                Err(UpstreamError::Address)
            } else {
                Err(UpstreamError::Unreachable)
            }
        }
        // Never TCP: [`dial_io`] opens a bridge's stream.
        Dialer::Bridge(_) => Err(UpstreamError::Unreachable),
    }
}

/// The authentication exchange, up to `AuthenticationOk`.
pub(crate) async fn authenticate(
    io: &mut Box<dyn ChannelIo>,
    credential: &Credential,
    end_point: Option<&[u8]>,
    allow_cleartext: bool,
) -> Result<(), UpstreamError> {
    let mut scram: Option<ScramClient> = None;
    let mut awaiting = None;
    let mut verified = false;
    loop {
        let m = read(io).await?;
        match m.tag {
            b'R' => {}
            b'E' => {
                return Err(UpstreamError::Refused(
                    wire::error_code(&m.body).unwrap_or_else(|| "XX000".into()),
                ));
            }
            b'v' | b'N' => continue,
            _ => return Err(UpstreamError::Protocol),
        }
        let mut r = wire::Reader::new(&m.body);
        let kind = r.i32().ok_or(UpstreamError::Protocol)?;
        match kind {
            0 => {
                // `AuthenticationOk`: after SASL, only once the server's
                // signature verified; with no challenge, `trust`.
                if scram.is_some() || (awaiting.is_some() && !verified) {
                    return Err(UpstreamError::Scram);
                }
                if awaiting.is_none() && !verified {
                    tracing::info!(
                        "the database let the proxy's role in without a password (trust)"
                    );
                }
                return Ok(());
            }
            3 => {
                // Only over verified TLS, with the profile's signed opt-in.
                if !allow_cleartext {
                    return Err(UpstreamError::Cleartext);
                }
                let mut body =
                    Zeroizing::new(credential.password.expose_secret().as_bytes().to_vec());
                body.push(0);
                let msg = Zeroizing::new(wire::password_message(body.to_vec()).encode());
                io.write_all(&msg)
                    .await
                    .map_err(|_| UpstreamError::Unreachable)?;
                verified = true;
            }
            5 => return Err(UpstreamError::Md5),
            10 => {
                let mut offered = Vec::new();
                while let Some(name) = r.cstr() {
                    if name.is_empty() {
                        break;
                    }
                    offered.push(std::str::from_utf8(name).map_err(|_| UpstreamError::Protocol)?);
                }
                let mechanism =
                    Mechanism::choose(&offered, end_point).map_err(|_| UpstreamError::Scram)?;
                let client = ScramClient::new("", &credential.password, mechanism)
                    .map_err(|_| UpstreamError::Scram)?;
                let first = client.client_first();
                let mut body = client.mechanism_name().as_bytes().to_vec();
                body.push(0);
                body.extend_from_slice(&(first.len() as i32).to_be_bytes());
                body.extend_from_slice(first.as_bytes());
                io.write_all(&wire::password_message(body).encode())
                    .await
                    .map_err(|_| UpstreamError::Unreachable)?;
                scram = Some(client);
            }
            11 => {
                let client = scram.take().ok_or(UpstreamError::Protocol)?;
                let (next, final_msg) = client
                    .handle_server_first(r.rest())
                    .map_err(|_| UpstreamError::Scram)?;
                let msg =
                    Zeroizing::new(wire::password_message(final_msg.as_bytes().to_vec()).encode());
                io.write_all(&msg)
                    .await
                    .map_err(|_| UpstreamError::Unreachable)?;
                awaiting = Some(next);
            }
            12 => {
                let next = awaiting.take().ok_or(UpstreamError::Protocol)?;
                next.verify_server_final(r.rest())
                    .map_err(|_| UpstreamError::Scram)?;
                // The next `AuthenticationOk` is believed.
                verified = true;
            }
            _ => return Err(UpstreamError::Method),
        }
    }
}

/// Reads `ParameterStatus`, `BackendKeyData` and notices up to the first
/// `ReadyForQuery`.
pub(crate) async fn until_ready(
    io: &mut Box<dyn ChannelIo>,
) -> Result<(Vec<(Vec<u8>, Vec<u8>)>, Option<(i32, i32)>), UpstreamError> {
    let mut params = Vec::new();
    let mut key = None;
    loop {
        let m = read(io).await?;
        match m.tag {
            b'S' => {
                let (k, v) =
                    wire::parse_parameter_status(&m.body).ok_or(UpstreamError::Protocol)?;
                params.retain(|(n, _): &(Vec<u8>, Vec<u8>)| n.as_slice() != k);
                params.push((k.to_vec(), v.to_vec()));
            }
            b'K' => {
                let mut r = wire::Reader::new(&m.body);
                key = Some((
                    r.i32().ok_or(UpstreamError::Protocol)?,
                    r.i32().ok_or(UpstreamError::Protocol)?,
                ));
            }
            b'N' => {}
            b'Z' if m.body == b"I" => return Ok((params, key)),
            b'E' => {
                return Err(UpstreamError::Refused(
                    wire::error_code(&m.body).unwrap_or_else(|| "XX000".into()),
                ));
            }
            _ => return Err(UpstreamError::Protocol),
        }
    }
}

/// One simple query of the proxy's own on an idle connection: its rows
/// (text columns, `None` for NULL). An error is a protocol failure.
pub(crate) async fn simple(
    io: &mut Box<dyn ChannelIo>,
    sql: &str,
) -> Result<Vec<Vec<Option<Vec<u8>>>>, UpstreamError> {
    io.write_all(&wire::query(sql).encode())
        .await
        .map_err(|_| UpstreamError::Unreachable)?;
    let mut rows = Vec::new();
    let mut failed = false;
    loop {
        let m = read(io).await?;
        match m.tag {
            b'T' | b'C' | b'N' | b'I' | b'S' => {}
            b'D' => rows.push(data_row(&m.body).ok_or(UpstreamError::Protocol)?),
            b'E' => failed = true,
            b'Z' => {
                return if failed {
                    Err(UpstreamError::Protocol)
                } else {
                    Ok(rows)
                };
            }
            _ => return Err(UpstreamError::Protocol),
        }
    }
}

/// A `DataRow`'s columns.
pub(crate) fn data_row(body: &[u8]) -> Option<Vec<Option<Vec<u8>>>> {
    let mut r = wire::Reader::new(body);
    let n = usize::try_from(r.i16()?).ok()?;
    let mut out = Vec::with_capacity(n.min(1600));
    for _ in 0..n {
        let len = r.i32()?;
        out.push(match len {
            -1 => None,
            l if l >= 0 => Some(r.bytes(usize::try_from(l).ok()?)?.to_vec()),
            _ => return None,
        });
    }
    r.done().then_some(out)
}

async fn read(io: &mut Box<dyn ChannelIo>) -> Result<Msg, UpstreamError> {
    wire::read_msg(io, wire::MAX_MESSAGE)
        .await
        .map_err(|e| match e {
            ReadError::Io => UpstreamError::Unreachable,
            _ => UpstreamError::Protocol,
        })
}

/// Sends a `CancelRequest` for the database's own key, on a fresh
/// connection with the same checks (ADR 0052 §9.1). Errors are dropped,
/// as PostgreSQL's own cancels are.
pub(crate) async fn cancel(up: &Upstream, host: &str, port: u16, pid: i32, key: i32) {
    let run = async {
        let (io, _) = connect_tls(up, host, port).await?;
        cancel_on(io, pid, key).await;
        Ok::<(), UpstreamError>(())
    };
    let _ = tokio::time::timeout(OPEN_TIMEOUT, run).await;
}

/// Sends a `CancelRequest` on `io`, a fresh connection, and waits briefly
/// for the server to close it.
pub(crate) async fn cancel_on(mut io: Box<dyn ChannelIo>, pid: i32, key: i32) {
    let run = async {
        let mut body = pid.to_be_bytes().to_vec();
        body.extend_from_slice(&key.to_be_bytes());
        io.write_all(&wire::startup_packet(wire::CANCEL_REQUEST, &body))
            .await
            .map_err(|_| UpstreamError::Unreachable)?;
        let _ = io.flush().await;
        // The server closes after reading it.
        let mut sink = [0u8; 1];
        let _ = tokio::time::timeout(Duration::from_secs(5), io.read(&mut sink)).await;
        Ok::<(), UpstreamError>(())
    };
    let _ = tokio::time::timeout(OPEN_TIMEOUT, run).await;
}

/// The production TLS configuration toward databases: TLS 1.3 or 1.2
/// (ADR 0052 §8), the aws-lc-rs provider (never `ring`), and the system's
/// root certificates; the host name is checked by `rustls`.
pub(crate) fn tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    let mut roots = rustls::RootCertStore::empty();
    let found = rustls_native_certs::load_native_certs();
    for cert in found.certs {
        let _ = roots.add(cert);
    }
    if roots.is_empty() {
        return Err("no root certificates for the database's TLS".into());
    }
    config_with(roots)
}

/// A TLS configuration trusting only `roots`.
pub(crate) fn config_with(
    roots: rustls::RootCertStore,
) -> Result<Arc<rustls::ClientConfig>, String> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| format!("database TLS: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::oneshot;

    use super::*;

    /// A TLS 1.3-only Postgres shim with the shared test fixture certificate:
    /// it answers `SSLRequest`, completes TLS and reports the negotiated group.
    async fn serve_tls13_fixture() -> (u16, oneshot::Receiver<Option<rustls::NamedGroup>>) {
        let cert = rustls::pki_types::CertificateDer::from(
            include_bytes!("../../tests/fixtures/leaf.der").to_vec(),
        );
        let key =
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                include_bytes!("../../tests/fixtures/leaf.key.der").to_vec(),
            ));
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("fixture cert");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("local addr").port();
        let (tx, rx) = oneshot::channel();
        tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.expect("accept");
            let mut ssl_request = [0u8; 8];
            tcp.read_exact(&mut ssl_request).await.expect("SSLRequest");
            assert_eq!(
                ssl_request.as_slice(),
                wire::startup_packet(wire::SSL_REQUEST, &[]).as_slice()
            );
            tcp.write_all(b"S").await.expect("SSLAnswer");
            let tls = acceptor.accept(tcp).await.expect("tls handshake");
            let group = tls
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|group| group.name());
            tx.send(group).expect("send group");
        });
        (port, rx)
    }

    /// `upgrade_tls` and the production `config_with` constructor negotiate
    /// the hybrid group when the database speaks TLS 1.3. Only the trust root
    /// is the test fixture's; the TLS provider and versions are production's.
    #[tokio::test]
    async fn postgres_tls_negotiates_the_hybrid_post_quantum_group() {
        let (port, group) = serve_tls13_fixture().await;
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(
                include_bytes!("../../tests/fixtures/ca.der").to_vec(),
            ))
            .expect("fixture CA");
        let upstream = Upstream {
            dialer: Dialer::Egress(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port)),
            tls: config_with(roots).expect("tls config"),
        };
        let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .expect("connect");
        let (_io, end_point) = upgrade_tls(&upstream, Box::new(tcp), "upstream.test")
            .await
            .expect("upgrade TLS");
        assert!(end_point.is_some());
        assert_eq!(group.await, Ok(Some(rustls::NamedGroup::X25519MLKEM768)));
    }

    #[test]
    fn the_session_options_pin_what_the_adr_says() {
        let ro = options(true);
        assert!(ro.contains("-c default_transaction_read_only=on"));
        assert!(ro.contains("-c statement_timeout=240000"));
        assert!(ro.contains("-c search_path=\"$user\",public"));
        assert!(ro.contains("-c standard_conforming_strings=on"));
        assert!(options(false).contains("-c default_transaction_read_only=off"));
        // No space inside a value: the server splits `options` on spaces.
        for part in ro.split(' ').filter(|p| *p != "-c") {
            assert!(part.contains('='), "{part}");
        }
    }

    #[test]
    fn data_rows_are_read_exactly() {
        let mut b = 2i16.to_be_bytes().to_vec();
        b.extend_from_slice(&2i32.to_be_bytes());
        b.extend_from_slice(b"on");
        b.extend_from_slice(&(-1i32).to_be_bytes());
        assert_eq!(data_row(&b), Some(vec![Some(b"on".to_vec()), None]));
        assert_eq!(data_row(&b[..b.len() - 1]), None);
    }
}
