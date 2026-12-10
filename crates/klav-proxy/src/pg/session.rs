//! One Postgres session, sandbox to database (ADR 0052 §9): a strict
//! state machine that speaks protocol 3.0 as a server toward the sandbox
//! and as a client toward the database. Anything unexpected closes the
//! session with an `ErrorResponse`.
//!
//! - **Startup** (§9.1): `SSLRequest` and `GSSENCRequest` get `N` (the
//!   channel is already pinned TLS 1.3); a `CancelRequest` is mapped from
//!   the proxy's own key to the database's and sent on a fresh connection,
//!   an unknown key dropped; a `StartupMessage` is 3.0 (a later minor gets
//!   `NegotiateProtocolVersion`), names one of the profile's databases and
//!   only the allowed parameters. The sandbox gets `AuthenticationOk` once
//!   the database side is open: it never has, nor sends, the password.
//! - **Layer A** (§9.3): every transaction is read-only at PostgreSQL
//!   itself; the pinned settings are watched in `ParameterStatus` and a
//!   flip closes the session. A server that does not report
//!   `default_transaction_read_only` (before PostgreSQL 14) is asked with
//!   `SHOW` after every approved write (§15). Behind a transaction-mode
//!   pooler, which drops the startup `options`, it holds per transaction:
//!   every read runs in the proxy's own `BEGIN TRANSACTION READ ONLY` with
//!   `SET LOCAL`, and no transaction control may leave it.
//! - **Layer B** (§9.4, §9.5): every Simple Query and every `Parse` is
//!   classified; `read` goes through, a pinned setting is refused and never
//!   approvable, `FunctionCall` is refused, and any other class is an
//!   access of its own, held up to 2 minutes for the person.
//! - **Approved writes** (§9.3, §9.6): only outside a transaction block,
//!   with no transaction control inside, in the proxy's own
//!   `BEGIN READ WRITE … COMMIT` (or on the write role's own connection),
//!   then back to read-only.
//! - **Redaction** (§9.2): every message from the database is scanned for
//!   the password and re-framed with it replaced.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use klav_core::crypto::pg::PgStatement;
use klav_core::ids::SandboxId;
use klav_core::policy::SqlClass;
use klav_sdk::Redactor;
use secrecy::ExposeSecret;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, WriteHalf};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

use super::access::{PgAccess, PgTarget, Refused, SessionAsk, StatementAsk};
use super::classify::{
    Classification, MAX_STATEMENT_BYTES, TxnControl, classify_bytes, txn_control,
};
use super::northflank::{Found, Tunnels};
use super::upstream::{self, Credential, OpenAsk, ReadOnlyMode, Upstream, UpstreamError, Via};
use super::wire::{self, Msg, ReadError};
use crate::channel::ChannelIo;
use crate::cuts::{CutHandle, CutReason};
use crate::tunnel::Outside;

/// The session's limits (ADR 0052 §9.2, §9.5, §13 #4, #7, #13).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    /// A session with no message from the sandbox this long closes (`57P05`).
    pub(crate) idle: Duration,
    /// The longest a session lives.
    pub(crate) max: Duration,
    /// The empty query toward the database while the sandbox is idle.
    pub(crate) keepalive: Duration,
    /// The session's access is asked again this often (Q6 (a)).
    pub(crate) recheck: Duration,
    /// How long the startup packets may take.
    pub(crate) startup: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            idle: Duration::from_secs(15 * 60),
            max: Duration::from_secs(8 * 3600),
            keepalive: Duration::from_secs(60),
            recheck: Duration::from_secs(60),
            startup: Duration::from_secs(10),
        }
    }
}

/// Statements a sandbox may send in a minute, over all its sessions.
pub(crate) const STATEMENTS_PER_MINUTE: usize = 600;
/// Sessions a sandbox may open in a minute.
pub(crate) const SESSIONS_PER_MINUTE: usize = 60;
/// Largest group of extended-protocol messages held up to its `Sync`.
const MAX_GROUP: usize = wire::MAX_MESSAGE;

/// The startup parameters a sandbox may send that go on to the database
/// (ADR 0052 §9.1, §13 #7).
const PASSED_PARAMS: [&str; 3] = ["DateStyle", "TimeZone", "extra_float_digits"];

/// The settings watched in `ParameterStatus`: a flip closes the session.
const WATCHED: [&[u8]; 3] = [
    b"default_transaction_read_only",
    b"standard_conforming_strings",
    b"client_encoding",
];

type Window = Mutex<HashMap<SandboxId, VecDeque<Instant>>>;

/// Per-sandbox rolling one-minute counters: statements and sessions.
#[derive(Default)]
pub(crate) struct Rates {
    statements: Window,
    sessions: Window,
}

impl Rates {
    fn take(map: &Window, sandbox: SandboxId, cap: usize, n: usize) -> bool {
        let now = Instant::now();
        let minute = Duration::from_secs(60);
        let mut map = map.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, q| q.back().is_some_and(|t| now.duration_since(*t) < minute));
        let q = map.entry(sandbox).or_default();
        while q.front().is_some_and(|t| now.duration_since(*t) >= minute) {
            q.pop_front();
        }
        if q.len() + n > cap {
            return false;
        }
        q.extend(std::iter::repeat_n(now, n));
        true
    }

    /// Takes `n` statements of `sandbox`'s minute, or none.
    pub(crate) fn statements(&self, sandbox: SandboxId, n: usize) -> bool {
        n == 0 || Self::take(&self.statements, sandbox, STATEMENTS_PER_MINUTE, n)
    }

    /// Takes one session of `sandbox`'s minute.
    pub(crate) fn session(&self, sandbox: SandboxId) -> bool {
        Self::take(&self.sessions, sandbox, SESSIONS_PER_MINUTE, 1)
    }
}

/// Where a cancel goes: the database's own key and its address.
#[derive(Clone)]
struct CancelTarget {
    route: Route,
    pid: i32,
    key: i32,
}

/// How a session's connections reach its database.
#[derive(Clone)]
enum Route {
    /// `direct`: this host and port.
    Direct(String, u16),
    /// `northflank-addon`: a fresh tunnel to the pod the session's info
    /// call found (each one its own access), and, under `verify-full`, the
    /// pod's internal host name its certificate is checked for inside it.
    Tunnel {
        tunnels: Arc<dyn Tunnels>,
        found: Found,
        tls_host: Option<String>,
    },
    /// `bridge` (ADR 0058 §2.4): a fresh stream through the private
    /// bridge for each connection; with `tls`, `SSLRequest` and TLS inside
    /// it, checked for `host` against `up`'s roots (`verify-full`) or the
    /// signed pin (`pinned-spki`); without, the startup goes in the stream
    /// as is (`none`: SCRAM still keeps the password off the wire).
    Bridge {
        up: Upstream,
        host: String,
        tls: bool,
    },
}

/// The nominal port of a database behind a bridge: the bridge's target
/// decides the real one.
const BRIDGE_PORT: u16 = 5432;

impl Route {
    /// How its connections are made: the session's own, or the bridge's.
    fn upstream<'a>(&'a self, session: &'a Upstream) -> &'a Upstream {
        match self {
            Self::Bridge { up, .. } => up,
            _ => session,
        }
    }

    /// A fresh connection's way to the database.
    async fn via(&self) -> Result<Via<'_>, UpstreamError> {
        match self {
            Self::Direct(host, port) => Ok(Via::Direct { host, port: *port }),
            Self::Bridge {
                host, tls: true, ..
            } => Ok(Via::Direct {
                host,
                port: BRIDGE_PORT,
            }),
            Self::Bridge {
                up,
                host,
                tls: false,
            } => Ok(Via::Tunnel {
                io: upstream::dial_io(&up.dialer, host, BRIDGE_PORT).await?,
                tls_host: None,
            }),
            Self::Tunnel {
                tunnels,
                found,
                tls_host,
            } => Ok(Via::Tunnel {
                io: tunnels.open(found).await?,
                tls_host: tls_host.clone(),
            }),
        }
    }
}

/// The proxy's cancel keys (ADR 0052 §9.1, T296): random, per sandbox,
/// mapped to the database's. A key from another sandbox, or one no
/// session holds, is dropped.
#[derive(Default)]
pub(crate) struct Cancels {
    map: Mutex<HashMap<(SandboxId, i32, i32), CancelTarget>>,
}

impl Cancels {
    fn insert(&self, sandbox: SandboxId, target: CancelTarget) -> (i32, i32) {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let (pid, key) = random_key();
            if let std::collections::hash_map::Entry::Vacant(v) = map.entry((sandbox, pid, key)) {
                v.insert(target);
                return (pid, key);
            }
        }
    }

    fn remove(&self, sandbox: SandboxId, pid: i32, key: i32) {
        self.map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&(sandbox, pid, key));
    }

    fn get(&self, sandbox: SandboxId, pid: i32, key: i32) -> Option<CancelTarget> {
        self.map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(sandbox, pid, key))
            .cloned()
    }

    /// How many keys are held (tests).
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.map.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// A random process ID (positive) and key, from `klav-core`.
fn random_key() -> (i32, i32) {
    let r = klav_core::crypto::random::array::<8>();
    (
        i32::from_be_bytes([r[0] & 0x7f, r[1], r[2], r[3]]).max(1),
        i32::from_be_bytes([r[4], r[5], r[6], r[7]]),
    )
}

/// What a session takes from the proxy that hosts it.
pub(crate) trait Host: Send + Sync {
    /// A long-lived place for the sandbox (8 per sandbox, 32 per proxy, the
    /// account's quota in Klav Cloud), held while the session lives.
    fn take_slot(&self, sandbox: SandboxId) -> Option<Box<dyn Send>>;
    /// Registers the session to be cut when the sandbox ends or the person
    /// pauses (T295): before the access and before the database.
    fn register_cut(&self, sandbox: SandboxId) -> CutHandle;
    /// What a session found of `dblink` and `postgres_fdw` in `database`
    /// at its start (risk 117), for the forwarder's status.
    fn report_extensions(&self, _profile: &str, _database: &str, _extensions: &[String]) {}
}

/// Everything one session needs.
pub(crate) struct Ctx {
    pub(crate) profile: PgTarget,
    pub(crate) sandbox: SandboxId,
    pub(crate) access: Arc<dyn PgAccess>,
    pub(crate) upstream: Upstream,
    /// A `northflank-addon` profile's tunnels (ADR 0052 §8); `None` for
    /// `direct`.
    pub(crate) tunnels: Option<Arc<dyn Tunnels>>,
    /// A `bridge` profile's way through its private bridge (ADR 0058
    /// §2.4); `None` for every other transport.
    pub(crate) bridge: Option<Arc<dyn upstream::BridgeDial>>,
    pub(crate) host: Arc<dyn Host>,
    pub(crate) cancels: Arc<Cancels>,
    pub(crate) rates: Arc<Rates>,
    pub(crate) limits: Limits,
    /// When the sandbox ends.
    pub(crate) expiry: Option<Instant>,
}

/// Runs a session on `client` (the upgraded channel stream) to its end.
pub(crate) async fn run<C>(client: C, ctx: Ctx, outside: watch::Receiver<Option<Outside>>)
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut client = client;
    let started = std::time::Instant::now();
    let profile = ctx.profile.name.clone();
    let sandbox = ctx.sandbox;
    match startup(&mut client, &ctx).await {
        Startup::Session(s) => {
            let mut s = *s;
            let end = s.serve(client, &ctx, outside).await;
            let t = &s.tally;
            // Counts, bytes and time: never SQL (ADR 0052 §9.6).
            tracing::info!(
                profile,
                sandbox = %sandbox,
                end,
                secs = started.elapsed().as_secs(),
                reads = t.read,
                approved = t.approved,
                refused = t.refused,
                up_bytes = t.up,
                down_bytes = t.down,
                "postgres session closed"
            );
        }
        Startup::Done(end) => {
            tracing::debug!(profile, sandbox = %sandbox, end, "postgres connection ended");
        }
    }
}

enum Startup {
    Session(Box<Session>),
    Done(&'static str),
}

/// A `FATAL` to the sandbox, then the end.
async fn fatal<W: AsyncWrite + Unpin>(w: &mut W, code: &str, message: &str) {
    let _ = w
        .write_all(&wire::error_response("FATAL", code, message, None).encode())
        .await;
    let _ = w.flush().await;
    let _ = w.shutdown().await;
}

async fn startup<C>(client: &mut C, ctx: &Ctx) -> Startup
where
    C: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut negotiations = 0;
    let (code, body) = loop {
        let read = tokio::time::timeout(ctx.limits.startup, wire::read_startup(client)).await;
        let Ok(Ok((code, body))) = read else {
            return Startup::Done("startup_unreadable");
        };
        match code {
            wire::SSL_REQUEST | wire::GSSENC_REQUEST if negotiations < 2 && body.is_empty() => {
                negotiations += 1;
                if client.write_all(b"N").await.is_err() {
                    return Startup::Done("closed");
                }
            }
            wire::CANCEL_REQUEST => {
                cancel(&body, ctx).await;
                return Startup::Done("cancel");
            }
            _ => break (code, body),
        }
    };
    if code >> 16 != 3 {
        fatal(client, "0A000", "Klav: only protocol 3.0 is supported").await;
        return Startup::Done("protocol");
    }
    let Some(params) = wire::startup_params(&body) else {
        fatal(client, "08P01", "Klav: malformed startup message").await;
        return Startup::Done("protocol");
    };
    let mut start = match check_startup(&params, &ctx.profile) {
        Ok(s) => s,
        Err(message) => {
            fatal(client, "08004", &message).await;
            return Startup::Done("startup_refused");
        }
    };
    start.minor = code & 0xffff;
    // Only now a session: a cancel never takes a place.
    let Some(slot) = ctx.host.take_slot(ctx.sandbox) else {
        fatal(
            client,
            "53300",
            "Klav: this sandbox, or this credential proxy, already holds as many Postgres sessions and tunnels as it may at once",
        )
        .await;
        return Startup::Done("full");
    };
    if !ctx.rates.session(ctx.sandbox) {
        fatal(
            client,
            "53300",
            "Klav: this sandbox opened too many Postgres sessions in the last minute",
        )
        .await;
        return Startup::Done("rate");
    }
    // Registered before the server is asked and before the database (T295).
    let mut cut = ctx.host.register_cut(ctx.sandbox);
    // `bridge` (ADR 0058 §2.4): the private bridge's stream, with the
    // profile's TLS inside it. `pinned-spki` checks the signed pin, never
    // a CA.
    let bridged = match (&ctx.bridge, &ctx.profile.pg.transport) {
        (Some(dial), klav_proto::agent::PgTransport::Bridge { host, .. }) => {
            let tls = match &ctx.profile.pg.tls {
                klav_proto::agent::PgTls::VerifyFull => Some(Arc::clone(&ctx.upstream.tls)),
                klav_proto::agent::PgTls::PinnedSpki { spki_sha256 } => {
                    match crate::bridge::pinned_config(*spki_sha256) {
                        Ok(config) => Some(config),
                        Err(_) => {
                            fatal(
                                client,
                                "08001",
                                "Klav: the database's pinned TLS could not be set up",
                            )
                            .await;
                            return Startup::Done("upstream");
                        }
                    }
                }
                klav_proto::agent::PgTls::Off => None,
            };
            Some(Route::Bridge {
                up: Upstream {
                    dialer: upstream::Dialer::Bridge(Arc::clone(dial)),
                    tls: tls.clone().unwrap_or_else(|| Arc::clone(&ctx.upstream.tls)),
                },
                host: host.clone(),
                tls: tls.is_some(),
            })
        }
        _ => None,
    };
    // `northflank-addon`: the info call first, so the session's access
    // names the tunnel host it found, checked against the signed hosts
    // (ADR 0052 §8, T286), before any tunnel opens.
    let route = match (bridged, &ctx.tunnels, ctx.profile.direct()) {
        (Some(bridged), _, _) => bridged,
        (None, None, Some((host, port))) => Route::Direct(host.to_owned(), port),
        (None, Some(tunnels), None) => {
            let found = tokio::select! {
                biased;
                reason = cut.cut() => {
                    fatal(client, "57P01", cut_message(reason)).await;
                    return Startup::Done("cut");
                }
                found = tunnels.discover() => found,
            };
            // `verify-full`: the pod's internal host name, from the same
            // host-checked info call, is the name the addon's certificate is
            // checked for inside the tunnel. Without one the session fails
            // closed here, before any access or tunnel: never in plaintext.
            let found = found.and_then(|f| {
                let tls_host = match ctx.profile.pg.tls {
                    klav_proto::agent::PgTls::VerifyFull => Some(
                        f.internal_hostname
                            .clone()
                            .ok_or(UpstreamError::TunnelTls)?,
                    ),
                    klav_proto::agent::PgTls::Off => None,
                    // Only on a bridge transport (`ProxyProfile::check`),
                    // never through a Northflank tunnel: fail closed.
                    klav_proto::agent::PgTls::PinnedSpki { .. } => {
                        return Err(UpstreamError::TunnelTls);
                    }
                };
                Ok((f, tls_host))
            });
            match found {
                Ok((found, tls_host)) => Route::Tunnel {
                    tunnels: Arc::clone(tunnels),
                    found,
                    tls_host,
                },
                Err(e) => {
                    let (code, message) = e.answer();
                    tracing::info!(profile = ctx.profile.name, sandbox = %ctx.sandbox, error = ?e, "postgres session refused on the tunnel's side");
                    fatal(client, code, &message).await;
                    return Startup::Done("upstream");
                }
            }
        }
        _ => {
            fatal(
                client,
                "08001",
                "Klav: this profile's transport is not supported",
            )
            .await;
            return Startup::Done("transport");
        }
    };
    let claim_host = match &route {
        Route::Direct(host, _) | Route::Bridge { host, .. } => host.clone(),
        Route::Tunnel { found, .. } => found.host.clone(),
    };
    let ask = SessionAsk {
        profile: &ctx.profile,
        host: &claim_host,
        sandbox: ctx.sandbox,
        database: &start.database,
        recheck: false,
    };
    let credential = tokio::select! {
        biased;
        reason = cut.cut() => {
            fatal(client, "57P01", cut_message(reason)).await;
            return Startup::Done("cut");
        }
        got = ctx.access.session(ask) => got,
    };
    let credential = match credential {
        Ok(c) => c,
        Err(refused) => {
            fatal(
                client,
                "42501",
                &session_refusal(&refused, &ctx.profile.name),
            )
            .await;
            return Startup::Done("access_refused");
        }
    };
    let opened = tokio::select! {
        biased;
        reason = cut.cut() => {
            fatal(client, "57P01", cut_message(reason)).await;
            return Startup::Done("cut");
        }
        opened = async {
            upstream::open(route.upstream(&ctx.upstream), OpenAsk {
            via: route.via().await?,
            database: &start.database,
            credential: &credential,
            allow_cleartext: ctx.profile.pg.allow_cleartext_over_tls,
            read_only: true,
            extra: &start.passed,
        }).await
        } => opened,
    };
    let opened = match opened {
        Ok(o) => o,
        Err(e) => {
            let (code, message) = e.answer();
            tracing::info!(profile = ctx.profile.name, sandbox = %ctx.sandbox, error = ?e, "postgres session refused on the database side");
            fatal(client, code, &message).await;
            return Startup::Done("upstream");
        }
    };
    ctx.host.report_extensions(
        &ctx.profile.name,
        &start.database,
        &opened.remote_extensions,
    );
    if !opened.remote_extensions.is_empty() {
        tracing::warn!(
            profile = ctx.profile.name,
            extensions = ?opened.remote_extensions,
            "the database has extensions that reach other servers (dblink, postgres_fdw): a view or function using them is outside the read-only guard (risk 117)"
        );
    }
    let redactor = Redactor::whole_values([credential.password.expose_secret()]);
    drop(credential);
    let mut out = Vec::new();
    if !start.unrecognised.is_empty() || start.minor > 0 {
        out.extend(wire::negotiate(&start.unrecognised).encode());
    }
    out.extend(wire::auth_ok().encode());
    for (k, v) in &opened.params {
        out.extend(redact(&redactor, wire::parameter_status(k, v)).encode());
    }
    let guard = opened.key.map(|(pid, key)| {
        let (ours_pid, ours_key) = ctx.cancels.insert(
            ctx.sandbox,
            CancelTarget {
                route: route.clone(),
                pid,
                key,
            },
        );
        CancelGuard {
            cancels: Arc::clone(&ctx.cancels),
            sandbox: ctx.sandbox,
            pid: ours_pid,
            key: ours_key,
        }
    });
    let (pid, secret) = guard.as_ref().map_or_else(random_key, |g| (g.pid, g.key));
    out.extend(wire::backend_key(pid, secret).encode());
    out.extend(wire::ready(b'I').encode());
    if client.write_all(&out).await.is_err() {
        return Startup::Done("closed");
    }
    let per_transaction = opened.mode == ReadOnlyMode::PerTransaction;
    tracing::info!(
        profile = ctx.profile.name,
        sandbox = %ctx.sandbox,
        per_transaction,
        "postgres session opened"
    );
    // Per transaction, the pooler's idle default is `off` and stays so:
    // read-only is the proxy's own transaction's, not the default's.
    let watched = opened
        .params
        .iter()
        .filter(|(k, _)| WATCHED.contains(&k.as_slice()))
        .filter(|(k, _)| !per_transaction || k.as_slice() != b"default_transaction_read_only")
        .cloned()
        .collect();
    Startup::Session(Box::new(Session {
        database: start.database,
        claim_host,
        route,
        passed: start.passed,
        upstream: Some(opened.io),
        reports_read_only: opened.reports_read_only,
        per_transaction,
        watched,
        redactor,
        cut,
        _slot: slot,
        _cancel: guard,
        status: b'I',
        in_flight: 0,
        swallow: 0,
        hold_ready: false,
        unit_failed: false,
        statements: HashMap::new(),
        portals: HashMap::new(),
        pending: VecDeque::new(),
        group: Vec::new(),
        group_bytes: 0,
        discard_until_sync: false,
        tally: Tally::default(),
    }))
}

/// What a `StartupMessage` asks for, checked.
#[derive(Debug)]
struct Start {
    database: String,
    passed: Vec<(String, String)>,
    unrecognised: Vec<String>,
    minor: u32,
}

/// The allowlist of ADR 0052 §9.1: `user` ignored (the role comes from
/// the item), `database` one of the profile's, `application_name`
/// printable ASCII up to 64 bytes, `client_encoding` only UTF8,
/// `DateStyle`, `TimeZone` and `extra_float_digits` passed on; `_pq_.`
/// options declined; `replication`, `options` and anything else refused.
fn check_startup(params: &[(String, String)], profile: &PgTarget) -> Result<Start, String> {
    let printable = |v: &str| v.len() <= 64 && v.bytes().all(|b| (0x20..0x7f).contains(&b));
    let mut database = None;
    let mut user = None;
    let mut passed = Vec::new();
    let mut unrecognised = Vec::new();
    for (k, v) in params {
        match k.as_str() {
            "user" => user = Some(v.clone()),
            "database" => database = Some(v.clone()),
            "application_name" => {
                if !printable(v) {
                    return Err(
                        "Klav: application_name must be printable ASCII of at most 64 bytes".into(),
                    );
                }
            }
            "client_encoding" => {
                let norm: String = v
                    .chars()
                    .filter(|c| *c != '-' && *c != '_')
                    .collect::<String>()
                    .to_ascii_uppercase();
                if norm != "UTF8" {
                    return Err("Klav: client_encoding must be UTF8".into());
                }
            }
            "replication" => return Err("Klav: replication connections are refused".into()),
            "options" => {
                return Err(
                    "Klav: the options startup parameter is refused; Klav pins the session's settings"
                        .into(),
                );
            }
            k if PASSED_PARAMS.contains(&k) => {
                if v.is_empty() || !printable(v) {
                    return Err(format!(
                        "Klav: {k} must be printable ASCII of at most 64 bytes"
                    ));
                }
                passed.push((k.to_owned(), v.clone()));
            }
            k if k.starts_with("_pq_.") => unrecognised.push(k.to_owned()),
            k => {
                let shown: String = k.chars().filter(char::is_ascii_graphic).take(64).collect();
                return Err(format!("Klav: the startup parameter {shown} is refused"));
            }
        }
    }
    // As PostgreSQL: no database means the user's name.
    let database = database
        .filter(|d| !d.is_empty())
        .or(user)
        .ok_or("Klav: the startup message names no database")?;
    if !profile.pg.databases.contains(&database) {
        return Err("Klav: this database is not one of the profile's".into());
    }
    Ok(Start {
        database,
        passed,
        unrecognised,
        minor: 0,
    })
}

/// A `CancelRequest`: mapped and sent, or dropped.
async fn cancel(body: &[u8], ctx: &Ctx) {
    let mut r = wire::Reader::new(body);
    let (Some(pid), Some(key)) = (r.i32(), r.i32()) else {
        return;
    };
    if !r.done() {
        return;
    }
    let Some(target) = ctx.cancels.get(ctx.sandbox, pid, key) else {
        tracing::debug!(sandbox = %ctx.sandbox, "postgres cancel with an unknown key dropped");
        return;
    };
    match &target.route {
        Route::Direct(host, port) => {
            upstream::cancel(&ctx.upstream, host, *port, target.pid, target.key).await;
        }
        // A fresh tunnel to the same pod, as `northflank forward` would,
        // with TLS inside it under `verify-full` (the addon refuses a
        // plaintext startup).
        Route::Tunnel {
            tunnels,
            found,
            tls_host,
        } => {
            let opened = tokio::time::timeout(upstream::OPEN_TIMEOUT, async {
                let io = tunnels.open(found).await?;
                match tls_host {
                    Some(host) => Ok(upstream::upgrade_tls(&ctx.upstream, io, host).await?.0),
                    None => Ok::<_, UpstreamError>(io),
                }
            })
            .await;
            if let Ok(Ok(io)) = opened {
                upstream::cancel_on(io, target.pid, target.key).await;
            }
        }
        // A fresh stream through the same bridge, with the same TLS.
        Route::Bridge { up, host, tls } => {
            if *tls {
                upstream::cancel(up, host, BRIDGE_PORT, target.pid, target.key).await;
            } else if let Ok(Ok(io)) = tokio::time::timeout(
                upstream::OPEN_TIMEOUT,
                upstream::dial_io(&up.dialer, host, BRIDGE_PORT),
            )
            .await
            {
                upstream::cancel_on(io, target.pid, target.key).await;
            }
        }
    }
}

/// Gives a session's cancel key back when it ends.
struct CancelGuard {
    cancels: Arc<Cancels>,
    sandbox: SandboxId,
    pid: i32,
    key: i32,
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        self.cancels.remove(self.sandbox, self.pid, self.key);
    }
}

/// A statement or portal name for a message: printable ASCII, at most 64
/// characters.
fn shown_name(name: &[u8]) -> String {
    String::from_utf8_lossy(name)
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(64)
        .collect()
}

fn cut_message(reason: CutReason) -> &'static str {
    match reason {
        CutReason::SandboxEnded => "Klav: this sandbox's access ended",
        CutReason::Paused => "Klav: the person paused Klav's agents",
        CutReason::BridgeGone => "Klav: the private bridge to this database is gone",
        CutReason::CallerRevoked => "Klav: this caller's access ended",
    }
}

fn session_refusal(refused: &Refused, profile: &str) -> String {
    match refused {
        Refused::Paused => "Klav: the person paused Klav's agents".into(),
        Refused::Revoked => "Klav: this sandbox's access ended".into(),
        Refused::Unavailable => {
            "Klav: the Klav server could not be reached to open this session".into()
        }
        Refused::Credential => {
            format!("Klav: profile {profile}'s item holds no usable role and password")
        }
        _ => format!("Klav: a Postgres session on {profile} was denied by klav policy"),
    }
}

/// The message of a statement's refusal (ADR 0052 §9.6).
fn statement_refusal(refused: &Refused, verb: &str, profile: &str) -> (String, Option<String>) {
    match refused {
        Refused::Pending(id) => (
            format!(
                "Klav: {verb} on {profile} is waiting for the person's approval (approval {id})"
            ),
            Some("Ask the person to approve it on their Mac or iPhone, wait for them to say it's done, then send exactly the same statement and parameters again".into()),
        ),
        Refused::Expired => (
            format!("Klav: the approval for {verb} on {profile} expired: ask again"),
            None,
        ),
        Refused::TooLarge => (
            format!(
                "Klav: {verb} on {profile} is too large to show the person whole (over 64 KiB with its parameters), so it can only be denied"
            ),
            None,
        ),
        Refused::Unavailable => (
            format!("Klav could not ask the Klav server about {verb} on {profile}"),
            Some("Tell the person; do not retry in a loop.".into()),
        ),
        Refused::Credential => (
            format!("Klav: profile {profile}'s write item holds no usable role and password"),
            None,
        ),
        _ => (
            format!("Klav: {verb} on {profile} was denied by klav policy or by the person"),
            None,
        ),
    }
}

#[derive(Default)]
struct Tally {
    read: u64,
    approved: u64,
    refused: u64,
    up: u64,
    down: u64,
}

/// A statement the sandbox prepared, as the guard judged it.
#[derive(Clone)]
struct Prepared {
    sql: Vec<u8>,
    class: Classification,
}

/// A bound portal: its statement's name, the statement as it was when
/// bound (closing or preparing the name again later does not change what
/// the portal runs), and its parameters.
#[derive(Clone)]
struct Portal {
    statement: Vec<u8>,
    prepared: Prepared,
    formats: Vec<i16>,
    params: Vec<Option<Vec<u8>>>,
}

/// What a message sent to the database changes, applied only when the
/// database confirms it, in the order it answers: a `Parse` on
/// `ParseComplete`, a `Bind` on `BindComplete`, a `Close` on
/// `CloseComplete`. An `ErrorResponse` drops every change up to the next
/// `ReadyForQuery` (PostgreSQL skips the rest of the group), and a
/// `ReadyForQuery` drops whatever was never confirmed.
enum Track {
    Parse(Vec<u8>, Prepared),
    Bind(Vec<u8>, Portal),
    Close(u8, Vec<u8>),
    /// A `Sync` or a `Query`: its `ReadyForQuery`.
    Ready,
}

/// A statement's exact bytes and parameters, owned.
struct Owned {
    sql: Vec<u8>,
    formats: Vec<i16>,
    params: Vec<Option<Vec<u8>>>,
}

/// What an approved write runs: a Simple Query, or one extended group up
/// to its `Sync` with what it changes once confirmed.
enum Unit {
    Simple(Msg),
    Group(Vec<Msg>, Vec<Track>),
}

impl Unit {
    fn messages(&self) -> &[Msg] {
        match self {
            Unit::Simple(m) => std::slice::from_ref(m),
            Unit::Group(g, _) => g,
        }
    }

    /// A Simple Query drops the unnamed statement and portal.
    fn is_simple(&self) -> bool {
        matches!(self, Unit::Simple(_))
    }

    /// Its messages, and what they change on the session's connection
    /// once the database confirms them.
    fn into_parts(self) -> (Vec<Msg>, Vec<Track>) {
        match self {
            Unit::Simple(m) => (vec![m], vec![Track::Ready]),
            Unit::Group(g, t) => (g, t),
        }
    }
}

/// The answer to one of the proxy's own queries.
struct OwnAnswer {
    failed: bool,
    /// Its `CommandComplete` (the last one).
    tag: Option<Msg>,
}

/// How the session ends, for the log.
type End = &'static str;

/// A step's outcome: go on, or end (the `FATAL` already sent where one is
/// due).
type Step = Result<(), End>;

type Rx = mpsc::Receiver<Result<Msg, ReadError>>;

/// Reads framed messages from `r` into a channel: the session's loop then
/// waits on channels, which loses nothing when another branch wins.
fn reader<R: AsyncRead + Unpin + Send + 'static>(mut r: R, cap: usize) -> Rx {
    let (tx, rx) = mpsc::channel(cap);
    tokio::spawn(async move {
        loop {
            let m = wire::read_msg(&mut r, wire::MAX_MESSAGE).await;
            let stop = m.is_err();
            if tx.send(m).await.is_err() || stop {
                return;
            }
        }
    });
    rx
}

/// The two sides' writers and readers.
struct Io<C> {
    cw: WriteHalf<C>,
    crx: Rx,
    uw: WriteHalf<Box<dyn ChannelIo>>,
    urx: Rx,
}

struct Session {
    database: String,
    /// `claims.domain` of the session's accesses.
    claim_host: String,
    route: Route,
    passed: Vec<(String, String)>,
    upstream: Option<Box<dyn ChannelIo>>,
    reports_read_only: bool,
    /// Layer A holds per transaction (ADR 0052 §9.3): every read outside
    /// a transaction block runs in the proxy's own `BEGIN TRANSACTION READ
    /// ONLY`, and a block the sandbox opens is the proxy's too.
    per_transaction: bool,
    watched: Vec<(Vec<u8>, Vec<u8>)>,
    redactor: Redactor,
    cut: CutHandle,
    _slot: Box<dyn Send>,
    _cancel: Option<CancelGuard>,
    /// The last `ReadyForQuery` status.
    status: u8,
    /// The sandbox's queries and `Sync`s sent whose `ReadyForQuery` has not
    /// come back.
    in_flight: u32,
    /// The proxy's own queries whose answers (up to their `ReadyForQuery`)
    /// are dropped.
    swallow: u32,
    /// The next `ReadyForQuery` ends an approved write: kept from the
    /// sandbox, which gets one after the proxy's `COMMIT`.
    hold_ready: bool,
    /// The approved write's unit answered an error.
    unit_failed: bool,
    /// The statements and portals the database confirmed.
    statements: HashMap<Vec<u8>, Prepared>,
    portals: HashMap<Vec<u8>, Portal>,
    /// What was sent and not yet confirmed, in order.
    pending: VecDeque<Track>,
    group: Vec<Msg>,
    group_bytes: usize,
    discard_until_sync: bool,
    tally: Tally,
}

impl Session {
    async fn serve<C>(
        &mut self,
        client: C,
        ctx: &Ctx,
        mut outside: watch::Receiver<Option<Outside>>,
    ) -> End
    where
        C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let Some(up) = self.upstream.take() else {
            return "no_upstream";
        };
        let (cr, cw) = tokio::io::split(client);
        let (ur, uw) = tokio::io::split(up);
        let mut io = Io {
            cw,
            crx: reader(cr, 4),
            uw,
            urx: reader(ur, 16),
        };
        let born = Instant::now();
        let mut last_client = born;
        let mut last_up = born;
        let mut recheck = tokio::time::interval_at(born + ctx.limits.recheck, ctx.limits.recheck);
        recheck.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let longest = born + ctx.limits.max;
        let (deadline, at_expiry) = match ctx.expiry {
            Some(e) if e <= longest => (e, true),
            _ => (longest, false),
        };
        let end = loop {
            let idle_at = last_client + ctx.limits.idle;
            let keep_at = last_client.max(last_up) + ctx.limits.keepalive;
            let quiet = self.quiet();
            let step: Step = tokio::select! {
                biased;
                reason = self.cut.cut() => {
                    self.fatal(&mut io, "57P01", cut_message(reason)).await;
                    Err("cut")
                }
                changed = outside.changed() => {
                    let why = if changed.is_err() { Some(Outside::Stopping) } else { *outside.borrow() };
                    match why {
                        Some(Outside::Ended) => {
                            self.fatal(&mut io, "57P01", "Klav: this sandbox's access ended").await;
                            Err("sandbox_ended")
                        }
                        Some(Outside::Stopping) => {
                            self.fatal(&mut io, "57P01", "Klav: the credential proxy is stopping").await;
                            Err("stopping")
                        }
                        None => Ok(()),
                    }
                }
                () = tokio::time::sleep_until(deadline) => {
                    if at_expiry {
                        self.fatal(&mut io, "57P05", "Klav: this sandbox's time is over").await;
                        Err("expired")
                    } else {
                        self.fatal(&mut io, "57P05", "Klav: the session reached its longest time").await;
                        Err("max_time")
                    }
                }
                () = tokio::time::sleep_until(idle_at), if quiet => {
                    self.fatal(&mut io, "57P05", "Klav: idle session closed by Klav").await;
                    Err("idle")
                }
                _ = recheck.tick() => self.recheck(&mut io, ctx).await,
                () = tokio::time::sleep_until(keep_at), if quiet && self.status == b'I' => {
                    last_up = Instant::now();
                    self.keepalive(&mut io).await
                }
                m = io.urx.recv() => {
                    last_up = Instant::now();
                    match m {
                        Some(Ok(m)) => self.on_upstream(&mut io, m).await,
                        _ => {
                            self.fatal(&mut io, "08006", "Klav: the database closed the connection").await;
                            Err("database_closed")
                        }
                    }
                }
                m = io.crx.recv() => {
                    last_client = Instant::now();
                    match m {
                        Some(Ok(m)) => self.on_client(&mut io, ctx, m).await,
                        Some(Err(ReadError::TooLarge)) => {
                            self.fatal(&mut io, "54000", "Klav: a message over 16 MiB closes the session").await;
                            Err("too_large")
                        }
                        Some(Err(ReadError::Malformed)) => {
                            self.fatal(&mut io, "08P01", "Klav: malformed message").await;
                            Err("protocol")
                        }
                        _ => Err("client_closed"),
                    }
                }
            };
            if let Err(end) = step {
                break end;
            }
        };
        let _ = io.uw.write_all(&Msg::new(b'X', Vec::new()).encode()).await;
        let _ = io.uw.shutdown().await;
        let _ = io.cw.shutdown().await;
        end
    }

    /// Nothing in flight either way: the loop may count idleness or send
    /// its keepalive.
    fn quiet(&self) -> bool {
        self.in_flight == 0
            && self.swallow == 0
            && self.group.is_empty()
            && !self.discard_until_sync
    }

    async fn fatal<C: AsyncWrite + Unpin>(&mut self, io: &mut Io<C>, code: &str, message: &str) {
        let _ = io
            .cw
            .write_all(&wire::error_response("FATAL", code, message, None).encode())
            .await;
        let _ = io.cw.flush().await;
    }

    async fn send_client<C: AsyncWrite + Unpin>(&mut self, io: &mut Io<C>, m: Msg) -> Step {
        let bytes = m.encode();
        self.tally.down += bytes.len() as u64;
        io.cw.write_all(&bytes).await.map_err(|_| "client_closed")
    }

    async fn send_up<C>(&mut self, io: &mut Io<C>, m: &Msg) -> Step {
        let bytes = m.encode();
        self.tally.up += bytes.len() as u64;
        io.uw.write_all(&bytes).await.map_err(|_| "database_closed")
    }

    /// The 60 s re-check of the session's access (ADR 0052 §9.2).
    async fn recheck<C: AsyncWrite + Unpin>(&mut self, io: &mut Io<C>, ctx: &Ctx) -> Step {
        let ask = SessionAsk {
            profile: &ctx.profile,
            host: &self.claim_host,
            sandbox: ctx.sandbox,
            database: &self.database,
            recheck: true,
        };
        let got = tokio::select! {
            biased;
            reason = self.cut.cut() => {
                self.fatal(io, "57P01", cut_message(reason)).await;
                return Err("cut");
            }
            got = ctx.access.session(ask) => got,
        };
        match got {
            Ok(_) => Ok(()),
            Err(refused) => {
                let message = session_refusal(&refused, &ctx.profile.name);
                self.fatal(io, "42501", &message).await;
                Err("recheck_refused")
            }
        }
    }

    /// An empty query while the sandbox is idle: no side effect, and the
    /// relays on the way see bytes (ADR 0052 §9.2).
    async fn keepalive<C>(&mut self, io: &mut Io<C>) -> Step {
        self.swallow += 1;
        self.send_up(io, &Msg::new(b'Q', vec![0])).await
    }

    /// One message from the database.
    async fn on_upstream<C: AsyncWrite + Unpin>(&mut self, io: &mut Io<C>, m: Msg) -> Step {
        if m.tag == b'S' {
            self.watch(io, &m.body).await?;
        }
        // Only the sandbox's own messages are confirmed this way: the
        // proxy's queries are simple ones.
        if matches!(m.tag, b'1' | b'2' | b'3') {
            self.confirm(m.tag);
        }
        if self.swallow > 0 {
            if m.tag == b'Z' {
                self.swallow -= 1;
                self.status = m.body.first().copied().unwrap_or(b'E');
            }
            return Ok(());
        }
        match m.tag {
            b'Z' => {
                self.in_flight = self.in_flight.saturating_sub(1);
                self.status = m.body.first().copied().unwrap_or(b'E');
                self.settle();
                if self.hold_ready {
                    self.hold_ready = false;
                    return Ok(());
                }
                self.send_client(io, m).await
            }
            // A read never starts a copy from the sandbox, and nothing here
            // replicates.
            b'G' | b'W' | b'R' | b'K' | b'v' => {
                self.fatal(
                    io,
                    "08P01",
                    "Klav: the database sent a message out of protocol",
                )
                .await;
                Err("database_protocol")
            }
            _ => {
                if m.tag == b'E' {
                    self.failed();
                    if self.hold_ready {
                        self.unit_failed = true;
                    }
                }
                let m = redact(&self.redactor, m);
                self.send_client(io, m).await
            }
        }
    }

    /// Layer A's watch (ADR 0052 §9.3 rule 2): a pinned setting that flips
    /// closes the session.
    async fn watch<C: AsyncWrite + Unpin>(&mut self, io: &mut Io<C>, body: &[u8]) -> Step {
        let Some((name, value)) = wire::parse_parameter_status(body) else {
            self.fatal(io, "08P01", "Klav: the database sent a malformed message")
                .await;
            return Err("database_protocol");
        };
        if let Some((_, pinned)) = self.watched.iter().find(|(k, _)| k.as_slice() == name)
            && pinned.as_slice() != value
        {
            tracing::warn!("a pinned Postgres setting changed: the session is closed");
            self.fatal(
                io,
                "55000",
                "Klav: a setting Klav pins changed (read-only, UTF8 or standard strings), so the session was closed",
            )
            .await;
            return Err("pinned_changed");
        }
        Ok(())
    }

    /// Relays the database's answers until nothing is in flight: what the
    /// proxy answers itself must come after them, in order.
    async fn drain<C: AsyncWrite + Unpin>(&mut self, io: &mut Io<C>) -> Step {
        while self.in_flight > 0 || self.swallow > 0 {
            let m = tokio::select! {
                biased;
                reason = self.cut.cut() => {
                    self.fatal(io, "57P01", cut_message(reason)).await;
                    return Err("cut");
                }
                m = io.urx.recv() => m,
            };
            match m {
                Some(Ok(m)) => self.on_upstream(io, m).await?,
                _ => {
                    self.fatal(io, "08006", "Klav: the database closed the connection")
                        .await;
                    return Err("database_closed");
                }
            }
        }
        Ok(())
    }

    /// An `ErrorResponse` of the proxy's, then `ReadyForQuery`, after
    /// whatever was in flight. The session stays usable.
    async fn refuse<C: AsyncWrite + Unpin>(
        &mut self,
        io: &mut Io<C>,
        code: &str,
        message: &str,
        hint: Option<&str>,
    ) -> Step {
        self.drain(io).await?;
        self.tally.refused += 1;
        self.send_client(io, wire::error_response("ERROR", code, message, hint))
            .await?;
        let status = self.status;
        self.send_client(io, wire::ready(status)).await
    }

    /// An extended group refused: the error now, and `ReadyForQuery` at
    /// its `Sync` (now, or once it comes).
    async fn refuse_group<C: AsyncWrite + Unpin>(
        &mut self,
        io: &mut Io<C>,
        synced: bool,
        code: &str,
        message: &str,
        hint: Option<&str>,
    ) -> Step {
        if synced {
            return self.refuse(io, code, message, hint).await;
        }
        self.drain(io).await?;
        self.tally.refused += 1;
        self.discard_until_sync = true;
        self.send_client(io, wire::error_response("ERROR", code, message, hint))
            .await
    }

    async fn on_client<C: AsyncWrite + Unpin>(
        &mut self,
        io: &mut Io<C>,
        ctx: &Ctx,
        m: Msg,
    ) -> Step {
        if self.discard_until_sync {
            if m.tag == b'S' {
                self.discard_until_sync = false;
                self.drain(io).await?;
                let status = self.status;
                return self.send_client(io, wire::ready(status)).await;
            }
            if m.tag == b'X' {
                let _ = self.send_up(io, &m).await;
                return Err("terminated");
            }
            return Ok(());
        }
        match m.tag {
            b'Q' => {
                if !self.group.is_empty() {
                    self.fatal(
                        io,
                        "08P01",
                        "Klav: a simple query in the middle of an extended-protocol group",
                    )
                    .await;
                    return Err("protocol");
                }
                self.simple(io, ctx, m).await
            }
            b'P' | b'B' | b'D' | b'E' | b'C' | b'H' | b'S' => {
                self.group_bytes += m.body.len() + 5;
                if self.group_bytes > MAX_GROUP {
                    self.fatal(
                        io,
                        "54000",
                        "Klav: an extended-protocol group over 16 MiB closes the session",
                    )
                    .await;
                    return Err("too_large");
                }
                let end = matches!(m.tag, b'H' | b'S');
                self.group.push(m);
                if end {
                    self.group(io, ctx).await
                } else {
                    Ok(())
                }
            }
            b'F' => {
                self.refuse(
                    io,
                    "42501",
                    "Klav: the fast-path function call is refused",
                    Some("Call the function in a SELECT instead."),
                )
                .await
            }
            b'X' => {
                let _ = self.send_up(io, &m).await;
                Err("terminated")
            }
            _ => {
                self.fatal(io, "08P01", "Klav: unexpected message from the client")
                    .await;
                Err("protocol")
            }
        }
    }

    async fn simple<C: AsyncWrite + Unpin>(&mut self, io: &mut Io<C>, ctx: &Ctx, m: Msg) -> Step {
        let Some(sql) = wire::parse_query(&m.body).map(<[u8]>::to_vec) else {
            self.fatal(io, "08P01", "Klav: malformed query message")
                .await;
            return Err("protocol");
        };
        if sql.len() > MAX_STATEMENT_BYTES {
            return self
                .refuse(io, "54000", "Klav: a statement over 1 MiB is refused", None)
                .await;
        }
        if !ctx.rates.statements(ctx.sandbox, 1) {
            return self.rate_refusal(io, true).await;
        }
        self.forget_outside_transaction(io).await?;
        let class = classify_bytes(&sql);
        if class.pinned {
            return self.pinned_refusal(io, true).await;
        }
        if class.class == SqlClass::Read {
            self.tally.read += 1;
            if self.per_transaction {
                let control = class.transaction_control.then(|| txn_control(&sql));
                return self
                    .read_per_transaction(io, Unit::Simple(m), control, true)
                    .await
                    .map(|_| ());
            }
            self.in_flight += 1;
            self.forward(vec![Track::Ready], true);
            return self.send_up(io, &m).await;
        }
        let statement = Owned {
            sql,
            formats: Vec::new(),
            params: Vec::new(),
        };
        self.non_read(io, ctx, Unit::Simple(m), &class, statement)
            .await
            .map(|_| ())
    }

    async fn rate_refusal<C: AsyncWrite + Unpin>(&mut self, io: &mut Io<C>, synced: bool) -> Step {
        self.refuse_group(
            io,
            synced,
            "53400",
            "Klav: this sandbox sent more than 600 statements in the last minute",
            Some("Wait a minute, then send it again."),
        )
        .await
    }

    async fn pinned_refusal<C: AsyncWrite + Unpin>(
        &mut self,
        io: &mut Io<C>,
        synced: bool,
    ) -> Step {
        self.refuse_group(
            io,
            synced,
            "42501",
            "Klav: this statement changes a setting Klav pins (read-only mode, transaction mode, role, search_path, encoding, standard strings or statement timeout), which is never allowed",
            Some("Klav keeps the session read-only and runs approved writes itself; send the statement without it."),
        )
        .await
    }

    /// An extended-protocol group up to its `Sync` or `Flush` (ADR 0052
    /// §9.5): every `Parse` classified, every `Bind` to a statement the
    /// guard knows, every `Execute` judged by its portal's statement.
    async fn group<C: AsyncWrite + Unpin>(&mut self, io: &mut Io<C>, ctx: &Ctx) -> Step {
        let group = std::mem::take(&mut self.group);
        self.group_bytes = 0;
        self.forget_outside_transaction(io).await?;
        let synced = group.last().is_some_and(|m| m.tag == b'S');
        // What the group would change, over what the session knows, and
        // what it changes once the database confirms it.
        let mut statements: HashMap<Vec<u8>, Option<Prepared>> = HashMap::new();
        let mut portals: HashMap<Vec<u8>, Option<Portal>> = HashMap::new();
        let mut track: Vec<Track> = Vec::new();
        let mut parsed_here: Vec<Vec<u8>> = Vec::new();
        let mut executes: Vec<Portal> = Vec::new();
        for m in &group {
            match m.tag {
                b'P' => {
                    let Some(p) = wire::parse_parse(&m.body) else {
                        self.fatal(io, "08P01", "Klav: malformed Parse").await;
                        return Err("protocol");
                    };
                    if p.sql.len() > MAX_STATEMENT_BYTES {
                        return self
                            .refuse_group(
                                io,
                                synced,
                                "54000",
                                "Klav: a statement over 1 MiB is refused",
                                None,
                            )
                            .await;
                    }
                    let class = classify_bytes(p.sql);
                    if class.pinned {
                        return self.pinned_refusal(io, synced).await;
                    }
                    if class.statements > 1 {
                        return self
                            .refuse_group(
                                io,
                                synced,
                                "42601",
                                "Klav: a prepared statement holds one statement only",
                                None,
                            )
                            .await;
                    }
                    // As PostgreSQL, a named statement is never prepared
                    // again over itself: what the guard judged for the
                    // name stays the database's statement.
                    let exists = match statements.get(p.name) {
                        Some(s) => s.is_some(),
                        None => self.statement(p.name).is_some(),
                    };
                    if !p.name.is_empty() && exists {
                        let message = format!(
                            "Klav: prepared statement \"{}\" already exists",
                            shown_name(p.name)
                        );
                        return self
                            .refuse_group(
                                io,
                                synced,
                                "42P05",
                                &message,
                                Some("Close it first, or prepare it under another name."),
                            )
                            .await;
                    }
                    let prepared = Prepared {
                        sql: p.sql.to_vec(),
                        class,
                    };
                    parsed_here.push(p.name.to_vec());
                    statements.insert(p.name.to_vec(), Some(prepared.clone()));
                    track.push(Track::Parse(p.name.to_vec(), prepared));
                }
                b'B' => {
                    let Some(b) = wire::parse_bind(&m.body) else {
                        self.fatal(io, "08P01", "Klav: malformed Bind").await;
                        return Err("protocol");
                    };
                    let prepared = match statements.get(b.statement) {
                        Some(p) => p.clone(),
                        None => self.statement(b.statement).cloned(),
                    };
                    let Some(prepared) = prepared else {
                        return self
                            .refuse_group(
                                io,
                                synced,
                                "26000",
                                "Klav: Bind names a prepared statement Klav did not see prepared",
                                None,
                            )
                            .await;
                    };
                    let exists = match portals.get(b.portal) {
                        Some(p) => p.is_some(),
                        None => self.portal(b.portal).is_some(),
                    };
                    if !b.portal.is_empty() && exists {
                        let message =
                            format!("Klav: portal \"{}\" already exists", shown_name(b.portal));
                        return self
                            .refuse_group(
                                io,
                                synced,
                                "42P03",
                                &message,
                                Some("Close it first, or bind it under another name."),
                            )
                            .await;
                    }
                    let portal = Portal {
                        statement: b.statement.to_vec(),
                        prepared,
                        formats: b.formats.clone(),
                        params: b.params.iter().map(|p| p.map(<[u8]>::to_vec)).collect(),
                    };
                    portals.insert(b.portal.to_vec(), Some(portal.clone()));
                    track.push(Track::Bind(b.portal.to_vec(), portal));
                }
                b'E' => {
                    let Some(portal) = wire::parse_execute(&m.body) else {
                        self.fatal(io, "08P01", "Klav: malformed Execute").await;
                        return Err("protocol");
                    };
                    let p = match portals.get(portal) {
                        Some(p) => p.clone(),
                        None => self.portal(portal).cloned(),
                    };
                    let Some(p) = p else {
                        return self
                            .refuse_group(
                                io,
                                synced,
                                "34000",
                                "Klav: Execute names a portal Klav did not see bound",
                                None,
                            )
                            .await;
                    };
                    executes.push(p);
                }
                b'C' | b'D' => {
                    let Some((kind, name)) = wire::parse_target(&m.body) else {
                        self.fatal(io, "08P01", "Klav: malformed Close or Describe")
                            .await;
                        return Err("protocol");
                    };
                    if m.tag == b'C' {
                        if kind == b'S' {
                            statements.insert(name.to_vec(), None);
                        } else {
                            portals.insert(name.to_vec(), None);
                        }
                        track.push(Track::Close(kind, name.to_vec()));
                    }
                }
                b'S' => track.push(Track::Ready),
                _ => {}
            }
        }
        if !ctx.rates.statements(ctx.sandbox, executes.len()) {
            return self.rate_refusal(io, synced).await;
        }
        let writes = executes
            .iter()
            .filter(|p| p.prepared.class.class != SqlClass::Read)
            .count();
        if writes == 0 && self.per_transaction {
            let mut controls = executes
                .iter()
                .filter(|p| p.prepared.class.transaction_control)
                .map(|p| txn_control(&p.prepared.sql));
            let control = match (controls.next(), controls.next(), executes.len()) {
                (None, _, _) => None,
                (Some(c), None, 1) => Some(c),
                _ => Some(TxnControl::Other),
            };
            let reads = executes.len() as u64;
            let ran = self
                .read_per_transaction(io, Unit::Group(group, track), control, synced)
                .await?;
            if ran {
                self.tally.read += reads;
            }
            return Ok(());
        }
        if writes == 0 {
            self.tally.read += executes.len() as u64;
            self.forward(track, false);
            if synced {
                self.in_flight += 1;
            }
            for m in &group {
                self.send_up(io, m).await?;
            }
            return Ok(());
        }
        if !synced {
            return self
                .refuse_group(
                    io,
                    false,
                    "42501",
                    "Klav holds a statement that needs approval until its Sync",
                    Some("Send Parse, Bind, Execute and Sync for it, without Flush."),
                )
                .await;
        }
        if executes.len() != 1 {
            return self
                .refuse(
                    io,
                    "42501",
                    "Klav approves one statement at a time: a group with a statement that needs approval may hold no other Execute",
                    Some("Send it in its own Parse, Bind, Execute and Sync."),
                )
                .await;
        }
        let portal = executes.remove(0);
        let stmt = portal.prepared.clone();
        let write_role = ctx.profile.pg.write_item_id.is_some();
        if write_role && !parsed_here.contains(&portal.statement) {
            return self
                .refuse(
                    io,
                    "42501",
                    "Klav runs this approved statement as the profile's write role, on its own connection, so the group must prepare it",
                    Some("Send Parse, Bind, Execute and Sync together for it."),
                )
                .await;
        }
        let owned = Owned {
            sql: stmt.sql.clone(),
            formats: portal.formats.clone(),
            params: portal.params.clone(),
        };
        // What the group changes is tracked only when it runs on the
        // session's own connection (`write_here`), and applied only as the
        // database confirms it.
        self.non_read(io, ctx, Unit::Group(group, track), &stmt.class, owned)
            .await
            .map(|_| ())
    }

    /// A statement by name as the database will have it once what was
    /// sent is confirmed: the last `Parse` or `Close` of it still in
    /// flight, else the confirmed one. Anything after a message the
    /// database refuses is skipped up to its `Sync`, so an unconfirmed
    /// `Parse` can only be used by messages that run once it succeeded.
    fn statement(&self, name: &[u8]) -> Option<&Prepared> {
        for t in self.pending.iter().rev() {
            match t {
                Track::Parse(n, p) if n == name => return Some(p),
                Track::Close(b'S', n) if n == name => return None,
                _ => {}
            }
        }
        self.statements.get(name)
    }

    /// A portal by name, as [`Self::statement`].
    fn portal(&self, name: &[u8]) -> Option<&Portal> {
        for t in self.pending.iter().rev() {
            match t {
                Track::Bind(n, p) if n == name => return Some(p),
                Track::Close(b'P', n) if n == name => return None,
                _ => {}
            }
        }
        self.portals.get(name)
    }

    /// What goes up to the database, to confirm later. A `Parse` or `Bind`
    /// of the unnamed statement or portal drops the old one at once, as
    /// PostgreSQL does even when the new one fails, and so does a Simple
    /// Query.
    fn forward(&mut self, track: Vec<Track>, simple: bool) {
        if simple {
            self.statements.remove(&b""[..]);
            self.portals.remove(&b""[..]);
        }
        for t in track {
            match &t {
                Track::Parse(n, _) if n.is_empty() => {
                    self.statements.remove(&b""[..]);
                }
                Track::Bind(n, _) if n.is_empty() => {
                    self.portals.remove(&b""[..]);
                }
                _ => {}
            }
            self.pending.push_back(t);
        }
    }

    /// `ParseComplete`, `BindComplete` or `CloseComplete`: the oldest
    /// change in flight is now the database's. Out of step, nothing
    /// unconfirmed is kept: the guard then knows less, never more.
    fn confirm(&mut self, tag: u8) {
        let in_step = matches!(
            (tag, self.pending.front()),
            (b'1', Some(Track::Parse(..)))
                | (b'2', Some(Track::Bind(..)))
                | (b'3', Some(Track::Close(..)))
        );
        if !in_step {
            self.pending.retain(|t| matches!(t, Track::Ready));
            return;
        }
        match self.pending.pop_front() {
            Some(Track::Parse(n, p)) => {
                self.statements.insert(n, p);
            }
            Some(Track::Bind(n, p)) => {
                self.portals.insert(n, p);
            }
            // Closing a statement closes the portals bound from it.
            Some(Track::Close(b'S', n)) => {
                self.statements.remove(&n);
                self.portals.retain(|_, p| p.statement != n);
            }
            Some(Track::Close(_, n)) => {
                self.portals.remove(&n);
            }
            _ => {}
        }
    }

    /// An `ErrorResponse`: the database skips the rest up to the next
    /// `Sync`, so nothing before that `ReadyForQuery` will be confirmed.
    fn failed(&mut self) {
        while self
            .pending
            .front()
            .is_some_and(|t| !matches!(t, Track::Ready))
        {
            self.pending.pop_front();
        }
    }

    /// A `ReadyForQuery`: what was sent up to it and never confirmed is
    /// dropped, and outside a transaction block no portal survives.
    fn settle(&mut self) {
        while let Some(t) = self.pending.pop_front() {
            if matches!(t, Track::Ready) {
                break;
            }
        }
        if self.status == b'I' {
            self.portals.clear();
        }
    }

    /// A statement that is not a `read` (ADR 0052 §9.6): its own access,
    /// then, approved, the approved write. Whether it ran.
    async fn non_read<C: AsyncWrite + Unpin>(
        &mut self,
        io: &mut Io<C>,
        ctx: &Ctx,
        unit: Unit,
        class: &Classification,
        statement: Owned,
    ) -> Result<bool, End> {
        self.drain(io).await?;
        if class.transaction_control {
            self.refuse(
                io,
                "42501",
                "Klav: a statement that needs approval may not hold transaction control (BEGIN, COMMIT, ROLLBACK, SAVEPOINT, PREPARE TRANSACTION)",
                Some("Klav runs an approved write in its own transaction: send the write alone."),
            )
            .await?;
            return Ok(false);
        }
        if self.status != b'I' {
            self.refuse(
                io,
                "25001",
                "Klav runs an approved write on its own: COMMIT or ROLLBACK, then send it alone",
                None,
            )
            .await?;
            return Ok(false);
        }
        let verb = class
            .verbs
            .first()
            .map_or_else(|| "UNKNOWN".to_owned(), ToString::to_string);
        let params: Vec<Option<&[u8]>> = statement.params.iter().map(|p| p.as_deref()).collect();
        let ask = StatementAsk {
            profile: &ctx.profile,
            host: &self.claim_host,
            sandbox: ctx.sandbox,
            classification: class,
            statement: PgStatement {
                database: &self.database,
                statement: &statement.sql,
                param_formats: &statement.formats,
                params: &params,
            },
        };
        let decided = tokio::select! {
            biased;
            reason = self.cut.cut() => {
                self.fatal(io, "57P01", cut_message(reason)).await;
                return Err("cut");
            }
            d = ctx.access.statement(ask) => d,
        };
        let write = match decided {
            Ok(w) => w,
            Err(refused) if refused.closes() => {
                let message = session_refusal(&refused, &ctx.profile.name);
                self.fatal(io, "42501", &message).await;
                return Err("statement_refused");
            }
            Err(refused) => {
                let (message, hint) = statement_refusal(&refused, &verb, &ctx.profile.name);
                self.refuse(io, "42501", &message, hint.as_deref()).await?;
                return Ok(false);
            }
        };
        self.tally.approved += 1;
        match write {
            None => self.write_here(io, unit).await?,
            Some(credential) => self.write_as_role(io, ctx, unit, credential).await?,
        }
        // SQL-level PREPARE, EXECUTE, DEALLOCATE and DISCARD share the
        // protocol's names: what the guard knew may be stale now.
        if class.verbs.iter().any(|v| {
            let v = v.to_string();
            ["PREPARE", "EXECUTE", "DEALLOCATE", "DISCARD"]
                .iter()
                .any(|w| v == *w || v.starts_with(&format!("{w} ")))
        }) {
            self.statements.clear();
            self.portals.clear();
            self.pending.clear();
        }
        Ok(true)
    }

    /// A `read` unit in per-transaction mode (ADR 0052 §9.3). Every
    /// transaction on the connection is the proxy's, read-only with the
    /// pinned `SET LOCAL`s:
    /// - outside a block, a read runs in the proxy's own `BEGIN
    ///   TRANSACTION READ ONLY … COMMIT` (or `ROLLBACK` after an error);
    /// - a lone `BEGIN` opens the block the same way, and later units run
    ///   in it as they are, up to the sandbox's lone `COMMIT` or `ROLLBACK`;
    /// - transaction control with anything else around it, `AND CHAIN`,
    ///   two-phase commit, an extended `BEGIN` outside a block, or a group
    ///   outside a block that does not end in `Sync` is refused: none may
    ///   leave or replace the proxy's transaction.
    ///
    /// `control`: the unit's transaction control, if any. Whether the unit
    /// went upstream.
    async fn read_per_transaction<C: AsyncWrite + Unpin>(
        &mut self,
        io: &mut Io<C>,
        unit: Unit,
        control: Option<TxnControl>,
        synced: bool,
    ) -> Result<bool, End> {
        // No pipelining: the status the unit starts from must be known.
        self.drain(io).await?;
        if control == Some(TxnControl::Other) {
            self.refuse_group(
                io,
                synced,
                "0A000",
                "Klav: on this database (behind a transaction-mode pooler), transaction control must be sent alone, without AND CHAIN or two-phase commit",
                Some("Send BEGIN, COMMIT or ROLLBACK as a query of its own."),
            )
            .await?;
            return Ok(false);
        }
        if self.status != b'I' {
            // Inside the block the proxy opened read-only.
            let simple = unit.is_simple();
            let (messages, track) = unit.into_parts();
            self.forward(track, simple);
            if synced {
                self.in_flight += 1;
            }
            for m in &messages {
                self.send_up(io, m).await?;
            }
            return Ok(true);
        }
        if !synced {
            self.refuse_group(
                io,
                false,
                "0A000",
                "Klav: on this database (behind a transaction-mode pooler), an extended-protocol group outside a transaction must end with Sync",
                Some("Send Sync instead of Flush, or open a transaction with BEGIN first."),
            )
            .await?;
            return Ok(false);
        }
        match (control, unit) {
            (None, unit) => {
                self.wrapped(io, unit).await?;
                Ok(true)
            }
            (Some(TxnControl::Begin), Unit::Simple(m)) => {
                self.forward(Vec::new(), true);
                self.begin_for_client(io, &m).await?;
                Ok(true)
            }
            (Some(TxnControl::Begin), Unit::Group(..)) => {
                self.refuse(
                    io,
                    "0A000",
                    "Klav: on this database (behind a transaction-mode pooler), BEGIN must be a simple query",
                    Some("Send BEGIN as a simple query, then the statements."),
                )
                .await?;
                Ok(false)
            }
            // `COMMIT`, `ROLLBACK` or a savepoint with no block open: as
            // PostgreSQL answers it, which never opens one.
            (Some(_), unit) => {
                self.relay_held(io, unit).await?;
                self.idle_after(io).await?;
                self.statements.clear();
                self.portals.clear();
                self.send_client(io, wire::ready(b'I')).await?;
                Ok(true)
            }
        }
    }

    /// Per transaction, a prepared statement's name lives only in the
    /// transaction that prepared it: behind a pooler, the next one may run
    /// on another server connection, where the same name can be another
    /// statement the guard never classified. Outside a block, the guard
    /// forgets every name and portal, so a `Bind` to one is refused
    /// (`26000`) before it goes up.
    async fn forget_outside_transaction<C: AsyncWrite + Unpin>(&mut self, io: &mut Io<C>) -> Step {
        if !self.per_transaction {
            return Ok(());
        }
        self.drain(io).await?;
        if self.status == b'I' {
            self.statements.clear();
            self.portals.clear();
        }
        Ok(())
    }

    /// Sends a unit whose `ReadyForQuery` the sandbox does not see, and
    /// relays its answers.
    async fn relay_held<C: AsyncWrite + Unpin>(&mut self, io: &mut Io<C>, unit: Unit) -> Step {
        self.unit_failed = false;
        self.hold_ready = true;
        self.in_flight += 1;
        let simple = unit.is_simple();
        let (messages, track) = unit.into_parts();
        self.forward(track, simple);
        for m in &messages {
            self.send_up(io, m).await?;
        }
        // A read never starts a copy from the sandbox.
        self.relay_unit(io, false).await
    }

    /// The connection must be idle now: anything else is a transaction the
    /// proxy did not open, and closes the session.
    async fn idle_after<C: AsyncWrite + Unpin>(&mut self, io: &mut Io<C>) -> Step {
        if self.status == b'I' {
            return Ok(());
        }
        tracing::warn!("a Postgres transaction Klav did not open: the session is closed");
        self.fatal(
            io,
            "55000",
            "Klav: a statement left a transaction open that Klav did not open read-only, so the session was closed",
        )
        .await;
        Err("transaction_escaped")
    }

    /// A read outside a transaction block, in per-transaction mode: the
    /// proxy's `BEGIN TRANSACTION READ ONLY` and `SET LOCAL`s, the exact
    /// unit, then `COMMIT` (or `ROLLBACK` after an error). A unit that
    /// ends the proxy's transaction from inside closes the session.
    async fn wrapped<C: AsyncWrite + Unpin>(&mut self, io: &mut Io<C>, unit: Unit) -> Step {
        let opened = self.own(io, &upstream::begin_read_only(), false).await?;
        if opened.failed || self.status != b'T' {
            return self.unopened(io).await;
        }
        self.relay_held(io, unit).await?;
        let finish = match self.status {
            b'T' if !self.unit_failed => "COMMIT",
            b'T' | b'E' => "ROLLBACK",
            _ => {
                tracing::warn!("a read ended Klav's read-only transaction: the session is closed");
                self.fatal(
                    io,
                    "55000",
                    "Klav: a statement ended Klav's read-only transaction from inside, so the session was closed",
                )
                .await;
                return Err("transaction_escaped");
            }
        };
        self.own(io, finish, true).await?;
        self.idle_after(io).await?;
        // Per-transaction mode: the proxy's transaction ended, so prepared
        // names and portals do not outlive it.
        self.statements.clear();
        self.portals.clear();
        self.send_client(io, wire::ready(b'I')).await
    }

    /// The sandbox's lone `BEGIN` (or `START TRANSACTION`) outside a block,
    /// in per-transaction mode: its own text, whose modes the classifier
    /// checked (never `READ WRITE`), then the proxy's `SET TRANSACTION
    /// READ ONLY` and `SET LOCAL`s before any statement of the sandbox's.
    async fn begin_for_client<C: AsyncWrite + Unpin>(&mut self, io: &mut Io<C>, m: &Msg) -> Step {
        self.send_up(io, m).await?;
        // Its own errors and notices are the sandbox's.
        let begun = self.own_answer(io, true).await?;
        if begun.failed && self.status == b'I' {
            return self.send_client(io, wire::ready(b'I')).await;
        }
        if begun.failed || self.status != b'T' {
            return self.unopened(io).await;
        }
        let pinned = self
            .own(io, &upstream::pin_read_only_transaction(), false)
            .await?;
        if pinned.failed || self.status != b'T' {
            return self.unopened(io).await;
        }
        let tag = begun
            .tag
            .unwrap_or_else(|| Msg::new(b'C', b"BEGIN\0".to_vec()));
        self.send_client(io, tag).await?;
        self.send_client(io, wire::ready(b'T')).await
    }

    /// The proxy's read-only transaction did not open: rolled back if
    /// anything is open, and the session closes (fail-closed).
    async fn unopened<C: AsyncWrite + Unpin>(&mut self, io: &mut Io<C>) -> Step {
        if self.status != b'I' {
            self.own(io, "ROLLBACK", false).await?;
        }
        tracing::warn!("Klav's read-only transaction did not open: the session is closed");
        self.fatal(
            io,
            "55000",
            "Klav could not open its read-only transaction on the database, so the session was closed",
        )
        .await;
        Err("read_only_unopened")
    }

    /// One simple query of the proxy's own, nothing else in flight: up to
    /// its `ReadyForQuery`, whose status it keeps. With `relay`, its
    /// errors and notices go to the sandbox (a `COMMIT`'s deferred
    /// constraint); else they are dropped.
    async fn own<C: AsyncWrite + Unpin>(
        &mut self,
        io: &mut Io<C>,
        sql: &str,
        relay: bool,
    ) -> Result<OwnAnswer, End> {
        self.send_up(io, &wire::query(sql)).await?;
        self.own_answer(io, relay).await
    }

    async fn own_answer<C: AsyncWrite + Unpin>(
        &mut self,
        io: &mut Io<C>,
        relay: bool,
    ) -> Result<OwnAnswer, End> {
        let mut answer = OwnAnswer {
            failed: false,
            tag: None,
        };
        loop {
            let m = self.next_up(io).await?;
            match m.tag {
                b'S' => self.watch(io, &m.body).await?,
                b'E' | b'N' => {
                    answer.failed |= m.tag == b'E';
                    if relay {
                        let m = redact(&self.redactor, m);
                        self.send_client(io, m).await?;
                    }
                }
                b'C' => answer.tag = Some(m),
                b'Z' => {
                    self.status = m.body.first().copied().unwrap_or(b'E');
                    return Ok(answer);
                }
                _ => {}
            }
        }
    }

    /// An approved write on the session's own connection (ADR 0052 §9.3):
    /// the proxy's `BEGIN READ WRITE`, the exact approved messages, then
    /// `COMMIT` (or `ROLLBACK` after an error), and the session back to
    /// read-only.
    async fn write_here<C: AsyncWrite + Unpin>(&mut self, io: &mut Io<C>, unit: Unit) -> Step {
        self.swallow += 1;
        let begin = if self.per_transaction {
            upstream::begin_read_write()
        } else {
            "BEGIN TRANSACTION READ WRITE".to_owned()
        };
        self.send_up(io, &wire::query(&begin)).await?;
        self.drain(io).await?;
        if self.status != b'T' {
            return self
                .refuse(
                    io,
                    "25000",
                    "Klav could not start the approved write's transaction",
                    None,
                )
                .await;
        }
        self.unit_failed = false;
        self.hold_ready = true;
        self.in_flight += 1;
        let simple = unit.is_simple();
        let (messages, track) = unit.into_parts();
        self.forward(track, simple);
        for m in &messages {
            self.send_up(io, m).await?;
        }
        self.relay_unit(io, true).await?;
        let finish = if self.status == b'T' && !self.unit_failed {
            "COMMIT"
        } else {
            "ROLLBACK"
        };
        // `COMMIT`'s own error (a deferred constraint) goes to the sandbox.
        self.own(io, finish, true).await?;
        // The proxy's transaction ended: its portals with it (and in
        // per-transaction mode, its prepared statement names too).
        self.portals.clear();
        if self.per_transaction {
            self.statements.clear();
        }
        self.after_write(io).await?;
        let status = self.status;
        self.send_client(io, wire::ready(status)).await
    }

    /// Relays an approved unit's answers up to its `ReadyForQuery`, which
    /// the sandbox does not see; a `COPY … FROM STDIN` takes the sandbox's
    /// copy messages meanwhile.
    async fn relay_unit<C: AsyncWrite + Unpin>(&mut self, io: &mut Io<C>, copy_in: bool) -> Step {
        let mut copying = false;
        while self.hold_ready {
            tokio::select! {
                biased;
                reason = self.cut.cut() => {
                    self.fatal(io, "57P01", cut_message(reason)).await;
                    return Err("cut");
                }
                m = io.urx.recv() => {
                    let Some(Ok(m)) = m else {
                        self.fatal(io, "08006", "Klav: the database closed the connection").await;
                        return Err("database_closed");
                    };
                    if m.tag == b'G' && !copying && copy_in {
                        copying = true;
                        self.send_client(io, m).await?;
                    } else {
                        if matches!(m.tag, b'Z' | b'E') {
                            copying = false;
                        }
                        self.on_upstream(io, m).await?;
                    }
                }
                m = io.crx.recv(), if copying => {
                    let Some(Ok(m)) = m else {
                        return Err("client_closed");
                    };
                    match m.tag {
                        b'd' => self.send_up(io, &m).await?,
                        b'c' | b'f' => {
                            copying = false;
                            self.send_up(io, &m).await?;
                        }
                        b'H' | b'S' => {}
                        _ => {
                            self.fatal(io, "08P01", "Klav: unexpected message during COPY").await;
                            return Err("protocol");
                        }
                    }
                }
            }
        }
        Ok(())
    }

    async fn next_up<C: AsyncWrite + Unpin>(&mut self, io: &mut Io<C>) -> Result<Msg, End> {
        tokio::select! {
            biased;
            reason = self.cut.cut() => {
                self.fatal(io, "57P01", cut_message(reason)).await;
                Err("cut")
            }
            m = io.urx.recv() => match m {
                Some(Ok(m)) => Ok(m),
                _ => {
                    self.fatal(io, "08006", "Klav: the database closed the connection").await;
                    Err("database_closed")
                }
            },
        }
    }

    /// After an approved write: the session must be read-only again. A
    /// server that reports the setting was watched; one that does not is
    /// asked (ADR 0052 §15).
    async fn after_write<C: AsyncWrite + Unpin>(&mut self, io: &mut Io<C>) -> Step {
        if self.status != b'I' {
            self.fatal(
                io,
                "55000",
                "Klav: the approved write did not end its transaction",
            )
            .await;
            return Err("write_left_open");
        }
        // Per transaction, the next read opens its own read-only
        // transaction: the idle default (`off` on a pooler) is not Layer A.
        if self.reports_read_only || self.per_transaction {
            return Ok(());
        }
        self.send_up(io, &wire::query("SHOW default_transaction_read_only"))
            .await?;
        let mut value = None;
        loop {
            let m = self.next_up(io).await?;
            match m.tag {
                b'D' => {
                    value =
                        upstream::data_row(&m.body).and_then(|r| r.into_iter().next().flatten());
                }
                b'Z' => break,
                b'S' => self.watch(io, &m.body).await?,
                _ => {}
            }
        }
        if value.as_deref() != Some(b"on") {
            self.fatal(
                io,
                "55000",
                "Klav: the session did not return to read-only after the approved write",
            )
            .await;
            return Err("not_read_only");
        }
        Ok(())
    }

    /// An approved write as the profile's write role (ADR 0052 §9.6): a
    /// second, short-lived connection with read-only off, the exact
    /// approved messages, its answers relayed, then closed.
    async fn write_as_role<C: AsyncWrite + Unpin>(
        &mut self,
        io: &mut Io<C>,
        ctx: &Ctx,
        unit: Unit,
        credential: Credential,
    ) -> Step {
        let route = self.route.clone();
        let opened = tokio::select! {
            biased;
            reason = self.cut.cut() => {
                self.fatal(io, "57P01", cut_message(reason)).await;
                return Err("cut");
            }
            o = async {
                upstream::open(route.upstream(&ctx.upstream), OpenAsk {
                via: route.via().await?,
                database: &self.database,
                credential: &credential,
                allow_cleartext: ctx.profile.pg.allow_cleartext_over_tls,
                read_only: false,
                extra: &self.passed,
            }).await
            } => o,
        };
        let write_redactor = Redactor::whole_values([credential.password.expose_secret()]);
        drop(credential);
        let mut w = match opened {
            Ok(o) => o.io,
            Err(e) => {
                let (code, message) = e.answer();
                return self.refuse(io, code, &message, None).await;
            }
        };
        for m in unit.messages() {
            let bytes = m.encode();
            self.tally.up += bytes.len() as u64;
            if w.write_all(&bytes).await.is_err() {
                return self
                    .refuse(
                        io,
                        "08006",
                        "Klav: the write role's connection closed",
                        None,
                    )
                    .await;
            }
        }
        let (wr, mut ww) = tokio::io::split(w);
        let mut wrx = reader(wr, 16);
        let mut copying = false;
        loop {
            tokio::select! {
                biased;
                reason = self.cut.cut() => {
                    self.fatal(io, "57P01", cut_message(reason)).await;
                    return Err("cut");
                }
                m = wrx.recv() => {
                    let Some(Ok(m)) = m else {
                        let status = self.status;
                        self.send_client(io, wire::error_response("ERROR", "08006", "Klav: the write role's connection closed", None)).await?;
                        return self.send_client(io, wire::ready(status)).await;
                    };
                    match m.tag {
                        b'Z' => break,
                        b'G' if !copying => {
                            copying = true;
                            self.send_client(io, m).await?;
                        }
                        b'S' | b'K' => {}
                        b'R' | b'W' | b'v' => {
                            self.fatal(io, "08P01", "Klav: the database sent a message out of protocol").await;
                            return Err("database_protocol");
                        }
                        _ => {
                            if matches!(m.tag, b'E' | b'C') {
                                copying = false;
                            }
                            let m = redact(&write_redactor, redact(&self.redactor, m));
                            self.send_client(io, m).await?;
                        }
                    }
                }
                m = io.crx.recv(), if copying => {
                    let Some(Ok(m)) = m else {
                        return Err("client_closed");
                    };
                    match m.tag {
                        b'd' | b'c' | b'f' => {
                            if m.tag != b'd' {
                                copying = false;
                            }
                            let bytes = m.encode();
                            self.tally.up += bytes.len() as u64;
                            if ww.write_all(&bytes).await.is_err() {
                                return Err("database_closed");
                            }
                        }
                        b'H' | b'S' => {}
                        _ => {
                            self.fatal(io, "08P01", "Klav: unexpected message during COPY").await;
                            return Err("protocol");
                        }
                    }
                }
            }
        }
        let _ = ww.write_all(&Msg::new(b'X', Vec::new()).encode()).await;
        let _ = ww.shutdown().await;
        let status = self.status;
        self.send_client(io, wire::ready(status)).await
    }
}

/// A message from the database with the password replaced (ADR 0052
/// §9.2): row values and field names one by one, with their lengths
/// written again; texts (errors, notices, settings, tags, notifications,
/// copy data) whole. The replacement has no NUL, so a text's fields keep
/// their terminators.
pub(crate) fn redact(r: &Redactor, m: Msg) -> Msg {
    match m.tag {
        b'D' => {
            let Some(cols) = upstream::data_row(&m.body) else {
                return m;
            };
            let mut body = (cols.len() as i16).to_be_bytes().to_vec();
            for c in cols {
                match c {
                    None => body.extend_from_slice(&(-1i32).to_be_bytes()),
                    Some(v) => {
                        let (v, _) = r.apply_bytes(&v);
                        body.extend_from_slice(&(v.len() as i32).to_be_bytes());
                        body.extend_from_slice(&v);
                    }
                }
            }
            Msg::new(b'D', body)
        }
        b'T' => {
            let mut rd = wire::Reader::new(&m.body);
            let Some(n) = rd.i16() else { return m };
            let mut body = n.to_be_bytes().to_vec();
            for _ in 0..n.max(0) {
                let (Some(name), Some(rest)) = (rd.cstr(), rd.bytes(18)) else {
                    return m;
                };
                let (name, _) = r.apply_bytes(name);
                body.extend_from_slice(&name);
                body.push(0);
                body.extend_from_slice(rest);
            }
            if !rd.done() {
                return m;
            }
            Msg::new(b'T', body)
        }
        b'E' | b'N' | b'S' | b'C' | b'A' | b'd' => {
            let (body, n) = r.apply_bytes(&m.body);
            if n == 0 { m } else { Msg::new(m.tag, body) }
        }
        _ => m,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use klav_core::ids::ItemId;
    use klav_proto::agent::{PgProfile, PgTls, PgTransport};

    fn profile() -> PgTarget {
        PgTarget {
            name: "pg".into(),
            item: ItemId::generate(),
            pg: PgProfile {
                transport: PgTransport::Direct {
                    host: "db.example.com".into(),
                    port: 5432,
                },
                databases: vec!["app".into(), "other".into()],
                user_field: "username".into(),
                tls: PgTls::VerifyFull,
                write_item_id: None,
                allow_cleartext_over_tls: false,
            },
        }
    }

    fn params(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    /// ADR 0052 §9.1, T291, T296: the startup allowlist.
    #[test]
    fn the_startup_allowlist_holds() {
        let p = profile();
        let ok = check_startup(
            &params(&[
                ("user", "anything"),
                ("database", "app"),
                ("application_name", "psql"),
                ("client_encoding", "UTF8"),
                ("DateStyle", "ISO, MDY"),
                ("TimeZone", "UTC"),
                ("extra_float_digits", "3"),
                ("_pq_.protocol_managed_backends", "1"),
            ]),
            &p,
        )
        .unwrap();
        assert_eq!(ok.database, "app");
        assert_eq!(ok.passed.len(), 3);
        assert_eq!(ok.unrecognised, vec!["_pq_.protocol_managed_backends"]);
        // No database: the user's name, which must be one of the profile's.
        assert_eq!(
            check_startup(&params(&[("user", "other")]), &p)
                .unwrap()
                .database,
            "other"
        );
        for refused in [
            vec![("database", "app"), ("replication", "database")],
            vec![
                ("database", "app"),
                ("options", "-c default_transaction_read_only=off"),
            ],
            vec![("database", "app"), ("search_path", "evil")],
            vec![("database", "app"), ("client_encoding", "LATIN1")],
            vec![("database", "app"), ("application_name", "a\u{7}")],
            vec![("database", "secret")],
            vec![("user", "nobody")],
            vec![],
        ] {
            assert!(check_startup(&params(&refused), &p).is_err(), "{refused:?}");
        }
        for enc in ["utf8", "UTF-8", "utf_8"] {
            assert!(
                check_startup(
                    &params(&[("database", "app"), ("client_encoding", enc)]),
                    &p
                )
                .is_ok()
            );
        }
    }

    /// ADR 0052 §9.2: the password is replaced in rows (lengths
    /// rewritten), field names and texts, and the frames stay valid.
    #[test]
    fn redaction_reframes_rows_and_texts() {
        let r = Redactor::whole_values(["hunter2-secret"]);
        let mut d = 2i16.to_be_bytes().to_vec();
        for v in [&b"x hunter2-secret y"[..], &b"plain"[..]] {
            d.extend_from_slice(&(v.len() as i32).to_be_bytes());
            d.extend_from_slice(v);
        }
        let out = redact(&r, Msg::new(b'D', d));
        let cols = upstream::data_row(&out.body).expect("still a DataRow");
        assert!(!String::from_utf8_lossy(cols[0].as_ref().unwrap()).contains("hunter2-secret"));
        assert_eq!(cols[1].as_deref(), Some(&b"plain"[..]));
        let e = wire::error_response("ERROR", "28P01", "bad: hunter2-secret", None);
        let out = redact(&r, e);
        assert!(!String::from_utf8_lossy(&out.body).contains("hunter2-secret"));
        assert_eq!(wire::error_code(&out.body).as_deref(), Some("28P01"));
        let mut t = 1i16.to_be_bytes().to_vec();
        t.extend_from_slice(b"hunter2-secret\0");
        t.extend_from_slice(&[0u8; 18]);
        let out = redact(&r, Msg::new(b'T', t));
        assert!(!String::from_utf8_lossy(&out.body).contains("hunter2-secret"));
    }

    #[test]
    fn rates_hold_per_sandbox_per_minute() {
        let rates = Rates::default();
        let (a, b) = (SandboxId::generate(), SandboxId::generate());
        assert!(rates.statements(a, STATEMENTS_PER_MINUTE));
        assert!(!rates.statements(a, 1));
        assert!(rates.statements(b, 1));
        assert!(rates.statements(a, 0));
        for _ in 0..SESSIONS_PER_MINUTE {
            assert!(rates.session(a));
        }
        assert!(!rates.session(a));
    }

    #[test]
    fn cancel_keys_are_per_sandbox() {
        let c = Cancels::default();
        let (a, b) = (SandboxId::generate(), SandboxId::generate());
        let target = CancelTarget {
            route: Route::Direct("db".into(), 5432),
            pid: 7,
            key: 8,
        };
        let (pid, key) = c.insert(a, target);
        assert!(pid > 0);
        assert!(c.get(a, pid, key).is_some());
        assert!(c.get(b, pid, key).is_none(), "another sandbox's key");
        assert!(c.get(a, pid, key.wrapping_add(1)).is_none());
        c.remove(a, pid, key);
        assert_eq!(c.len(), 0);
    }
}
