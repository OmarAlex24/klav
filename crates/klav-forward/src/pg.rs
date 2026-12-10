//! The Postgres listeners (ADR 0052 §6): one loopback port per Postgres
//! profile of the sandbox, for `psql` and every other libpq-style client.
//!
//! Each connection a client opens becomes one channel connection to the
//! proxy, upgraded with `POST /_klav/pg/<profile>` and `Upgrade:
//! klav-pg/1`; after the `101`, the forwarder relays bytes and parses no
//! Postgres, as it parses no HTTP (ADR 0036 §5). `CancelRequest`
//! connections take the same route. The proxy speaks Postgres to the
//! client as a server and holds the role and password: the URL the
//! sandbox gets (`postgresql://klav@127.0.0.1:<port>/<db>?sslmode=disable`)
//! has none.
//!
//! The one exception to "no Postgres here": when the proxy refuses the
//! upgrade (the sandbox ended, the account's `pg_guard` switch is off, the
//! proxy is out of reach), the client still waits for a Postgres answer.
//! The forwarder then reads its first packet (answering `N` to an
//! `SSLRequest` or `GSSENCRequest`, as the proxy would) and writes one
//! `ErrorResponse` carrying the proxy's message and next step, so the agent
//! reads why instead of a bare closed connection.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::forward::{Proxy, Refusal};
use crate::http;

/// The first Postgres listener's port (ADR 0052 §6); each further profile,
/// in name order, takes the next one.
pub const DEFAULT_PORT: u16 = 15432;
/// Postgres sessions open at once through this forwarder: the proxy's own
/// cap on a sandbox's long-lived connections (tunnels and sessions) is 8.
pub const MAX_SESSIONS: usize = 8;
/// A relay that moves no byte for this long closes (ADR 0052 §9.2): above
/// the proxy's 15-minute idle session, so its `57P05` arrives first.
pub const IDLE: Duration = Duration::from_secs(16 * 60);
/// How long the proxy may take to answer the upgrade.
pub const UPGRADE_WAIT: Duration = Duration::from_secs(20);
/// How long a refused client may take to send its first packets.
const CLIENT_WAIT: Duration = Duration::from_secs(10);
/// The longest startup packet read on a refusal (PostgreSQL's own cap).
const MAX_STARTUP: usize = 10_000;
/// The longest refusal body read from the proxy.
const MAX_REFUSAL: usize = 64 * 1024;
/// The upgrade token (ADR 0052 §10).
pub const UPGRADE: &str = "klav-pg/1";
/// The listeners' state, in the state directory: what `env` and `status`
/// read. Never secret.
pub const STATE_FILE: &str = "pg.json";
/// Its format version.
pub const STATE_VERSION: u32 = 1;

/// A Postgres profile, as the proxy's claim and status answers list it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listed {
    /// The profile's name.
    pub profile: String,
    /// Its databases.
    pub databases: Vec<String>,
    /// How the proxy reaches it, in the proxy's words.
    #[serde(default)]
    pub transport: String,
    /// By database, the extensions that reach other servers (`dblink`,
    /// `postgres_fdw`) a session there found (risk 117); a database no
    /// session opened yet is absent.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, Vec<String>>,
}

/// One listener, as `up` set it up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listener {
    /// The profile.
    pub profile: String,
    /// Its databases.
    pub databases: Vec<String>,
    /// How the proxy reaches it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub transport: String,
    /// The local port, when it listens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Why it does not, when it does not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub off: Option<String>,
}

impl Listener {
    /// Its connection URL for `database`: loopback, no password.
    pub fn url(&self, database: &str) -> Option<String> {
        self.port.map(|p| url(p, database))
    }
}

/// The listeners' state file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PgState {
    /// Format version ([`STATE_VERSION`]).
    pub v: u32,
    /// The forwarder that wrote it.
    pub pid: u32,
    /// Its sandbox.
    pub sandbox_id: String,
    /// Its listeners, in profile order.
    pub listeners: Vec<Listener>,
}

/// The URL of a listener on `port` for `database` (ADR 0052 §6): no
/// password, and `sslmode=disable` because the hop is loopback and the
/// channel to the proxy is pinned TLS 1.3.
pub fn url(port: u16, database: &str) -> String {
    format!("postgresql://klav@127.0.0.1:{port}/{database}?sslmode=disable")
}

/// The variable of a Postgres profile's URL:
/// `KLAV_FORWARD_<PROFILE>_DATABASE_URL`, upper case, `-` as `_`.
pub fn variable(profile: &str) -> Option<String> {
    crate::setup::profile_variable(profile).and_then(|v| {
        v.strip_suffix("_URL")
            .map(|base| format!("{base}_DATABASE_URL"))
    })
}

/// The shell lines of the listeners: one URL per profile, for its first
/// database (a profile with more names them in a comment). No secret.
pub fn env_lines(listeners: &[Listener]) -> String {
    let mut out = String::new();
    for l in listeners {
        let (Some(var), Some(first)) = (variable(&l.profile), l.databases.first()) else {
            continue;
        };
        let Some(url) = l.url(first) else {
            continue;
        };
        out.push_str(&format!("export {var}='{url}'\n"));
        if l.databases.len() > 1 {
            out.push_str(&format!(
                "# {} also serves {}: change the path of {var}.\n",
                l.profile,
                l.databases[1..].join(", ")
            ));
        }
    }
    if !out.is_empty() {
        out.insert_str(
            0,
            "# Postgres through Klav's proxy (ADR 0052): no password in these URLs; the proxy holds it.\n",
        );
    }
    out
}

/// What [`env_lines`] exports, as `(variable, url)`.
pub fn env_pairs(listeners: &[Listener]) -> Vec<(String, String)> {
    listeners
        .iter()
        .filter_map(|l| {
            let var = variable(&l.profile)?;
            let url = l.url(l.databases.first()?)?;
            Some((var, url))
        })
        .collect()
}

/// Binds one listener per profile of `listed`, in name order, from `base`
/// up (or on distinct OS-assigned ephemeral ports when `base == 0`). A port
/// that is taken, or a transport the proxy does not open yet, turns that
/// listener off with its reason: the secret is already spent, so nothing
/// here fails the claim.
pub async fn bind(base: u16, listed: &[Listed]) -> Vec<(Listener, Option<TcpListener>)> {
    let mut sorted: Vec<&Listed> = listed.iter().collect();
    sorted.sort_by(|a, b| a.profile.cmp(&b.profile));
    let mut out = Vec::new();
    for (i, l) in sorted.into_iter().enumerate() {
        let mut listener = Listener {
            profile: l.profile.clone(),
            databases: l.databases.clone(),
            transport: l.transport.clone(),
            port: None,
            off: None,
        };
        let port = if base == 0 {
            0
        } else {
            let Some(port) = u16::try_from(i).ok().and_then(|i| base.checked_add(i)) else {
                listener.off = Some("no port left above the first one".into());
                out.push((listener, None));
                continue;
            };
            port
        };
        match TcpListener::bind(("127.0.0.1", port)).await {
            Ok(tcp) => {
                listener.port = Some(tcp.local_addr().map_or(port, |a| a.port()));
                out.push((listener, Some(tcp)));
            }
            Err(e) => {
                listener.off = Some(format!(
                    "127.0.0.1:{port} is not free ({e}); a new sandbox can pass `klav-forward up --pg-port <a free port>`"
                ));
                out.push((listener, None));
            }
        }
    }
    out
}

/// Serves one profile's listener until it fails: each connection is one
/// Postgres session, relayed through its own channel connection. `slots`
/// is shared by every listener ([`MAX_SESSIONS`]) and never by mode (a)'s
/// calls, so an idle `psql` does not take a call's turn.
pub async fn serve(
    listener: TcpListener,
    profile: String,
    proxy: Arc<Proxy>,
    slots: Arc<Semaphore>,
) {
    loop {
        let Ok((local, _)) = listener.accept().await else {
            return;
        };
        let _ = local.set_nodelay(true);
        let (proxy, profile, slots) = (Arc::clone(&proxy), profile.clone(), Arc::clone(&slots));
        tokio::spawn(async move {
            let Ok(slot) = slots.try_acquire_owned() else {
                refuse(local, &busy()).await;
                return;
            };
            session(local, &profile, &proxy).await;
            drop(slot);
        });
    }
}

/// The refusal of a session over [`MAX_SESSIONS`].
fn busy() -> Refusal {
    Refusal {
        status: 503,
        error: "klav_forward_busy".into(),
        message: format!(
            "Klav's forwarder in this sandbox already relays {MAX_SESSIONS} Postgres sessions at once."
        ),
        next: Some(
            "Close idle connections (a pool's spare ones, a forgotten psql) and connect again. Do not start another klav-forward."
                .into(),
        ),
    }
}

/// One session: the upgrade, then the bytes both ways.
async fn session(local: TcpStream, profile: &str, proxy: &Proxy) {
    let mut remote = match proxy.connect().await {
        Ok(remote) => remote,
        Err(e) => {
            refuse(local, &proxy.dial_refusal(&e)).await;
            return;
        }
    };
    let head = format!(
        "POST /_klav/pg/{profile} HTTP/1.1\r\nhost: klav-proxy\r\nupgrade: {UPGRADE}\r\nconnection: upgrade\r\ncontent-length: 0\r\n\r\n"
    );
    let sent = async {
        remote.write_all(head.as_bytes()).await?;
        remote.flush().await
    };
    if !matches!(tokio::time::timeout(UPGRADE_WAIT, sent).await, Ok(Ok(()))) {
        refuse(local, &Refusal::unreachable()).await;
        return;
    }
    match tokio::time::timeout(UPGRADE_WAIT, upgrade_answer(&mut remote)).await {
        Ok(Some(Answered::Upgraded)) => {
            crate::forward::pump(local, remote, IDLE, None).await;
        }
        Ok(Some(Answered::Refused(r))) => refuse(local, &r).await,
        _ => refuse(local, &Refusal::unreachable()).await,
    }
}

enum Answered {
    Upgraded,
    Refused(Refusal),
}

/// The proxy's answer to the upgrade, read to its blank line and no
/// further (after a `101` the stream is the session's); a refusal's body
/// too, by `content-length`.
async fn upgrade_answer<R: tokio::io::AsyncRead + Unpin>(remote: &mut R) -> Option<Answered> {
    let mut raw = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while !raw.ends_with(b"\r\n\r\n") {
        if raw.len() > http::MAX_HEAD || remote.read(&mut byte).await.ok()? == 0 {
            return None;
        }
        raw.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&raw).to_ascii_lowercase();
    let status: u16 = head.strip_prefix("http/1.1 ")?.get(..3)?.parse().ok()?;
    let header = |name: &str| {
        head.lines()
            .find_map(|l| l.strip_prefix(name))
            .map(|v| v.trim().to_owned())
    };
    if status == 101 {
        return (header("upgrade:").as_deref() == Some(UPGRADE)).then_some(Answered::Upgraded);
    }
    let len: usize = header("content-length:")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if len > MAX_REFUSAL {
        return None;
    }
    let start = raw.len();
    raw.resize(start + len, 0);
    remote.read_exact(&mut raw[start..]).await.ok()?;
    let answer = http::parse_answer(&raw).ok()?;
    Some(Answered::Refused(Refusal::of(&answer)))
}

const SSL_REQUEST: u32 = 80_877_103;
const GSSENC_REQUEST: u32 = 80_877_104;
const CANCEL_REQUEST: u32 = 80_877_102;

/// Tells a client the proxy refused its session, as Postgres would: its
/// first packet is read (an `SSLRequest` or `GSSENCRequest` gets `N`, a
/// `CancelRequest` just a close), then one `ErrorResponse` with the
/// refusal's message and next step.
pub(crate) async fn refuse(mut local: TcpStream, refusal: &Refusal) {
    crate::forward::tracing_line(&format!("postgres session refused: {}", refusal.error));
    let read = async {
        let mut first = read_packet(&mut local).await?;
        if matches!(first, Some(SSL_REQUEST | GSSENC_REQUEST)) {
            local.write_all(b"N").await.ok()?;
            first = read_packet(&mut local).await?;
        }
        Some(first)
    };
    match tokio::time::timeout(CLIENT_WAIT, read).await {
        Ok(Some(Some(CANCEL_REQUEST))) | Err(_) | Ok(None) => return,
        Ok(Some(_)) => {}
    }
    let _ = tokio::time::timeout(CLIENT_WAIT, async {
        local.write_all(&error_response(refusal)).await?;
        local.flush().await?;
        local.shutdown().await
    })
    .await;
}

/// Reads one untyped packet (a startup-phase one: length, then body) and
/// returns its request code, the body's first 4 bytes.
async fn read_packet(local: &mut TcpStream) -> Option<Option<u32>> {
    let mut len = [0u8; 4];
    local.read_exact(&mut len).await.ok()?;
    let len = usize::try_from(u32::from_be_bytes(len)).ok()?;
    if !(8..=MAX_STARTUP).contains(&len) {
        return None;
    }
    let mut body = vec![0u8; len - 4];
    local.read_exact(&mut body).await.ok()?;
    Some(Some(u32::from_be_bytes([
        body[0], body[1], body[2], body[3],
    ])))
}

/// A fatal `ErrorResponse` for `refusal`: SQLSTATE `08004` (the server
/// rejected the connection), its message and its next step as the hint.
pub fn error_response(refusal: &Refusal) -> Vec<u8> {
    let clean = |s: &str| s.replace('\0', " ");
    let mut fields = Vec::new();
    for (code, value) in [
        (b'S', "FATAL".to_owned()),
        (b'V', "FATAL".to_owned()),
        (b'C', "08004".to_owned()),
        (
            b'M',
            format!(
                "Klav: {} ({})",
                clean(&refusal.message),
                clean(&refusal.error)
            ),
        ),
    ]
    .into_iter()
    .chain(refusal.next.as_deref().map(|n| (b'H', clean(n))))
    {
        fields.push(code);
        fields.extend_from_slice(value.as_bytes());
        fields.push(0);
    }
    fields.push(0);
    let mut out = vec![b'E'];
    out.extend_from_slice(
        &u32::try_from(fields.len() + 4)
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    out.extend_from_slice(&fields);
    out
}

/// Writes the listeners' state (0600 inside the private state directory).
pub fn write_state(state_dir: &Path, state: &PgState) -> std::io::Result<()> {
    crate::setup::write_private(
        &state_dir.join(STATE_FILE),
        &serde_json::to_vec_pretty(state).expect("json"),
    )
}

/// Reads the listeners' state; `None` when there is none.
pub fn load_state(state_dir: &Path) -> Result<Option<PgState>, String> {
    let path = state_dir.join(STATE_FILE);
    match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Removes the listeners' state.
pub fn remove_state(state_dir: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(state_dir.join(STATE_FILE)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Removes the listeners' state if the forwarder `pid` wrote it.
pub fn remove_own_state(state_dir: &Path, pid: u32) {
    if matches!(load_state(state_dir), Ok(Some(s)) if s.pid == pid) {
        let _ = remove_state(state_dir);
    }
}

/// The status lines of the listeners, with what the proxy says now
/// (`live`, from its status answer) of each database's extensions.
pub fn status_lines(listeners: &[Listener], live: &[Listed]) -> Vec<String> {
    let mut lines = Vec::new();
    for l in listeners {
        let via = if l.transport.is_empty() {
            String::new()
        } else {
            format!(" ({})", l.transport)
        };
        match (l.port, &l.off) {
            (Some(port), _) => lines.push(format!(
                "Postgres {}{via}: 127.0.0.1:{port}, database{} {}. Use ${} (no password: the proxy holds it).",
                l.profile,
                if l.databases.len() == 1 { "" } else { "s" },
                l.databases.join(", "),
                variable(&l.profile).unwrap_or_default(),
            )),
            (None, Some(why)) => lines.push(format!("Postgres {}{via} is off: {why}", l.profile)),
            (None, None) => {}
        }
        let found = live
            .iter()
            .find(|x| x.profile == l.profile)
            .map(|x| &x.extensions);
        for db in &l.databases {
            match found.and_then(|f| f.get(db)) {
                Some(ext) if !ext.is_empty() => lines.push(format!(
                    "  {db}: WARNING, it has {}: a view or function that uses them reaches other servers outside the read-only guard (risk 117). Use a role that cannot reach them.",
                    ext.join(" and ")
                )),
                Some(_) => lines.push(format!("  {db}: no dblink or postgres_fdw")),
                None => lines.push(format!(
                    "  {db}: extensions not checked yet (the proxy checks at a session's start)"
                )),
            }
        }
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listed(name: &str) -> Listed {
        Listed {
            profile: name.into(),
            databases: vec!["app".into(), "logs".into()],
            transport: "direct db.example.com:5432".into(),
            extensions: BTreeMap::new(),
        }
    }

    #[test]
    fn the_variable_and_url_carry_no_password() {
        assert_eq!(
            variable("app-db").as_deref(),
            Some("KLAV_FORWARD_APP_DB_DATABASE_URL")
        );
        assert_eq!(variable("Bad"), None);
        assert_eq!(
            url(15432, "app"),
            "postgresql://klav@127.0.0.1:15432/app?sslmode=disable"
        );
    }

    #[tokio::test]
    async fn listeners_bind_in_name_order() {
        // A free base: ask the system for one and use the two after it.
        let probe = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
        let base = probe.local_addr().expect("addr").port();
        drop(probe);
        let bound = bind(base, &[listed("zeta"), listed("alpha"), listed("nf")]).await;
        let names: Vec<&str> = bound.iter().map(|(l, _)| l.profile.as_str()).collect();
        assert_eq!(names, ["alpha", "nf", "zeta"]);
        assert_eq!(bound[0].0.port, Some(base));
        // A port another program took leaves that listener off, never the
        // claim.
        for (i, (l, tcp)) in bound.iter().enumerate().skip(1) {
            assert!(
                l.port.is_some_and(|p| p == base + i as u16) || (l.off.is_some() && tcp.is_none())
            );
        }
        let listeners: Vec<Listener> = bound.into_iter().map(|(l, _)| l).collect();
        let lines = env_lines(&listeners);
        assert!(lines.contains(&format!(
            "export KLAV_FORWARD_ALPHA_DATABASE_URL='postgresql://klav@127.0.0.1:{base}/app?sslmode=disable'"
        )));
        assert!(lines.contains("# alpha also serves logs"));
        assert!(!lines.to_ascii_lowercase().contains("password="));
    }

    #[tokio::test]
    async fn bind_zero_assigns_distinct_ephemeral_ports() {
        let bound = bind(0, &[listed("ro"), listed("app")]).await;
        assert_eq!(bound.len(), 2);
        assert_eq!(bound[0].0.profile, "app");
        assert_eq!(bound[1].0.profile, "ro");
        let p0 = bound[0].0.port.expect("app bound");
        let p1 = bound[1].0.port.expect("ro bound");
        assert!(p0 != 0 && p1 != 0 && p0 != p1, "ports: {p0}, {p1}");
        assert!(bound[0].1.is_some() && bound[1].1.is_some());
    }

    #[test]
    fn status_says_what_the_proxy_found_of_dblink() {
        let l = Listener {
            profile: "app".into(),
            databases: vec!["app".into(), "logs".into()],
            transport: "direct db.example.com:5432".into(),
            port: Some(15432),
            off: None,
        };
        let mut live = listed("app");
        live.extensions.insert("app".into(), vec!["dblink".into()]);
        let lines = status_lines(&[l], &[live]);
        assert!(lines[0].contains("127.0.0.1:15432"));
        assert!(lines[1].contains("WARNING") && lines[1].contains("dblink"));
        assert!(lines[2].contains("not checked yet"));
    }

    #[test]
    fn a_refusal_is_one_fatal_error_response() {
        let r = Refusal {
            status: 403,
            error: "klav_not_allowed".into(),
            message: "off".into(),
            next: Some("ask".into()),
        };
        let bytes = error_response(&r);
        assert_eq!(bytes[0], b'E');
        let len = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
        assert_eq!(len + 1, bytes.len());
        let body = String::from_utf8_lossy(&bytes[5..]);
        assert!(body.contains("SFATAL\0"));
        assert!(body.contains("C08004\0"));
        assert!(body.contains("MKlav: off (klav_not_allowed)\0"));
        assert!(body.contains("Hask\0"));
    }
}
