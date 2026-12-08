//! The Postgres wire end to end against a real PostgreSQL (ADR 0052
//! layer 12): a sandbox-side client speaking protocol 3.0 to the session
//! engine, which opens the database side with TLS (`verify-full`, host
//! name checked) and SCRAM-SHA-256 from `klav-core`.
//!
//! The CI's PostgreSQL (`test (postgres)`, `KLAV_TEST_DATABASE_URL`) has
//! no TLS, so a shim here ends TLS with the fixture certificate for
//! `upstream.test` and relays the bytes to it in plaintext. The proxy
//! still verifies the certificate and the host name; PostgreSQL sees a
//! non-TLS connection, so SCRAM runs with the `y` flag (the client could
//! bind, the server offers no `-PLUS`). `-PLUS` itself is covered by
//! `klav-core`'s vectors, not here.
//!
//! Decisions come from a table ([`Fake`]) instead of the Klav server: the
//! server takes the `pg_*` claims only from layer 14 on.
//!
//! Without `KLAV_TEST_DATABASE_URL` these tests say so and pass, unless
//! `KLAV_PG_PROXY_REQUIRE_POSTGRES=1` (set by the CI task) makes that a
//! failure. The scripted-upstream tests at the end always run.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::future::BoxFuture;
use klav_core::ids::{AgentId, ApprovalId, ItemId, SandboxId};
use klav_core::policy::{Effect, SqlClass};
use klav_proto::agent::{PgProfile, PgTls, PgTransport};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use secrecy::SecretString;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::watch;

use super::access::{Approved, PgAccess, PgTarget, Refused, SessionAsk, StatementAsk};
use super::northflank::{Found, Pump, TunnelIo, Tunnels};
use super::session::{self, Cancels, Ctx, Host, Limits, Rates};
use super::upstream::{self, Credential, Dialer, Upstream};
use super::wire::{self, Msg};
use crate::channel::ChannelIo;
use crate::cuts::{CutHandle, Cuts};
use crate::net::GuardedResolver;
use crate::net::tests::FakeLookup;
use crate::tunnel::{LongLivedSlots, Outside};

const HOST: &str = "upstream.test";

// --- The real PostgreSQL ---------------------------------------------------

/// The admin URL's parts: `postgres://user:password@host:port/db`.
pub(crate) struct AdminUrl {
    user: String,
    password: String,
    pub(crate) addr: SocketAddr,
    db: String,
}

#[allow(clippy::print_stderr)]
fn admin_url() -> Option<AdminUrl> {
    let Ok(url) = std::env::var("KLAV_TEST_DATABASE_URL") else {
        assert!(
            std::env::var("KLAV_PG_PROXY_REQUIRE_POSTGRES").as_deref() != Ok("1"),
            "KLAV_PG_PROXY_REQUIRE_POSTGRES=1 but KLAV_TEST_DATABASE_URL is not set"
        );
        eprintln!("KLAV_TEST_DATABASE_URL is not set: the Postgres wire's end-to-end tests skip");
        return None;
    };
    let u = url::Url::parse(&url).expect("KLAV_TEST_DATABASE_URL parses");
    let host = u.host_str().expect("a host");
    let ip: IpAddr = if host == "localhost" {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        host.parse()
            .expect("an IP address in KLAV_TEST_DATABASE_URL")
    };
    Some(AdminUrl {
        user: u.username().to_owned(),
        password: u.password().unwrap_or_default().to_owned(),
        addr: SocketAddr::new(ip, u.port().unwrap_or(5432)),
        db: u.path().trim_start_matches('/').to_owned(),
    })
}

/// A plaintext admin connection, SCRAM from `klav-core`.
async fn admin_conn(a: &AdminUrl, db: &str) -> Box<dyn ChannelIo> {
    let tcp = tokio::net::TcpStream::connect(a.addr)
        .await
        .expect("connect to the test PostgreSQL");
    let mut io: Box<dyn ChannelIo> = Box::new(tcp);
    io.write_all(&wire::startup_message(&[
        ("user", &a.user),
        ("database", db),
    ]))
    .await
    .expect("startup");
    let cred = Credential {
        role: a.user.clone(),
        password: SecretString::from(a.password.clone()),
    };
    upstream::authenticate(&mut io, &cred, None, false)
        .await
        .expect("admin authenticates");
    upstream::until_ready(&mut io).await.expect("admin ready");
    io
}

async fn admin_exec(io: &mut Box<dyn ChannelIo>, sql: &str) {
    upstream::simple(io, sql)
        .await
        .unwrap_or_else(|e| panic!("admin SQL failed ({e:?}): {sql}"));
}

async fn admin_rows(io: &mut Box<dyn ChannelIo>, sql: &str) -> Vec<Vec<Option<Vec<u8>>>> {
    upstream::simple(io, sql).await.expect("admin query")
}

/// A database of its own and its roles, dropped at the end.
pub(crate) struct Db {
    pub(crate) admin: AdminUrl,
    pub(crate) name: String,
    pub(crate) owner: String,
    pub(crate) owner_pw: String,
    pub(crate) reader: String,
    pub(crate) reader_pw: String,
    dropped: bool,
}

impl Db {
    /// A fresh database owned by a role that can write (the one-item
    /// profile), with a read-only role beside it (for `write_item_id`),
    /// and a table `t (id, v)` with three rows.
    pub(crate) async fn new() -> Option<Self> {
        let admin = admin_url()?;
        let tag: String = klav_core::crypto::random::array::<6>()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let db = Db {
            name: format!("klav_l12_{tag}"),
            owner: format!("klav_l12_rw_{tag}"),
            owner_pw: format!("pw-{tag}-owner-secret"),
            reader: format!("klav_l12_ro_{tag}"),
            reader_pw: format!("pw-{tag}-reader-secret"),
            admin,
            dropped: false,
        };
        let mut a = admin_conn(&db.admin, &db.admin.db).await;
        admin_exec(&mut a, "SET password_encryption = 'scram-sha-256'").await;
        admin_exec(
            &mut a,
            &format!("CREATE ROLE {} LOGIN PASSWORD '{}'", db.owner, db.owner_pw),
        )
        .await;
        admin_exec(
            &mut a,
            &format!(
                "CREATE ROLE {} LOGIN PASSWORD '{}'",
                db.reader, db.reader_pw
            ),
        )
        .await;
        admin_exec(
            &mut a,
            &format!("CREATE DATABASE {} OWNER {}", db.name, db.owner),
        )
        .await;
        let mut d = admin_conn(&db.admin, &db.name).await;
        admin_exec(&mut d, &format!("SET ROLE {}", db.owner)).await;
        admin_exec(&mut d, "CREATE TABLE t (id int PRIMARY KEY, v text)").await;
        admin_exec(&mut d, "INSERT INTO t VALUES (1, 'a'), (2, 'b'), (3, 'c')").await;
        admin_exec(&mut d, &format!("GRANT SELECT ON t TO {}", db.reader)).await;
        Some(db)
    }

    pub(crate) async fn count(&self) -> i64 {
        let mut d = admin_conn(&self.admin, &self.name).await;
        let rows = admin_rows(&mut d, "SELECT count(*) FROM t").await;
        String::from_utf8(rows[0][0].clone().expect("a count"))
            .expect("text")
            .parse()
            .expect("a number")
    }

    pub(crate) async fn drop_all(&mut self) {
        if self.dropped {
            return;
        }
        self.dropped = true;
        let mut a = admin_conn(&self.admin, &self.admin.db).await;
        admin_exec(
            &mut a,
            &format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", self.name),
        )
        .await;
        admin_exec(&mut a, &format!("DROP ROLE IF EXISTS {}", self.owner)).await;
        admin_exec(&mut a, &format!("DROP ROLE IF EXISTS {}", self.reader)).await;
    }
}

impl Drop for Db {
    /// Also when a test fails: its own runtime, on its own thread.
    fn drop(&mut self) {
        if self.dropped {
            return;
        }
        let me = Db {
            admin: AdminUrl {
                user: self.admin.user.clone(),
                password: self.admin.password.clone(),
                addr: self.admin.addr,
                db: self.admin.db.clone(),
            },
            name: self.name.clone(),
            owner: self.owner.clone(),
            owner_pw: String::new(),
            reader: self.reader.clone(),
            reader_pw: String::new(),
            dropped: false,
        };
        self.dropped = true;
        let _ = std::thread::spawn(move || {
            let mut me = me;
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                rt.block_on(me.drop_all());
            }
            me.dropped = true;
        })
        .join();
    }
}

// --- The TLS shim ----------------------------------------------------------

fn fixture_acceptor() -> tokio_rustls::TlsAcceptor {
    let cert = CertificateDer::from(include_bytes!("../../tests/fixtures/leaf.der").to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        include_bytes!("../../tests/fixtures/leaf.key.der").to_vec(),
    ));
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("tls versions")
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .expect("fixture cert");
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

/// Answers `SSLRequest` with `S`, ends TLS as `upstream.test`, and relays
/// to `to` in plaintext.
pub(crate) async fn tls_shim(to: SocketAddr) -> u16 {
    let acceptor = fixture_acceptor();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let mut req = [0u8; 8];
                if tcp.read_exact(&mut req).await.is_err() {
                    return;
                }
                let _ = tcp.write_all(b"S").await;
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let Ok(mut pg) = tokio::net::TcpStream::connect(to).await else {
                    return;
                };
                let _ = tokio::io::copy_bidirectional(&mut tls, &mut pg).await;
            });
        }
    });
    port
}

fn test_tls() -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(
            include_bytes!("../../tests/fixtures/ca.der").to_vec(),
        ))
        .expect("fixture CA");
    upstream::config_with(roots).expect("tls config")
}

pub(crate) fn direct_upstream() -> Upstream {
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    Upstream {
        dialer: Dialer::Direct(Arc::new(GuardedResolver::with(
            FakeLookup::new(&[
                (HOST, &[loopback]),
                ("private.test", &["10.0.0.1".parse().expect("ip")]),
            ]),
            vec![loopback],
        ))),
        tls: test_tls(),
    }
}

// --- Decisions from a table -------------------------------------------------

/// The policy as a table, approve-once like the server (ADR 0015 §2).
pub(crate) struct Fake {
    effects: HashMap<SqlClass, Effect>,
    credential: (String, String),
    write: Option<(String, String)>,
    session_ok: AtomicBool,
    sessions: AtomicUsize,
    /// Digests the person approved, each once.
    approved: Mutex<HashSet<[u8; 32]>>,
    /// Digests asked for and not yet decided.
    pending: Mutex<Vec<[u8; 32]>>,
    /// Every statement asked for: class and verbs.
    asked: Mutex<Vec<(SqlClass, Vec<String>)>>,
    /// `claims.domain` of every access, sessions and statements.
    hosts: Mutex<Vec<String>>,
}

impl Fake {
    pub(crate) fn new(ask: Effect, credential: (&str, &str)) -> Arc<Self> {
        let mut effects = HashMap::new();
        for c in [
            SqlClass::Write,
            SqlClass::Ddl,
            SqlClass::Admin,
            SqlClass::Unknown,
        ] {
            effects.insert(c, ask);
        }
        Arc::new(Self {
            effects,
            credential: (credential.0.to_owned(), credential.1.to_owned()),
            write: None,
            session_ok: AtomicBool::new(true),
            sessions: AtomicUsize::new(0),
            approved: Mutex::default(),
            pending: Mutex::default(),
            asked: Mutex::default(),
            hosts: Mutex::default(),
        })
    }

    fn with_write(self: Arc<Self>, write: (&str, &str)) -> Arc<Self> {
        let mut me = Arc::try_unwrap(self).unwrap_or_else(|_| panic!("unshared"));
        me.write = Some((write.0.to_owned(), write.1.to_owned()));
        Arc::new(me)
    }

    /// The person approves the last statement asked for, once.
    fn approve_last(&self) {
        let last = self
            .pending
            .lock()
            .expect("lock")
            .pop()
            .expect("a pending statement");
        self.approved.lock().expect("lock").insert(last);
    }

    fn cred(c: &(String, String)) -> Credential {
        Credential {
            role: c.0.clone(),
            password: SecretString::from(c.1.clone()),
        }
    }
}

impl PgAccess for Fake {
    fn session<'a>(&'a self, ask: SessionAsk<'a>) -> BoxFuture<'a, Result<Credential, Refused>> {
        Box::pin(async move {
            self.hosts.lock().expect("lock").push(ask.host.to_owned());
            self.sessions.fetch_add(1, Ordering::SeqCst);
            if self.session_ok.load(Ordering::SeqCst) {
                Ok(Self::cred(&self.credential))
            } else {
                Err(Refused::Denied)
            }
        })
    }

    fn statement<'a>(&'a self, ask: StatementAsk<'a>) -> BoxFuture<'a, Result<Approved, Refused>> {
        Box::pin(async move {
            let class = ask.classification.class;
            self.hosts.lock().expect("lock").push(ask.host.to_owned());
            self.asked
                .lock()
                .expect("lock")
                .push((class, ask.classification.claim_verbs()));
            let write = self.write.as_ref().map(Self::cred);
            match self.effects.get(&class).copied().unwrap_or(Effect::Deny) {
                Effect::Deny => Err(Refused::Denied),
                Effect::Allow => Ok(write),
                Effect::Ask => {
                    if let Some(r) = super::access::local_refusal(Effect::Ask, ask.sealable()) {
                        return Err(r);
                    }
                    let digest = ask
                        .statement
                        .digest(AgentId::from_bytes([1; 16]), ItemId::from_bytes([2; 16]))
                        .map_err(|_| Refused::TooLarge)?;
                    if self.approved.lock().expect("lock").remove(&digest) {
                        return Ok(write);
                    }
                    self.pending.lock().expect("lock").push(digest);
                    Err(Refused::Pending(ApprovalId::generate()))
                }
            }
        })
    }
}

// --- The proxy's side -------------------------------------------------------

struct TestHost {
    cuts: Arc<Cuts>,
    slots: LongLivedSlots,
}

impl Host for TestHost {
    fn take_slot(&self, sandbox: SandboxId) -> Option<Box<dyn Send>> {
        self.slots
            .take(sandbox)
            .map(|l| Box::new(l) as Box<dyn Send>)
    }

    fn register_cut(&self, sandbox: SandboxId) -> CutHandle {
        self.cuts.register(Some(sandbox))
    }
}

/// One proxy: its host, cancels and rates, shared by its sessions.
struct Proxy {
    host: Arc<TestHost>,
    cancels: Arc<Cancels>,
    rates: Arc<Rates>,
    upstream: Upstream,
    port: u16,
    limits: Limits,
    /// A `northflank-addon` profile's tunnels, with its `tls`.
    tunnels: Option<(Arc<dyn Tunnels>, PgTls)>,
}

impl Proxy {
    fn new(upstream: Upstream, port: u16) -> Self {
        Self {
            host: Arc::new(TestHost {
                cuts: Arc::default(),
                slots: LongLivedSlots::new(32),
            }),
            cancels: Arc::default(),
            rates: Arc::default(),
            upstream,
            port,
            limits: Limits::default(),
            tunnels: None,
        }
    }

    /// A proxy whose profile reaches its database through `tunnels`.
    fn through(tunnels: Arc<dyn Tunnels>, tls: PgTls) -> Self {
        let mut me = Self::new(direct_upstream(), 0);
        me.tunnels = Some((tunnels, tls));
        me
    }

    fn profile(&self, write: bool) -> PgTarget {
        let (transport, tls) = match &self.tunnels {
            None => (
                PgTransport::Direct {
                    host: HOST.into(),
                    port: self.port,
                },
                PgTls::VerifyFull,
            ),
            Some((_, tls)) => (
                PgTransport::NorthflankAddon {
                    profile: "northflank".into(),
                    project: "horizon-stack".into(),
                    addon: "postgres".into(),
                    team: None,
                    port: 5432,
                },
                *tls,
            ),
        };
        PgTarget {
            name: "pg".into(),
            item: ItemId::generate(),
            pg: PgProfile {
                transport,
                databases: Vec::new(),
                user_field: "username".into(),
                tls,
                write_item_id: write.then(ItemId::generate),
                allow_cleartext_over_tls: false,
            },
        }
    }

    /// A session for `sandbox` on database `db`: the sandbox's end of it,
    /// and the stop the channel would send.
    fn open(
        &self,
        sandbox: SandboxId,
        db: &str,
        access: Arc<dyn PgAccess>,
        write: bool,
    ) -> (Client, watch::Sender<Option<Outside>>) {
        let mut profile = self.profile(write);
        profile.pg.databases = vec![db.to_owned()];
        let ctx = Ctx {
            profile,
            sandbox,
            access,
            upstream: self.upstream.clone(),
            tunnels: self.tunnels.as_ref().map(|(t, _)| Arc::clone(t)),
            bridge: None,
            host: Arc::clone(&self.host) as Arc<dyn Host>,
            cancels: Arc::clone(&self.cancels),
            rates: Arc::clone(&self.rates),
            limits: self.limits,
            expiry: None,
        };
        let (ours, theirs) = tokio::io::duplex(1 << 20);
        let (tx, rx) = watch::channel(None);
        tokio::spawn(session::run(theirs, ctx, rx));
        (
            Client {
                io: ours,
                key: None,
            },
            tx,
        )
    }
}

/// The sandbox's client: protocol 3.0 by hand.
struct Client {
    io: DuplexStream,
    key: Option<(i32, i32)>,
}

impl Client {
    async fn send(&mut self, m: Msg) {
        self.io.write_all(&m.encode()).await.expect("send");
    }

    async fn next(&mut self) -> Option<Msg> {
        tokio::time::timeout(
            Duration::from_secs(30),
            wire::read_msg(&mut self.io, wire::MAX_MESSAGE),
        )
        .await
        .expect("an answer within 30 s")
        .ok()
    }

    /// Startup up to `ReadyForQuery` (or the `FATAL`): every message.
    async fn startup(&mut self, params: &[(&str, &str)]) -> Vec<Msg> {
        self.io
            .write_all(&wire::startup_message(params))
            .await
            .expect("startup");
        self.until_ready().await
    }

    async fn until_ready(&mut self) -> Vec<Msg> {
        let mut out = Vec::new();
        while let Some(m) = self.next().await {
            let tag = m.tag;
            if tag == b'K' {
                let mut r = wire::Reader::new(&m.body);
                self.key = Some((r.i32().expect("pid"), r.i32().expect("key")));
            }
            let fatal = tag == b'E' && severity(&m) == "FATAL";
            out.push(m);
            if tag == b'Z' || fatal {
                break;
            }
        }
        out
    }

    async fn query(&mut self, sql: &str) -> Vec<Msg> {
        self.send(wire::query(sql)).await;
        self.until_ready().await
    }

    /// Bind (no parameters) to the statement `name`, Execute and Sync.
    async fn bind_execute(&mut self, name: &str) -> Vec<Msg> {
        self.send(bind_msg("", name, &[])).await;
        self.send(Msg::new(b'E', b"\0\0\0\0\0".to_vec())).await;
        self.send(Msg::new(b'S', Vec::new())).await;
        self.until_ready().await
    }

    /// Parse, Bind (text parameters), Describe, Execute and Sync.
    async fn extended(&mut self, name: &str, sql: &str, params: &[Option<&str>]) -> Vec<Msg> {
        self.send(parse_msg(name, sql)).await;
        self.send(bind_msg("", name, params)).await;
        self.send(Msg::new(b'D', b"P\0".to_vec())).await;
        self.send(Msg::new(b'E', b"\0\0\0\0\0".to_vec())).await;
        self.send(Msg::new(b'S', Vec::new())).await;
        self.until_ready().await
    }
}

fn parse_msg(name: &str, sql: &str) -> Msg {
    let mut b = name.as_bytes().to_vec();
    b.push(0);
    b.extend_from_slice(sql.as_bytes());
    b.push(0);
    b.extend_from_slice(&0i16.to_be_bytes());
    Msg::new(b'P', b)
}

fn bind_msg(portal: &str, name: &str, params: &[Option<&str>]) -> Msg {
    let mut b = portal.as_bytes().to_vec();
    b.push(0);
    b.extend_from_slice(name.as_bytes());
    b.push(0);
    b.extend_from_slice(&0i16.to_be_bytes());
    b.extend_from_slice(&(params.len() as i16).to_be_bytes());
    for p in params {
        match p {
            None => b.extend_from_slice(&(-1i32).to_be_bytes()),
            Some(v) => {
                b.extend_from_slice(&(v.len() as i32).to_be_bytes());
                b.extend_from_slice(v.as_bytes());
            }
        }
    }
    b.extend_from_slice(&0i16.to_be_bytes());
    Msg::new(b'B', b)
}

fn field(m: &Msg, tag: u8) -> String {
    let mut r = wire::Reader::new(&m.body);
    while let Some(t) = r.u8() {
        if t == 0 {
            break;
        }
        let v = r.cstr().unwrap_or_default();
        if t == tag {
            return String::from_utf8_lossy(v).into_owned();
        }
    }
    String::new()
}

fn severity(m: &Msg) -> String {
    field(m, b'S')
}

fn error_of(msgs: &[Msg]) -> Option<(String, String)> {
    msgs.iter()
        .find(|m| m.tag == b'E')
        .map(|m| (field(m, b'C'), field(m, b'M')))
}

fn rows(msgs: &[Msg]) -> Vec<Vec<Option<String>>> {
    msgs.iter()
        .filter(|m| m.tag == b'D')
        .map(|m| {
            upstream::data_row(&m.body)
                .expect("a DataRow")
                .into_iter()
                .map(|c| c.map(|v| String::from_utf8_lossy(&v).into_owned()))
                .collect()
        })
        .collect()
}

fn tag_of(msgs: &[Msg]) -> Option<String> {
    msgs.iter()
        .find(|m| m.tag == b'C')
        .map(|m| String::from_utf8_lossy(wire::cstr(&m.body).expect("a tag").0).into_owned())
}

fn ready_status(msgs: &[Msg]) -> Option<u8> {
    msgs.iter().rev().find(|m| m.tag == b'Z').map(|m| m.body[0])
}

/// A database, a proxy through the TLS shim, and a session open on it.
struct World {
    db: Db,
    proxy: Proxy,
}

impl World {
    async fn new() -> Option<Self> {
        let db = Db::new().await?;
        let port = tls_shim(db.admin.addr).await;
        Some(Self {
            proxy: Proxy::new(direct_upstream(), port),
            db,
        })
    }

    async fn session(
        &self,
        access: Arc<dyn PgAccess>,
    ) -> (Client, watch::Sender<Option<Outside>>, SandboxId) {
        let sandbox = SandboxId::generate();
        let (mut c, stop) = self.proxy.open(sandbox, &self.db.name, access, false);
        let got = c
            .startup(&[("user", "ignored"), ("database", &self.db.name)])
            .await;
        assert_eq!(error_of(&got), None, "the session opens");
        (c, stop, sandbox)
    }

    fn owner(&self) -> (&str, &str) {
        (&self.db.owner, &self.db.owner_pw)
    }
}

// --- The tests --------------------------------------------------------------

/// Startup with SCRAM-SHA-256 against real PostgreSQL, `SELECT` in the
/// read-only session, and the pinned settings in force.
#[tokio::test(flavor = "multi_thread")]
async fn startup_and_reads_in_a_read_only_session() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fake = Fake::new(Effect::Ask, w.owner());
    let sandbox = SandboxId::generate();
    let (mut c, _stop) = w.proxy.open(sandbox, &w.db.name, fake.clone(), false);
    // libpq's `prefer`: SSLRequest first, `N`, then plaintext on the channel.
    c.io.write_all(&wire::startup_packet(wire::SSL_REQUEST, &[]))
        .await
        .expect("ssl request");
    let mut n = [0u8; 1];
    c.io.read_exact(&mut n).await.expect("answer");
    assert_eq!(&n, b"N");
    let got = c
        .startup(&[
            ("user", "whoever"),
            ("database", &w.db.name),
            ("application_name", "psql"),
        ])
        .await;
    assert_eq!(error_of(&got), None);
    assert_eq!(got[0].tag, b'R', "AuthenticationOk first");
    assert_eq!(got[0].body, 0i32.to_be_bytes());
    assert!(got.iter().any(|m| m.tag == b'S'), "ParameterStatus relayed");
    assert!(c.key.is_some(), "BackendKeyData, the proxy's own");
    assert_eq!(ready_status(&got), Some(b'I'));

    let got = c.query("SELECT id, v FROM t ORDER BY id").await;
    assert_eq!(rows(&got).len(), 3);
    let got = c.query("SHOW default_transaction_read_only").await;
    assert_eq!(rows(&got), vec![vec![Some("on".to_owned())]]);
    let got = c.query("SHOW statement_timeout").await;
    assert_eq!(rows(&got), vec![vec![Some("4min".to_owned())]]);
    let got = c.query("SELECT current_user").await;
    assert_eq!(
        rows(&got),
        vec![vec![Some(w.db.owner.clone())]],
        "the item's role, not the client's user"
    );
    // A read-side transaction block passes, still read-only.
    assert_eq!(ready_status(&c.query("BEGIN").await), Some(b'T'));
    let got = c.query("SHOW transaction_read_only").await;
    assert_eq!(rows(&got), vec![vec![Some("on".to_owned())]]);
    assert_eq!(ready_status(&c.query("COMMIT").await), Some(b'I'));
    // Nothing asked: reads ride on the session's access.
    assert!(fake.asked.lock().expect("lock").is_empty());
    assert_eq!(fake.sessions.load(Ordering::SeqCst), 1);
    c.send(Msg::new(b'X', Vec::new())).await;
    w.db.drop_all().await;
}

/// `DELETE`, `DROP` and `UPDATE` with a `deny` policy: `42501`, and the
/// session stays usable.
#[tokio::test(flavor = "multi_thread")]
async fn denied_statements_get_42501_and_the_session_stays() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fake = Fake::new(Effect::Deny, w.owner());
    let (mut c, _stop, _) = w.session(fake.clone()).await;
    for sql in ["DELETE FROM t", "DROP TABLE t", "UPDATE t SET v = 'x'"] {
        let got = c.query(sql).await;
        let (code, message) = error_of(&got).expect("refused");
        assert_eq!(code, "42501", "{sql}");
        assert!(message.contains("denied by klav policy"), "{message}");
        assert_eq!(ready_status(&got), Some(b'I'));
    }
    assert_eq!(
        rows(&c.query("SELECT count(*) FROM t").await),
        vec![vec![Some("3".into())]]
    );
    assert_eq!(w.db.count().await, 3);
    let asked = fake.asked.lock().expect("lock").clone();
    assert_eq!(asked[0], (SqlClass::Write, vec!["DELETE".to_owned()]));
    assert_eq!(asked[1], (SqlClass::Ddl, vec!["DROP TABLE".to_owned()]));
    w.db.drop_all().await;
}

/// `DELETE` asks, the person approves once, the exact statement runs in
/// the proxy's own read-write transaction, the session is read-only again,
/// and the next `DELETE` asks again.
#[tokio::test(flavor = "multi_thread")]
async fn an_approved_delete_runs_once_in_the_proxys_transaction() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fake = Fake::new(Effect::Ask, w.owner());
    let (mut c, _stop, _) = w.session(fake.clone()).await;
    let got = c.query("DELETE FROM t WHERE id = 1").await;
    let (code, message) = error_of(&got).expect("held");
    assert_eq!(code, "42501");
    assert!(
        message.contains("waiting for the person's approval"),
        "{message}"
    );
    assert!(
        field(got.iter().find(|m| m.tag == b'E').expect("E"), b'H')
            .contains("send exactly the same statement")
    );
    assert_eq!(w.db.count().await, 3);

    fake.approve_last();
    let got = c.query("DELETE FROM t WHERE id = 1").await;
    assert_eq!(error_of(&got), None);
    assert_eq!(tag_of(&got).as_deref(), Some("DELETE 1"));
    assert_eq!(ready_status(&got), Some(b'I'));
    assert_eq!(w.db.count().await, 2);
    // Back to read-only.
    let got = c.query("SHOW transaction_read_only").await;
    assert_eq!(rows(&got), vec![vec![Some("on".to_owned())]]);
    // Once means once: the same statement asks again.
    let got = c.query("DELETE FROM t WHERE id = 1").await;
    assert!(error_of(&got).expect("held again").1.contains("waiting"));
    let got = c.query("DELETE FROM t WHERE id = 2").await;
    assert!(
        error_of(&got)
            .expect("another statement")
            .1
            .contains("waiting")
    );
    // A write inside an open transaction block is refused, and so is
    // transaction control inside one.
    c.query("BEGIN").await;
    let got = c.query("DELETE FROM t WHERE id = 2").await;
    assert_eq!(error_of(&got).expect("refused").0, "25001");
    c.query("ROLLBACK").await;
    let got = c.query("BEGIN; DELETE FROM t; COMMIT").await;
    assert!(
        error_of(&got)
            .expect("refused")
            .1
            .contains("transaction control")
    );
    // A failing approved write rolls back and reports PostgreSQL's error.
    let got = c.query("INSERT INTO t VALUES (2, 'dup')").await;
    assert!(error_of(&got).expect("held").1.contains("waiting"));
    fake.approve_last();
    let got = c.query("INSERT INTO t VALUES (2, 'dup')").await;
    assert_eq!(error_of(&got).expect("duplicate key").0, "23505");
    assert_eq!(ready_status(&got), Some(b'I'));
    assert_eq!(
        rows(&c.query("SHOW transaction_read_only").await),
        vec![vec![Some("on".to_owned())]]
    );
    assert_eq!(w.db.count().await, 2);
    w.db.drop_all().await;
}

/// Pinned settings are refused in every form, never asked (T291).
#[tokio::test(flavor = "multi_thread")]
async fn pinned_settings_are_hard_refused() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fake = Fake::new(Effect::Allow, w.owner());
    let (mut c, _stop, _) = w.session(fake.clone()).await;
    for sql in [
        "SET default_transaction_read_only = off",
        "SET SESSION CHARACTERISTICS AS TRANSACTION READ WRITE",
        "SELECT set_config('default_transaction_read_only', 'off', false)",
        "BEGIN READ WRITE",
        "SET ROLE postgres",
        "RESET ALL",
    ] {
        let got = c.query(sql).await;
        let (code, message) = error_of(&got).unwrap_or_else(|| panic!("{sql} refused"));
        assert_eq!(code, "42501", "{sql}");
        assert!(message.contains("pins"), "{sql}: {message}");
    }
    assert!(
        fake.asked.lock().expect("lock").is_empty(),
        "never approvable, never asked"
    );
    assert_eq!(
        rows(&c.query("SHOW default_transaction_read_only").await),
        vec![vec![Some("on".to_owned())]]
    );
    w.db.drop_all().await;
}

/// The extended protocol: reads pass, a write is held whole up to its
/// `Sync`, approved with its exact parameters, and `Bind` to an unknown
/// statement is refused.
#[tokio::test(flavor = "multi_thread")]
async fn extended_queries_are_guarded() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fake = Fake::new(Effect::Ask, w.owner());
    let (mut c, _stop, _) = w.session(fake.clone()).await;
    let got = c
        .extended("", "SELECT v FROM t WHERE id = $1", &[Some("2")])
        .await;
    assert_eq!(error_of(&got), None);
    assert_eq!(rows(&got), vec![vec![Some("b".to_owned())]]);
    // A named read statement, executed again later by name.
    let got = c.extended("s_read", "SELECT count(*) FROM t", &[]).await;
    assert_eq!(rows(&got), vec![vec![Some("3".to_owned())]]);
    c.send(bind_msg("", "s_read", &[])).await;
    c.send(Msg::new(b'E', b"\0\0\0\0\0".to_vec())).await;
    c.send(Msg::new(b'S', Vec::new())).await;
    assert_eq!(
        rows(&c.until_ready().await),
        vec![vec![Some("3".to_owned())]]
    );

    let got = c
        .extended("", "DELETE FROM t WHERE id = $1", &[Some("3")])
        .await;
    assert!(error_of(&got).expect("held").1.contains("waiting"));
    fake.approve_last();
    // Other parameters are another statement: they ask again.
    let got = c
        .extended("", "DELETE FROM t WHERE id = $1", &[Some("2")])
        .await;
    assert!(error_of(&got).expect("held").1.contains("waiting"));
    assert_eq!(w.db.count().await, 3);
    let got = c
        .extended("", "DELETE FROM t WHERE id = $1", &[Some("3")])
        .await;
    assert_eq!(error_of(&got), None, "{got:?}", got = error_of(&got));
    assert_eq!(tag_of(&got).as_deref(), Some("DELETE 1"));
    assert_eq!(w.db.count().await, 2);
    // Bind to a statement the proxy never saw prepared.
    c.send(bind_msg("", "nowhere", &[])).await;
    c.send(Msg::new(b'E', b"\0\0\0\0\0".to_vec())).await;
    c.send(Msg::new(b'S', Vec::new())).await;
    let got = c.until_ready().await;
    assert_eq!(error_of(&got).expect("refused").0, "26000");
    // A pinned setting in a Parse.
    let got = c
        .extended("", "SET default_transaction_read_only = off", &[])
        .await;
    assert_eq!(error_of(&got).expect("refused").0, "42501");
    assert_eq!(
        rows(&c.query("SELECT 1").await),
        vec![vec![Some("1".to_owned())]]
    );
    w.db.drop_all().await;
}

/// Whether the advisory lock on `42` is held by anyone.
async fn advisory_42_held(db: &Db) -> bool {
    let mut admin = admin_conn(&db.admin, &db.name).await;
    let got = admin_rows(
        &mut admin,
        "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND objid = 42",
    )
    .await;
    got[0][0].as_deref() != Some(b"0".as_slice())
}

/// A name the guard judged keeps its judgment: preparing a held statement,
/// then a read under the same name (which PostgreSQL refuses with `42P05`,
/// keeping the first), never lets the held one run as a read. The same
/// for a named portal bound again (`42P03`), and a `Parse` the database
/// refuses is never known to the guard.
#[tokio::test(flavor = "multi_thread")]
async fn a_name_prepared_again_keeps_its_first_judgment() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fake = Fake::new(Effect::Ask, w.owner());
    let (mut c, _stop, _) = w.session(fake.clone()).await;
    let sync = || Msg::new(b'S', Vec::new());
    let execute = |portal: &str| {
        let mut b = portal.as_bytes().to_vec();
        b.extend_from_slice(b"\0\0\0\0\0");
        Msg::new(b'E', b)
    };

    // `s` holds a statement that needs approval; preparing it runs nothing.
    c.send(parse_msg("s", "SELECT pg_advisory_lock(42)")).await;
    c.send(sync()).await;
    let got = c.until_ready().await;
    assert_eq!(error_of(&got), None);
    assert!(got.iter().any(|m| m.tag == b'1'), "ParseComplete");
    // The same name again, now a read: refused as PostgreSQL would.
    c.send(parse_msg("s", "SELECT 1")).await;
    c.send(sync()).await;
    let got = c.until_ready().await;
    assert_eq!(error_of(&got).expect("refused").0, "42P05");
    assert_eq!(ready_status(&got), Some(b'I'));
    // Run by name: still the held statement, never a read.
    c.send(bind_msg("", "s", &[])).await;
    c.send(execute("")).await;
    c.send(sync()).await;
    let got = c.until_ready().await;
    let (code, message) = error_of(&got).expect("held");
    assert_eq!(code, "42501");
    assert!(message.contains("waiting"), "{message}");
    assert!(rows(&got).is_empty());
    assert_eq!(
        fake.asked.lock().expect("lock").last().map(|a| a.0),
        Some(SqlClass::Unknown)
    );
    assert!(!advisory_42_held(&w.db).await, "the lock was not taken");
    // Closed, the name may hold a read.
    c.send(Msg::new(b'C', b"Ss\0".to_vec())).await;
    c.send(parse_msg("s", "SELECT 1")).await;
    c.send(bind_msg("", "s", &[])).await;
    c.send(execute("")).await;
    c.send(sync()).await;
    let got = c.until_ready().await;
    assert_eq!(error_of(&got), None);
    assert_eq!(rows(&got), vec![vec![Some("1".to_owned())]]);

    // A Parse the database refuses is never known: Bind to it is the
    // guard's refusal, not a statement run.
    c.send(parse_msg("gone", "SELECT * FROM no_such_table"))
        .await;
    c.send(sync()).await;
    assert_eq!(
        error_of(&c.until_ready().await).expect("refused").0,
        "42P01"
    );
    c.send(bind_msg("", "gone", &[])).await;
    c.send(execute("")).await;
    c.send(sync()).await;
    let (code, message) = error_of(&c.until_ready().await).expect("refused");
    assert_eq!(code, "26000");
    assert!(message.starts_with("Klav:"), "{message}");

    // Portals: in a transaction block a named portal lives on.
    assert_eq!(ready_status(&c.query("BEGIN").await), Some(b'T'));
    c.send(parse_msg("lock", "SELECT pg_advisory_lock(42)"))
        .await;
    c.send(parse_msg("one", "SELECT 1")).await;
    c.send(bind_msg("p", "lock", &[])).await;
    c.send(sync()).await;
    let got = c.until_ready().await;
    assert_eq!(error_of(&got), None);
    assert!(got.iter().any(|m| m.tag == b'2'), "BindComplete");
    // Bound again from the read: refused as PostgreSQL would.
    c.send(bind_msg("p", "one", &[])).await;
    c.send(sync()).await;
    assert_eq!(
        error_of(&c.until_ready().await).expect("refused").0,
        "42P03"
    );
    // Executed: judged as the held statement it is.
    c.send(execute("p")).await;
    c.send(sync()).await;
    let got = c.until_ready().await;
    assert!(error_of(&got).is_some(), "not run as a read");
    assert!(rows(&got).is_empty());
    assert!(!advisory_42_held(&w.db).await, "the lock was not taken");
    assert_eq!(ready_status(&c.query("ROLLBACK").await), Some(b'I'));
    // The transaction ended, and the portal with it.
    c.send(execute("p")).await;
    c.send(sync()).await;
    assert_eq!(
        error_of(&c.until_ready().await).expect("refused").0,
        "34000"
    );
    w.db.drop_all().await;
}

/// `FunctionCall` is refused, never approvable (T296).
#[tokio::test(flavor = "multi_thread")]
async fn function_call_is_refused() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fake = Fake::new(Effect::Allow, w.owner());
    let (mut c, _stop, _) = w.session(fake.clone()).await;
    let mut body = 1255i32.to_be_bytes().to_vec(); // any function OID
    body.extend_from_slice(&0i16.to_be_bytes());
    body.extend_from_slice(&0i16.to_be_bytes());
    body.extend_from_slice(&0i16.to_be_bytes());
    c.send(Msg::new(b'F', body)).await;
    let got = c.until_ready().await;
    assert_eq!(error_of(&got).expect("refused").0, "42501");
    assert_eq!(ready_status(&got), Some(b'I'));
    assert!(fake.asked.lock().expect("lock").is_empty());
    assert_eq!(
        rows(&c.query("SELECT 1").await),
        vec![vec![Some("1".to_owned())]]
    );
    w.db.drop_all().await;
}

/// Cancel keys are the proxy's own, per sandbox: another sandbox's
/// `CancelRequest` with the same key does nothing; the right one cancels
/// the running query (T296).
#[tokio::test(flavor = "multi_thread")]
async fn cancel_keys_are_isolated() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fake = Fake::new(Effect::Allow, w.owner());
    let (mut c, _stop, sandbox) = w.session(fake.clone()).await;
    let (pid, key) = c.key.expect("a key");
    c.send(wire::query(
        "SELECT count(*) FROM generate_series(1, 100000) a, generate_series(1, 100000) b",
    ))
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let cancel = |sandbox: SandboxId, pid: i32, key: i32| {
        let (mut other, _s) = w.proxy.open(sandbox, &w.db.name, fake.clone(), false);
        async move {
            let mut body = pid.to_be_bytes().to_vec();
            body.extend_from_slice(&key.to_be_bytes());
            other
                .io
                .write_all(&wire::startup_packet(wire::CANCEL_REQUEST, &body))
                .await
                .expect("cancel");
            // The proxy closes the cancel's connection when done.
            let mut sink = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(10), other.io.read_to_end(&mut sink))
                .await;
        }
    };
    cancel(SandboxId::generate(), pid, key).await;
    cancel(sandbox, pid, key.wrapping_add(1)).await;
    // Still running: nothing came back.
    let early = tokio::time::timeout(Duration::from_millis(500), c.next()).await;
    assert!(early.is_err(), "a foreign or wrong key cancels nothing");
    cancel(sandbox, pid, key).await;
    let got = c.until_ready().await;
    assert_eq!(error_of(&got).expect("canceled").0, "57014");
    assert_eq!(
        rows(&c.query("SELECT 1").await),
        vec![vec![Some("1".to_owned())]]
    );
    w.db.drop_all().await;
}

/// A revocation cuts a live session at once (T295), and a refused 60 s
/// re-check closes it (Q6 (a)).
#[tokio::test(flavor = "multi_thread")]
async fn revocation_and_a_refused_recheck_cut_live_sessions() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fake = Fake::new(Effect::Allow, w.owner());
    let (mut c, _stop, sandbox) = w.session(fake.clone()).await;
    assert_eq!(rows(&c.query("SELECT 1").await).len(), 1);
    w.proxy.host.cuts.cut_sandboxes(&[sandbox]);
    let m = c.next().await.expect("a FATAL");
    assert_eq!(
        (severity(&m).as_str(), field(&m, b'C').as_str()),
        ("FATAL", "57P01")
    );
    assert!(c.next().await.is_none(), "closed");

    w.proxy.limits.recheck = Duration::from_millis(300);
    let (mut c, _stop, _) = w.session(fake.clone()).await;
    fake.session_ok.store(false, Ordering::SeqCst);
    let m = c.next().await.expect("a FATAL");
    assert_eq!(field(&m, b'C'), "42501");
    assert!(fake.sessions.load(Ordering::SeqCst) >= 3);
    w.db.drop_all().await;
}

/// The channel's own stop and the idle limit close a session.
#[tokio::test(flavor = "multi_thread")]
async fn the_channel_stop_and_idleness_close_sessions() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fake = Fake::new(Effect::Allow, w.owner());
    let (mut c, stop, _) = w.session(fake.clone()).await;
    stop.send(Some(Outside::Ended)).expect("stop");
    let m = c.next().await.expect("a FATAL");
    assert_eq!(field(&m, b'C'), "57P01");

    w.proxy.limits.idle = Duration::from_millis(400);
    w.proxy.limits.keepalive = Duration::from_millis(100);
    let (mut c, _stop, _) = w.session(fake.clone()).await;
    let m = c.next().await.expect("a FATAL");
    assert_eq!(field(&m, b'C'), "57P05");
    assert!(field(&m, b'M').contains("idle session closed by Klav"));
    w.db.drop_all().await;
}

/// The password never reaches the sandbox: not in a row, not in an error.
#[tokio::test(flavor = "multi_thread")]
async fn the_password_is_redacted_from_rows_and_errors() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fake = Fake::new(Effect::Allow, w.owner());
    let pw = w.db.owner_pw.clone();
    let (mut c, _stop, _) = w.session(fake.clone()).await;
    let got = c.query(&format!("SELECT 'before {pw} after' AS c")).await;
    let r = rows(&got);
    assert_eq!(r.len(), 1);
    let value = r[0][0].clone().expect("a value");
    assert!(
        !value.contains(&pw) && value.starts_with("before ") && value.ends_with(" after"),
        "{value}"
    );
    let got = c.query(&format!("SELECT * FROM \"{pw}\"")).await;
    let (code, message) = error_of(&got).expect("no such table");
    assert_eq!(code, "42P01");
    assert!(!message.contains(&pw), "{message}");
    let all: Vec<u8> = got.iter().flat_map(Msg::encode).collect();
    assert!(!String::from_utf8_lossy(&all).contains(&pw));
    w.db.drop_all().await;
}

/// With `write_item_id`, reads run as the read-only role and an approved
/// write runs as the write role on its own connection (ADR 0052 §9.6).
#[tokio::test(flavor = "multi_thread")]
async fn an_approved_write_runs_as_the_write_role() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fake = Fake::new(Effect::Ask, (&w.db.reader, &w.db.reader_pw))
        .with_write((&w.db.owner, &w.db.owner_pw));
    let sandbox = SandboxId::generate();
    let (mut c, _stop) = w.proxy.open(sandbox, &w.db.name, fake.clone(), true);
    let got = c.startup(&[("database", &w.db.name)]).await;
    assert_eq!(error_of(&got), None);
    assert_eq!(
        rows(&c.query("SELECT current_user").await),
        vec![vec![Some(w.db.reader.clone())]]
    );
    let got = c.query("DELETE FROM t WHERE id = 3").await;
    assert!(error_of(&got).expect("held").1.contains("waiting"));
    fake.approve_last();
    let got = c.query("DELETE FROM t WHERE id = 3").await;
    assert_eq!(error_of(&got), None);
    assert_eq!(tag_of(&got).as_deref(), Some("DELETE 1"));
    assert_eq!(ready_status(&got), Some(b'I'));
    assert_eq!(w.db.count().await, 2);
    // The session's own role still reads only.
    assert_eq!(
        rows(&c.query("SELECT current_user").await),
        vec![vec![Some(w.db.reader.clone())]]
    );
    let got = c.query("SHOW transaction_read_only").await;
    assert_eq!(rows(&got), vec![vec![Some("on".to_owned())]]);
    // An extended write runs there too, prepared in its own group.
    let got = c
        .extended("", "DELETE FROM t WHERE id = $1", &[Some("2")])
        .await;
    assert!(error_of(&got).expect("held").1.contains("waiting"));
    fake.approve_last();
    let got = c
        .extended("", "DELETE FROM t WHERE id = $1", &[Some("2")])
        .await;
    assert_eq!(tag_of(&got).as_deref(), Some("DELETE 1"));
    assert_eq!(w.db.count().await, 1);
    w.db.drop_all().await;
}

/// Startup refusals: `options`, `replication`, a database not in the
/// profile; `GSSENCRequest` gets `N`.
#[tokio::test(flavor = "multi_thread")]
async fn startup_refusals() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fake = Fake::new(Effect::Allow, w.owner());
    for params in [
        vec![
            ("database", w.db.name.as_str()),
            ("options", "-c default_transaction_read_only=off"),
        ],
        vec![
            ("database", w.db.name.as_str()),
            ("replication", "database"),
        ],
        vec![("database", "postgres")],
    ] {
        let (mut c, _s) = w
            .proxy
            .open(SandboxId::generate(), &w.db.name, fake.clone(), false);
        let got = c.startup(&params).await;
        let (code, _) = error_of(&got).expect("refused");
        assert_eq!(code, "08004", "{params:?}");
    }
    let (mut c, _s) = w
        .proxy
        .open(SandboxId::generate(), &w.db.name, fake.clone(), false);
    c.io.write_all(&wire::startup_packet(wire::GSSENC_REQUEST, &[]))
        .await
        .expect("gssenc");
    let mut n = [0u8; 1];
    c.io.read_exact(&mut n).await.expect("answer");
    assert_eq!(&n, b"N");
    assert_eq!(
        fake.sessions.load(Ordering::SeqCst),
        0,
        "no access for a refused startup"
    );
    w.db.drop_all().await;
}

/// A statement over the sealed blob's 64 KiB can only be denied (risk 119).
#[tokio::test(flavor = "multi_thread")]
async fn a_statement_too_large_to_show_is_denied() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fake = Fake::new(Effect::Ask, w.owner());
    let (mut c, _stop, _) = w.session(fake.clone()).await;
    let big = format!("DELETE FROM t WHERE v = '{}'", "x".repeat(70 * 1024));
    let got = c.query(&big).await;
    let (code, message) = error_of(&got).expect("refused");
    assert_eq!(code, "42501");
    assert!(message.contains("too large"), "{message}");
    assert!(fake.pending.lock().expect("lock").is_empty());
    w.db.drop_all().await;
}

/// The SSRF defence holds for databases: a host that resolves to a private
/// address is never connected to.
#[tokio::test(flavor = "multi_thread")]
async fn a_database_host_on_a_private_address_is_refused() {
    let err = upstream::dial(&direct_upstream().dialer, "private.test", 5432)
        .await
        .expect_err("refused");
    assert_eq!(err, upstream::UpstreamError::Address);
}

/// Klav Cloud's path (ADR 0052 §8, Q13): through `klav-nitro-parent`'s
/// egress with 5432 listed, the session reaches the database; private and
/// metadata addresses on 5432 stay refused.
#[cfg(feature = "nitro-parent")]
#[tokio::test(flavor = "multi_thread")]
async fn a_session_reaches_its_database_through_the_nitro_parent() {
    use crate::parent::{EgressPolicy, POSTGRES_EGRESS_PORT, serve_egress};
    use crate::transport::TcpAcceptor;
    let Some(mut db) = Db::new().await else {
        return;
    };
    let shim = tls_shim(db.admin.addr).await;
    let listener = TcpAcceptor(
        tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind"),
    );
    let egress = listener.local_addr().expect("addr");
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    tokio::spawn(serve_egress(
        Box::new(listener),
        Arc::new(EgressPolicy::with_ports(&[POSTGRES_EGRESS_PORT, shim]).exempting(&[loopback])),
        Arc::new(crate::tunnel_e2e_tests::ParentLookup),
    ));
    let proxy = Proxy::new(
        Upstream {
            dialer: Dialer::Egress(egress),
            tls: test_tls(),
        },
        shim,
    );
    let fake = Fake::new(Effect::Allow, (&db.owner, &db.owner_pw));
    let (mut c, _stop) = proxy.open(SandboxId::generate(), &db.name, fake, false);
    let got = c.startup(&[("database", &db.name)]).await;
    assert_eq!(error_of(&got), None);
    assert_eq!(
        rows(&c.query("SELECT count(*) FROM t").await),
        vec![vec![Some("3".to_owned())]]
    );
    // The parent refuses a private address on 5432, as on 443.
    let err = upstream::dial(&Dialer::Egress(egress), "10.0.0.1", POSTGRES_EGRESS_PORT)
        .await
        .expect_err("refused");
    assert_eq!(err, upstream::UpstreamError::Address);
    db.drop_all().await;
}

/// A real server's TLS and SCRAM, when the test PostgreSQL serves TLS with
/// the fixture certificate for `upstream.test` (`KLAV_TEST_PG_TLS=1`; a
/// local run, the CI's PostgreSQL has no TLS). Which mechanism is chosen
/// and what it binds is checked by
/// [`scram_plus_binds_the_servers_certificate`], which always runs.
#[tokio::test(flavor = "multi_thread")]
async fn a_real_server_over_tls_lets_the_proxy_in() {
    if std::env::var("KLAV_TEST_PG_TLS").as_deref() != Ok("1") {
        return;
    }
    let Some(mut db) = Db::new().await else {
        return;
    };
    let leaf = include_bytes!("../../tests/fixtures/leaf.der");
    assert_eq!(
        klav_core::crypto::scram::tls_server_end_point(leaf).map(|d| d.len()),
        Some(32)
    );
    let proxy = Proxy::new(direct_upstream(), db.admin.addr.port());
    let fake = Fake::new(Effect::Allow, (&db.owner, &db.owner_pw));
    let (mut c, _stop) = proxy.open(SandboxId::generate(), &db.name, fake, false);
    let got = c.startup(&[("database", &db.name)]).await;
    assert_eq!(error_of(&got), None);
    let got = c
        .query("SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()")
        .await;
    assert_eq!(rows(&got), vec![vec![Some("t".to_owned())]]);
    db.drop_all().await;
}

// --- A scripted database (always runs) ---------------------------------------

/// What PostgreSQL 14 and later report.
pub(crate) const PG16: &[(&str, &str)] = &[
    ("client_encoding", "UTF8"),
    ("standard_conforming_strings", "on"),
    ("default_transaction_read_only", "on"),
];

/// A database that speaks only what the script says, behind TLS for
/// `upstream.test`: it lets the role in (`trust`), reports what `params`
/// says, answers `SHOW default_transaction_read_only` with `show`, and the
/// extension query with no rows.
pub(crate) async fn scripted(
    params: &'static [(&'static str, &'static str)],
    show: &'static str,
) -> u16 {
    let acceptor = fixture_acceptor();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let mut req = [0u8; 8];
                tcp.read_exact(&mut req).await.ok()?;
                tcp.write_all(b"S").await.ok()?;
                let tls = acceptor.accept(tcp).await.ok()?;
                serve_scripted(tls, params, show).await
            });
        }
    });
    port
}

/// [`scripted`] without TLS, as an addon behind a Northflank tunnel with
/// `tls: none` is reached: the startup comes first.
pub(crate) async fn scripted_plain(
    params: &'static [(&'static str, &'static str)],
    show: &'static str,
) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(serve_scripted(tcp, params, show));
        }
    });
    port
}

async fn serve_scripted<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut io: S,
    params: &'static [(&'static str, &'static str)],
    show: &'static str,
) -> Option<()> {
    wire::read_startup(&mut io).await.ok()?;
    let mut out = wire::auth_ok().encode();
    for (k, v) in params {
        out.extend(wire::parameter_status(k.as_bytes(), v.as_bytes()).encode());
    }
    out.extend(wire::backend_key(1, 2).encode());
    out.extend(wire::ready(b'I').encode());
    io.write_all(&out).await.ok()?;
    // The transaction status the proxy's approved writes look for.
    let mut status = b'I';
    loop {
        let m = wire::read_msg(&mut io, wire::MAX_MESSAGE).await.ok()?;
        if m.tag != b'Q' {
            return Some(());
        }
        let sql = wire::parse_query(&m.body)?.to_vec();
        let mut out = Vec::new();
        if sql.starts_with(b"SHOW") {
            let mut d = 1i16.to_be_bytes().to_vec();
            d.extend_from_slice(&(show.len() as i32).to_be_bytes());
            d.extend_from_slice(show.as_bytes());
            out.extend(Msg::new(b'D', d).encode());
        }
        let tag: &[u8] = if sql.starts_with(b"BEGIN") {
            status = b'T';
            b"BEGIN\0"
        } else if sql.starts_with(b"COMMIT") || sql.starts_with(b"ROLLBACK") {
            status = b'I';
            b"COMMIT\0"
        } else {
            b"SELECT 0\0"
        };
        out.extend(Msg::new(b'C', tag.to_vec()).encode());
        out.extend(wire::ready(status).encode());
        io.write_all(&out).await.ok()?;
    }
}

fn scripted_ask<'a>(port: u16, cred: &'a Credential) -> upstream::OpenAsk<'a> {
    upstream::OpenAsk {
        via: upstream::Via::Direct { host: HOST, port },
        database: "app",
        credential: cred,
        allow_cleartext: false,
        read_only: true,
        extra: &[],
    }
}

/// ADR 0052 §15: a server that does not report
/// `default_transaction_read_only` (before PostgreSQL 14) is asked with
/// `SHOW`; `off` closes, and so does a reported flip or a missing pin.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_does_not_report_read_only_is_asked() {
    let cred = Credential {
        role: "r".into(),
        password: SecretString::from("p".to_owned()),
    };
    let up = direct_upstream();
    const PG13: &[(&str, &str)] = &[
        ("server_version", "13.15"),
        ("client_encoding", "UTF8"),
        ("standard_conforming_strings", "on"),
    ];
    let opened = upstream::open(&up, scripted_ask(scripted(PG13, "on").await, &cred))
        .await
        .unwrap_or_else(|e| panic!("opens: {e:?}"));
    assert!(!opened.reports_read_only);
    let refused = upstream::open(&up, scripted_ask(scripted(PG13, "off").await, &cred)).await;
    assert_eq!(refused.err(), Some(upstream::UpstreamError::Settings));
    const OFF: &[(&str, &str)] = &[
        ("client_encoding", "UTF8"),
        ("standard_conforming_strings", "on"),
        ("default_transaction_read_only", "off"),
    ];
    let refused = upstream::open(&up, scripted_ask(scripted(OFF, "on").await, &cred)).await;
    assert_eq!(refused.err(), Some(upstream::UpstreamError::Settings));
    const LATIN: &[(&str, &str)] = &[
        ("client_encoding", "LATIN1"),
        ("standard_conforming_strings", "on"),
        ("default_transaction_read_only", "on"),
    ];
    let refused = upstream::open(&up, scripted_ask(scripted(LATIN, "on").await, &cred)).await;
    assert_eq!(refused.err(), Some(upstream::UpstreamError::Settings));
    let opened = upstream::open(&up, scripted_ask(scripted(PG16, "on").await, &cred))
        .await
        .expect("opens");
    assert!(opened.reports_read_only);
}

/// Standard base64, for comparing what the client sent.
fn b64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(char::from(A[(n >> (18 - 6 * i) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Over TLS, a server offering both mechanisms gets `SCRAM-SHA-256-PLUS`,
/// with the `p=tls-server-end-point` GS2 header, and the client-final
/// message binds the SHA-256 of the certificate the server presented
/// (RFC 5929 §4.1; the fixture is ECDSA with SHA-256).
#[tokio::test(flavor = "multi_thread")]
async fn scram_plus_binds_the_servers_certificate() {
    let acceptor = fixture_acceptor();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel::<(Vec<u8>, Vec<u8>, Vec<u8>)>();
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.ok()?;
        let mut req = [0u8; 8];
        tcp.read_exact(&mut req).await.ok()?;
        tcp.write_all(b"S").await.ok()?;
        let mut tls = acceptor.accept(tcp).await.ok()?;
        wire::read_startup(&mut tls).await.ok()?;
        let mut sasl = 10i32.to_be_bytes().to_vec();
        sasl.extend_from_slice(b"SCRAM-SHA-256-PLUS\0SCRAM-SHA-256\0\0");
        tls.write_all(&Msg::new(b'R', sasl).encode()).await.ok()?;
        let initial = wire::read_msg(&mut tls, wire::MAX_MESSAGE).await.ok()?;
        let mut r = wire::Reader::new(&initial.body);
        let mechanism = r.cstr()?.to_vec();
        r.i32()?;
        let first = r.rest().to_vec();
        let text = String::from_utf8(first.clone()).ok()?;
        let nonce = text.split(",r=").nth(1)?.to_owned();
        let mut cont = 11i32.to_be_bytes().to_vec();
        cont.extend_from_slice(format!("r={nonce}srv,s=c2FsdHNhbHQ=,i=4096").as_bytes());
        tls.write_all(&Msg::new(b'R', cont).encode()).await.ok()?;
        let last = wire::read_msg(&mut tls, wire::MAX_MESSAGE).await.ok()?;
        let _ = seen_tx.send((mechanism, first, last.body));
        tls.write_all(&wire::error_response("FATAL", "28P01", "stop here", None).encode())
            .await
            .ok()?;
        Some(())
    });
    let cred = Credential {
        role: "r".into(),
        password: SecretString::from("p".to_owned()),
    };
    let refused = upstream::open(&direct_upstream(), scripted_ask(port, &cred)).await;
    assert_eq!(
        refused.err(),
        Some(upstream::UpstreamError::Refused("28P01".into()))
    );
    let (mechanism, first, last) = seen_rx.await.expect("the server saw the exchange");
    assert_eq!(mechanism, b"SCRAM-SHA-256-PLUS");
    assert!(first.starts_with(b"p=tls-server-end-point,,n=,r="));
    let leaf = include_bytes!("../../tests/fixtures/leaf.der");
    let end_point = klav_core::crypto::scram::tls_server_end_point(leaf).expect("end point");
    let mut binding = b"p=tls-server-end-point,,".to_vec();
    binding.extend_from_slice(&end_point);
    let expected = format!("c={},r=", b64(&binding));
    assert!(
        last.starts_with(expected.as_bytes()),
        "the client-final message binds the certificate"
    );
}

/// A certificate for another name fails `verify-full`.
#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_for_another_host_is_refused() {
    let port = scripted(&[], "on").await;
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let up = Upstream {
        dialer: Dialer::Direct(Arc::new(GuardedResolver::with(
            FakeLookup::new(&[("other.test", &[loopback])]),
            vec![loopback],
        ))),
        tls: test_tls(),
    };
    let cred = Credential {
        role: "r".into(),
        password: SecretString::from("p".to_owned()),
    };
    let mut ask = scripted_ask(port, &cred);
    ask.via = upstream::Via::Direct {
        host: "other.test",
        port,
    };
    assert_eq!(
        upstream::open(&up, ask).await.err(),
        Some(upstream::UpstreamError::Tls)
    );
}

// --- The northflank-addon transport (layer 13) --------------------------------

/// The tunnel host the fake info call names.
const TUNNEL_DOMAIN: &str = "tunnel.example.test";
/// A Northflank token the tunnel's far end may echo.
const NF_TOKEN: &str = "nf-token-0123456789";

/// The far end of a Northflank tunnel, as Northflank's tunnel host behaves
/// (ADR 0052 §1, "bytes pass through untouched"): each binary message's
/// bytes to a TCP connection to the addon, and that connection's bytes back
/// as binary messages. `closed` counts tunnels that ended.
pub(crate) async fn bridge<S>(
    ws: tokio_tungstenite::WebSocketStream<S>,
    to: SocketAddr,
    closed: Arc<AtomicUsize>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    if let Ok(tcp) = tokio::net::TcpStream::connect(to).await {
        let (mut tr, mut tw) = tcp.into_split();
        let (mut tx, mut rx) = ws.split();
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            tokio::select! {
                m = rx.next() => match m {
                    Some(Ok(Message::Binary(b))) => {
                        if tw.write_all(&b).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                    _ => break,
                },
                n = tr.read(&mut buf) => match n {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx.send(Message::binary(buf[..n].to_vec())).await.is_err() {
                            break;
                        }
                    }
                },
            }
        }
    }
    closed.fetch_add(1, Ordering::SeqCst);
}

/// [`Tunnels`] without a Klav server: the info call answers `found` (or
/// `refuse`), and each tunnel is a WebSocket over a pipe whose far end is
/// [`bridge`] to `to`, read through the production [`TunnelIo`].
struct Bridge {
    to: SocketAddr,
    refuse: Option<upstream::UpstreamError>,
    /// The internal host name the info call names for the pod.
    internal: Option<String>,
    discovered: AtomicUsize,
    opened: AtomicUsize,
    closed: Arc<AtomicUsize>,
}

impl Bridge {
    fn new(to: SocketAddr) -> Arc<Self> {
        Arc::new(Self {
            to,
            refuse: None,
            internal: Some(HOST.into()),
            discovered: AtomicUsize::new(0),
            opened: AtomicUsize::new(0),
            closed: Arc::default(),
        })
    }

    fn refusing(to: SocketAddr, e: upstream::UpstreamError) -> Arc<Self> {
        let mut me = Arc::try_unwrap(Self::new(to)).unwrap_or_else(|_| panic!("unshared"));
        me.refuse = Some(e);
        Arc::new(me)
    }

    /// The info call names `internal` as the pod's internal host name.
    fn naming(to: SocketAddr, internal: Option<&str>) -> Arc<Self> {
        let mut me = Arc::try_unwrap(Self::new(to)).unwrap_or_else(|_| panic!("unshared"));
        me.internal = internal.map(str::to_owned);
        Arc::new(me)
    }
}

impl Tunnels for Bridge {
    fn discover(&self) -> BoxFuture<'_, Result<Found, upstream::UpstreamError>> {
        Box::pin(async move {
            self.discovered.fetch_add(1, Ordering::SeqCst);
            match &self.refuse {
                Some(e) => Err(e.clone()),
                None => Ok(Found {
                    host: TUNNEL_DOMAIN.into(),
                    pod: "postgres-0".into(),
                    internal_hostname: self.internal.clone(),
                }),
            }
        })
    }

    fn open<'a>(
        &'a self,
        found: &'a Found,
    ) -> BoxFuture<'a, Result<Box<dyn ChannelIo>, upstream::UpstreamError>> {
        use tokio_tungstenite::WebSocketStream;
        use tokio_tungstenite::tungstenite::protocol::Role;
        Box::pin(async move {
            assert_eq!(found.host, TUNNEL_DOMAIN);
            self.opened.fetch_add(1, Ordering::SeqCst);
            let (ours, far) = tokio::io::duplex(1 << 20);
            let (to, closed) = (self.to, Arc::clone(&self.closed));
            tokio::spawn(async move {
                let ws = WebSocketStream::from_raw_socket(far, Role::Server, None).await;
                bridge(ws, to, closed).await;
            });
            let ws = WebSocketStream::from_raw_socket(ours, Role::Client, None).await;
            Ok(Box::new(TunnelIo::new(
                ws,
                Pump {
                    scanner: Some(crate::tunnel::Scanner::new(
                        klav_sdk::Redactor::whole_values([NF_TOKEN]),
                    )),
                    ping: Duration::from_secs(60),
                    deadline: None,
                    bytes: None,
                    cut: None,
                },
            )) as Box<dyn ChannelIo>)
        })
    }
}

/// ADR 0052 §8 against real PostgreSQL: the session reaches the database
/// through a WebSocket tunnel (`tls: none`), SCRAM-SHA-256 runs inside the
/// binary frames, reads pass in the read-only session, a `DELETE` waits for
/// the person and then runs once, a cancel takes a fresh tunnel to the same
/// pod, and every access names the tunnel host the info call found.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_reaches_real_postgres_through_a_northflank_tunnel() {
    let Some(mut db) = Db::new().await else {
        return;
    };
    let tunnels = Bridge::new(db.admin.addr);
    let proxy = Proxy::through(tunnels.clone(), PgTls::Off);
    let fake = Fake::new(Effect::Ask, (&db.owner, &db.owner_pw));
    let sandbox = SandboxId::generate();
    let (mut c, _stop) = proxy.open(sandbox, &db.name, fake.clone(), false);
    let got = c
        .startup(&[("user", "whoever"), ("database", &db.name)])
        .await;
    assert_eq!(error_of(&got), None, "SCRAM inside the tunnel");
    assert_eq!(tunnels.discovered.load(Ordering::SeqCst), 1);
    assert_eq!(tunnels.opened.load(Ordering::SeqCst), 1);
    assert_eq!(
        rows(&c.query("SELECT count(*) FROM t").await),
        vec![vec![Some("3".to_owned())]]
    );
    assert_eq!(
        rows(&c.query("SHOW default_transaction_read_only").await),
        vec![vec![Some("on".to_owned())]]
    );
    let got = c.query("DELETE FROM t WHERE id = 1").await;
    let (code, message) = error_of(&got).expect("held");
    assert_eq!(code, "42501");
    assert!(message.contains("waiting"), "{message}");
    assert_eq!(db.count().await, 3);
    fake.approve_last();
    let got = c.query("DELETE FROM t WHERE id = 1").await;
    assert_eq!(tag_of(&got).as_deref(), Some("DELETE 1"));
    assert_eq!(db.count().await, 2);
    assert!(
        fake.hosts
            .lock()
            .expect("lock")
            .iter()
            .all(|h| h == TUNNEL_DOMAIN),
        "claims.domain is the tunnel host"
    );
    // A cancel: a fresh tunnel to the same pod.
    let (pid, key) = c.key.expect("a key");
    c.send(wire::query(
        "SELECT count(*) FROM generate_series(1, 100000) a, generate_series(1, 100000) b",
    ))
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (mut other, _s) = proxy.open(sandbox, &db.name, fake.clone(), false);
    let mut body = pid.to_be_bytes().to_vec();
    body.extend_from_slice(&key.to_be_bytes());
    other
        .io
        .write_all(&wire::startup_packet(wire::CANCEL_REQUEST, &body))
        .await
        .expect("cancel");
    let mut sink = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), other.io.read_to_end(&mut sink)).await;
    let got = c.until_ready().await;
    assert_eq!(error_of(&got).expect("canceled").0, "57014");
    assert_eq!(tunnels.discovered.load(Ordering::SeqCst), 1);
    // The approved write ran in the session's own connection (no write
    // role): one tunnel for the session, one for the cancel.
    assert_eq!(tunnels.opened.load(Ordering::SeqCst), 2);
    c.send(Msg::new(b'X', Vec::new())).await;
    db.drop_all().await;
}

/// The same over a scripted addon (always runs): the session works through
/// the tunnel, and a cut (the sandbox revoked, T295) ends the session and
/// closes the tunnel at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_northflank_tunnel_carries_a_session_and_closes_on_its_cut() {
    let port = scripted_plain(PG16, "on").await;
    let tunnels = Bridge::new(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
    let proxy = Proxy::through(tunnels.clone(), PgTls::Off);
    let fake = Fake::new(Effect::Ask, ("role", "pw-0123456789"));
    let sandbox = SandboxId::generate();
    let (mut c, _stop) = proxy.open(sandbox, "app", fake.clone(), false);
    let got = c.startup(&[("database", "app")]).await;
    assert_eq!(error_of(&got), None);
    assert_eq!(ready_status(&c.query("SELECT 1").await), Some(b'I'));
    assert_eq!(tunnels.closed.load(Ordering::SeqCst), 0);
    proxy.host.cuts.cut_sandboxes(&[sandbox]);
    let m = c.next().await.expect("a FATAL");
    assert_eq!(field(&m, b'C'), "57P01");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while tunnels.closed.load(Ordering::SeqCst) == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "the tunnel closes with the session"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Refused before the session's access and before any tunnel: `verify-full`
/// when the info call names no valid internal host name to check the
/// addon's certificate for (fail closed, never plaintext), and an info call
/// that names an unsigned tunnel host (T286).
#[tokio::test(flavor = "multi_thread")]
async fn a_tunnel_is_refused_before_any_access_when_it_cannot_be_checked() {
    let nowhere = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
    let tunnels = Bridge::naming(nowhere, None);
    let proxy = Proxy::through(tunnels.clone(), PgTls::VerifyFull);
    let fake = Fake::new(Effect::Allow, ("role", "pw"));
    let (mut c, _stop) = proxy.open(SandboxId::generate(), "app", fake.clone(), false);
    let got = c.startup(&[("database", "app")]).await;
    let (code, message) = error_of(&got).expect("refused");
    assert_eq!(code, "08001");
    assert!(message.contains("no valid internal host name"), "{message}");
    assert_eq!(tunnels.discovered.load(Ordering::SeqCst), 1);
    assert_eq!(tunnels.opened.load(Ordering::SeqCst), 0, "no tunnel");
    assert_eq!(fake.sessions.load(Ordering::SeqCst), 0, "no access asked");

    let tunnels = Bridge::refusing(nowhere, upstream::UpstreamError::TunnelHost);
    let proxy = Proxy::through(tunnels.clone(), PgTls::Off);
    let (mut c, _stop) = proxy.open(SandboxId::generate(), "app", fake.clone(), false);
    let got = c.startup(&[("database", "app")]).await;
    let (code, message) = error_of(&got).expect("refused");
    assert_eq!(code, "08001");
    assert!(message.contains("signed tunnel hosts"), "{message}");
    assert_eq!(tunnels.opened.load(Ordering::SeqCst), 0);
    assert_eq!(fake.sessions.load(Ordering::SeqCst), 0, "no access asked");
}

/// A Northflank Postgres addon as layer 17's hand test saw it (ADR 0052
/// §15): each connection's first eight bytes are recorded; `SSLRequest` is
/// answered with `answer` (`S`: TLS as `upstream.test`, then the scripted
/// database; anything else: the bytes that follow are counted, so a
/// plaintext startup after `N` would show). Any other start is recorded and
/// closed, as `FATAL 08P01: SSL required` does.
async fn addon_requiring_tls(answer: u8) -> (u16, Arc<Mutex<Vec<Vec<u8>>>>, Arc<AtomicUsize>) {
    let acceptor = fixture_acceptor();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let starts: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let after: Arc<AtomicUsize> = Arc::default();
    let (s, a) = (Arc::clone(&starts), Arc::clone(&after));
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let (acceptor, starts, after) = (acceptor.clone(), Arc::clone(&s), Arc::clone(&a));
            tokio::spawn(async move {
                let mut first = [0u8; 8];
                tcp.read_exact(&mut first).await.ok()?;
                starts.lock().expect("lock").push(first.to_vec());
                if first.as_slice() != wire::startup_packet(wire::SSL_REQUEST, &[]) {
                    return None;
                }
                tcp.write_all(&[answer]).await.ok()?;
                if answer == b'S' {
                    let tls = acceptor.accept(tcp).await.ok()?;
                    return serve_scripted(tls, PG16, "on").await;
                }
                let mut rest = Vec::new();
                let _ =
                    tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut rest)).await;
                after.fetch_add(rest.len(), Ordering::SeqCst);
                Some(())
            });
        }
    });
    (port, starts, after)
}

/// Layer 17's finding: a Northflank Postgres addon requires TLS. With
/// `verify-full`, the proxy sends `SSLRequest` through the tunnel, checks the
/// certificate for the pod's internal host name (not the tunnel host, which
/// the accesses still name), and a cancel takes TLS in its fresh tunnel too.
#[tokio::test(flavor = "multi_thread")]
async fn verify_full_inside_a_northflank_tunnel_checks_the_internal_hostname() {
    let (port, starts, _) = addon_requiring_tls(b'S').await;
    let tunnels = Bridge::new(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
    let proxy = Proxy::through(tunnels.clone(), PgTls::VerifyFull);
    let fake = Fake::new(Effect::Ask, ("role", "pw-0123456789"));
    let sandbox = SandboxId::generate();
    let (mut c, _stop) = proxy.open(sandbox, "app", fake.clone(), false);
    let got = c.startup(&[("database", "app")]).await;
    assert_eq!(error_of(&got), None, "TLS inside the tunnel");
    assert_eq!(ready_status(&c.query("SELECT 1").await), Some(b'I'));
    assert_eq!(
        starts.lock().expect("lock").as_slice(),
        [wire::startup_packet(wire::SSL_REQUEST, &[])],
        "SSLRequest first, nothing in plaintext"
    );
    assert!(
        fake.hosts
            .lock()
            .expect("lock")
            .iter()
            .all(|h| h == TUNNEL_DOMAIN),
        "claims.domain is still the tunnel host"
    );
    // A cancel: a fresh tunnel, TLS again.
    let (pid, key) = c.key.expect("a key");
    let (mut other, _s) = proxy.open(sandbox, "app", fake.clone(), false);
    let mut body = pid.to_be_bytes().to_vec();
    body.extend_from_slice(&key.to_be_bytes());
    other
        .io
        .write_all(&wire::startup_packet(wire::CANCEL_REQUEST, &body))
        .await
        .expect("cancel");
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while starts.lock().expect("lock").len() < 2 {
        assert!(std::time::Instant::now() < deadline, "the cancel's tunnel");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        starts.lock().expect("lock")[1],
        wire::startup_packet(wire::SSL_REQUEST, &[]),
        "the cancel asks for TLS too"
    );
    assert_eq!(tunnels.opened.load(Ordering::SeqCst), 2);
    assert_eq!(tunnels.discovered.load(Ordering::SeqCst), 1);
}

/// Fail closed inside the tunnel: a certificate that does not verify for
/// the internal host name, and an addon that answers `N`, end the session,
/// and nothing goes in plaintext after the `N`.
#[tokio::test(flavor = "multi_thread")]
async fn verify_full_inside_a_northflank_tunnel_fails_closed() {
    let (port, _, _) = addon_requiring_tls(b'S').await;
    let tunnels = Bridge::naming(
        SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        Some("other.test"),
    );
    let proxy = Proxy::through(tunnels.clone(), PgTls::VerifyFull);
    let fake = Fake::new(Effect::Allow, ("role", "pw-0123456789"));
    let (mut c, _stop) = proxy.open(SandboxId::generate(), "app", fake.clone(), false);
    let got = c.startup(&[("database", "app")]).await;
    let (code, message) = error_of(&got).expect("refused");
    assert_eq!(code, "08001");
    assert!(message.contains("did not verify"), "{message}");

    let (port, starts, after) = addon_requiring_tls(b'N').await;
    let tunnels = Bridge::new(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
    let proxy = Proxy::through(tunnels.clone(), PgTls::VerifyFull);
    let (mut c, _stop) = proxy.open(SandboxId::generate(), "app", fake.clone(), false);
    let got = c.startup(&[("database", "app")]).await;
    let (code, message) = error_of(&got).expect("refused");
    assert_eq!(code, "08001");
    assert!(message.contains("refused TLS"), "{message}");
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while tunnels.closed.load(Ordering::SeqCst) == 0 {
        assert!(std::time::Instant::now() < deadline, "the tunnel closes");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(starts.lock().expect("lock").len(), 1);
    assert_eq!(after.load(Ordering::SeqCst), 0, "no plaintext startup");
}

/// `tls: none` (an addon with TLS turned off) still sends the startup
/// first, with no `SSLRequest`.
#[tokio::test(flavor = "multi_thread")]
async fn tls_none_inside_a_northflank_tunnel_sends_no_ssl_request() {
    let (port, starts, _) = addon_requiring_tls(b'S').await;
    let tunnels = Bridge::new(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
    let proxy = Proxy::through(tunnels.clone(), PgTls::Off);
    let fake = Fake::new(Effect::Allow, ("role", "pw-0123456789"));
    let (mut c, _stop) = proxy.open(SandboxId::generate(), "app", fake.clone(), false);
    let got = c.startup(&[("database", "app")]).await;
    assert!(error_of(&got).is_some(), "this addon requires TLS");
    let starts = starts.lock().expect("lock").clone();
    assert_eq!(starts.len(), 1);
    assert_eq!(
        &starts[0][4..8],
        &wire::PROTOCOL_3_0.to_be_bytes(),
        "a StartupMessage, not an SSLRequest"
    );
}

/// ADR 0052 §8 against real PostgreSQL with `verify-full` inside the tunnel
/// (layer 17's addons require TLS): the shim ends TLS as `upstream.test`,
/// the pod's internal host name, and SCRAM runs inside it.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_reaches_real_postgres_through_a_northflank_tunnel_with_tls() {
    let Some(mut db) = Db::new().await else {
        return;
    };
    let shim = tls_shim(db.admin.addr).await;
    let tunnels = Bridge::new(SocketAddr::from((Ipv4Addr::LOCALHOST, shim)));
    let proxy = Proxy::through(tunnels.clone(), PgTls::VerifyFull);
    let fake = Fake::new(Effect::Ask, (&db.owner, &db.owner_pw));
    let sandbox = SandboxId::generate();
    let (mut c, _stop) = proxy.open(sandbox, &db.name, fake.clone(), false);
    let got = c
        .startup(&[("user", "whoever"), ("database", &db.name)])
        .await;
    assert_eq!(error_of(&got), None, "TLS and SCRAM inside the tunnel");
    assert_eq!(
        rows(&c.query("SELECT count(*) FROM t").await),
        vec![vec![Some("3".to_owned())]]
    );
    let (pid, key) = c.key.expect("a key");
    c.send(wire::query(
        "SELECT count(*) FROM generate_series(1, 100000) a, generate_series(1, 100000) b",
    ))
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (mut other, _s) = proxy.open(sandbox, &db.name, fake.clone(), false);
    let mut body = pid.to_be_bytes().to_vec();
    body.extend_from_slice(&key.to_be_bytes());
    other
        .io
        .write_all(&wire::startup_packet(wire::CANCEL_REQUEST, &body))
        .await
        .expect("cancel");
    let mut sink = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), other.io.read_to_end(&mut sink)).await;
    let got = c.until_ready().await;
    assert_eq!(error_of(&got).expect("canceled").0, "57014");
    c.send(Msg::new(b'X', Vec::new())).await;
    db.drop_all().await;
}

// --- A transaction-mode pooler (ADR 0052 §9.3, per transaction) -------------

/// A transaction-mode pooler in front of real PostgreSQL, as Northflank's
/// Postgres addon behaves (seen 2026-11-30, layer 17): it ends TLS as
/// `upstream.test`, drops `options` from the `StartupMessage`, and after
/// every `ReadyForQuery` `I` resets the server connection with
/// `DISCARD ALL` (PgBouncer's reset query) before the client's next
/// message reaches it, so no session `SET` and no prepared statement
/// outlives its transaction.
pub(crate) async fn pooler_shim(to: SocketAddr) -> u16 {
    let acceptor = fixture_acceptor();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let mut req = [0u8; 8];
                tcp.read_exact(&mut req).await.ok()?;
                tcp.write_all(b"S").await.ok()?;
                let mut tls = acceptor.accept(tcp).await.ok()?;
                let (_, body) = wire::read_startup(&mut tls).await.ok()?;
                let params = wire::startup_params(&body)?;
                let kept: Vec<(&str, &str)> = params
                    .iter()
                    .filter(|(k, _)| k != "options")
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                let mut pg = tokio::net::TcpStream::connect(to).await.ok()?;
                pg.write_all(&wire::startup_message(&kept)).await.ok()?;
                pool(tls, pg).await
            });
        }
    });
    port
}

async fn pool<S>(client: S, pg: tokio::net::TcpStream) -> Option<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    fn frames<R: tokio::io::AsyncRead + Unpin + Send + 'static>(
        mut r: R,
    ) -> tokio::sync::mpsc::Receiver<Msg> {
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        tokio::spawn(async move {
            while let Ok(m) = wire::read_msg(&mut r, wire::MAX_MESSAGE).await {
                if tx.send(m).await.is_err() {
                    return;
                }
            }
        });
        rx
    }
    let (cr, mut cw) = tokio::io::split(client);
    let (pr, mut pw) = tokio::io::split(pg);
    let (mut from_client, mut from_pg) = (frames(cr), frames(pr));
    let mut resetting = false;
    let mut held: Vec<Msg> = Vec::new();
    loop {
        tokio::select! {
            m = from_client.recv() => {
                let m = m?;
                if resetting {
                    held.push(m);
                } else {
                    pw.write_all(&m.encode()).await.ok()?;
                }
            }
            m = from_pg.recv() => {
                let m = m?;
                if resetting {
                    if m.tag == b'Z' {
                        resetting = false;
                        for h in held.drain(..) {
                            pw.write_all(&h.encode()).await.ok()?;
                        }
                    }
                    continue;
                }
                cw.write_all(&m.encode()).await.ok()?;
                if m.tag == b'Z' && m.body == b"I" {
                    pw.write_all(&wire::query("DISCARD ALL").encode()).await.ok()?;
                    resetting = true;
                }
            }
        }
    }
}

impl World {
    /// A database behind [`pooler_shim`].
    async fn pooled() -> Option<Self> {
        let db = Db::new().await?;
        let port = pooler_shim(db.admin.addr).await;
        Some(Self {
            proxy: Proxy::new(direct_upstream(), port),
            db,
        })
    }
}

/// The one row of a result, as text.
fn row(msgs: &[Msg]) -> Vec<Option<String>> {
    let mut all = rows(msgs);
    assert_eq!(all.len(), 1, "one row: {:?}", error_of(msgs));
    all.remove(0)
}

fn on(values: &[&str]) -> Vec<Option<String>> {
    values.iter().map(|v| Some((*v).to_owned())).collect()
}

const SETTINGS: &str = "SELECT current_setting('transaction_read_only'), current_setting('statement_timeout'), current_setting('search_path')";

/// ADR 0052 §9.3 behind a transaction-mode pooler: the startup `options`
/// are dropped and the idle default stays `off`, yet every read (simple
/// and extended, alone or in the sandbox's `BEGIN … COMMIT`) runs in a
/// read-only transaction with the pinned settings, PostgreSQL refuses a
/// write a read smuggles in (`25006`), and no transaction control can
/// leave or replace the proxy's transaction.
#[tokio::test(flavor = "multi_thread")]
async fn a_transaction_pooler_gets_layer_a_per_transaction() {
    let Some(mut w) = World::pooled().await else {
        return;
    };
    // A view whose function writes: Layer B passes `SELECT * FROM v`.
    let mut d = admin_conn(&w.db.admin, &w.db.name).await;
    admin_exec(&mut d, &format!("SET ROLE {}", w.db.owner)).await;
    admin_exec(
        &mut d,
        "CREATE FUNCTION w() RETURNS int LANGUAGE sql AS $$ INSERT INTO t VALUES (99, 'x') RETURNING 1 $$",
    )
    .await;
    admin_exec(&mut d, "CREATE VIEW v AS SELECT w() AS x").await;
    let fake = Fake::new(Effect::Deny, w.owner());
    let (mut c, _stop, _) = w.session(fake.clone()).await;

    // The pooler's idle default, which Layer A no longer relies on.
    assert_eq!(
        row(&c.query("SHOW default_transaction_read_only").await),
        on(&["off"])
    );
    let want = on(&["on", "4min", "\"$user\", public"]);
    assert_eq!(row(&c.query(SETTINGS).await), want, "simple query");
    let got = c.query("SELECT count(*) FROM t").await;
    assert_eq!(row(&got), on(&["3"]));
    assert_eq!(ready_status(&got), Some(b'I'));
    let got = c.extended("", SETTINGS, &[]).await;
    assert_eq!(row(&got), want, "extended query");
    assert_eq!(ready_status(&got), Some(b'I'));
    let got = c
        .extended("", "SELECT v FROM t WHERE id = $1", &[Some("2")])
        .await;
    assert_eq!(row(&got), on(&["b"]));

    // Layer A at PostgreSQL: the write inside the view is refused.
    let got = c.query("SELECT * FROM v").await;
    assert_eq!(error_of(&got).expect("read-only").0, "25006");
    assert_eq!(ready_status(&got), Some(b'I'));
    let got = c.extended("", "SELECT x FROM v", &[]).await;
    assert_eq!(error_of(&got).expect("read-only").0, "25006");
    assert_eq!(ready_status(&got), Some(b'I'));

    // The sandbox's own block: the proxy's, read-only, pinned.
    let got = c.query("BEGIN").await;
    assert_eq!(tag_of(&got).as_deref(), Some("BEGIN"));
    assert_eq!(ready_status(&got), Some(b'T'));
    assert_eq!(row(&c.query(SETTINGS).await), want, "inside BEGIN");
    assert_eq!(row(&c.extended("", SETTINGS, &[]).await), want);
    assert_eq!(row(&c.query("SELECT count(*) FROM t").await), on(&["3"]));
    // `AND CHAIN` would open a block without the `SET LOCAL`s.
    let got = c.query("COMMIT AND CHAIN").await;
    assert_eq!(error_of(&got).expect("refused").0, "0A000");
    assert_eq!(ready_status(&got), Some(b'T'), "still in the block");
    let got = c.query("SELECT * FROM v").await;
    assert_eq!(error_of(&got).expect("read-only").0, "25006");
    assert_eq!(ready_status(&got), Some(b'E'));
    assert_eq!(ready_status(&c.query("ROLLBACK").await), Some(b'I'));
    let got = c
        .query("START TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .await;
    assert_eq!(ready_status(&got), Some(b'T'));
    assert_eq!(
        row(&c
            .query("SELECT current_setting('transaction_read_only'), current_setting('transaction_isolation')")
            .await),
        on(&["on", "repeatable read"])
    );
    assert_eq!(ready_status(&c.query("COMMIT").await), Some(b'I'));
    // A `BEGIN` PostgreSQL refuses: its error, and the session goes on.
    let got = c.query("BEGIN READ").await;
    assert_eq!(error_of(&got).expect("syntax").0, "42601");
    assert_eq!(ready_status(&got), Some(b'I'));
    // A name lives only in the transaction that prepared it: outside a
    // block, the guard forgets it (a pooler may hold another statement
    // under it on the next server connection).
    c.send(parse_msg("s", "SELECT count(*) FROM t")).await;
    c.send(Msg::new(b'S', Vec::new())).await;
    assert_eq!(error_of(&c.until_ready().await), None);
    let got = c.bind_execute("s").await;
    assert_eq!(
        error_of(&got).expect("forgotten"),
        (
            "26000".into(),
            "Klav: Bind names a prepared statement Klav did not see prepared".into()
        )
    );
    assert_eq!(ready_status(&got), Some(b'I'));
    assert_eq!(ready_status(&c.query("BEGIN").await), Some(b'T'));
    c.send(parse_msg("s2", "SELECT count(*) FROM t")).await;
    c.send(Msg::new(b'S', Vec::new())).await;
    assert_eq!(error_of(&c.until_ready().await), None);
    assert_eq!(row(&c.bind_execute("s2").await), on(&["3"]), "in its block");
    assert_eq!(ready_status(&c.query("COMMIT").await), Some(b'I'));
    let got = c.bind_execute("s2").await;
    assert_eq!(
        error_of(&got).expect("forgotten"),
        (
            "26000".into(),
            "Klav: Bind names a prepared statement Klav did not see prepared".into()
        )
    );
    // Lone transaction control with no block open: as PostgreSQL answers.
    let got = c.query("ROLLBACK").await;
    assert_eq!(error_of(&got), None);
    assert_eq!(ready_status(&got), Some(b'I'));
    let got = c.query("SAVEPOINT s").await;
    assert_eq!(error_of(&got).expect("no block").0, "25P01");
    assert_eq!(ready_status(&got), Some(b'I'));

    // Escapes: transaction control with anything around it is refused.
    for sql in [
        "COMMIT; SELECT 1",
        "SELECT 1; COMMIT",
        "BEGIN; SELECT 1",
        "ROLLBACK; SELECT * FROM t",
        "COMMIT AND CHAIN",
    ] {
        let got = c.query(sql).await;
        assert_eq!(error_of(&got).expect("refused").0, "0A000", "{sql}");
        assert_eq!(ready_status(&got), Some(b'I'), "{sql}");
    }
    let got = c.query("COMMIT; CREATE TABLE escaped (a int)").await;
    assert_eq!(error_of(&got).expect("refused").0, "42501");
    let got = c.extended("", "BEGIN", &[]).await;
    assert_eq!(error_of(&got).expect("refused").0, "0A000");
    assert_eq!(ready_status(&got), Some(b'I'));
    // A group outside a block that ends in `Flush`: refused at once, its
    // `ReadyForQuery` at the `Sync`.
    c.send(parse_msg("", "SELECT 1")).await;
    c.send(bind_msg("", "", &[])).await;
    c.send(Msg::new(b'E', b"\0\0\0\0\0".to_vec())).await;
    c.send(Msg::new(b'H', Vec::new())).await;
    let refused = c.next().await.expect("an answer");
    assert_eq!(refused.tag, b'E');
    assert_eq!(field(&refused, b'C'), "0A000");
    c.send(Msg::new(b'S', Vec::new())).await;
    assert_eq!(ready_status(&c.until_ready().await), Some(b'I'));

    // Still a working session, and nothing was written.
    assert_eq!(row(&c.query(SETTINGS).await), want);
    assert_eq!(w.db.count().await, 3);
    let tables = admin_rows(
        &mut d,
        "SELECT count(*) FROM pg_catalog.pg_class WHERE relname = 'escaped'",
    )
    .await;
    assert_eq!(tables[0][0].as_deref(), Some(&b"0"[..]));
    assert!(
        fake.asked
            .lock()
            .expect("lock")
            .iter()
            .all(|(class, _)| *class == SqlClass::Ddl),
        "only the CREATE TABLE asked"
    );
    c.send(Msg::new(b'X', Vec::new())).await;
    drop(d);
    w.db.drop_all().await;
}

/// ADR 0052 §9.3 behind a transaction-mode pooler: an approved write runs
/// once in the proxy's `BEGIN TRANSACTION READ WRITE` with the same
/// `SET LOCAL`s, commits, and the next read is read-only again.
#[tokio::test(flavor = "multi_thread")]
async fn an_approved_write_behind_a_transaction_pooler() {
    let Some(mut w) = World::pooled().await else {
        return;
    };
    let fake = Fake::new(Effect::Ask, w.owner());
    let (mut c, _stop, _) = w.session(fake.clone()).await;
    let delete = "DELETE FROM t WHERE id = 1";
    let got = c.query(delete).await;
    assert!(error_of(&got).expect("held").1.contains("waiting"));
    assert_eq!(w.db.count().await, 3);
    fake.approve_last();
    let got = c.query(delete).await;
    assert_eq!(error_of(&got), None);
    assert_eq!(tag_of(&got).as_deref(), Some("DELETE 1"));
    assert_eq!(ready_status(&got), Some(b'I'));
    assert_eq!(w.db.count().await, 2);
    // The write's transaction had the pinned settings.
    let update = "UPDATE t SET v = current_setting('statement_timeout') || ' ' || current_setting('search_path') WHERE id = 2";
    c.query(update).await;
    fake.approve_last();
    let got = c.query(update).await;
    assert_eq!(tag_of(&got).as_deref(), Some("UPDATE 1"));
    assert_eq!(
        row(&c.query("SELECT v FROM t WHERE id = 2").await),
        on(&["4min \"$user\", public"])
    );
    // A write prepared in an earlier transaction is not run: its name is
    // forgotten before anything is asked.
    c.send(parse_msg("w", "DELETE FROM t")).await;
    c.send(Msg::new(b'S', Vec::new())).await;
    assert_eq!(error_of(&c.until_ready().await), None);
    let asked = fake.asked.lock().expect("lock").len();
    let got = c.bind_execute("w").await;
    assert_eq!(
        error_of(&got).expect("forgotten"),
        (
            "26000".into(),
            "Klav: Bind names a prepared statement Klav did not see prepared".into()
        )
    );
    assert_eq!(fake.asked.lock().expect("lock").len(), asked);
    assert_eq!(w.db.count().await, 2);
    // An approved write that fails rolls back, and the session goes on.
    let insert = "INSERT INTO t VALUES (2, 'dup')";
    c.query(insert).await;
    fake.approve_last();
    let got = c.query(insert).await;
    assert_eq!(error_of(&got).expect("duplicate").0, "23505");
    assert_eq!(ready_status(&got), Some(b'I'));
    // Read-only again, per transaction.
    assert_eq!(
        row(&c.query(SETTINGS).await),
        on(&["on", "4min", "\"$user\", public"])
    );
    assert_eq!(
        row(&c.extended("", SETTINGS, &[]).await),
        on(&["on", "4min", "\"$user\", public"])
    );
    assert_eq!(w.db.count().await, 2);
    c.send(Msg::new(b'X', Vec::new())).await;
    w.db.drop_all().await;
}

/// A scripted pooler (always runs): it drops `options` (reports
/// `default_transaction_read_only = off`), lets the first `begins` of
/// each connection's `BEGIN`s through (and refuses the rest), and answers
/// the proxy's settings query with `row`. Some reads misbehave on
/// purpose: `'escape'` ends the transaction from inside, `'dtro'` and
/// `'scs'` report a setting flipping, and `'copy'` starts a copy in.
async fn scripted_pooler(begins: usize, row: &'static [&'static str]) -> u16 {
    let acceptor = fixture_acceptor();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let mut req = [0u8; 8];
                tcp.read_exact(&mut req).await.ok()?;
                tcp.write_all(b"S").await.ok()?;
                let mut io = acceptor.accept(tcp).await.ok()?;
                wire::read_startup(&mut io).await.ok()?;
                let mut out = wire::auth_ok().encode();
                for (k, v) in [
                    ("client_encoding", "UTF8"),
                    ("standard_conforming_strings", "on"),
                    ("default_transaction_read_only", "off"),
                ] {
                    out.extend(wire::parameter_status(k.as_bytes(), v.as_bytes()).encode());
                }
                out.extend(wire::ready(b'I').encode());
                io.write_all(&out).await.ok()?;
                let mut status = b'I';
                let mut begins = begins;
                while let Ok(m) = wire::read_msg(&mut io, wire::MAX_MESSAGE).await {
                    let sql = wire::parse_query(&m.body)?.to_vec();
                    let has = |w: &[u8]| sql.windows(w.len()).any(|x| x == w);
                    let mut out = Vec::new();
                    if sql.starts_with(b"BEGIN") && begins == 0 {
                        out.extend(wire::error_response("ERROR", "0A000", "no", None).encode());
                    } else if sql.starts_with(b"BEGIN") {
                        begins -= 1;
                        status = b'T';
                    } else if sql.starts_with(b"ROLLBACK")
                        || sql.starts_with(b"COMMIT")
                        || has(b"'escape'")
                    {
                        status = b'I';
                    } else if has(b"'dtro'") {
                        out.extend(
                            wire::parameter_status(b"default_transaction_read_only", b"on")
                                .encode(),
                        );
                    } else if has(b"'scs'") {
                        out.extend(
                            wire::parameter_status(b"standard_conforming_strings", b"off").encode(),
                        );
                    } else if has(b"'copy'") {
                        out.extend(Msg::new(b'G', vec![0, 0, 0]).encode());
                    } else if sql.starts_with(b"SELECT pg_catalog.current_setting") {
                        let mut d = (row.len() as i16).to_be_bytes().to_vec();
                        for v in row {
                            d.extend_from_slice(&(v.len() as i32).to_be_bytes());
                            d.extend_from_slice(v.as_bytes());
                        }
                        out.extend(Msg::new(b'D', d).encode());
                    }
                    out.extend(Msg::new(b'C', b"OK\0".to_vec()).encode());
                    out.extend(wire::ready(status).encode());
                    io.write_all(&out).await.ok()?;
                }
                Some(())
            });
        }
    });
    port
}

/// The startup probe is fail-closed: a pooler (startup `options` dropped)
/// whose transaction is not read-only with the pinned settings, or that
/// refuses the proxy's `BEGIN`, fails `open()` with `Settings`; a
/// database that keeps `options` stays in the session mode.
#[tokio::test(flavor = "multi_thread")]
async fn the_per_transaction_probe_fails_closed() {
    let cred = Credential {
        role: "r".into(),
        password: SecretString::from("p".to_owned()),
    };
    let up = direct_upstream();
    const GOOD: &[&str] = &["on", "on", "4min", "\"$user\", public"];
    let opened = upstream::open(&up, scripted_ask(scripted_pooler(9, GOOD).await, &cred))
        .await
        .unwrap_or_else(|e| panic!("opens: {e:?}"));
    assert_eq!(opened.mode, upstream::ReadOnlyMode::PerTransaction);
    for bad in [
        &["off", "on", "4min", "\"$user\", public"][..],
        &["on", "off", "4min", "\"$user\", public"],
        &["on", "on", "0", "\"$user\", public"],
        &["on", "on", "4min", "pg_catalog"],
        &["on", "on", "4min"],
    ] {
        let leaked: &'static [&'static str] = Vec::leak(bad.to_vec());
        let refused =
            upstream::open(&up, scripted_ask(scripted_pooler(9, leaked).await, &cred)).await;
        assert_eq!(
            refused.err(),
            Some(upstream::UpstreamError::Settings),
            "{bad:?}"
        );
    }
    let refused = upstream::open(&up, scripted_ask(scripted_pooler(0, GOOD).await, &cred)).await;
    assert_eq!(refused.err(), Some(upstream::UpstreamError::Settings));
    // The approved-write role's connection has no per-transaction mode.
    let mut ask = scripted_ask(scripted_pooler(9, GOOD).await, &cred);
    ask.read_only = false;
    let opened = upstream::open(&up, ask).await.expect("read-write opens");
    assert_eq!(opened.mode, upstream::ReadOnlyMode::Session);
    let opened = upstream::open(&up, scripted_ask(scripted(PG16, "on").await, &cred))
        .await
        .expect("opens");
    assert_eq!(opened.mode, upstream::ReadOnlyMode::Session);
}

/// Per transaction against a scripted pooler (always runs): a pooler's
/// `default_transaction_read_only` report leaves the session open, a
/// flipped `standard_conforming_strings` closes it, and so do a read that
/// ends the proxy's transaction from inside, a read that starts a copy
/// in, and a proxy `BEGIN` the database refuses.
#[tokio::test(flavor = "multi_thread")]
async fn per_transaction_backstops_close_the_session() {
    const GOOD: &[&str] = &["on", "on", "4min", "\"$user\", public"];
    let fake = Fake::new(Effect::Deny, ("r", "p"));
    let session = |begins: usize| {
        let fake = fake.clone();
        async move {
            let proxy = Proxy::new(direct_upstream(), scripted_pooler(begins, GOOD).await);
            let (mut c, stop) = proxy.open(SandboxId::generate(), "app", fake, false);
            let got = c.startup(&[("user", "u"), ("database", "app")]).await;
            assert_eq!(error_of(&got), None, "opens per transaction");
            (c, stop, proxy)
        }
    };
    let fatal = |got: &[Msg]| {
        let e = got.iter().find(|m| m.tag == b'E').expect("an error");
        (severity(e), field(e, b'C'))
    };

    let (mut c, _s, _p) = session(usize::MAX).await;
    let got = c.query("SELECT 'dtro'").await;
    assert_eq!(error_of(&got), None, "the pooler's default is not watched");
    assert_eq!(ready_status(&got), Some(b'I'));
    assert_eq!(ready_status(&c.query("SELECT 1").await), Some(b'I'));
    let got = c.query("SELECT 'scs'").await;
    assert_eq!(fatal(&got), ("FATAL".into(), "55000".into()));

    let (mut c, _s, _p) = session(usize::MAX).await;
    let got = c.query("SELECT 'escape'").await;
    assert_eq!(fatal(&got), ("FATAL".into(), "55000".into()));

    let (mut c, _s, _p) = session(usize::MAX).await;
    let got = c.query("SELECT 'copy'").await;
    assert_eq!(fatal(&got), ("FATAL".into(), "08P01".into()));

    // One `BEGIN` for the startup probe, none for the first read.
    let (mut c, _s, _p) = session(1).await;
    let got = c.query("SELECT 1").await;
    assert_eq!(fatal(&got), ("FATAL".into(), "55000".into()));
}
