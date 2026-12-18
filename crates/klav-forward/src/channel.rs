//! The pinned channel between a sandbox's forwarder and the credential
//! proxy (ADR 0036 §6): TLS 1.3 only, through `rustls` with the `aws-lc-rs`
//! provider, with raw Ed25519 public keys on both ends (RFC 7250) instead
//! of certificates.
//!
//! Both configurations live here so the proxy and the forwarder share them
//! and their tests. Nothing here is cryptography of its own:
//!
//! - **Handshake signatures** are checked by rustls
//!   ([`rustls::crypto::verify_tls13_signature_with_raw_key`] with the
//!   provider's algorithms); the verifiers only decide *which* key is
//!   acceptable.
//! - **Our signatures** come from [`TlsSigner`] in `klav-core`, which signs
//!   a TLS 1.3 `CertificateVerify` and nothing else.
//!
//! What each verifier checks, and what it leaves to others:
//!
//! - [`PinnedProxy`] (the forwarder checks the proxy): the proxy presents
//!   exactly one raw public key, it is an Ed25519 SPKI, and its SHA-256 is
//!   the pin from the package (constant-time). It ignores the server name
//!   (the pin names the proxy, not DNS) and the time (a raw key has no
//!   validity period). It refuses TLS 1.2 and any scheme but Ed25519.
//! - [`AnyChannelKey`] (the proxy checks the forwarder): the forwarder
//!   presents exactly one raw public key and it is an Ed25519 SPKI. It
//!   does **not** decide whether that key may do anything: a fresh key is
//!   how every claim starts. The proxy's application layer decides, by the
//!   SHA-256 of the key ([`peer_key`]), which sandbox, if any, the
//!   connection speaks for. A client without a key fails the handshake.
//! - [`KeysByName`] (Klav Cloud's hosted proxy, ADR 0051 §3.4): one raw
//!   key per account, picked by the ClientHello's server name
//!   (`a<agent_id>.proxy.klav.dev`). An unknown name, or none, aborts the
//!   handshake: a forwarder that sends the old fixed name gets no key and
//!   fails closed.
//!
//! Key exchange (ADR 0057 §1, layer 02): both ends offer the hybrid
//! `X25519MLKEM768` group first ([`ChannelKxPolicy::PreferHybrid`], the
//! default), so a peer that asks for classical X25519 first still connects
//! with it during the compatibility window. The proxy side can require
//! the hybrid group ([`ChannelKxPolicy::RequireHybrid`] through
//! [`server_config_with_policy`], which `klav-proxy serve
//! --channel-require-hybrid` sets): a forwarder that cannot negotiate it
//! fails the handshake, never falls back. The forwarder always prefers;
//! `klav-bridge` always requires it ([`client_config_with_policy`], ADR
//! 0058 §2.2).
//! [`negotiated_kx_group`] tells which group a live connection got.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use klav_core::crypto::channel::{Side, TlsSigner};
use klav_core::crypto::sandbox::{PIN_LEN, ed25519_from_spki, spki_matches_pin};
use rustls::client::AlwaysResolvesClientRawPublicKeys;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::AlwaysResolvesServerRawPublicKeys;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{
    CertificateError, ClientConfig, CommonState, DigitallySignedStruct, DistinguishedName, Error,
    NamedGroup, PeerIncompatible, ServerConfig, SignatureAlgorithm, SignatureScheme,
};
use tokio::net::TcpStream;
use tokio::time::{Instant, sleep_until, timeout_at};
use tokio_rustls::TlsConnector;

/// The only signature scheme of the channel.
const SCHEME: SignatureScheme = SignatureScheme::ED25519;

/// The provider: aws-lc-rs, as every Klav client (ADR 0011), with the
/// workspace's key-exchange order (`X25519MLKEM768` first, ADR 0057 §1).
pub(crate) fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// The hybrid post-quantum group of the channel: X25519 and ML-KEM-768
/// together, so either half staying strong keeps the key (ADR 0057 §1).
pub const HYBRID_KX_GROUP: NamedGroup = NamedGroup::X25519MLKEM768;

/// Which TLS 1.3 key-exchange groups one end of the channel offers or
/// accepts (ADR 0057 §1, layer 02).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ChannelKxPolicy {
    /// `X25519MLKEM768` first, and the provider's classical groups after
    /// it: a peer built before the migration still connects, with
    /// classical X25519. The default during the compatibility window, on
    /// both ends.
    #[default]
    PreferHybrid,
    /// `X25519MLKEM768` only. A peer that does not support it fails the
    /// handshake (`handshake_failure`); one that supports it without
    /// sending its key share first gets a HelloRetryRequest. Never a
    /// classical fallback.
    RequireHybrid,
}

impl ChannelKxPolicy {
    /// The provider for this policy: [`provider`], with its groups cut to
    /// the hybrid one when it is required.
    fn provider(self) -> Arc<CryptoProvider> {
        match self {
            Self::PreferHybrid => provider(),
            Self::RequireHybrid => Arc::new(CryptoProvider {
                kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768],
                ..rustls::crypto::aws_lc_rs::default_provider()
            }),
        }
    }
}

/// The key-exchange group a live channel connection negotiated, on either
/// end (a `ServerConnection` or a `ClientConnection`): `None` until the
/// handshake has chosen one. It names a group and nothing secret, so it
/// may be logged.
pub fn negotiated_kx_group(conn: &CommonState) -> Option<NamedGroup> {
    conn.negotiated_key_exchange_group()
        .map(|group| group.name())
}

/// Whether `group` is the channel's hybrid post-quantum group.
pub fn is_hybrid(group: NamedGroup) -> bool {
    group == HYBRID_KX_GROUP
}

/// The proxy's side: TLS 1.3 only, its identity as a raw public key, and a
/// raw Ed25519 key required from every client. Prefers the hybrid group
/// ([`ChannelKxPolicy::PreferHybrid`]).
pub fn server_config(signer: TlsSigner) -> Result<Arc<ServerConfig>, Error> {
    server_config_with_policy(signer, ChannelKxPolicy::PreferHybrid)
}

/// [`server_config`] with the key-exchange policy `kx`.
pub fn server_config_with_policy(
    signer: TlsSigner,
    kx: ChannelKxPolicy,
) -> Result<Arc<ServerConfig>, Error> {
    if signer.side() != Side::Server {
        return Err(Error::General(
            "a client key cannot serve the channel".into(),
        ));
    }
    let key = certified(signer);
    server_config_with(Arc::new(AlwaysResolvesServerRawPublicKeys::new(key)), kx)
}

/// The hosted proxy's side (ADR 0051 §3.4): [`server_config`], with the
/// raw key chosen by the ClientHello's server name from `keys`.
pub fn server_config_by_name(keys: Arc<KeysByName>) -> Result<Arc<ServerConfig>, Error> {
    server_config_with(keys, ChannelKxPolicy::PreferHybrid)
}

fn server_config_with(
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
    kx: ChannelKxPolicy,
) -> Result<Arc<ServerConfig>, Error> {
    let provider = kx.provider();
    let mut config = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(AnyChannelKey::with_algorithms(
            provider.signature_verification_algorithms,
        )))
        .with_cert_resolver(resolver);
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    // No resumption: every connection proves its key again.
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok(Arc::new(config))
}

/// The raw keys of many proxies behind one listener, by server name (the
/// hosted proxy: one per account, ADR 0051 §3.4). Names are compared in
/// ASCII lowercase. No entry for the ClientHello's name (or no name at
/// all) aborts the handshake: never a fallback key.
#[derive(Default)]
pub struct KeysByName {
    by_name: RwLock<HashMap<String, Arc<CertifiedKey>>>,
}

impl std::fmt::Debug for KeysByName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names = self.by_name.read().map(|m| m.len()).unwrap_or(0);
        f.debug_struct("KeysByName").field("names", &names).finish()
    }
}

impl KeysByName {
    /// Presents `signer` (a server key) to connections that name `name`.
    pub fn insert(&self, name: &str, signer: TlsSigner) -> Result<(), Error> {
        if signer.side() != Side::Server {
            return Err(Error::General(
                "a client key cannot serve the channel".into(),
            ));
        }
        let key = certified(signer);
        self.by_name
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(name.to_ascii_lowercase(), key);
        Ok(())
    }

    /// Stops presenting any key for `name`.
    pub fn remove(&self, name: &str) {
        self.by_name
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&name.to_ascii_lowercase());
    }

    /// Whether a key answers to `name`.
    pub fn contains(&self, name: &str) -> bool {
        self.by_name
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(&name.to_ascii_lowercase())
    }
}

impl rustls::server::ResolvesServerCert for KeysByName {
    fn resolve(&self, hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello.server_name()?;
        self.by_name
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&name.to_ascii_lowercase())
            .cloned()
    }

    fn only_raw_public_keys(&self) -> bool {
        true
    }
}

/// The forwarder's side: TLS 1.3 only, the proxy accepted only with the
/// pinned key, and the channel key as the client's raw public key. Prefers
/// the hybrid group ([`ChannelKxPolicy::PreferHybrid`]).
pub fn client_config(signer: TlsSigner, pin: [u8; PIN_LEN]) -> Result<ClientConfig, Error> {
    client_config_with_policy(signer, pin, ChannelKxPolicy::PreferHybrid)
}

/// Why dialing the pinned channel failed, told apart before anything of a
/// request was sent. The variants carry no address and no TLS or OS error
/// text: they are safe to log and to map into user-facing errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ChannelDialErrorKind {
    /// The proxy's host name did not resolve (including no DNS answer in
    /// time). No TCP connection was tried on that attempt.
    DnsResolution,
    /// TCP connect did not finish before the dial deadline.
    TcpConnectTimeout,
    /// TCP connect was refused or failed with another I/O error.
    TcpConnect,
    /// TCP connected, but the TLS handshake did not finish before the
    /// deadline. The peer's key was neither verified nor rejected.
    TlsHandshakeTimeout,
    /// TLS verification rejected the peer's key: it was not the pinned key.
    TlsPinMismatch,
    /// The TLS handshake failed for another reason (an alert, a peer that
    /// is not the channel's TLS, a cut handshake).
    TlsHandshake,
}

impl ChannelDialErrorKind {
    /// The automatic dial and the agent's next step must agree on when
    /// another attempt is safe.
    pub(crate) fn is_transient(self) -> bool {
        match self {
            Self::DnsResolution
            | Self::TcpConnectTimeout
            | Self::TcpConnect
            | Self::TlsHandshakeTimeout
            | Self::TlsHandshake => true,
            Self::TlsPinMismatch => false,
        }
    }

    /// Its stable, lower-case diagnostic name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DnsResolution => "dns_resolution",
            Self::TcpConnectTimeout => "tcp_connect_timeout",
            Self::TcpConnect => "tcp_connect_error",
            Self::TlsHandshakeTimeout => "tls_handshake_timeout",
            Self::TlsPinMismatch => "tls_pin_mismatch",
            Self::TlsHandshake => "tls_handshake_error",
        }
    }

    /// The `klav_*` code a forwarder or issuer reports for it.
    pub fn refusal_code(self) -> &'static str {
        match self {
            Self::DnsResolution => "klav_channel_dns_failed",
            Self::TcpConnectTimeout => "klav_channel_tcp_timeout",
            Self::TcpConnect => "klav_channel_tcp_failed",
            Self::TlsHandshakeTimeout => "klav_channel_tls_timeout",
            Self::TlsPinMismatch => "klav_channel_pin_mismatch",
            Self::TlsHandshake => "klav_channel_tls_failed",
        }
    }
}

/// A dial failure, with how long the whole dial took. No source error is kept:
/// its text may name the address, and the kind is what a person acts on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelDialError {
    kind: ChannelDialErrorKind,
    elapsed: Duration,
    io_kind: Option<std::io::ErrorKind>,
}

impl ChannelDialError {
    fn new(kind: ChannelDialErrorKind, started: Instant) -> Self {
        Self {
            kind,
            elapsed: started.elapsed(),
            io_kind: None,
        }
    }

    fn io(kind: ChannelDialErrorKind, started: Instant, e: &std::io::Error) -> Self {
        Self {
            kind,
            elapsed: started.elapsed(),
            io_kind: Some(e.kind()),
        }
    }

    pub(crate) fn tcp(started: Instant, error: &io::Error) -> Self {
        if error.kind() == io::ErrorKind::TimedOut {
            Self::new(ChannelDialErrorKind::TcpConnectTimeout, started)
        } else {
            Self::io(ChannelDialErrorKind::TcpConnect, started, error)
        }
    }

    /// Which stage failed.
    pub fn kind(&self) -> ChannelDialErrorKind {
        self.kind
    }

    /// How long the dial took, in milliseconds.
    pub fn elapsed_ms(&self) -> u128 {
        self.elapsed.as_millis()
    }

    /// One concise log line: the failure kind, the OS error kind when there
    /// is one, and the elapsed milliseconds. Never the address, a header, a
    /// token or a byte of a request or answer.
    pub fn log_line(&self) -> String {
        let io = self
            .io_kind
            .map(|kind| format!(" io={}", io_kind_name(kind)))
            .unwrap_or_default();
        format!(
            "channel dial failed: kind={}{io} elapsed_ms={}",
            self.kind.as_str(),
            self.elapsed_ms()
        )
    }
}

impl std::fmt::Display for ChannelDialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} after {} ms", self.kind.as_str(), self.elapsed_ms())
    }
}

impl std::error::Error for ChannelDialError {}

/// `ErrorKind` as lower-case snake text, for diagnostics only.
pub(crate) fn io_kind_name(kind: std::io::ErrorKind) -> String {
    let debug = format!("{kind:?}");
    let mut out = String::with_capacity(debug.len() + 4);
    for (i, c) in debug.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i != 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// Delays before the second and third attempts to open a channel or an
/// egress connection. Once connected, neither hop may replay a request.
pub const DIAL_BACKOFF: [Duration; 2] = [Duration::from_millis(150), Duration::from_millis(400)];

/// Skip the delay if it would exhaust the budget. A late wakeup must
/// never start another DNS lookup after the deadline either.
pub async fn wait_for_retry(deadline: Instant, delay: Duration) -> bool {
    let wake = Instant::now() + delay;
    if wake >= deadline {
        return false;
    }
    sleep_until(wake).await;
    Instant::now() < deadline
}

/// Try only the addresses from this lookup, in order. Each address gets
/// its share of the remaining time, so a stalled connect leaves time for
/// its siblings and a fast refusal gives its unused time back to them.
/// The parent passes only addresses it has already checked.
pub async fn connect_tcp<F>(
    addrs: Vec<SocketAddr>,
    deadline: Instant,
    mut connect: impl FnMut(SocketAddr) -> F,
) -> io::Result<TcpStream>
where
    F: Future<Output = io::Result<TcpStream>>,
{
    let mut last = io::ErrorKind::NotFound.into();
    let mut addrs = addrs.into_iter();
    while let Some(addr) = addrs.next() {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let count = u32::try_from(addrs.len() + 1).unwrap_or(u32::MAX);
        let until = now + (deadline - now) / count;
        match timeout_at(until, connect(addr)).await {
            Ok(Ok(tcp)) => return Ok(tcp),
            Ok(Err(e)) => last = e,
            Err(_) => last = io::ErrorKind::TimedOut.into(),
        }
    }
    Err(last)
}

/// Whether `e` is the custom verifier's rejection of the peer key (and
/// nothing looser): rustls reaches the async TLS boundary inside an
/// `io::Error`, possibly under another `io::Error` wrapper.
fn rejected_pinned_key(e: &std::io::Error) -> bool {
    let mut source = e
        .get_ref()
        .map(|inner| inner as &(dyn std::error::Error + 'static));
    while let Some(err) = source {
        if let Some(rustls) = err.downcast_ref::<Error>() {
            return matches!(
                rustls,
                Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
            );
        }
        source = err.source();
    }
    false
}

/// Says once per process that the kernel refused TCP keepalive on the
/// channel's connections (a restricted sandbox): they go on without it.
fn keepalive_refused(e: &std::io::Error) {
    static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !SAID.swap(true, std::sync::atomic::Ordering::Relaxed) {
        crate::forward::tracing_line(&format!(
            "warning: TCP keepalive is not available here ({}); the channel connects without it",
            e.kind()
        ));
    }
}

/// Dials one pinned channel connection: DNS, TCP and the TLS handshake
/// share `within` with the backoff between attempts. Every attempt resolves
/// anew. A timeout is never a pin mismatch, and a mismatch ends the dial.
pub async fn dial_channel(
    address: &str,
    name: ServerName<'static>,
    config: Arc<ClientConfig>,
    within: Duration,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, ChannelDialError> {
    let started = Instant::now();
    let deadline = started + within;
    let connector = TlsConnector::from(config);
    let mut delays = DIAL_BACKOFF.into_iter();
    loop {
        let error = match dial_once(address, name.clone(), &connector, started, deadline).await {
            Ok(tls) => return Ok(tls),
            Err(error) => error,
        };
        if !error.kind().is_transient() {
            return Err(error);
        }
        let Some(delay) = delays.next() else {
            return Err(error);
        };
        if !wait_for_retry(deadline, delay).await {
            return Err(error);
        }
    }
}

async fn dial_once(
    address: &str,
    name: ServerName<'static>,
    connector: &TlsConnector,
    started: Instant,
    deadline: Instant,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, ChannelDialError> {
    let resolved = timeout_at(deadline, tokio::net::lookup_host(address))
        .await
        .map_err(|_| ChannelDialError::new(ChannelDialErrorKind::DnsResolution, started))?
        .map_err(|e| ChannelDialError::io(ChannelDialErrorKind::DnsResolution, started, &e))?;
    let addrs: Vec<_> = resolved.collect();
    if addrs.is_empty() {
        return Err(ChannelDialError::new(
            ChannelDialErrorKind::DnsResolution,
            started,
        ));
    }
    let tcp = connect_tcp(addrs, deadline, TcpStream::connect)
        .await
        .map_err(|e| ChannelDialError::tcp(started, &e))?;
    tcp.set_nodelay(true)
        .map_err(|e| ChannelDialError::io(ChannelDialErrorKind::TcpConnect, started, &e))?;
    // Best effort, as on `klav-nitro-parent`: a sandbox kernel that
    // refuses the keepalive options still connects.
    if let Err(e) = crate::keepalive::set(&tcp) {
        keepalive_refused(&e);
    }
    timeout_at(deadline, connector.connect(name, tcp))
        .await
        .map_err(|_| ChannelDialError::new(ChannelDialErrorKind::TlsHandshakeTimeout, started))?
        .map_err(|e| {
            let kind = if rejected_pinned_key(&e) {
                ChannelDialErrorKind::TlsPinMismatch
            } else {
                ChannelDialErrorKind::TlsHandshake
            };
            ChannelDialError::io(kind, started, &e)
        })
}

/// [`client_config`] with the key-exchange policy `kx`. No forwarder
/// setting requires the hybrid group yet (the tests use it to play
/// forwarders of every age); `klav-bridge` requires it on its hop from day
/// one ([`ChannelKxPolicy::RequireHybrid`], ADR 0058 §2.2), so a proxy that
/// cannot negotiate `X25519MLKEM768` fails the handshake.
pub fn client_config_with_policy(
    signer: TlsSigner,
    pin: [u8; PIN_LEN],
    kx: ChannelKxPolicy,
) -> Result<ClientConfig, Error> {
    if signer.side() != Side::Client {
        return Err(Error::General(
            "the proxy's key cannot be a channel key".into(),
        ));
    }
    let provider = kx.provider();
    let key = certified(signer);
    let mut config = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedProxy::with_algorithms(
            pin,
            provider.signature_verification_algorithms,
        )))
        .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(key)));
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}

/// The SHA-256 of the client's raw public key on an established
/// connection: what a sandbox is bound to. `None` if the client presented
/// no key, or not exactly one Ed25519 key (the verifier refuses both, so
/// only a misconfigured server sees it).
pub fn peer_key(conn: &rustls::ServerConnection) -> Option<[u8; 32]> {
    let [spki] = conn.peer_certificates()? else {
        return None;
    };
    let key = ed25519_from_spki(spki.as_ref())?;
    Some(klav_core::crypto::sandbox::channel_key_digest(&key))
}

fn certified(signer: TlsSigner) -> Arc<CertifiedKey> {
    let spki = signer.spki();
    certified_with(spki, signer)
}

/// `signer` presented as the key `spki`: the same key in production; a
/// test gives another one to check that a wrong signature fails.
pub(crate) fn certified_with(
    spki: [u8; klav_core::crypto::sandbox::ED25519_SPKI_LEN],
    signer: TlsSigner,
) -> Arc<CertifiedKey> {
    Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(spki.to_vec())],
        Arc::new(ChannelKey {
            signer: Arc::new(signer),
            spki,
        }),
    ))
}

/// `signer` (a server key) presented with the X.509 chain `chain`: mode
/// (b)'s leaf ([`crate::mode_b`], ADR 0052 §1.1). The key is still a
/// [`TlsSigner`], which signs a TLS 1.3 `CertificateVerify` and nothing
/// else.
pub(crate) fn certified_chain(
    chain: Vec<CertificateDer<'static>>,
    signer: TlsSigner,
) -> Result<Arc<CertifiedKey>, Error> {
    if signer.side() != Side::Server {
        return Err(Error::General("a client key cannot serve TLS".into()));
    }
    let spki = signer.spki();
    Ok(Arc::new(CertifiedKey::new(
        chain,
        Arc::new(ChannelKey {
            signer: Arc::new(signer),
            spki,
        }),
    )))
}

/// A [`TlsSigner`] as rustls's signing key.
struct ChannelKey {
    signer: Arc<TlsSigner>,
    spki: [u8; klav_core::crypto::sandbox::ED25519_SPKI_LEN],
}

impl std::fmt::Debug for ChannelKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChannelKey(Ed25519)")
    }
}

impl SigningKey for ChannelKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SCHEME)
            .then(|| Box::new(ChannelSigner(Arc::clone(&self.signer))) as Box<dyn Signer>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(&self.spki[..]))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}

struct ChannelSigner(Arc<TlsSigner>);

impl std::fmt::Debug for ChannelSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChannelSigner(Ed25519)")
    }
}

impl Signer for ChannelSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.0
            .sign_certificate_verify(message)
            .map(|s| s.to_vec())
            .map_err(|_| Error::General("refused to sign".into()))
    }

    fn scheme(&self) -> SignatureScheme {
        SCHEME
    }
}

/// One raw Ed25519 public key and nothing else.
fn one_ed25519_key(end_entity: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>]) -> bool {
    intermediates.is_empty() && ed25519_from_spki(end_entity.as_ref()).is_some()
}

/// rustls's own check of a TLS 1.3 handshake signature with a raw key,
/// for Ed25519 only.
fn check_signature(
    algorithms: &WebPkiSupportedAlgorithms,
    message: &[u8],
    key: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, Error> {
    if dss.scheme != SCHEME {
        return Err(PeerIncompatible::NoSignatureSchemesInCommon.into());
    }
    rustls::crypto::verify_tls13_signature_with_raw_key(
        message,
        &SubjectPublicKeyInfoDer::from(key.as_ref()),
        dss,
        algorithms,
    )
}

/// The forwarder's check of the proxy: the pinned key, nothing else.
#[derive(Debug)]
pub struct PinnedProxy {
    pin: [u8; PIN_LEN],
    algorithms: WebPkiSupportedAlgorithms,
}

impl PinnedProxy {
    /// The check for `pin`, with the provider's signature algorithms.
    pub fn with_algorithms(pin: [u8; PIN_LEN], algorithms: WebPkiSupportedAlgorithms) -> Self {
        Self { pin, algorithms }
    }
}

impl ServerCertVerifier for PinnedProxy {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if one_ed25519_key(end_entity, intermediates)
            && spki_matches_pin(end_entity.as_ref(), &self.pin)
        {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("the channel is TLS 1.3 only".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        check_signature(&self.algorithms, message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SCHEME]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// The proxy's check of a forwarder: any one raw Ed25519 key, required.
#[derive(Debug)]
pub struct AnyChannelKey {
    algorithms: WebPkiSupportedAlgorithms,
}

impl AnyChannelKey {
    /// The check, with the provider's signature algorithms.
    pub fn with_algorithms(algorithms: WebPkiSupportedAlgorithms) -> Self {
        Self { algorithms }
    }
}

impl ClientCertVerifier for AnyChannelKey {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        if one_ed25519_key(end_entity, intermediates) {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(Error::InvalidCertificate(CertificateError::BadEncoding))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("the channel is TLS 1.3 only".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        check_signature(&self.algorithms, message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SCHEME]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}
