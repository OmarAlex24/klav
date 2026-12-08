//! The bridge's connections to the proxy (ADR 0058 §2.2, §2.3, §2.5).
//!
//! Every connection, an attach or a boot probe:
//!
//! 1. TCP to the descriptor's `host:port`, `TCP_NODELAY`, and keepalive
//!    (`60 s` idle, `15 s` between probes; `klav_forward::keepalive`, best
//!    effort);
//! 2. TLS 1.3 with raw keys (`klav_forward::channel`): the proxy's key must
//!    be the descriptor's pin ([`klav_forward::channel::PinnedProxy`]), the
//!    SNI is the channel's name (the descriptor's host), the bridge presents
//!    a fresh ephemeral channel key ([`TlsSigner::channel_key`]; its
//!    long-term key never signs a `CertificateVerify`), and it offers
//!    **only** `X25519MLKEM768`;
//! 3. the negotiated group checked again before any byte of HTTP is
//!    written: anything but `X25519MLKEM768` closes the connection
//!    (T348).
//!
//! Then either the attach (`POST /_klav/bridge/attach?channel=<name>`,
//! `Upgrade: klav-bridge/1`, the JSON body signed with the bridge's identity
//! over the live channel key and name) or the probe (`GET
//! /_klav/bridge/boot?channel=<name>`). The answer's head is read byte by
//! byte, so nothing after a `101` (the proxy's HTTP/2 preface) is lost.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use klav_core::crypto::bridge::{BridgeDescriptor, NONCE_LEN, sign_bridge_attach};
use klav_core::crypto::channel::TlsSigner;
use klav_core::crypto::identity::IdentityKeyPair;
use klav_core::ids::BridgeInstanceId;
use klav_forward::channel::{
    ChannelKxPolicy, client_config_with_policy, is_hybrid, negotiated_kx_group,
};
use klav_proto::Blob;
use klav_proto::bridge::{
    ATTACH_VERSION, BridgeAttachRequest, MAX_ATTACH_BODY, PATH_ATTACH, PATH_BOOT, UPGRADE_PROTOCOL,
};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::state::descriptor_host;

/// How long TCP and the TLS handshake may take.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the proxy may take to answer an attach (it asks Klav's server
/// first) or a probe.
pub const ANSWER_TIMEOUT: Duration = Duration::from_secs(30);
/// The header with the proxy's boot ID, on a `101` and on a probe's `200`.
pub const ENCLAVE_BOOT: &str = "x-klav-enclave-boot";
/// The header with the proxy's error code.
const KLAV_ERROR: &str = "klav-error";
/// The longest answer head read.
const MAX_HEAD: usize = 16 * 1024;
/// The longest refusal body read.
const MAX_BODY: usize = 64 * 1024;
/// The longest boot ID taken.
const MAX_BOOT: usize = 128;

/// A connection to the proxy that went nowhere, or the proxy's refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// `403 klav_bridge_revoked`: the person revoked this bridge. Never
    /// retried.
    Revoked,
    /// `409` (`klav_bridge_conflict`): another live instance of this bridge
    /// is attached, or this instance already is. Never retried (no clone
    /// ping-pong).
    Conflict,
    /// `423`, `429` or `503`: the proxy asked to wait (paused, over quota,
    /// Klav's server out of reach), with its `Retry-After` when it gave one.
    Wait {
        /// The status.
        status: u16,
        /// Its `klav_…` code.
        code: String,
        /// Its `Retry-After`, in seconds.
        retry_after: Option<Duration>,
    },
    /// Another refusal (`403 klav_not_allowed`: not in the grant yet, a
    /// clock too far off…). Retried with backoff.
    Refused {
        /// The status.
        status: u16,
        /// Its `klav_…` code.
        code: String,
    },
    /// The connection did not get `X25519MLKEM768`: closed before any
    /// byte of HTTP.
    PqRequired(String),
    /// TCP, TLS (a proxy key that is not the pinned one included) or the
    /// connection failed.
    Unreachable(String),
    /// The proxy answered something that is not the bridge protocol.
    Protocol(String),
}

impl Failure {
    /// Whether the bridge stops for good.
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Revoked | Self::Conflict)
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Revoked => {
                f.write_str("the person revoked this bridge (403 klav_bridge_revoked)")
            }
            Self::Conflict => f.write_str(
                "another live instance of this bridge is attached (409 klav_bridge_conflict)",
            ),
            Self::Wait { status, code, .. } => {
                write!(f, "the proxy asked to wait ({status} {code})")
            }
            Self::Refused { status, code } => write!(f, "the proxy refused ({status} {code})"),
            Self::PqRequired(why) => write!(
                f,
                "the connection did not use the hybrid post-quantum key exchange X25519MLKEM768 ({why}): nothing was sent"
            ),
            Self::Unreachable(why) => write!(f, "the proxy is out of reach: {why}"),
            Self::Protocol(why) => {
                write!(f, "the proxy answered outside the bridge protocol: {why}")
            }
        }
    }
}

/// An attached connection: the stream the bridge serves HTTP/2 on, and the
/// proxy's boot ID.
pub struct Attached {
    /// The upgraded connection.
    pub io: TlsStream<TcpStream>,
    /// `X-Klav-Enclave-Boot` of the `101`.
    pub boot: String,
}

/// The proxy, as the descriptor names it.
#[derive(Debug, Clone)]
pub struct Proxy {
    descriptor: BridgeDescriptor,
    channel: String,
    port: u16,
    connect_to: Option<SocketAddr>,
}

impl Proxy {
    /// The proxy of `descriptor`. Its channel's name is the descriptor's
    /// host, which must be a host name (no IP: an IP sends no SNI).
    pub fn new(descriptor: BridgeDescriptor) -> Result<Self, String> {
        let (host, port) = descriptor_host(&descriptor)
            .ok_or_else(|| "the descriptor's proxy address is not tls://host:port".to_owned())?;
        let channel = host.to_ascii_lowercase();
        if channel.parse::<std::net::IpAddr>().is_ok()
            || channel.starts_with('[')
            || ServerName::try_from(channel.clone()).is_err()
        {
            return Err(format!(
                "the descriptor names the proxy by {host}: a bridge attaches by the channel's host name"
            ));
        }
        Ok(Self {
            descriptor,
            channel,
            port,
            connect_to: None,
        })
    }

    /// Dials `addr` instead of resolving the descriptor's host; the SNI,
    /// the `Host` and what the attach signs stay the channel's name (Klav
    /// Cloud's parent in tests, as an NLB in front of it would be).
    pub fn connecting_to(mut self, addr: SocketAddr) -> Self {
        self.connect_to = Some(addr);
        self
    }

    /// The channel's name: its SNI, `Host` and `channel`.
    pub fn channel_name(&self) -> &str {
        &self.channel
    }

    /// The descriptor.
    pub fn descriptor(&self) -> &BridgeDescriptor {
        &self.descriptor
    }

    /// A new connection with a fresh channel key: TCP, TLS 1.3 pinned and
    /// hybrid only, checked. Returns it and the SHA-256 of its channel
    /// key's SPKI (what the attach signs).
    async fn connect(&self) -> Result<(TlsStream<TcpStream>, [u8; 32]), Failure> {
        let signer = TlsSigner::channel_key();
        let digest = signer.spki_sha256();
        let config = client_config_with_policy(
            signer,
            self.descriptor.proxy_pin,
            ChannelKxPolicy::RequireHybrid,
        )
        .map_err(|e| Failure::Unreachable(format!("TLS configuration: {e}")))?;
        let name = ServerName::try_from(self.channel.clone())
            .map_err(|_| Failure::Unreachable("the channel's name is not a host name".into()))?;
        let run = async {
            let tcp = match self.connect_to {
                Some(addr) => TcpStream::connect(addr).await,
                None => TcpStream::connect((self.channel.as_str(), self.port)).await,
            }
            .map_err(|e| Failure::Unreachable(format!("TCP: {}", e.kind())))?;
            let _ = tcp.set_nodelay(true);
            if let Err(e) = klav_forward::keepalive::set(&tcp) {
                tracing::debug!(error = %e, "TCP keepalive refused by this system");
            }
            TlsConnector::from(Arc::new(config))
                .connect(name, tcp)
                .await
                .map_err(tls_failure)
        };
        let tls = tokio::time::timeout(CONNECT_TIMEOUT, run)
            .await
            .map_err(|_| Failure::Unreachable("no answer in time".into()))??;
        // Again, before any byte of HTTP (ADR 0058 §2.2, T348).
        match negotiated_kx_group(tls.get_ref().1) {
            Some(group) if is_hybrid(group) => Ok((tls, digest)),
            other => Err(Failure::PqRequired(format!("negotiated {other:?}"))),
        }
    }

    /// Attaches as `instance`'s connection `conn_seq`, serving `targets`
    /// (enabled, sorted, unique). Signed by the bridge's identity over this
    /// connection's key and the channel's name (spec §13.19).
    pub async fn attach(
        &self,
        keys: &IdentityKeyPair,
        instance: BridgeInstanceId,
        conn_seq: u64,
        targets: &[String],
    ) -> Result<Attached, Failure> {
        let (mut tls, digest) = self.connect().await?;
        let mut attach = BridgeAttachRequest {
            v: ATTACH_VERSION,
            bridge_agent_id: self.descriptor.bridge,
            instance_id: instance,
            conn_seq,
            at_ms: now_ms(),
            nonce: Blob::new(klav_core::crypto::random::array::<NONCE_LEN>().to_vec()),
            targets: targets.to_vec(),
            signature: Blob::new(vec![0; 64]),
        };
        let to_sign = attach
            .to_sign(
                self.descriptor.account,
                self.descriptor.proxy,
                digest,
                &self.channel,
            )
            .map_err(Failure::Protocol)?;
        attach.signature = Blob::new(sign_bridge_attach(keys, &to_sign).to_bytes().to_vec());
        let body = serde_json::to_vec(&attach).expect("serializes");
        if body.len() > MAX_ATTACH_BODY {
            return Err(Failure::Protocol("the attach is larger than 8 KiB".into()));
        }
        let mut request = format!(
            "POST {PATH_ATTACH}?channel={name} HTTP/1.1\r\nHost: {name}\r\nConnection: upgrade\r\nUpgrade: {UPGRADE_PROTOCOL}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len(),
            name = self.channel,
        )
        .into_bytes();
        request.extend_from_slice(&body);
        let exchange = async {
            tls.write_all(&request).await?;
            tls.flush().await?;
            read_head(&mut tls).await
        };
        let head = tokio::time::timeout(ANSWER_TIMEOUT, exchange)
            .await
            .map_err(|_| Failure::Unreachable("no answer to the attach in time".into()))?
            .map_err(|e| Failure::Unreachable(format!("the attach: {e}")))?;
        let head = parse_head(&head).map_err(Failure::Protocol)?;
        if head.status != 101 {
            return Err(refusal(&head, &mut tls).await);
        }
        let upgraded = head
            .header("upgrade")
            .is_some_and(|u| u.eq_ignore_ascii_case(UPGRADE_PROTOCOL));
        if !upgraded {
            return Err(Failure::Protocol(
                "a 101 without Upgrade: klav-bridge/1".into(),
            ));
        }
        let boot = boot_of(&head)?;
        Ok(Attached { io: tls, boot })
    }

    /// The proxy's boot ID, without attaching (the make-before-break
    /// probe, §2.5 step 3): a `GET` on a new connection, closed after.
    pub async fn probe(&self) -> Result<String, Failure> {
        let (mut tls, _) = self.connect().await?;
        let request = format!(
            "GET {PATH_BOOT}?channel={name} HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n",
            name = self.channel,
        );
        let exchange = async {
            tls.write_all(request.as_bytes()).await?;
            tls.flush().await?;
            read_head(&mut tls).await
        };
        let head = tokio::time::timeout(ANSWER_TIMEOUT, exchange)
            .await
            .map_err(|_| Failure::Unreachable("no answer to the probe in time".into()))?
            .map_err(|e| Failure::Unreachable(format!("the probe: {e}")))?;
        let head = parse_head(&head).map_err(Failure::Protocol)?;
        if head.status != 200 {
            return Err(refusal(&head, &mut tls).await);
        }
        let boot = boot_of(&head);
        let _ = tls.shutdown().await;
        boot
    }
}

/// What a failed TLS handshake says: no group in common is the proxy
/// lacking `X25519MLKEM768`; anything else (a key that is not the pinned
/// one) leaves it out of reach.
fn tls_failure(e: std::io::Error) -> Failure {
    let tls = e
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>());
    match tls {
        Some(rustls::Error::PeerIncompatible(rustls::PeerIncompatible::NoKxGroupsInCommon))
        | Some(rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure)) => {
            Failure::PqRequired("the proxy offers no key exchange in common".into())
        }
        Some(rustls::Error::InvalidCertificate(_)) => {
            Failure::Unreachable("the proxy's key is not the descriptor's pin".into())
        }
        Some(other) => Failure::Unreachable(format!("TLS: {other}")),
        None => Failure::Unreachable(format!("TLS: {}", e.kind())),
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(1, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .max(1)
}

/// An answer's head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    /// Its status.
    pub status: u16,
    /// Its headers, names in lower case.
    pub headers: Vec<(String, String)>,
}

impl Head {
    /// The one value of header `name` (lower case); `None` when absent or
    /// repeated.
    pub fn header(&self, name: &str) -> Option<&str> {
        let mut found = self.headers.iter().filter(|(n, _)| n == name);
        let first = found.next()?;
        found.next().is_none().then_some(first.1.as_str())
    }
}

/// Reads up to the end of a head (`\r\n\r\n`), byte by byte, at most
/// [`MAX_HEAD`].
async fn read_head<R: tokio::io::AsyncRead + Unpin>(reader: &mut R) -> std::io::Result<Vec<u8>> {
    let mut head = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if reader.read(&mut byte).await? == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        head.push(byte[0]);
        if head.len() > MAX_HEAD {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
    }
    Ok(head)
}

/// Parses `HTTP/1.1 <status> …` and its headers.
pub fn parse_head(raw: &[u8]) -> Result<Head, String> {
    let text = std::str::from_utf8(raw).map_err(|_| "a head that is not text".to_owned())?;
    let mut lines = text.trim_end_matches("\r\n").split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.splitn(3, ' ');
    if parts.next() != Some("HTTP/1.1") {
        return Err("not an HTTP/1.1 answer".into());
    }
    let status = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|s| (100..=599).contains(s))
        .ok_or_else(|| "no status".to_owned())?;
    let mut headers = Vec::new();
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| "a header without a colon".to_owned())?;
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
    }
    Ok(Head { status, headers })
}

/// The boot ID of an answer: 1–128 ASCII letters and digits.
fn boot_of(head: &Head) -> Result<String, Failure> {
    let boot = head
        .header(ENCLAVE_BOOT)
        .filter(|b| {
            !b.is_empty() && b.len() <= MAX_BOOT && b.bytes().all(|c| c.is_ascii_alphanumeric())
        })
        .ok_or_else(|| Failure::Protocol("no X-Klav-Enclave-Boot".into()))?;
    Ok(boot.to_owned())
}

/// The `Retry-After` of a head, in seconds (an HTTP date is ignored: the
/// backoff decides then).
fn retry_after(head: &Head) -> Option<Duration> {
    head.header("retry-after")
        .and_then(|v| v.parse::<u64>().ok())
        .map(Duration::from_secs)
}

/// A refusal: its code from `Klav-Error`, else from the JSON body's
/// `error` (read within a few seconds, at most 64 KiB).
async fn refusal<R: tokio::io::AsyncRead + Unpin>(head: &Head, reader: &mut R) -> Failure {
    let mut code = head.header(KLAV_ERROR).unwrap_or_default().to_owned();
    if code.is_empty()
        && let Some(len) = head
            .header("content-length")
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|n| *n <= MAX_BODY)
    {
        let mut body = vec![0u8; len];
        if let Ok(Ok(_)) =
            tokio::time::timeout(Duration::from_secs(5), reader.read_exact(&mut body)).await
        {
            code = serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v["error"].as_str().map(str::to_owned))
                .unwrap_or_default();
        }
    }
    classify(head.status, code, retry_after(head))
}

/// What a refusal means to the bridge.
pub fn classify(status: u16, code: String, retry_after: Option<Duration>) -> Failure {
    match (status, code.as_str()) {
        (403, "klav_bridge_revoked") => Failure::Revoked,
        (409, _) => Failure::Conflict,
        (423 | 429 | 503, _) => Failure::Wait {
            status,
            code,
            retry_after,
        },
        _ => Failure::Refused { status, code },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_say_whether_to_stop_wait_or_back_off() {
        assert_eq!(
            classify(403, "klav_bridge_revoked".into(), None),
            Failure::Revoked
        );
        assert!(Failure::Revoked.is_terminal());
        assert_eq!(
            classify(409, "klav_bridge_conflict".into(), None),
            Failure::Conflict
        );
        assert!(Failure::Conflict.is_terminal());
        let paused = classify(
            423,
            "klav_agents_paused".into(),
            Some(Duration::from_secs(30)),
        );
        assert_eq!(
            paused,
            Failure::Wait {
                status: 423,
                code: "klav_agents_paused".into(),
                retry_after: Some(Duration::from_secs(30))
            }
        );
        assert!(!paused.is_terminal());
        assert!(matches!(
            classify(429, "klav_rate_limited".into(), None),
            Failure::Wait { status: 429, .. }
        ));
        assert!(matches!(
            classify(503, "klav_server_unreachable".into(), None),
            Failure::Wait { status: 503, .. }
        ));
        assert!(matches!(
            classify(403, "klav_not_allowed".into(), None),
            Failure::Refused { status: 403, .. }
        ));
        assert!(matches!(
            classify(426, "klav_pq_required".into(), None),
            Failure::Refused { status: 426, .. }
        ));
    }

    #[test]
    fn a_head_is_parsed_strictly() {
        let head = parse_head(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: klav-bridge/1\r\nX-Klav-Enclave-Boot: 0123456789abcdef0123456789abcdef\r\n\r\n",
        )
        .expect("head");
        assert_eq!(head.status, 101);
        assert_eq!(head.header("upgrade"), Some("klav-bridge/1"));
        assert_eq!(
            boot_of(&head).expect("boot"),
            "0123456789abcdef0123456789abcdef"
        );
        let twice = parse_head(
            b"HTTP/1.1 200 OK\r\nX-Klav-Enclave-Boot: aa\r\nX-Klav-Enclave-Boot: bb\r\n\r\n",
        )
        .expect("head");
        assert!(boot_of(&twice).is_err(), "a repeated boot ID is no boot ID");
        let odd = parse_head(b"HTTP/1.1 200 OK\r\nX-Klav-Enclave-Boot: a b\r\n\r\n").expect("head");
        assert!(boot_of(&odd).is_err());
        assert!(parse_head(b"HTTP/1.0 200 OK\r\n\r\n").is_err());
        assert!(parse_head(b"HTTP/1.1 abc OK\r\n\r\n").is_err());
        assert!(parse_head(b"HTTP/1.1 200 OK\r\nbroken\r\n\r\n").is_err());
        let wait = parse_head(b"HTTP/1.1 423 Locked\r\nRetry-After: 30\r\n\r\n").expect("head");
        assert_eq!(retry_after(&wait), Some(Duration::from_secs(30)));
    }

    #[test]
    fn a_proxy_is_named_by_its_host() {
        use klav_core::crypto::sandbox::proxy_pin;
        use klav_core::ids::{AccountId, AgentId};
        let descriptor = |url: &str| BridgeDescriptor {
            account: AccountId::generate(),
            proxy: AgentId::generate(),
            bridge: AgentId::generate(),
            proxy_pin: proxy_pin(IdentityKeyPair::generate().public()),
            proxy_url: url.into(),
        };
        let proxy = Proxy::new(descriptor("tls://a0f.proxy.klav.dev:443")).expect("named");
        assert_eq!(proxy.channel_name(), "a0f.proxy.klav.dev");
        assert!(Proxy::new(descriptor("tls://10.0.0.1:443")).is_err());
        assert!(Proxy::new(descriptor("tls://[::1]:443")).is_err());
    }
}
