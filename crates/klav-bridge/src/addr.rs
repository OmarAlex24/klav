//! Where a target is, and the addresses the bridge never dials (ADR 0058
//! §3.2, audit A5 and A17, T344–T345). The parser and the deny-list are
//! `klav_core::bridge::targets` (pure, shared with the Mac's `klavd`); this
//! module adds the resolver and the connect.
//!
//! The second barrier against a compromised proxy or server reaching into
//! the person's network: the proxy names only a target's logical name, the
//! bridge decides the address from its own `targets.json`, and whatever that
//! file says, these are refused **unconditionally**, at `expose`, when the
//! file is loaded, and on every resolved address right before the connect
//! (so a host name that resolves somewhere else later, DNS rebinding, is
//! refused too):
//!
//! - IPv4 `0.0.0.0/8`, `169.254.0.0/16` (the cloud metadata services of
//!   AWS, GCP, Azure and others), `100.100.100.200/32` (Alibaba Cloud's),
//!   `224.0.0.0/4` (multicast) and `240.0.0.0/4` (reserved and broadcast);
//! - IPv6 `::`, `fe80::/10`, `ff00::/8`, `fd00:ec2::254` (AWS's IPv6
//!   metadata service) and `2001::/23` (Teredo and the other IETF protocol
//!   assignments), and port `0`.
//!
//! IPv4 inside IPv6 is unwrapped and judged as IPv4, as in `klav-proxy`'s
//! `net.rs`: mapped (`::ffff:0:0/96`), NAT64 (`64:ff9b::/96`) and 6to4
//! (`2002::/16`). What cannot be unwrapped with certainty is refused: the
//! rest of `::/64` but `::1` (IPv4-compatible and translated forms) and
//! local-use NAT64 (`64:ff9b:1::/48`).
//!
//! Everything else, private ranges and loopback included (RFC 1918, ULA,
//! `127.0.0.0/8`, `::1`, CGNAT), is reachable **only** as a target listed
//! and enabled in `targets.json`. A host name is accepted only on a target
//! with `require_tls: true`, whose profile makes the proxy verify the
//! service's certificate inside the stream, so a spoofed answer fails TLS.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::time::Duration;

use tokio::net::TcpStream;

pub use klav_core::bridge::targets::{TargetAddr, host_name_ok, refusal};

/// Looks a host name up (the system resolver, or a test's).
pub trait Resolve: Send + Sync {
    /// The addresses of `host`, with `port`.
    fn lookup<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<SocketAddr>>> + Send + 'a>>;
}

/// The system's resolver.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemResolver;

impl Resolve for SystemResolver {
    fn lookup<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<SocketAddr>>> + Send + 'a>> {
        Box::pin(async move { Ok(tokio::net::lookup_host((host, port)).await?.collect()) })
    }
}

/// Why a target was not dialed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DialError {
    /// An address it resolved to (or names) is never dialed.
    Refused(String),
    /// Nothing answered in time, or the name did not resolve.
    Unreachable,
}

/// Connects to `addr` within `within`, with `TCP_NODELAY`. A host name is
/// resolved once and refused whole when **any** address it resolves to is
/// one [`refusal`] names (so a mixed answer cannot slip one in); only
/// those checked addresses are then tried, in order, with no second
/// lookup in between.
pub async fn dial(
    addr: &TargetAddr,
    resolver: &dyn Resolve,
    within: Duration,
) -> Result<TcpStream, DialError> {
    let run = async {
        let candidates = match addr {
            TargetAddr::Ip(sa) => vec![*sa],
            TargetAddr::Host { host, port } => {
                let found = resolver
                    .lookup(host, *port)
                    .await
                    .map_err(|_| DialError::Unreachable)?;
                if found.is_empty() {
                    return Err(DialError::Unreachable);
                }
                found
            }
        };
        for candidate in &candidates {
            if candidate.port() == 0 {
                return Err(DialError::Refused("port 0".into()));
            }
            if let Some(why) = refusal(candidate.ip()) {
                return Err(DialError::Refused(format!("{}: {why}", candidate.ip())));
            }
        }
        for candidate in candidates {
            if let Ok(tcp) = TcpStream::connect(candidate).await {
                let _ = tcp.set_nodelay(true);
                return Ok(tcp);
            }
        }
        Err(DialError::Unreachable)
    };
    tokio::time::timeout(within, run)
        .await
        .map_err(|_| DialError::Unreachable)?
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("ip")
    }

    /// A resolver that answers from a table.
    struct Table(Vec<(&'static str, Vec<IpAddr>)>);

    impl Resolve for Table {
        fn lookup<'a>(
            &'a self,
            host: &'a str,
            port: u16,
        ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<SocketAddr>>> + Send + 'a>> {
            let found: Vec<SocketAddr> = self
                .0
                .iter()
                .filter(|(h, _)| *h == host)
                .flat_map(|(_, ips)| ips.iter().map(|ip| SocketAddr::new(*ip, port)))
                .collect();
            Box::pin(async move { Ok(found) })
        }
    }

    /// T345: a host name is checked on every resolved address right before
    /// the connect. One that resolves to a metadata address (or to a mix
    /// with one) is refused whole; one that resolves to the listed service
    /// connects.
    #[tokio::test]
    async fn a_host_name_that_resolves_to_a_refused_address_is_never_dialed() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let table = Table(vec![
            ("rebound.lan.test", vec![ip("169.254.169.254")]),
            ("mixed.lan.test", vec![ip("127.0.0.1"), ip("fd00:ec2::254")]),
            ("mapped.lan.test", vec![ip("::ffff:169.254.169.254")]),
            ("good.lan.test", vec![ip("127.0.0.1")]),
        ]);
        let within = Duration::from_secs(2);
        for host in ["rebound.lan.test", "mixed.lan.test", "mapped.lan.test"] {
            let target = TargetAddr::parse(&format!("{host}:{port}"), true).expect("target");
            assert!(
                matches!(
                    dial(&target, &table, within).await,
                    Err(DialError::Refused(_))
                ),
                "{host}"
            );
        }
        let gone = TargetAddr::parse(&format!("nowhere.lan.test:{port}"), true).expect("target");
        assert_eq!(
            dial(&gone, &table, within).await.err(),
            Some(DialError::Unreachable)
        );
        let good = TargetAddr::parse(&format!("good.lan.test:{port}"), true).expect("target");
        let tcp = dial(&good, &table, within).await.expect("connects");
        assert!(tcp.nodelay().expect("nodelay"));
        // An IP target is checked again too (a file edited after load).
        let refused = TargetAddr::Ip("169.254.169.254:80".parse().expect("addr"));
        assert!(matches!(
            dial(&refused, &table, within).await,
            Err(DialError::Refused(_))
        ));
        let zero = TargetAddr::Ip("127.0.0.1:0".parse().expect("addr"));
        assert!(matches!(
            dial(&zero, &table, within).await,
            Err(DialError::Refused(_))
        ));
    }
}
