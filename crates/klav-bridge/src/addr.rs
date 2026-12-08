//! Where a target is, and the addresses the bridge never dials (ADR 0058
//! §3.2, audit A5 and A17, T344–T345).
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

use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;

use tokio::net::TcpStream;

/// Why `ip` is never dialed, or `None` when a target may name it.
pub fn refusal(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => refusal_v4(v4),
        IpAddr::V6(v6) => refusal_v6(v6),
    }
}

fn refusal_v4(ip: Ipv4Addr) -> Option<&'static str> {
    let [a, b, _, _] = ip.octets();
    if a == 0 {
        return Some("0.0.0.0/8 (this network)");
    }
    if a == 169 && b == 254 {
        return Some("169.254.0.0/16 (link-local: the cloud metadata service)");
    }
    if ip == Ipv4Addr::new(100, 100, 100, 200) {
        return Some("100.100.100.200 (Alibaba Cloud's metadata service)");
    }
    if (224..240).contains(&a) {
        return Some("224.0.0.0/4 (multicast)");
    }
    if a >= 240 {
        return Some("240.0.0.0/4 (reserved and broadcast)");
    }
    None
}

/// The IPv4 address in the last 32 bits of `s` (or in `hi`, `lo`).
fn embedded(hi: u16, lo: u16) -> Ipv4Addr {
    let [a, b] = hi.to_be_bytes();
    let [c, d] = lo.to_be_bytes();
    Ipv4Addr::new(a, b, c, d)
}

fn refusal_v6(ip: Ipv6Addr) -> Option<&'static str> {
    let s = ip.segments();
    if s[..4] == [0, 0, 0, 0] {
        // ::ffff:a.b.c.d (mapped)
        if s[4] == 0 && s[5] == 0xffff {
            return refusal_v4(embedded(s[6], s[7]));
        }
        if ip == Ipv6Addr::LOCALHOST {
            return None;
        }
        if ip.is_unspecified() {
            return Some(":: (unspecified)");
        }
        return Some("::/64 but ::1 (IPv4-compatible or translated: the bridge cannot tell it)");
    }
    // 64:ff9b::a.b.c.d (well-known NAT64 prefix)
    if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        return refusal_v4(embedded(s[6], s[7]));
    }
    if s[0] == 0x64 && s[1] == 0xff9b && s[2] == 1 {
        return Some("64:ff9b:1::/48 (local-use NAT64: the bridge cannot tell the IPv4 inside)");
    }
    // 2001::/23 (IETF protocol assignments: Teredo `2001::/32` carries an
    // obfuscated IPv4 the bridge does not unwrap), as `klav-proxy`'s `net.rs`.
    if s[0] == 0x2001 && s[1] < 0x0200 {
        return Some("2001::/23 (IETF protocol assignments: Teredo and others)");
    }
    // 2002:AABB:CCDD::/48 (6to4)
    if s[0] == 0x2002 {
        return refusal_v4(embedded(s[1], s[2]));
    }
    if s[0] & 0xffc0 == 0xfe80 {
        return Some("fe80::/10 (link-local)");
    }
    if s[0] & 0xff00 == 0xff00 {
        return Some("ff00::/8 (multicast)");
    }
    if s == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254] {
        return Some("fd00:ec2::254 (AWS's IPv6 metadata service)");
    }
    None
}

/// A target's address, as `targets.json` gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAddr {
    /// An IP literal and a port (`192.168.1.50:5432`, `[fd12::7]:443`).
    Ip(SocketAddr),
    /// A host name and a port: only on a target with `require_tls: true`.
    Host {
        /// Lower-case DNS name.
        host: String,
        /// Its port, never 0.
        port: u16,
    },
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(addr) => write!(f, "{addr}"),
            Self::Host { host, port } => write!(f, "{host}:{port}"),
        }
    }
}

/// A port: decimal digits, 1 to 65535, no sign and no leading zero.
fn parse_port(text: &str) -> Result<u16, String> {
    let ok = !text.is_empty() && text.len() <= 5 && text.bytes().all(|b| b.is_ascii_digit());
    let port = text
        .parse::<u16>()
        .ok()
        .filter(|_| ok && !text.starts_with('0'));
    match port {
        Some(p) if p != 0 => Ok(p),
        _ if text == "0" => Err("port 0 is never dialed".into()),
        _ => Err(format!("{text:?} is not a port (1-65535)")),
    }
}

/// Whether `host` is a lower-case DNS name: labels of 1–63 `a-z`, `0-9`
/// and `-`, neither starting nor ending with `-`, at most 253 bytes, and
/// a last label that is not a number: all digits (decimal or octal) or
/// `0x` and hex digits. The system resolver reads such a name as an IPv4
/// address spelled oddly (`2130706433`, `0x7f000001`, `0x7f.1` are all
/// `127.0.0.1`), as the WHATWG URL parser does.
pub fn host_name_ok(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    let last_numeric = labels.last().is_some_and(|l| {
        l.bytes().all(|b| b.is_ascii_digit())
            || l.strip_prefix("0x")
                .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
    });
    !last_numeric
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

impl TargetAddr {
    /// Reads `IPv4:port`, `[IPv6]:port` or, only when `require_tls`,
    /// `host:port`. Refuses port 0 and every address [`refusal`] names.
    pub fn parse(text: &str, require_tls: bool) -> Result<Self, String> {
        if let Ok(addr) = text.parse::<SocketAddr>() {
            if addr.port() == 0 {
                return Err("port 0 is never dialed".into());
            }
            if let Some(why) = refusal(addr.ip()) {
                return Err(format!("{} is never dialed: {why}", addr.ip()));
            }
            // One spelling per address: `[::ffff:1.2.3.4]:80` and the like
            // are written back as the parser reads them.
            if text != addr.to_string() {
                return Err(format!(
                    "write the address as {addr} (its one spelling), not {text:?}"
                ));
            }
            return Ok(Self::Ip(addr));
        }
        let Some((host, port)) = text.rsplit_once(':') else {
            return Err(format!(
                "{text:?} is not IPv4:port, [IPv6]:port or host:port"
            ));
        };
        let port = parse_port(port)?;
        if host.parse::<IpAddr>().is_ok() || host.starts_with('[') {
            return Err(format!(
                "{text:?} is not IPv4:port or [IPv6]:port (an IPv6 address goes in brackets)"
            ));
        }
        if !host_name_ok(host) {
            return Err(format!(
                "{host:?} is not a lower-case host name or an IP address"
            ));
        }
        if !require_tls {
            return Err(format!(
                "{host} is a host name: a target names an IP address, unless it sets require_tls (its profile then makes the proxy verify the service's certificate, so a spoofed DNS answer fails)"
            ));
        }
        Ok(Self::Host {
            host: host.to_owned(),
            port,
        })
    }
}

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
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("ip")
    }

    /// The negative matrix of ADR 0058 §3.2 (audit A5, A17), and the ranges
    /// a target may name when it lists them.
    #[test]
    fn the_deny_list_refuses_metadata_multicast_and_reserved_ranges() {
        for refused in [
            "169.254.169.254",
            "169.254.0.1",
            "100.100.100.200",
            "0.0.0.0",
            "0.1.2.3",
            "224.0.0.1",
            "239.255.255.250",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "fe80::1",
            "febf::1",
            "ff02::1",
            "ff05::1:3",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
            "::ffff:100.100.100.200",
            "::ffff:0.0.0.0",
            "64:ff9b::169.254.169.254",
            "64:ff9b::e000:1",
            "64:ff9b:1::a9fe:a9fe",
            "2002:a9fe:a9fe::1",
            "2002:e000:0001::1",
            "::169.254.169.254",
            "::a00:1",
            "::ffff:0:a9fe:a9fe",
            "2001::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "2001:1ff::1",
        ] {
            assert!(refusal(ip(refused)).is_some(), "{refused} must be refused");
        }
        for allowed in [
            "127.0.0.1",
            "127.1.2.3",
            "::1",
            "10.0.0.8",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.248",
            "100.64.0.1",
            "100.100.100.199",
            "100.100.100.201",
            "100.127.255.254",
            "fc00::1",
            "fd12:3456::7",
            "fd00:ec2::253",
            "fd00:ec2::255",
            "::ffff:192.168.1.50",
            "64:ff9b::c0a8:132",
            "2002:c0a8:0132::1",
            "8.8.8.8",
            "2606:4700::1111",
            "2001:200::1",
            "2001:4860:4860::8888",
        ] {
            assert_eq!(refusal(ip(allowed)), None, "{allowed} may be listed");
        }
    }

    #[test]
    fn a_target_address_is_an_ip_literal_unless_it_requires_tls() {
        assert_eq!(
            TargetAddr::parse("192.168.1.248:8317", false),
            Ok(TargetAddr::Ip("192.168.1.248:8317".parse().expect("addr")))
        );
        assert_eq!(
            TargetAddr::parse("[::1]:11434", false),
            Ok(TargetAddr::Ip("[::1]:11434".parse().expect("addr")))
        );
        for refused in [
            "169.254.169.254:80",
            "100.100.100.200:80",
            "0.0.0.0:80",
            "224.0.0.1:80",
            "240.0.0.1:80",
            "[::]:80",
            "[fe80::1]:80",
            "[ff02::1]:80",
            "[fd00:ec2::254]:80",
            "[::ffff:169.254.169.254]:80",
            "[64:ff9b::a9fe:a9fe]:80",
            "[2002:a9fe:a9fe::1]:80",
            "192.168.1.248:0",
            "[::1]:0",
            "192.168.1.248",
            "192.168.1.248:",
            "192.168.1.248:65536",
            "192.168.1.248:080",
            "192.168.1.248:+80",
            "::1:80",
            "[::1]",
            "[fe80::1%eth0]:80",
            "qwen4.lan:8012",
            "Qwen4.lan:443",
            "qwen4.lan:0",
            "1.2.3:80",
            "",
        ] {
            assert!(
                TargetAddr::parse(refused, false).is_err(),
                "{refused:?} must be refused"
            );
        }
        // Another spelling of an allowed address is refused: one form only.
        assert!(TargetAddr::parse("[::FFFF:192.168.1.50]:80", false).is_err());
        // A host name, only with require_tls.
        assert_eq!(
            TargetAddr::parse("api.lan.test:443", true),
            Ok(TargetAddr::Host {
                host: "api.lan.test".into(),
                port: 443
            })
        );
        assert!(TargetAddr::parse("api.lan.test:443", false).is_err());
        assert!(TargetAddr::parse("API.lan.test:443", true).is_err());
        assert!(TargetAddr::parse("api.lan.test:0", true).is_err());
        assert!(TargetAddr::parse("-api.lan:443", true).is_err());
        assert!(TargetAddr::parse("api..lan:443", true).is_err());
        assert!(TargetAddr::parse("10.0.0.1.lan.300:443", true).is_err());
        // An IP stays refused with require_tls.
        assert!(TargetAddr::parse("169.254.169.254:443", true).is_err());
        assert!(TargetAddr::parse("[2001::1]:443", true).is_err());
        // IPv4 shorthand the resolver would read as an address (here all
        // `127.0.0.1`) is not a host name.
        for numeric in [
            "0x7f000001",
            "2130706433",
            "017700000001",
            "0x7f.1",
            "0x7f.0x1",
            "127.0x0.0x1",
            "lan.0x1",
            "lan.0x",
        ] {
            assert!(!host_name_ok(numeric), "{numeric}");
            assert!(
                TargetAddr::parse(&format!("{numeric}:443"), true).is_err(),
                "{numeric}"
            );
        }
        for name in ["0x7f000001.lan", "x7f", "0xlan.test", "api0x1"] {
            assert!(host_name_ok(name), "{name} is a name");
        }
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
