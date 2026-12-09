//! A private bridge's local allowlist, `targets.json`, and the addresses a
//! bridge never dials (ADR 0058 §3.2, audit A5 and A17, T344, T345, T351).
//!
//! ```json
//! {
//!   "v": 1,
//!   "targets": [
//!     { "name": "cliproxy", "kind": "http", "addr": "192.168.1.248:8317", "enabled": true, "max_streams": 32, "require_tls": false }
//!   ]
//! }
//! ```
//!
//! The one owner of the format: `klav-bridge` reads and writes it, and the
//! Mac's `klavd` checks a file with the same [`TargetsFile::check`] before
//! it signs one, so neither accepts what the other refuses. Pure: no file,
//! socket or resolver here (those stay in `klav-bridge`).
//!
//! Strict (`deny_unknown_fields`, `v: 1`): 0–32 targets with unique valid
//! names (`bridge_target_name_ok`), `kind` `http` (HTTP, SSE, MCP and
//! WebSockets) or `pg`, `max_streams` 1–64 (32 by default), and `addr` an
//! IP literal unless `require_tls`.
//!
//! These addresses are refused **unconditionally**, whatever the file says
//! ([`refusal`]), when a file is checked and, in `klav-bridge`, on every
//! resolved address right before the connect:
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

use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{MAX_BRIDGE_TARGETS, bridge_target_name_ok};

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

/// Format version of `targets.json`.
pub const TARGETS_VERSION: u32 = 1;
/// `max_streams` when the file does not say.
pub const DEFAULT_MAX_STREAMS: u16 = 32;
/// The most streams one target may hold (the connection's own cap).
pub const MAX_STREAMS: u16 = 64;

/// What a target speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// HTTP, SSE and MCP, and WebSocket tunnels (`x-klav-stream-kind`
    /// `http` or `ws`).
    Http,
    /// Postgres (`x-klav-stream-kind: pg` only).
    Pg,
}

impl Kind {
    /// Its name in the file.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Pg => "pg",
        }
    }
}

fn yes() -> bool {
    true
}

fn default_max_streams() -> u16 {
    DEFAULT_MAX_STREAMS
}

/// One target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    /// Its logical name, as the grant and the proxy name it.
    pub name: String,
    /// What it speaks.
    pub kind: Kind,
    /// Where it is: `IPv4:port`, `[IPv6]:port`, or `host:port` with
    /// `require_tls`.
    pub addr: String,
    /// Whether the bridge serves it.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Streams to it at once, at most (1–64).
    #[serde(default = "default_max_streams")]
    pub max_streams: u16,
    /// Its profile makes the proxy verify the service's certificate inside
    /// the stream; the only way to name it by a host name.
    #[serde(default)]
    pub require_tls: bool,
}

impl Target {
    /// Its address, parsed and checked against the deny-list.
    pub fn address(&self) -> Result<TargetAddr, String> {
        TargetAddr::parse(&self.addr, self.require_tls)
            .map_err(|e| format!("target {}: {e}", self.name))
    }
}

/// `targets.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetsFile {
    /// Format version ([`TARGETS_VERSION`]).
    pub v: u32,
    /// The targets, by name.
    pub targets: Vec<Target>,
}

impl Default for TargetsFile {
    fn default() -> Self {
        Self {
            v: TARGETS_VERSION,
            targets: Vec::new(),
        }
    }
}

impl TargetsFile {
    /// Every rule of the format: version 1, at most 32 targets, valid
    /// unique names, `max_streams` 1–64 and an address [`TargetAddr::parse`]
    /// takes.
    pub fn check(&self) -> Result<(), String> {
        if self.v != TARGETS_VERSION {
            return Err(format!(
                "targets.json is version {}; this klav-bridge reads version {TARGETS_VERSION}",
                self.v
            ));
        }
        if self.targets.len() > MAX_BRIDGE_TARGETS {
            return Err(format!(
                "targets.json lists {} targets; a bridge serves at most {MAX_BRIDGE_TARGETS}",
                self.targets.len()
            ));
        }
        let mut seen = BTreeSet::new();
        for target in &self.targets {
            if !bridge_target_name_ok(&target.name) {
                return Err(format!(
                    "{:?} is not a target name: 1-32 lower-case letters, digits or -, starting with a letter",
                    target.name
                ));
            }
            if !seen.insert(target.name.as_str()) {
                return Err(format!("target {} is listed twice", target.name));
            }
            if !(1..=MAX_STREAMS).contains(&target.max_streams) {
                return Err(format!(
                    "target {}: max_streams is 1-{MAX_STREAMS}",
                    target.name
                ));
            }
            target.address()?;
        }
        Ok(())
    }

    /// The enabled targets, by name (what an attach names).
    pub fn enabled(&self) -> Vec<&Target> {
        let mut on: Vec<&Target> = self.targets.iter().filter(|t| t.enabled).collect();
        on.sort_by(|a, b| a.name.cmp(&b.name));
        on
    }

    /// Adds `target`, or replaces the one of its name. Returns whether it
    /// replaced one. The list stays sorted by name.
    pub fn upsert(&mut self, target: Target) -> bool {
        let replaced = self.remove(&target.name);
        self.targets.push(target);
        self.targets.sort_by(|a, b| a.name.cmp(&b.name));
        replaced
    }

    /// Removes the target `name`. Returns whether there was one.
    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.targets.len();
        self.targets.retain(|t| t.name != name);
        self.targets.len() != before
    }

    /// The file's bytes: pretty JSON, sorted by name, every field written.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut sorted = self.clone();
        sorted.targets.sort_by(|a, b| a.name.cmp(&b.name));
        let mut bytes = serde_json::to_vec_pretty(&sorted).expect("serializes");
        bytes.push(b'\n');
        bytes
    }
}

/// The MAC file next to `targets`: `targets.json.mac`.
pub fn mac_path(targets: &Path) -> PathBuf {
    let mut name = targets
        .file_name()
        .map(std::ffi::OsStr::to_os_string)
        .unwrap_or_default();
    name.push(".mac");
    targets.with_file_name(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn target(name: &str, kind: Kind, addr: &str) -> Target {
        Target {
            name: name.into(),
            kind,
            addr: addr.into(),
            enabled: true,
            max_streams: DEFAULT_MAX_STREAMS,
            require_tls: false,
        }
    }

    fn sample() -> TargetsFile {
        let mut file = TargetsFile::default();
        file.upsert(target("qwen4", Kind::Http, "192.168.1.211:8012"));
        file.upsert(target("cliproxy", Kind::Http, "192.168.1.248:8317"));
        file.upsert(target("pg-lan", Kind::Pg, "192.168.1.50:5432"));
        file
    }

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

    #[test]
    fn the_schema_is_strict() {
        let good =
            br#"{"v":1,"targets":[{"name":"cliproxy","kind":"http","addr":"192.168.1.248:8317"}]}"#;
        let file: TargetsFile = serde_json::from_slice(good).expect("parses");
        file.check().expect("valid");
        assert!(file.targets[0].enabled);
        assert_eq!(file.targets[0].max_streams, 32);
        assert!(!file.targets[0].require_tls);
        for bad in [
            r#"{"v":2,"targets":[]}"#,
            r#"{"v":1,"targets":[],"extra":1}"#,
            r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"10.0.0.1:80","port":1}]}"#,
            r#"{"v":1,"targets":[{"name":"a","kind":"tcp","addr":"10.0.0.1:80"}]}"#,
            r#"{"v":1,"targets":[{"name":"A","kind":"http","addr":"10.0.0.1:80"}]}"#,
            r#"{"v":1,"targets":[{"name":"../etc","kind":"http","addr":"10.0.0.1:80"}]}"#,
            r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"10.0.0.1:80"},{"name":"a","kind":"pg","addr":"10.0.0.2:5432"}]}"#,
            r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"10.0.0.1:80","max_streams":0}]}"#,
            r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"10.0.0.1:80","max_streams":65}]}"#,
            r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"169.254.169.254:80"}]}"#,
            r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"[fd00:ec2::254]:80"}]}"#,
            r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"10.0.0.1:0"}]}"#,
            r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"api.lan:443"}]}"#,
        ] {
            let refused = serde_json::from_str::<TargetsFile>(bad)
                .map_err(|e| e.to_string())
                .and_then(|f| f.check());
            assert!(refused.is_err(), "{bad}");
        }
        let host = r#"{"v":1,"targets":[{"name":"a","kind":"http","addr":"api.lan:443","require_tls":true}]}"#;
        serde_json::from_str::<TargetsFile>(host)
            .expect("parses")
            .check()
            .expect("a host name with require_tls");
        let mut many = TargetsFile::default();
        for i in 0..33 {
            many.targets
                .push(target(&format!("t{i}"), Kind::Http, "10.0.0.1:80"));
        }
        assert!(many.check().is_err());
        many.targets.pop();
        many.check().expect("32 targets");
    }

    #[test]
    fn upsert_and_remove_keep_one_sorted_list() {
        let mut file = sample();
        let names: Vec<&str> = file.targets.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, ["cliproxy", "pg-lan", "qwen4"]);
        assert!(file.upsert(target("qwen4", Kind::Http, "192.168.1.211:9000")));
        assert_eq!(file.targets.len(), 3);
        assert!(file.remove("pg-lan"));
        assert!(!file.remove("pg-lan"));
        file.targets[0].enabled = false;
        let on: Vec<&str> = file.enabled().iter().map(|t| t.name.as_str()).collect();
        assert_eq!(on, ["qwen4"]);
    }

    #[test]
    fn the_mac_file_sits_next_to_the_targets_file() {
        assert_eq!(
            mac_path(Path::new("/etc/klav-bridge/targets.json")),
            PathBuf::from("/etc/klav-bridge/targets.json.mac")
        );
    }
}
