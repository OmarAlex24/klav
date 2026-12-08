//! `klav-bridge`, the private bridge (ADR 0058 §2, §3.2, §5.1).
//!
//! A bridge is a lightweight Klav agent on the person's LAN, Mac or VPC
//! that dials **out** to the credential proxy (Klav Cloud's enclave or a
//! self-hosted `klav-proxy`) and serves it streams to the local services
//! its `targets.json` lists. It opens no listening port.
//!
//! What it holds and reads, and nothing else (audit A13):
//!
//! - its `kag1_` key and agent ID ([`state`]), made by `init`;
//! - its `kbr1_` descriptor ([`state`]), saved by `pair`: where the proxy
//!   is and which key it must present;
//! - its local allowlist ([`targets`]), read-only to it (`root:klav-bridge`
//!   `0640`, or authenticated by `targets.json.mac`).
//!
//! It never talks to Klav's server and never verifies a grant: the proxy is
//! the sole verifier. It holds no vault, project or item key, and never
//! sees a credential in clear: the proxy terminates the TLS of every
//! credentialed target inside the stream ([ADR 0058 §3.1]).
//!
//! How it works:
//!
//! - [`tunnel`]: TCP with keepalive, TLS 1.3 with raw keys
//!   (`klav_forward::channel`), the proxy's pinned key, and **only** the
//!   hybrid `X25519MLKEM768` group, checked again before any byte of HTTP;
//!   then the signed attach (`POST /_klav/bridge/attach`) or the boot probe
//!   (`GET /_klav/bridge/boot`).
//! - [`streams`]: after the `101`, the bridge is the HTTP/2 **server** on
//!   the connection it dialed (RFC 8441 Extended CONNECT): each stream names
//!   one target and its kind, and is piped raw to that target's TCP
//!   address, checked against the deny-list ([`addr`]) right before the
//!   connect.
//! - [`daemon`]: reconnects with a `5 s` floor and full jitter, honours
//!   `Retry-After`, stops for good on `klav_bridge_revoked` or
//!   `klav_bridge_conflict`, probes the proxy's boot ID every 10 minutes
//!   and moves to a new enclave make-before-break, and drains on `SIGTERM`.
//!
//! [ADR 0058 §3.1]: ../../docs/decisiones/0058-private-bridge-and-long-streaming.md

pub mod addr;
pub mod daemon;
pub mod files;
pub mod memory;
pub mod state;
pub mod status;
pub mod streams;
pub mod targets;
pub mod tunnel;

/// Exit codes, as Klav's other binaries use them (ADR 0015), and what a
/// `systemd` unit must not restart (`RestartPreventExitStatus`).
pub mod exit {
    /// Something failed; `systemd` may restart it.
    pub const FAILURE: u8 = 1;
    /// A usage error.
    pub const USAGE: u8 = 2;
    /// Another live instance of this bridge (a clone) is attached:
    /// `409 klav_bridge_conflict`. Never restarted.
    pub const CONFLICT: u8 = 3;
    /// The person revoked this bridge: `403 klav_bridge_revoked`. Never
    /// restarted.
    pub const REVOKED: u8 = 5;
    /// Its key, descriptor or targets are missing or refused (`EX_CONFIG`):
    /// restarting changes nothing until someone fixes them.
    pub const CONFIG: u8 = 78;
}

#[cfg(test)]
mod tests {
    /// The dependency boundary of ADR 0058 §2.1 (audit A13): of Klav's
    /// crates only `klav-core`, `klav-proto` and `klav-forward`, and no HTTP
    /// client. The bridge never talks to Klav's server, so it needs none of
    /// `reqwest`, `klav-client`, `klav-sdk`, `klav-server`, `klav-daemon` or
    /// `klav-proxy`.
    #[test]
    fn it_depends_on_no_server_client_or_proxy_code() {
        let manifest = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"),
        )
        .expect("manifest");
        let deps = manifest
            .split("\n[")
            .find(|s| s.starts_with("dependencies]"))
            .expect("dependencies");
        let names: Vec<&str> = deps
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("dependencies]"))
            .filter_map(|l| l.split(['=', '.', ' ']).next())
            .collect();
        let klav: Vec<&str> = names
            .iter()
            .copied()
            .filter(|n| n.starts_with("klav-"))
            .collect();
        assert_eq!(klav, ["klav-core", "klav-proto", "klav-forward"]);
        for forbidden in [
            "reqwest",
            "klav-client",
            "klav-sdk",
            "klav-server",
            "klav-daemon",
            "klav-proxy",
            "hyper",
            "hyper-util",
            "axum",
            "ring",
            "socket2",
        ] {
            assert!(
                !names.contains(&forbidden),
                "{forbidden} is a dependency of klav-bridge"
            );
        }
        // And the targets of the dependency table end before the next
        // section: a `[target.….dependencies]` table would escape the check.
        assert!(
            !manifest.contains(".dependencies]"),
            "no platform-specific dependency tables"
        );
    }
}
