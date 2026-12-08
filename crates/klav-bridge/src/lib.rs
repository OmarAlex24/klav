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
//! - [`cli`]: the command line, which both the `klav-bridge` binary and
//!   `klav` started as `klav-bridge` run (the Mac app's LaunchAgent).
//!
//! [ADR 0058 §3.1]: ../../docs/decisiones/0058-private-bridge-and-long-streaming.md

pub mod addr;
pub mod cli;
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
    /// The one platform-specific table the bridge may have: the Mac's
    /// keychain shim, for the targets MAC key the Klav app's `klavd` keeps
    /// there (ADR 0058 §3.2, layer 7).
    const MAC_TABLE: &str = "target.'cfg(target_os = \"macos\")'.dependencies";

    /// Every crate a manifest's `table` (`dependencies`, or [`MAC_TABLE`])
    /// brings in, by every name it can go by: the keys of `[table]`
    /// (`name = …`, `name.workspace = …`), the names of `[table.<name>]`
    /// subtables, and every `package = "<crate>"` rename in either.
    /// Development dependencies are not the bridge's; other
    /// platform-specific tables are refused on their own.
    fn runtime_dependencies(manifest: &str, table: &str) -> Vec<String> {
        fn unquote(s: &str) -> &str {
            s.trim().trim_matches(|c| c == '"' || c == '\'')
        }
        /// The crate a `package = "…"` in `line` renames to, if any.
        fn package(line: &str) -> Option<String> {
            let at = line.find("package")?;
            let rest = line[at + "package".len()..].trim_start();
            let rest = rest.strip_prefix('=')?.trim_start();
            let quote = rest.chars().next().filter(|c| *c == '"' || *c == '\'')?;
            let rest = &rest[1..];
            Some(rest[..rest.find(quote)?].to_owned())
        }
        enum Section {
            Table,
            Subtable,
            Other,
        }
        let mut section = Section::Other;
        let mut names = Vec::new();
        for line in manifest.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if let Some(header) = line.strip_prefix('[') {
                let header = header.trim_start_matches('[').trim_end_matches(']').trim();
                section = if header == table {
                    Section::Table
                } else if let Some(name) = header
                    .strip_prefix(table)
                    .and_then(|rest| rest.strip_prefix('.'))
                {
                    names.push(unquote(name).to_owned());
                    Section::Subtable
                } else {
                    Section::Other
                };
                continue;
            }
            match section {
                Section::Table => {
                    let key = line.split('=').next().unwrap_or("");
                    let key = unquote(key.split('.').next().unwrap_or(""));
                    names.push(key.to_owned());
                    names.extend(package(line));
                }
                Section::Subtable => names.extend(package(line)),
                Section::Other => {}
            }
        }
        names
    }

    #[test]
    fn the_dependency_parser_sees_subtables_and_renames() {
        let names = runtime_dependencies(
            "[package]\nname = \"x\"\n\n[dependencies]\nklav-core.workspace = true\nh2 = \"0.4\"\nweb = { version = \"0.13\", package = \"reqwest\" } # a rename\n\n[dependencies.reqwest]\nversion = \"0.13\"\n\n[dependencies.http-client]\nversion = \"1\"\npackage = \"hyper\"\n\n[dev-dependencies]\naxum = \"0.8\"\n",
            "dependencies",
        );
        assert_eq!(
            names,
            [
                "klav-core",
                "h2",
                "web",
                "reqwest",
                "reqwest",
                "http-client",
                "hyper"
            ]
        );
        assert!(
            !names.iter().any(|n| n == "axum"),
            "dev-dependencies are not"
        );
    }

    /// The dependency boundary of ADR 0058 §2.1 (audit A13): of Klav's
    /// crates only `klav-core`, `klav-proto` and `klav-forward`, and no HTTP
    /// client. The bridge never talks to Klav's server, so it needs none of
    /// `reqwest`, `klav-client`, `klav-sdk`, `klav-server`, `klav-daemon` or
    /// `klav-proxy`, under its own name, a `[dependencies.<name>]` table or
    /// a `package = "…"` rename.
    #[test]
    fn it_depends_on_no_server_client_or_proxy_code() {
        let manifest = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"),
        )
        .expect("manifest");
        let names = runtime_dependencies(&manifest, "dependencies");
        assert!(names.iter().any(|n| n == "h2"), "the parser found them");
        let klav: Vec<&str> = names
            .iter()
            .map(String::as_str)
            .filter(|n| n.starts_with("klav-") || n.starts_with("klav_"))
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
                !names.iter().any(|n| n == forbidden),
                "{forbidden} is a dependency of klav-bridge"
            );
        }
        // On a Mac, the keychain shim alone (layer 7): `klav-touchid`, a
        // crate of this workspace with no crate behind it but `zeroize`.
        assert_eq!(runtime_dependencies(&manifest, MAC_TABLE), ["klav-touchid"]);
        // And no other platform-specific table, which would escape these
        // checks.
        let platform: Vec<&str> = manifest
            .lines()
            .map(|line| line.split('#').next().unwrap_or("").trim())
            .filter(|line| line.starts_with('[') && line.contains("dependencies"))
            .filter(|line| !matches!(*line, "[dependencies]" | "[dev-dependencies]"))
            .collect();
        assert_eq!(
            platform,
            [format!("[{MAC_TABLE}]")],
            "one platform-specific table"
        );
    }
}
