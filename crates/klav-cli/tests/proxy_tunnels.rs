//! WebSocket tunnels from the person's CLI (ADR 0052, layer 7), through
//! `klavd` (Touch ID is off in tests, so the master password): `klav
//! signup` starts the account with tunnels on; `klav proxy grant --tunnels
//! --tunnel-host` shows every tunnel host and the handshake rule, needs the
//! person's word that every device is updated for the proxy's first
//! tunnel profile, and signs a `v: 5` grant; `klav proxy status` and `klav
//! proxy tunnels status` say so.

mod common;

use std::path::Path;

use common::{Device, PASSWORD, ServerProcess};
use klav_client::Home;
use serde_json::Value;

const SECRET: &str = "MARKER-northflank-token-0123456789";

/// Stops the daemon even if the test fails.
struct StopDaemon(Device);

impl Drop for StopDaemon {
    fn drop(&mut self) {
        let _ = self.0.run(&["lock", "--stop"], "");
    }
}

fn register(root: &Path, server: &ServerProcess, name: &str) -> String {
    Device::new(root, name)
        .run(
            &[
                "agent",
                "register",
                "--name",
                name,
                "--server",
                &server.url,
                "--email",
                "ana@example.com",
                "--key-store",
                "file",
            ],
            "",
        )
        .ok()
        .stdout
        .trim()
        .to_owned()
}

#[test]
fn tunnels_from_the_persons_cli() {
    let server = ServerProcess::start(900);
    let root = tempfile::tempdir().expect("tempdir");
    let person = Device::new(root.path(), "person");
    person.signup(&server, "ana@example.com");
    // `klav signup` starts the account with tunnels on (ADR 0052 §10).
    let on = tokio::runtime::Runtime::new()
        .expect("runtime")
        .block_on(async {
            klav_client::unlock_with_password(
                &Home::at(person.home.clone()),
                &klav_core::crypto::kdf::MasterPassword::new(PASSWORD),
            )
            .expect("unlock")
            .proxy_tunnels_state()
            .await
            .expect("switch")
        });
    assert_eq!(on, Some(true));
    let _stop = StopDaemon(Device::new(root.path(), "person"));
    person.unlocked(&["unlock", "--idle-lock", "10m"], "").ok();
    let out = person.unlocked(&["proxy", "tunnels", "status"], "").ok();
    assert!(
        out.stdout.contains("WebSocket tunnels: on"),
        "{}",
        out.stdout
    );
    person
        .run(
            &[
                "item",
                "add",
                "api-key",
                "--title",
                "Northflank",
                "--secret-stdin",
                "api_key",
            ],
            &format!("{SECRET}\n"),
        )
        .ok();
    let words = register(root.path(), &server, "klav-proxy");
    person
        .unlocked(&["proxy", "use", "own", "klav-proxy"], "")
        .ok();

    // 1. `--tunnels` without a host: refused before anything is shown.
    let out = person
        .unlocked(
            &[
                "proxy",
                "grant",
                "Northflank",
                "--preset",
                "northflank",
                "--tunnels",
            ],
            "",
        )
        .err();
    assert!(out.stderr.contains("--tunnel-host"), "{}", out.stderr);

    let grant = [
        "proxy",
        "grant",
        "Northflank",
        "--preset",
        "northflank",
        "--tunnels",
        "--tunnel-host",
        "tunnel.example.net",
        "--tunnel-host",
        "*.tunnels.example.org",
        "--words",
        &words,
        "--every-device-is-updated",
    ];
    // 2. Without the word that every device is updated (the first grant
    // needs it anyway): the sheet shows every tunnel host, the wildcard
    // called out, the handshake rule and the warnings; nothing is signed.
    let out = person.unlocked(&grant[..grant.len() - 1], "").err();
    for shown in [
        "tunnels   WebSocket under /tunnel",
        "tunnel host tunnel.example.net",
        "tunnel host *.tunnels.example.org   WILDCARD",
        "(websocket handshakes only, never a plain call)",
        "older than tunnels",
        "is a wildcard",
        "--every-device-is-updated",
    ] {
        assert!(out.stderr.contains(shown), "{shown}: {}", out.stderr);
    }
    assert!(!out.stderr.contains(SECRET));

    // 3. With it: signed, a `v: 5` grant with the tunnel and its rule.
    let out = person.unlocked(&grant, "").ok();
    assert!(!out.stdout.contains(SECRET) && !out.stderr.contains(SECRET));
    let out = person.run(&["proxy", "status", "--json"], "").ok();
    let s: Value = serde_json::from_str(&out.stdout).expect("status json");
    let credential = &s["credentials"][0];
    assert_eq!(
        credential["profile"]["tunnel"]["hosts"],
        serde_json::json!(["tunnel.example.net", "*.tunnels.example.org"])
    );
    assert_eq!(credential["profile"]["tunnel"]["path_prefix"], "/tunnel");
    let upgrade: Vec<&Value> = credential["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .filter(|r| r["upgrades"] == serde_json::json!(["websocket"]))
        .collect();
    assert_eq!(upgrade.len(), 1, "{credential}");
    assert_eq!(upgrade[0]["effect"], "allow");
    assert_eq!(upgrade[0]["methods"], serde_json::json!(["GET"]));
    let out = person.run(&["proxy", "status"], "").ok();
    assert!(
        out.stdout
            .contains("tunnel host *.tunnels.example.org   WILDCARD"),
        "{}",
        out.stdout
    );
}
