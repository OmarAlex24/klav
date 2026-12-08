//! Private bridges from the person's CLI (ADR 0058, layer 7), against a
//! real `klav-server`, the real `klav-bridge` binary and `klavd` (Touch ID
//! is off in tests, so presence takes the master password):
//!
//! `klav bridge enable` (refused without the person's word while the
//! account has a proxy) → `klav-bridge init` → `klav bridge pair` (words
//! checked, a `kbr1_` descriptor out) → `klav-bridge pair` takes it →
//! `klav proxy grant` shares a credential through the bridge with a pinned
//! SPKI (never `--bridge-tls none` with a credential) and a profile with no
//! credential (`--auth-none`) → the proxy's grant is `v: 7` with the bridge,
//! both profiles and a `bridge_targets` rule → `klav bridge ls` shows it →
//! `reconnect` gives the same descriptor → pause and resume →
//! `unexpose` takes the credential-less profile away without presence →
//! `klav bridge revoke` revokes it and takes it out of the proxy's grant →
//! `klav log verify` passes. Nothing printed is the credential.

mod common;

use std::path::Path;
use std::process::Command;

use common::{Device, ServerProcess};
use serde_json::Value;

const EMAIL: &str = "ana@example.com";
const SECRET: &str = "MARKER-lan-api-token-0123456789abcdef";
/// The proxy's channel as the bridge reaches it (never dialed here).
const PROXY_URL: &str = "tls://localhost:9443";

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
                EMAIL,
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

/// `klav-bridge ARGS --state-dir DIR`, which must succeed; its stdout.
fn klav_bridge(state: &Path, args: &[&str]) -> String {
    let out = Command::new(common::built_binary("klav-bridge"))
        .args(args)
        .arg("--state-dir")
        .arg(state)
        .output()
        .expect("run klav-bridge");
    let stdout = String::from_utf8(out.stdout).expect("utf-8");
    let stderr = String::from_utf8(out.stderr).expect("utf-8");
    assert!(
        out.status.success(),
        "klav-bridge {args:?}: {stdout}{stderr}"
    );
    stdout
}

fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|e| panic!("{e}: {text}"))
}

fn no_secret(run: &common::Run) {
    assert!(
        !run.stdout.contains(SECRET) && !run.stderr.contains(SECRET),
        "the credential was printed"
    );
}

/// The proxy's agent as `klav agent list --json` shows it.
fn agent(person: &Device, name: &str) -> Value {
    let list = json(
        &person
            .unlocked(&["agent", "list", "--json"], "")
            .ok()
            .stdout,
    );
    list.as_array()
        .expect("agents")
        .iter()
        .find(|a| a["name"] == name)
        .cloned()
        .unwrap_or_else(|| panic!("no agent {name}: {list}"))
}

#[test]
fn a_private_bridge_from_pairing_to_revocation() {
    let server = ServerProcess::start(900);
    let root = tempfile::tempdir().expect("tempdir");
    let person = Device::new(root.path(), "person");
    person.signup(&server, EMAIL);
    let _stop = StopDaemon(Device::new(root.path(), "person"));
    person.unlocked(&["unlock", "--idle-lock", "10m"], "").ok();
    person
        .run(
            &[
                "item",
                "add",
                "api-key",
                "--title",
                "LAN API",
                "--secret-stdin",
                "api_key",
            ],
            &format!("{SECRET}\n"),
        )
        .ok();
    let proxy_words = register(root.path(), &server, "klav-proxy");
    person
        .unlocked(&["proxy", "use", "own", "klav-proxy"], "")
        .ok();

    // 1. The switch: off, and turning it on needs the person's word while
    // the account has a proxy of its own.
    let out = person.run(&["bridge", "setup"], "").ok();
    assert!(
        out.stdout.contains("Private bridges: off"),
        "{}",
        out.stdout
    );
    let out = person.unlocked(&["bridge", "enable"], "").err();
    assert!(
        out.stderr.contains("--every-device-is-updated"),
        "{}",
        out.stderr
    );
    let out = person
        .unlocked(
            &["bridge", "enable", "--every-device-is-updated", "--json"],
            "",
        )
        .ok();
    assert_eq!(json(&out.stdout)["private_bridges"], true);

    // 2. `klav-bridge init` on the bridge's host.
    let state = root.path().join("bridge-state");
    let init = klav_bridge(&state, &["init", "--name", "home-lan", "--json"]);
    let made = json(&init);
    let bridge_id = made["bridge_agent_id"].as_str().expect("id").to_owned();
    let words: Vec<&str> = made["words"]
        .as_array()
        .expect("words")
        .iter()
        .map(|w| w.as_str().expect("word"))
        .collect();
    let words = words.join(" ");
    let from = root.path().join("bridge.json");
    std::fs::write(&from, &init).expect("bridge.json");
    let from = from.to_str().expect("utf-8");

    // 3. `klav bridge pair`: the words are the person's, never the file's.
    let out = person
        .unlocked(
            &["bridge", "pair", "--from", from, "--proxy-url", PROXY_URL],
            "",
        )
        .err();
    assert!(out.stderr.contains("--words"), "{}", out.stderr);
    let wrong = "abandon ability able about above absent";
    let out = person
        .unlocked(
            &[
                "bridge",
                "pair",
                "--from",
                from,
                "--words",
                wrong,
                "--proxy-url",
                PROXY_URL,
            ],
            "",
        )
        .err();
    assert_eq!(out.code, 3, "a security refusal: {}", out.stderr);
    // A bridge attaches by the channel's name: an IP address is refused.
    let out = person
        .unlocked(
            &[
                "bridge",
                "pair",
                "--from",
                from,
                "--words",
                &words,
                "--proxy-url",
                "tls://192.168.1.10:9443",
            ],
            "",
        )
        .err();
    assert!(out.stderr.contains("IP address"), "{}", out.stderr);
    let out = person
        .unlocked(
            &[
                "bridge",
                "pair",
                "--from",
                from,
                "--words",
                &words,
                "--proxy-url",
                PROXY_URL,
                "--proxy",
                "klav-proxy",
                "--json",
            ],
            "",
        )
        .ok();
    let paired = json(&out.stdout);
    let descriptor = paired["descriptor"]["descriptor"]
        .as_str()
        .expect("descriptor")
        .to_owned();
    assert!(descriptor.starts_with("kbr1_"), "{descriptor}");
    assert_eq!(paired["descriptor"]["proxy_url"], PROXY_URL);
    assert_eq!(paired["bridge"]["id"], bridge_id.as_str());
    assert_eq!(paired["bridge"]["status"], "active");

    // 4. `klav-bridge pair` takes it on the bridge's host.
    let taken = json(&klav_bridge(
        &state,
        &["pair", "--descriptor", &descriptor, "--json"],
    ));
    assert_eq!(taken["bridge_agent_id"], bridge_id.as_str());
    assert_eq!(taken["channel"], "localhost");
    assert_eq!(taken["proxy_url"], PROXY_URL);

    // 5. A profile with no credential is the proxy's first grant: its
    // words, and no item at all (ADR 0058 §2.1).
    let out = person
        .unlocked(
            &[
                "proxy",
                "grant",
                "--auth-none",
                "--bridge",
                "home-lan/qwen4",
                "--upstream",
                "https://qwen4.lan",
                "--method",
                "GET,POST",
                "--path-prefix",
                "/v1",
                "--request-timeout",
                "300",
                "--words",
                &proxy_words,
                "--every-device-is-updated",
            ],
            "",
        )
        .ok();
    assert!(out.stderr.contains("plaintext"), "{}", out.stderr);
    assert!(
        out.stderr.contains("adds the private bridge"),
        "{}",
        out.stderr
    );
    no_secret(&out);

    // 6. A credential through the bridge's other target: never in clear
    // on its host.
    let pin = "ab".repeat(32);
    let mut grant = vec![
        "proxy",
        "grant",
        "LAN API",
        "--profile",
        "lan-api",
        "--upstream",
        "https://api.lan",
        "--header",
        "authorization",
        "--prefix",
        "Bearer ",
        "--method",
        "GET",
        "--path-prefix",
        "/v1",
        "--bridge",
        "home-lan/lan-api",
        "--request-timeout",
        "300",
    ];
    let mut clear = grant.clone();
    clear.extend(["--bridge-tls", "none"]);
    let out = person.unlocked(&clear, "").err();
    assert!(out.stderr.contains("--auth-none"), "{}", out.stderr);
    no_secret(&out);
    let pinned = format!("pinned-spki:{pin}");
    grant.extend(["--bridge-tls", &pinned]);
    let out = person.unlocked(&grant, "").ok();
    no_secret(&out);
    assert!(
        out.stderr.contains("serve the target lan-api"),
        "{}",
        out.stderr
    );

    // 7. The proxy's grant as signed: v: 7, the bridge with both targets,
    // the pinned credential profile and the credential-less one, whose
    // rule names its bridge target and no item.
    let proxy = agent(&person, "klav-proxy");
    let g = &proxy["grant"];
    assert_eq!(g["v"], 7, "{g}");
    assert_eq!(g["bridges"][0]["agent_id"], bridge_id.as_str());
    assert_eq!(g["bridges"][0]["label"], "home-lan");
    assert_eq!(
        g["bridges"][0]["targets"],
        serde_json::json!(["qwen4", "lan-api"])
    );
    let profiles = g["profiles"].as_array().expect("profiles");
    let lan = profiles
        .iter()
        .find(|p| p["name"] == "lan-api")
        .expect("lan-api");
    assert_eq!(lan["bridge"]["target"], "lan-api");
    assert_eq!(lan["bridge"]["tls"]["pinned-spki"]["sni"], "api.lan");
    assert_eq!(lan["request_timeout_secs"], 300);
    assert!(lan["item_id"].is_string());
    let qwen = profiles
        .iter()
        .find(|p| p["name"] == "qwen4")
        .expect("qwen4");
    assert_eq!(qwen["auth_none"], true);
    assert!(qwen.get("item_id").is_none(), "{qwen}");
    assert_eq!(qwen["bridge"]["tls"], "none");
    // Canonical `<bridge_id_hex>/<target>` (ADR 0058 §3.3).
    let target = format!("{}/qwen4", bridge_id.replace('-', ""));
    let rules = g["policy"]["rules"].as_array().expect("rules");
    let bridge_rule = rules
        .iter()
        .find(|r| r["scope"]["bridge_targets"] == serde_json::json!([target]))
        .unwrap_or_else(|| panic!("no bridge_targets rule: {rules:?}"));
    assert_eq!(bridge_rule["effect"], "allow");
    assert!(
        bridge_rule["scope"]
            .get("items")
            .is_none_or(|i| i == &serde_json::json!([]))
    );
    // The bridge's own keyless grant names the proxy.
    let own = agent(&person, "home-lan");
    assert_eq!(own["grant"]["bridge"]["proxy"], proxy["id"]);
    assert!(
        own["grant"]["projects"]
            .as_array()
            .is_none_or(Vec::is_empty)
    );

    // 8. `klav bridge ls`, and `klav proxy status` with both profiles.
    let out = person.unlocked(&["bridge", "ls", "--json"], "").ok();
    let list = json(&out.stdout);
    assert_eq!(list["private_bridges"], true);
    let b = &list["bridges"][0];
    assert_eq!(b["id"], bridge_id.as_str());
    assert_eq!(b["state"], "active");
    assert_eq!(b["listed"], true);
    assert_eq!(b["proxy"], "klav-proxy");
    assert_eq!(b["profiles"].as_array().expect("profiles").len(), 2);
    let out = person.unlocked(&["bridge", "ls"], "").ok();
    assert!(
        out.stdout.contains("targets   qwen4, lan-api"),
        "{}",
        out.stdout
    );
    // Without klavd, the same list from this device's own unlock.
    let out = person
        .unlocked(&["--no-daemon", "bridge", "ls", "--json"], "")
        .ok();
    let direct = json(&out.stdout);
    assert_eq!(direct["bridges"][0]["targets"], b["targets"]);
    assert_eq!(direct["bridges"][0]["state"], "active");
    let out = person.run(&["proxy", "status"], "").ok();
    for shown in [
        "bridge    target lan-api",
        "bridge TLS pinned-spki (api.lan,",
        "waits     300 s",
        "profile qwen4 (no credential)",
    ] {
        assert!(out.stdout.contains(shown), "{shown}: {}", out.stdout);
    }
    no_secret(&out);

    // 9. The descriptor again, the same.
    let out = person
        .unlocked(
            &[
                "bridge",
                "reconnect",
                "home-lan",
                "--proxy-url",
                PROXY_URL,
                "--json",
            ],
            "",
        )
        .ok();
    assert_eq!(json(&out.stdout)["descriptor"], descriptor.as_str());

    // 10. Pause (no presence) and resume.
    person.run(&["bridge", "pause", "home-lan"], "").ok();
    let list = json(&person.run(&["bridge", "ls", "--json"], "").ok().stdout);
    assert_eq!(list["bridges"][0]["state"], "paused");
    person.unlocked(&["bridge", "resume", "home-lan"], "").ok();
    let list = json(&person.run(&["bridge", "ls", "--json"], "").ok().stdout);
    assert_eq!(list["bridges"][0]["state"], "active");

    // 11. Unexpose: the credential-less profile and its rule go, with no
    // presence asked (a plain `run`, no master password on stdin).
    person
        .run(&["bridge", "unexpose", "home-lan", "qwen4"], "")
        .ok();
    let g = agent(&person, "klav-proxy")["grant"].clone();
    assert_eq!(g["bridges"][0]["targets"], serde_json::json!(["lan-api"]));
    assert!(
        !g["profiles"]
            .as_array()
            .expect("profiles")
            .iter()
            .any(|p| p["name"] == "qwen4")
    );

    // 12. Revoke: at once, and out of the proxy's grant with its profiles;
    // the credential stays shared with the proxy without a profile.
    let out = person
        .run(&["bridge", "revoke", "home-lan", "--json"], "")
        .ok();
    let revoked = json(&out.stdout);
    assert_eq!(revoked["revoke"]["agent"]["status"], "revoked");
    assert!(revoked.get("grant_error").is_none(), "{revoked}");
    no_secret(&out);
    let g = agent(&person, "klav-proxy")["grant"].clone();
    assert!(
        g.get("bridges").is_none_or(|b| b == &serde_json::json!([])),
        "{g}"
    );
    assert!(g["profiles"].as_array().is_none_or(Vec::is_empty), "{g}");
    assert_eq!(g["items"].as_array().map(Vec::len), Some(1), "{g}");
    let list = json(&person.run(&["bridge", "ls", "--json"], "").ok().stdout);
    assert_eq!(list["bridges"][0]["state"], "revoked");
    assert_eq!(list["bridges"][0]["listed"], false);

    // 13. The log verifies with every bridge event in it.
    let out = person.run(&["log", "verify"], "").ok();
    no_secret(&out);
}
