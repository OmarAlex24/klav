//! Temporary items through the CLI (ADR 0056 layer 3): creation, display,
//! editing, making permanent, and environment TTLs. No secret value is
//! printed: the only secret in this test is compared through `--reveal`.

mod common;

use common::{Device, ServerProcess};

const SECRET: &str = "sk_live_MARKER_temporary_cli_7";

fn now_ms() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_millis(),
    )
    .expect("clock")
}

fn json(out: &str) -> serde_json::Value {
    serde_json::from_str(out).expect("json output")
}

#[test]
fn item_and_environment_expiry_commands() {
    let server = ServerProcess::start(900);
    let root = tempfile::tempdir().expect("tempdir");
    let device = Device::new(root.path(), "home");
    device.signup(&server, "temporary@example.com");

    let before = now_ms();
    let added = device
        .unlocked(
            &[
                "item",
                "add",
                "api-key",
                "--title",
                "Temporary key",
                "--secret-stdin",
                "api_key",
                "--expires",
                "24h",
                "--json",
            ],
            &format!("{SECRET}\n"),
        )
        .ok();
    assert!(!added.stdout.contains(SECRET) && !added.stderr.contains(SECRET));
    let added = json(&added.stdout);
    let first_expiry = added["expires_at_ms"].as_i64().expect("expiry");
    assert!(
        (before + 23_999_000..=now_ms() + 24 * 3_600_000).contains(&first_expiry),
        "expiry {first_expiry}"
    );

    // `item ls` and `item get` carry the expiry without revealing values.
    let listed = device.unlocked(&["item", "ls", "--json"], "").ok();
    assert!(
        listed.stdout.contains("\"expires_at_ms\""),
        "{}",
        listed.stdout
    );
    let shown = device
        .unlocked(&["item", "get", "Temporary key", "--json"], "")
        .ok();
    assert!(!shown.stdout.contains(SECRET));
    assert_eq!(json(&shown.stdout)["expires_at_ms"], first_expiry);
    let revealed = device
        .unlocked(
            &[
                "item",
                "get",
                "Temporary key",
                "--field",
                "api_key",
                "--reveal",
            ],
            "",
        )
        .ok();
    assert_eq!(revealed.stdout.trim(), SECRET);

    // Extending changes the expiry; making permanent clears it.
    let edited = device
        .unlocked(
            &["item", "edit", "Temporary key", "--expires", "7d", "--json"],
            "",
        )
        .ok();
    let second_expiry = json(&edited.stdout)["expires_at_ms"]
        .as_i64()
        .expect("extended expiry");
    assert!(second_expiry > first_expiry + 5 * 24 * 3_600_000);
    let permanent = device
        .unlocked(
            &["item", "edit", "Temporary key", "--permanent", "--json"],
            "",
        )
        .ok();
    assert!(json(&permanent.stdout)["expires_at_ms"].is_null());

    // An environment is itself the item that holds inline variables, so its
    // TTL is the environment item's expiry.
    let before = now_ms();
    device
        .unlocked(
            &[
                "env",
                "set",
                "staging",
                "--secret-stdin",
                "TOKEN",
                "--ttl",
                "8h",
            ],
            "tok_MARKER_temporary_env\n",
        )
        .ok();
    let environment = device
        .unlocked(&["item", "get", "staging", "--json"], "")
        .ok();
    let expiry = json(&environment.stdout)["expires_at_ms"]
        .as_i64()
        .expect("environment expiry");
    assert!(
        (before + 7_999_000..=now_ms() + 8 * 3_600_000).contains(&expiry),
        "environment expiry {expiry}"
    );
}

#[test]
fn expiry_flags_validate_input() {
    let server = ServerProcess::start(900);
    let root = tempfile::tempdir().expect("tempdir");
    let device = Device::new(root.path(), "home");
    device.signup(&server, "validation@example.com");

    for expires in ["30s", "366d", "not-a-date", "2026-02-30T00:00:00Z"] {
        let out = device.unlocked(
            &[
                "item",
                "add",
                "note",
                "--title",
                "Invalid",
                "--expires",
                expires,
            ],
            "",
        );
        assert_ne!(out.code, 0, "{expires} was accepted");
    }
    let conflict = device.unlocked(
        &["item", "edit", "nothing", "--expires", "1h", "--permanent"],
        "",
    );
    assert_ne!(conflict.code, 0);
}

#[test]
fn expiry_is_immediate_offline_and_can_still_be_extended_before_purge() {
    let server = ServerProcess::start(900);
    let root = tempfile::tempdir().expect("tempdir");
    let device = Device::new(root.path(), "home");
    device.signup(&server, "boundary@example.com");

    let added = device
        .unlocked(
            &[
                "item",
                "add",
                "note",
                "--title",
                "Boundary",
                "--expires",
                // Give loaded CI runners a margin above the 60 s floor.
                "65s",
                "--json",
            ],
            "",
        )
        .ok();
    let expires = json(&added.stdout)["expires_at_ms"]
        .as_i64()
        .expect("expiry");
    let wait = expires - now_ms() + 100;
    if wait > 0 {
        std::thread::sleep(std::time::Duration::from_millis(wait as u64));
    }

    // The boundary is inclusive and needs no server round trip: the item is
    // absent from lists and every secret-use path gets expired/not found.
    let listed = device.unlocked(&["item", "ls", "--json"], "").ok();
    assert!(!listed.stdout.contains("Boundary"), "{}", listed.stdout);
    let read = device.unlocked(&["item", "get", "Boundary", "--reveal"], "");
    assert_ne!(read.code, 0);
    assert!(read.stderr.contains("not found"), "{}", read.stderr);

    // Its ciphertext is retained until the server's hard purge for exactly
    // one owner action: write a new version with a later expiry. That edit
    // must not reveal or otherwise use the expired secret.
    let extended = device
        .unlocked(
            &["item", "edit", "Boundary", "--expires", "1h", "--json"],
            "",
        )
        .ok();
    assert!(json(&extended.stdout)["expires_at_ms"].as_i64().unwrap() > now_ms());
    let listed = device.unlocked(&["item", "ls", "--json"], "").ok();
    assert!(listed.stdout.contains("Boundary"), "{}", listed.stdout);
}
