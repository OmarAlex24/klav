//! Temporary items through the CLI (ADR 0056 layer 3): creation, display,
//! editing, making permanent, and environment TTLs. No secret value is
//! printed: the only secret in this test is compared through `--reveal`.

mod common;

use common::mcp::Mcp;
use common::{Device, ServerProcess};
use serde_json::json;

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

/// `klav mcp` and temporary items (ADR 0056): `create_item` takes a strict
/// `ttl` or `expires_at_ms` and never turns a bad one into a permanent item,
/// and `update_item` refuses any expiry in its patch before asking the
/// person, while an ordinary edit keeps the expiry the item has.
#[test]
fn mcp_creates_temporary_items_but_never_changes_an_expiry() {
    let server = ServerProcess::start(900);
    let root = tempfile::tempdir().expect("tempdir");
    let person = Device::new(root.path(), "person");
    person.signup(&server, "ana@example.com");
    let added = person
        .unlocked(
            &[
                "item",
                "add",
                "api-key",
                "--title",
                "Short-lived",
                "--secret-stdin",
                "api_key",
                "--expires",
                "8h",
                "--json",
            ],
            &format!("{SECRET}\n"),
        )
        .ok();
    let expiry = json(&added.stdout)["expires_at_ms"]
        .as_i64()
        .expect("expiry");
    person
        .unlocked(&["item", "add", "note", "--title", "Permanent"], "")
        .ok();
    let agent = Device::new(root.path(), "agent");
    let words = agent
        .run(
            &[
                "agent",
                "register",
                "--name",
                "claude",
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
        .to_owned();
    // The defaults: create allowed, update asks, delete denied.
    person
        .unlocked(
            &[
                "agent",
                "approve",
                "claude",
                "--project",
                "Personal/General",
                "--words",
                &words,
            ],
            "",
        )
        .ok();
    let repo = root.path().join("repo");
    std::fs::create_dir_all(&repo).expect("repo");
    std::fs::write(repo.join("klav.toml"), "project = \"Personal/General\"\n").expect("klav.toml");
    let mut mcp = Mcp::start(&agent, &repo, None);
    mcp.initialize();

    // tools/list says how to ask for an expiry, and what it does.
    let tools = mcp.request("tools/list", json!({}));
    let create = tools["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .find(|t| t["name"] == "create_item")
        .expect("create_item")
        .clone();
    let props = &create["inputSchema"]["properties"];
    assert_eq!(props["ttl"]["type"], "string", "{create}");
    assert_eq!(props["expires_at_ms"]["type"], "integer", "{create}");
    let ttl_help = props["ttl"]["description"].as_str().expect("ttl help");
    for text in ["24h", "7d", "365d", "hard-purges", "does not revoke"] {
        assert!(ttl_help.contains(text), "{text:?} in {ttl_help}");
    }

    // A valid TTL makes a temporary item.
    let before = now_ms();
    let (text, err) = mcp.tool(
        "create_item",
        json!({ "type": "note", "title": "Day pass", "ttl": "24h", "reason": "a one-day credential" }),
    );
    assert!(!err, "{text}");
    let shown = person
        .unlocked(&["item", "get", "Day pass", "--json"], "")
        .ok();
    let day = json(&shown.stdout)["expires_at_ms"]
        .as_i64()
        .expect("temporary");
    assert!(
        (before + 24 * 3_600_000..=now_ms() + 24 * 3_600_000).contains(&day),
        "expiry {day}"
    );
    let at = now_ms() + 2 * 3_600_000;
    let (text, err) = mcp.tool(
        "create_item",
        json!({ "type": "note", "title": "Until", "expires_at_ms": at, "reason": "a two-hour credential" }),
    );
    assert!(!err, "{text}");
    let shown = person
        .unlocked(&["item", "get", "Until", "--json"], "")
        .ok();
    assert_eq!(json(&shown.stdout)["expires_at_ms"], at);

    // Anything else is refused, never created as a permanent item.
    for (title, extra, wanted) in [
        ("Too short", json!({ "ttl": "30s" }), "1 minute to 365 days"),
        ("Bad TTL", json!({ "ttl": "bad" }), "invalid TTL"),
        (
            "Number TTL",
            json!({ "ttl": 123 }),
            "`ttl` must be a string",
        ),
        (
            "Text time",
            json!({ "expires_at_ms": "123" }),
            "must be an integer",
        ),
        (
            "Bool time",
            json!({ "expires_at_ms": true }),
            "must be an integer",
        ),
        (
            "Float time",
            json!({ "expires_at_ms": 1.5 }),
            "must be an integer",
        ),
        ("Past time", json!({ "expires_at_ms": 123 }), "after now"),
        (
            "Both",
            json!({ "ttl": "1h", "expires_at_ms": at }),
            "either `ttl` or `expires_at_ms`",
        ),
    ] {
        let mut args =
            json!({ "type": "note", "title": title, "reason": "a temporary credential" });
        args.as_object_mut()
            .expect("object")
            .extend(extra.as_object().expect("object").clone());
        let (text, err) = mcp.tool("create_item", args);
        assert!(err && text.contains(wanted), "{title}: {text}");
    }
    let listed = person.unlocked(&["item", "ls", "--json"], "").ok();
    for title in [
        "Too short",
        "Bad TTL",
        "Number TTL",
        "Text time",
        "Bool time",
        "Float time",
        "Past time",
        "Both",
    ] {
        assert!(!listed.stdout.contains(title), "{title} was created");
    }

    // update_item never names an expiry, whatever the value, and the person
    // is not asked about it.
    for (reference, patch) in [
        ("Permanent", json!({ "expires_at_ms": at })),
        ("Short-lived", json!({ "expires_at_ms": at })),
        ("Short-lived", json!({ "expires_at_ms": null })),
        ("Short-lived", json!({ "ttl": "1h" })),
        ("Short-lived", json!({ "notes": "x", "ttl": null })),
    ] {
        let (text, err) = mcp.tool(
            "update_item",
            json!({ "ref": reference, "patch": patch, "reason": "change the expiry", "wait_seconds": 0 }),
        );
        assert!(
            err && text.contains("cannot set, change or remove an item's expiry")
                && !text.contains("pending"),
            "{reference} {patch}: {text}"
        );
    }
    let pending = person.unlocked(&["approval", "list", "--json"], "").ok();
    let pending: serde_json::Value = serde_json::from_str(&pending.stdout).expect("json");
    assert_eq!(pending.as_array().map(Vec::len), Some(0), "{pending}");

    // An ordinary edit of the temporary item still works once the person
    // approves it (for 5 minutes: the read and the write both go through),
    // and keeps its expiry.
    let (text, err) = mcp.tool(
        "update_item",
        json!({ "ref": "Short-lived", "patch": { "notes": "rotate monthly" }, "reason": "note the rotation", "wait_seconds": 0 }),
    );
    assert!(err && text.contains("klav approval approve"), "{text}");
    let pending = person.unlocked(&["approval", "list", "--json"], "").ok();
    let pending: serde_json::Value = serde_json::from_str(&pending.stdout).expect("json");
    let id = pending[0]["id"].as_str().expect("id").to_owned();
    person
        .unlocked(&["approval", "approve", &id, "--for", "5m"], "")
        .ok();
    let (text, err) = mcp.tool(
        "update_item",
        json!({ "ref": "Short-lived", "patch": { "notes": "rotate monthly" }, "reason": "note the rotation" }),
    );
    assert!(!err, "{text}");
    let shown = person
        .unlocked(&["item", "get", "Short-lived", "--json"], "")
        .ok();
    let shown = json(&shown.stdout);
    assert_eq!(shown["expires_at_ms"], expiry, "{shown}");
    assert_eq!(shown["has_notes"], true, "{shown}");
    let shown = person
        .unlocked(&["item", "get", "Permanent", "--json"], "")
        .ok();
    assert!(json(&shown.stdout)["expires_at_ms"].is_null());

    for line in &mcp.seen {
        assert!(!line.contains(SECRET), "leaked in {line}");
    }
    assert!(mcp.finish().success());
}
