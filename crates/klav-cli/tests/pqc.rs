//! `klav pqc` (ADR 0057 stage B, layer 11): the cutover's status, the
//! cutover itself (direct, and through `klavd` with presence), and the
//! provider-rotation inventory, with `--json`. No secret value is printed.

mod common;

use common::{Device, Klavd, PASSWORD, ServerProcess};

const SECRET: &str = "sk_live_MARKER_pqc_cli_4";

fn json(out: &str) -> serde_json::Value {
    serde_json::from_str(out).expect("json output")
}

fn add_api_key(device: &Device, title: &str) {
    device
        .unlocked(
            &[
                "item",
                "add",
                "api-key",
                "--title",
                title,
                "--secret-stdin",
                "api_key",
            ],
            &format!("{SECRET}\n"),
        )
        .ok();
}

#[test]
fn status_cutover_and_inventory_in_direct_mode() {
    let server = ServerProcess::start(900);
    let root = tempfile::tempdir().expect("tempdir");
    let device = Device::new(root.path(), "home");
    device.signup(&server, "pqc@example.com");
    add_api_key(&device, "Stripe");

    // Ready: one device, this build, no agent.
    let status = json(
        &device
            .unlocked(&["pqc", "status", "--json"], "")
            .ok()
            .stdout,
    );
    assert_eq!(status["format_version_floor"], 1);
    assert_eq!(status["ready_for_cutover"], true, "{status}");
    assert_eq!(status["complete"], false);
    assert_eq!(status["vaults_to_rotate"], serde_json::json!(["Personal"]));
    let text = device.unlocked(&["pqc", "status"], "").ok();
    assert!(text.stdout.contains("ready to start"), "{}", text.stdout);

    // Before the cutover the inventory lists every item.
    let inventory = json(
        &device
            .unlocked(&["pqc", "inventory", "--json"], "")
            .ok()
            .stdout,
    );
    assert_eq!(inventory["cutover_at"], serde_json::Value::Null);
    assert_eq!(inventory["groups"][0]["category"], "api_keys");
    assert_eq!(inventory["groups"][0]["items"][0]["title"], "Stripe");

    // Without a terminal and without --yes, nothing starts.
    let refused = device.unlocked(&["pqc", "cutover"], "").err();
    assert!(refused.stderr.contains("--yes"), "{}", refused.stderr);
    let status = json(
        &device
            .unlocked(&["pqc", "status", "--json"], "")
            .ok()
            .stdout,
    );
    assert_eq!(status["format_version_floor"], 1);

    let report = json(
        &device
            .unlocked(&["pqc", "cutover", "--yes", "--json"], "")
            .ok()
            .stdout,
    );
    assert_eq!(report["format_version_floor"], 2, "{report}");
    assert_eq!(report["vaults_rotated"], serde_json::json!(["Personal"]));
    assert!(report["cutover_at"].as_i64().is_some());
    let status = json(
        &device
            .unlocked(&["pqc", "status", "--json"], "")
            .ok()
            .stdout,
    );
    assert_eq!(status["complete"], true, "{status}");
    // Again: nothing to do.
    let again = device.unlocked(&["pqc", "cutover", "--yes"], "").ok();
    assert!(again.stderr.contains("already done"), "{}", again.stderr);

    // Items written after it are not in the inventory; the ones before are.
    add_api_key(&device, "Later");
    let listed = device.unlocked(&["pqc", "inventory"], "").ok();
    assert!(listed.stdout.contains("Stripe"), "{}", listed.stdout);
    assert!(!listed.stdout.contains("Later"), "{}", listed.stdout);
    assert!(listed.stdout.contains("harvest now, decrypt later"));
    for out in [&listed.stdout, &listed.stderr] {
        assert!(!out.contains(SECRET));
    }
    // New vaults keep working after the cutover, and the log verifies.
    device.unlocked(&["vault", "create", "Travel"], "").ok();
    device.unlocked(&["log", "verify"], "").ok();
}

#[test]
fn the_cutover_through_klavd_asks_for_presence() {
    let server = ServerProcess::start(900);
    let root = tempfile::tempdir().expect("tempdir");
    let device = Device::new(root.path(), "home");
    device.signup(&server, "pqc-daemon@example.com");
    add_api_key(&device, "Stripe");
    let _klavd = Klavd::start(&device, root.path());

    // Status and the inventory ask for nothing but the unlock.
    let status = json(
        &device
            .unlocked(&["pqc", "status", "--json"], "")
            .ok()
            .stdout,
    );
    assert_eq!(status["ready_for_cutover"], true, "{status}");
    json(
        &device
            .unlocked(&["pqc", "inventory", "--json"], "")
            .ok()
            .stdout,
    );

    // No Touch ID in tests: klavd refuses, and the CLI confirms with the
    // master password instead. A wrong one starts nothing.
    let wrong = device
        .run(
            &["--password-stdin", "pqc", "cutover", "--yes"],
            "not the password\n",
        )
        .err();
    assert!(!wrong.stderr.is_empty());
    let status = json(
        &device
            .unlocked(&["pqc", "status", "--json"], "")
            .ok()
            .stdout,
    );
    assert_eq!(status["format_version_floor"], 1, "{status}");

    let report = json(
        &device
            .unlocked(
                &["pqc", "cutover", "--yes", "--json"],
                &format!("{PASSWORD}\n"),
            )
            .ok()
            .stdout,
    );
    assert_eq!(report["format_version_floor"], 2, "{report}");
    let status = json(
        &device
            .unlocked(&["pqc", "status", "--json"], "")
            .ok()
            .stdout,
    );
    assert_eq!(status["complete"], true, "{status}");
}
