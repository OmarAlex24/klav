//! `klav` started as `klav-bridge` (ADR 0058 §5.1, layer 7): the Mac app's
//! LaunchAgent runs the bundle's `klav` with `argv[0]` `klav-bridge serve
//! --if-configured --targets-mac-keychain`, and the app runs its `init` and
//! `status` the same way, so the DMG carries no helper of its own for the
//! bridge. The LaunchAgent must exit 0, not fail and be started again
//! every 30 s, while there is nothing to serve.

use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Output};

/// The `klav` this build made, started as `klav-bridge`, with its state
/// directory in `dir`.
fn as_bridge(dir: &Path, args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_klav"));
    cmd.arg0("klav-bridge");
    for var in [
        "KLAV_BRIDGE_STATE_DIR",
        "KLAV_BRIDGE_TARGETS",
        "KLAV_BRIDGE_LOG",
    ] {
        cmd.env_remove(var);
    }
    cmd.args(args)
        .arg("--state-dir")
        .arg(dir.join("bridge"))
        .arg("--targets")
        .arg(dir.join("bridge/targets.json"))
        .output()
        .expect("run klav as klav-bridge")
}

#[test]
fn klav_started_as_klav_bridge_is_the_bridge() {
    let dir = tempfile::tempdir().expect("tempdir");
    let out = as_bridge(dir.path(), &["--version"]);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.starts_with("klav-bridge "), "{text}");
    // The same build identity as `klav --version`: the binary holds one.
    let klav = Command::new(env!("CARGO_BIN_EXE_klav"))
        .arg("--version")
        .output()
        .expect("klav --version");
    assert_eq!(
        text.strip_prefix("klav-bridge "),
        String::from_utf8_lossy(&klav.stdout).strip_prefix("klav ")
    );

    let out = as_bridge(dir.path(), &["serve", "--help"]);
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(help.contains("--if-configured"), "{help}");
    assert!(help.contains("--targets-mac-keychain"), "{help}");

    // Nothing set up: exits 0, before any file is made.
    let out = as_bridge(dir.path(), &["serve", "--if-configured"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!dir.path().join("bridge").exists());

    // `init` as the app runs it, then the bridge is not paired yet: still 0.
    let out = as_bridge(dir.path(), &["init", "--name", "this-mac", "--json"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let init: serde_json::Value = serde_json::from_slice(&out.stdout).expect("init --json");
    assert_eq!(init["name"], "this-mac");
    assert_eq!(init["words"].as_array().map(Vec::len), Some(6));
    let out = as_bridge(dir.path(), &["serve", "--if-configured"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Without --if-configured, the same bridge still fails as before.
    let out = as_bridge(dir.path(), &["serve"]);
    assert_eq!(out.status.code(), Some(78));

    // The keychain's key and a key file are one or the other.
    let out = as_bridge(
        dir.path(),
        &[
            "serve",
            "--targets-mac-keychain",
            "--targets-mac-key",
            "key.hex",
        ],
    );
    assert_eq!(out.status.code(), Some(2));
}

/// Off a Mac there is no keychain: said at once, even with nothing to
/// serve, so a unit written for a Mac is never taken for a working one.
#[cfg(not(target_os = "macos"))]
#[test]
fn the_keychain_is_only_a_macs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let out = as_bridge(
        dir.path(),
        &["serve", "--if-configured", "--targets-mac-keychain"],
    );
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("on a Mac"), "{stderr}");
}
