//! End-to-end local verification of a signed release download.

use std::fs;
use std::process::Command;

use data_encoding::HEXLOWER;
use klav_core::crypto::release::ReleaseSigningKey;

fn fixture() -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().expect("tempdir");
    let key = ReleaseSigningKey::from_seed(&[0xcd; 32]);
    let public = HEXLOWER.encode(&key.public());
    let tarball = dir.path().join("klav-forward-linux-x86_64.tar.gz");
    fs::write(&tarball, b"fake release tarball\n").expect("write tarball");
    let digest = klav_core::crypto::release::sha256_hex(&fs::read(&tarball).expect("read tarball"));
    let sums = format!("{digest}  klav-forward-linux-x86_64.tar.gz\n");
    fs::write(dir.path().join("SHA256SUMS"), &sums).expect("write sums");
    let sig = key
        .sign_checksums("v0.17.0", sums.as_bytes())
        .expect("sign sums");
    fs::write(dir.path().join("SHA256SUMS.sig"), sig).expect("write sig");
    (dir, public)
}

fn run(
    dir: &tempfile::TempDir,
    key: Option<&str>,
    tag: &str,
    min: &str,
    file: &str,
) -> std::process::Output {
    let mut args = vec![
        "release".to_owned(),
        "verify-download".to_owned(),
        "--tag".to_owned(),
        tag.to_owned(),
        "--min-version".to_owned(),
        min.to_owned(),
        "--file".to_owned(),
        file.to_owned(),
        "--checksums".to_owned(),
        dir.path().join("SHA256SUMS").display().to_string(),
        "--sig".to_owned(),
        dir.path().join("SHA256SUMS.sig").display().to_string(),
    ];
    if let Some(key) = key {
        args.push("--unsafe-test-release-key".to_owned());
        args.push(key.to_owned());
    }
    Command::new(env!("CARGO_BIN_EXE_klav"))
        .args(args)
        .env("KLAV_NO_DEFAULT_SERVER", "1")
        .output()
        .expect("run klav")
}

#[cfg(debug_assertions)]
#[test]
fn verifies_a_signed_release_download() {
    let (dir, key) = fixture();
    let file = dir.path().join("klav-forward-linux-x86_64.tar.gz");
    let out = run(
        &dir,
        Some(&key),
        "v0.17.0",
        "0.17.0",
        file.to_str().expect("utf8 path"),
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("[UNPINNED TEST KEY] verified klav-forward-linux-x86_64.tar.gz"));
    assert!(String::from_utf8_lossy(&out.stderr).contains("[UNPINNED TEST KEY]"));
}

#[test]
fn without_an_override_only_the_pinned_keys_are_trusted() {
    let (dir, _) = fixture();
    let file = dir.path().join("klav-forward-linux-x86_64.tar.gz");
    let out = run(
        &dir,
        None,
        "v0.17.0",
        "0.17.0",
        file.to_str().expect("utf8 path"),
    );
    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("with a pinned release authority key"));
    assert!(!stderr.contains("[UNPINNED TEST KEY]"));
}

#[cfg(debug_assertions)]
#[test]
fn rejects_rollback_wrong_tag_tampering_and_wrong_filename() {
    let (dir, key) = fixture();
    let key = Some(key.as_str());
    let file = dir.path().join("klav-forward-linux-x86_64.tar.gz");
    let file = file.to_str().expect("utf8 path");
    for (tag, min, code) in [("v0.17.0", "0.18.0", 3), ("v0.16.0", "0.16.0", 3)] {
        let out = run(&dir, key, tag, min, file);
        assert_eq!(
            out.status.code(),
            Some(code),
            "{tag} {min}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let good = fs::read(file).expect("read file");
    fs::write(file, b"tampered\n").expect("tamper file");
    let out = run(&dir, key, "v0.17.0", "0.17.0", file);
    assert_eq!(out.status.code(), Some(3));
    fs::write(file, good).expect("restore file");
    let wrong = dir.path().join("wrong-name.tar.gz");
    fs::copy(file, &wrong).expect("copy file");
    let out = run(
        &dir,
        key,
        "v0.17.0",
        "0.17.0",
        wrong.to_str().expect("utf8 path"),
    );
    assert_eq!(out.status.code(), Some(3));

    let sig_path = dir.path().join("SHA256SUMS.sig");
    let good_sig = fs::read(&sig_path).expect("read sig");
    let mut bad_sig = good_sig.clone();
    bad_sig[0] ^= 1;
    fs::write(&sig_path, bad_sig).expect("tamper sig");
    let out = run(&dir, key, "v0.17.0", "0.17.0", file);
    assert_eq!(out.status.code(), Some(3));
    fs::write(&sig_path, good_sig).expect("restore sig");
    let wrong_key = HEXLOWER.encode(&ReleaseSigningKey::from_seed(&[0xce; 32]).public());
    let out = run(&dir, Some(&wrong_key), "v0.17.0", "0.17.0", file);
    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("unsafe test release key override"));
    assert!(!stderr.contains("with a pinned release authority key"));
}

#[cfg(not(debug_assertions))]
#[test]
fn release_builds_have_no_test_key_override() {
    let (dir, key) = fixture();
    let file = dir.path().join("klav-forward-linux-x86_64.tar.gz");
    let out = run(
        &dir,
        Some(&key),
        "v0.17.0",
        "0.17.0",
        file.to_str().expect("utf8 path"),
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--unsafe-test-release-key"));
}
