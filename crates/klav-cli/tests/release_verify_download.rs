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
    key: &str,
    tag: &str,
    min: &str,
    file: &str,
) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_klav"))
        .args([
            "release",
            "verify-download",
            "--tag",
            tag,
            "--min-version",
            min,
            "--file",
            file,
            "--checksums",
            dir.path().join("SHA256SUMS").to_str().expect("utf8 path"),
            "--sig",
            dir.path()
                .join("SHA256SUMS.sig")
                .to_str()
                .expect("utf8 path"),
            "--release-key",
            key,
        ])
        .env("KLAV_NO_DEFAULT_SERVER", "1")
        .output()
        .expect("run klav")
}

#[test]
fn verifies_a_signed_release_download() {
    let (dir, key) = fixture();
    let file = dir.path().join("klav-forward-linux-x86_64.tar.gz");
    let out = run(
        &dir,
        &key,
        "v0.17.0",
        "0.17.0",
        file.to_str().expect("utf8 path"),
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("verified klav-forward-linux-x86_64.tar.gz")
    );
}

#[test]
fn rejects_rollback_wrong_tag_tampering_and_wrong_filename() {
    let (dir, key) = fixture();
    let file = dir.path().join("klav-forward-linux-x86_64.tar.gz");
    let file = file.to_str().expect("utf8 path");
    for (tag, min, code) in [("v0.17.0", "0.18.0", 3), ("v0.16.0", "0.16.0", 3)] {
        let out = run(&dir, &key, tag, min, file);
        assert_eq!(
            out.status.code(),
            Some(code),
            "{tag} {min}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let good = fs::read(file).expect("read file");
    fs::write(file, b"tampered\n").expect("tamper file");
    let out = run(&dir, &key, "v0.17.0", "0.17.0", file);
    assert_eq!(out.status.code(), Some(3));
    fs::write(file, good).expect("restore file");
    let wrong = dir.path().join("wrong-name.tar.gz");
    fs::copy(file, &wrong).expect("copy file");
    let out = run(
        &dir,
        &key,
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
    let out = run(&dir, &key, "v0.17.0", "0.17.0", file);
    assert_eq!(out.status.code(), Some(3));
    fs::write(&sig_path, good_sig).expect("restore sig");
    let wrong_key = HEXLOWER.encode(&ReleaseSigningKey::from_seed(&[0xce; 32]).public());
    let out = run(&dir, &wrong_key, "v0.17.0", "0.17.0", file);
    assert_eq!(out.status.code(), Some(3));
}
