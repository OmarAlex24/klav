//! Verified release downloads (ADR 0058 §5.2). This command is local-only:
//! it never unlocks a vault, contacts a server or talks to `klavd`.

use std::cmp::Ordering;
use std::collections::HashSet;
use std::fs;
use std::path::Path;

#[cfg(debug_assertions)]
use data_encoding::HEXLOWER;
use klav_core::crypto::release::{
    MAX_RELEASE_TAG, RELEASE_AUTHORITY_KEYS, sha256_hex, verify_release_checksums,
};

use crate::cli::ReleaseVerifyDownloadArgs;
use crate::error::{CliError, CliResult, EXIT_SECURITY, EXIT_USAGE};

fn usage(message: impl Into<String>) -> CliError {
    CliError::Coded {
        code: EXIT_USAGE,
        error: Some("klav_release_usage".into()),
        message: message.into(),
        next: None,
    }
}

fn security(message: impl Into<String>) -> CliError {
    CliError::Coded {
        code: EXIT_SECURITY,
        error: Some("klav_release_verification_failed".into()),
        message: message.into(),
        next: Some(
            "download the release again from https://klav.dev and verify it before running it"
                .into(),
        ),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PreId {
    Number(String),
    Text(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Version {
    major: String,
    minor: String,
    patch: String,
    pre: Vec<PreId>,
}

fn number(text: &str) -> Result<String, ()> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    if text.len() > 1 && text.starts_with('0') {
        return Err(());
    }
    Ok(text.into())
}

// Decimal identifiers have no leading zeroes, so first length and then
// byte order is their numeric order, without a machine-integer limit.
fn compare_numbers(a: &str, b: &str) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn parse_semver(text: &str) -> Result<Version, ()> {
    if text.is_empty() || text.len() > 64 || text.contains('+') {
        return Err(());
    }
    let (core, pre) = match text.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (text, None),
    };
    let nums: Vec<&str> = core.split('.').collect();
    if nums.len() != 3 {
        return Err(());
    }
    let mut pre_ids = Vec::new();
    if let Some(pre) = pre {
        if pre.is_empty() || pre.contains('-') {
            // The release-tag grammar itself admits only ASCII letters,
            // digits and dots after its one hyphen (spec §13.20).
            return Err(());
        }
        for id in pre.split('.') {
            if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return Err(());
            }
            pre_ids.push(if id.bytes().all(|b| b.is_ascii_digit()) {
                PreId::Number(number(id)?)
            } else {
                PreId::Text(id.into())
            });
        }
    }
    Ok(Version {
        major: number(nums[0])?,
        minor: number(nums[1])?,
        patch: number(nums[2])?,
        pre: pre_ids,
    })
}

fn compare(a: &Version, b: &Version) -> Ordering {
    compare_numbers(&a.major, &b.major)
        .then_with(|| compare_numbers(&a.minor, &b.minor))
        .then_with(|| compare_numbers(&a.patch, &b.patch))
        .then_with(|| match (a.pre.is_empty(), b.pre.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => {
                for (left, right) in a.pre.iter().zip(&b.pre) {
                    let order = match (left, right) {
                        (PreId::Number(x), PreId::Number(y)) => compare_numbers(x, y),
                        (PreId::Number(_), PreId::Text(_)) => Ordering::Less,
                        (PreId::Text(_), PreId::Number(_)) => Ordering::Greater,
                        (PreId::Text(x), PreId::Text(y)) => x.cmp(y),
                    };
                    if order != Ordering::Equal {
                        return order;
                    }
                }
                a.pre.len().cmp(&b.pre.len())
            }
        })
}

fn parse_checksums(bytes: &[u8]) -> Result<Vec<(String, String)>, CliError> {
    let text = std::str::from_utf8(bytes).map_err(|_| security("SHA256SUMS is not valid UTF-8"))?;
    if text.is_empty() || !text.ends_with('\n') || text.contains('\r') {
        return Err(security(
            "SHA256SUMS is not the release's newline-terminated checksum file",
        ));
    }
    let mut seen = HashSet::new();
    let mut entries = Vec::new();
    for line in text.lines() {
        let hex = line.get(..64).unwrap_or("");
        let separator = line.get(64..66).unwrap_or("");
        let name = line.get(66..).unwrap_or("");
        if hex.len() != 64
            || !hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || separator != "  "
            || name.is_empty()
            || name
                .bytes()
                .any(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')))
        {
            return Err(security(format!("unreadable line in SHA256SUMS: {line:?}")));
        }
        if !seen.insert(name.to_owned()) {
            return Err(security(format!("SHA256SUMS lists {name} twice")));
        }
        entries.push((name.to_owned(), hex.to_owned()));
    }
    if entries.is_empty() {
        return Err(security("SHA256SUMS is empty"));
    }
    Ok(entries)
}

#[cfg(debug_assertions)]
fn release_keys(overrides: &[String]) -> CliResult<Vec<[u8; 32]>> {
    if overrides.is_empty() {
        return Ok(RELEASE_AUTHORITY_KEYS.to_vec());
    }
    overrides
        .iter()
        .map(|hex| {
            let raw = HEXLOWER.decode(hex.as_bytes()).map_err(|_| {
                usage("--unsafe-test-release-key is malformed: expected exactly 64 lowercase hexadecimal characters")
            })?;
            <[u8; 32]>::try_from(raw.as_slice()).map_err(|_| {
                usage("--unsafe-test-release-key is malformed: expected exactly 64 lowercase hexadecimal characters")
            })
        })
        .collect()
}

pub(crate) async fn verify_download_cmd(args: ReleaseVerifyDownloadArgs) -> CliResult<()> {
    if args.tag.len() > MAX_RELEASE_TAG {
        return Err(usage(format!(
            "--tag must be at most {MAX_RELEASE_TAG} bytes, including its leading v"
        )));
    }
    let Some(tag_text) = args.tag.strip_prefix('v') else {
        return Err(usage("--tag must be a release tag such as v0.17.0"));
    };
    let tag = parse_semver(tag_text).map_err(|_| {
        usage("--tag must be strict semver after its v, with no leading zeroes, empty identifiers or trailing dots")
    })?;
    let minimum = parse_semver(&args.min_version).map_err(|_| {
        usage("--min-version must be strict semver without the leading v, such as 0.17.0")
    })?;
    if compare(&tag, &minimum) == Ordering::Less {
        return Err(security(format!(
            "rollback refused: release {} is older than the minimum {}",
            args.tag, args.min_version
        )));
    }

    let checksums = fs::read(&args.checksums)
        .map_err(|e| usage(format!("cannot read {}: {e}", args.checksums.display())))?;
    let sig_bytes = fs::read(&args.sig)
        .map_err(|e| usage(format!("cannot read {}: {e}", args.sig.display())))?;
    let signature: &[u8; 64] = sig_bytes
        .as_slice()
        .try_into()
        .map_err(|_| security("SHA256SUMS.sig is not exactly one raw 64-byte Ed25519 signature"))?;
    #[cfg(debug_assertions)]
    let test_key_override = !args.unsafe_test_release_key.is_empty();
    #[cfg(not(debug_assertions))]
    let test_key_override = false;
    #[cfg(debug_assertions)]
    let keys = release_keys(&args.unsafe_test_release_key)?;
    #[cfg(not(debug_assertions))]
    let keys = RELEASE_AUTHORITY_KEYS.to_vec();
    if test_key_override {
        eprintln!(
            "[UNPINNED TEST KEY] verification is not using the pinned release authority keys"
        );
    }
    verify_release_checksums(&keys, &args.tag, &checksums, signature).map_err(|_| {
        if test_key_override {
            security("SHA256SUMS.sig does not verify for this tag with the unsafe test release key override (not the pinned release authority keys)")
        } else {
            security("SHA256SUMS.sig does not verify for this tag with a pinned release authority key")
        }
    })?;

    let entries = parse_checksums(&checksums)?;
    let file_name = Path::new(&args.file)
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| usage("--file must name a release file"))?;
    let Some((_, expected)) = entries.iter().find(|(name, _)| name == file_name) else {
        return Err(security(format!(
            "SHA256SUMS has no entry for {file_name}: the filename or the checksum file is wrong"
        )));
    };
    let file = fs::read(&args.file)
        .map_err(|e| usage(format!("cannot read {}: {e}", args.file.display())))?;
    let actual = sha256_hex(&file);
    if &actual != expected {
        return Err(security(format!(
            "{file_name} does not match its signed SHA-256: expected {expected}, got {actual}"
        )));
    }
    if test_key_override {
        println!(
            "[UNPINNED TEST KEY] verified {file_name} for {} (minimum {}, sha256 {actual})",
            args.tag, args.min_version
        );
    } else {
        println!(
            "verified {file_name} for {} (minimum {}, sha256 {actual})",
            args.tag, args.min_version
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NEGATIVE_CORPUS: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../scripts/release/test/verify-download-negative-corpus.json"
    ));

    fn ver(text: &str) -> Version {
        parse_semver(text).unwrap()
    }

    fn corpus() -> serde_json::Value {
        serde_json::from_str(NEGATIVE_CORPUS).expect("negative corpus JSON")
    }

    #[test]
    fn checksums_accept_the_kit_format() {
        let digest = "a".repeat(64);
        let text = format!("{digest}  klav-forward-linux-x86_64.tar.gz\n");
        let entries = parse_checksums(text.as_bytes()).expect("valid SHA256SUMS");
        assert_eq!(
            entries,
            vec![("klav-forward-linux-x86_64.tar.gz".to_owned(), digest)]
        );
    }

    #[test]
    fn checksums_reject_the_shared_negative_corpus() {
        let corpus = corpus();
        for case in corpus["checksums"].as_array().expect("checksum cases") {
            let bytes = HEXLOWER
                .decode(case["hex"].as_str().expect("hex").as_bytes())
                .expect("case hex");
            assert!(
                parse_checksums(&bytes).is_err(),
                "{}",
                case["name"].as_str().expect("name")
            );
        }
    }

    #[test]
    fn tags_and_minimums_reject_the_shared_negative_corpus() {
        let corpus = corpus();
        for case in corpus["tags"].as_array().expect("tag cases") {
            let tag = case["tag"].as_str().expect("tag");
            let accepted = tag.len() <= MAX_RELEASE_TAG
                && tag
                    .strip_prefix('v')
                    .is_some_and(|bare| parse_semver(bare).is_ok());
            assert!(!accepted, "{}: {tag}", case["name"].as_str().expect("name"));
        }
        for case in corpus["min_versions"].as_array().expect("minimum cases") {
            let min = case["min"].as_str().expect("min");
            assert!(
                parse_semver(min).is_err(),
                "{}: {min}",
                case["name"].as_str().expect("name")
            );
        }
    }

    #[test]
    fn semver_is_strict() {
        for good in [
            "0.17.0",
            "1.2.3-beta.1",
            "10.0.0-rc1",
            "999999999999999999999.0.0",
        ] {
            assert!(parse_semver(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "1.2",
            "1.2.3.4",
            "01.2.3",
            "1.2.3-",
            "1.2.3-beta_1",
            "1.2.3+b",
            "v1.2.3",
        ] {
            assert!(parse_semver(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn prereleases_order_as_semver() {
        assert_eq!(compare(&ver("1.0.0-alpha"), &ver("1.0.0")), Ordering::Less);
        assert_eq!(
            compare(&ver("1.0.0-alpha"), &ver("1.0.0-alpha.1")),
            Ordering::Less
        );
        assert_eq!(
            compare(&ver("1.0.0-alpha.1"), &ver("1.0.0-alpha.beta")),
            Ordering::Less
        );
        assert_eq!(
            compare(&ver("1.0.0-beta.2"), &ver("1.0.0-beta.11")),
            Ordering::Less
        );
        assert_eq!(compare(&ver("1.0.0-rc.1"), &ver("1.0.0")), Ordering::Less);
        assert_eq!(
            compare(
                &ver("999999999999999999999.0.0"),
                &ver("1000000000000000000000.0.0")
            ),
            Ordering::Less
        );
        assert_eq!(compare(&ver("1.0.0-2"), &ver("1.0.0-10")), Ordering::Less);
    }
}
