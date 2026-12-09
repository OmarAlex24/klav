//! Verified release downloads (ADR 0058 §5.2). This command is local-only:
//! it never unlocks a vault, contacts a server or talks to `klavd`.

use std::cmp::Ordering;
use std::collections::HashSet;
use std::fs;
use std::path::Path;

use data_encoding::HEXLOWER;
use klav_core::crypto::release::{RELEASE_AUTHORITY_KEYS, sha256_hex, verify_release_checksums};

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

fn release_keys(overrides: &[String]) -> CliResult<Vec<[u8; 32]>> {
    if overrides.is_empty() {
        return Ok(RELEASE_AUTHORITY_KEYS.to_vec());
    }
    overrides
        .iter()
        .map(|hex| {
            let raw = HEXLOWER
                .decode(hex.as_bytes())
                .map_err(|_| usage("--release-key must be 32 bytes in lowercase hex"))?;
            <[u8; 32]>::try_from(raw.as_slice())
                .map_err(|_| usage("--release-key must be 32 bytes in lowercase hex"))
        })
        .collect()
}

pub(crate) async fn verify_download_cmd(args: ReleaseVerifyDownloadArgs) -> CliResult<()> {
    let Some(tag_text) = args.tag.strip_prefix('v') else {
        return Err(usage("--tag must be a release tag such as v0.17.0"));
    };
    let tag = parse_semver(tag_text).map_err(|_| {
        usage("--tag must be strict semver after its v, such as v0.17.0 or v0.17.0-beta.1")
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
    let keys = release_keys(&args.release_key)?;
    verify_release_checksums(&keys, &args.tag, &checksums, signature).map_err(|_| {
        security("SHA256SUMS.sig does not verify for this tag with a pinned release authority key")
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
    println!(
        "verified {file_name} for {} (minimum {}, sha256 {actual})",
        args.tag, args.min_version
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ver(text: &str) -> Version {
        parse_semver(text).unwrap()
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
