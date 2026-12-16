//! Infisical's JSON export, read for `klav env import - --from infisical`
//! (ADR 0032 §6): what `infisical export --format json` (or `infisical
//! secrets-manager secrets export --format json`) prints, piped on stdin.
//!
//! **The shape**, from the Infisical CLI's source (`packages/cmd/export.go`,
//! `formatAsJson`, and `packages/models/cli.go`, `SingleEnvironmentVariable`,
//! read at Infisical/cli `2adbb7e` on 2026-12-16): one JSON array with one
//! object per secret, with `key`, `value`, `type` (`shared` or `personal`),
//! `secretPath`, `secretValueHidden`, `workspace`, `_id`, `tags`, `comment`,
//! `Etag` and `skipMultilineEncoding`. The JSON format writes each value as
//! it is (only the dotenv formats escape line breaks). A secret that an
//! Infisical *import* brings in has an empty `secretPath` and needs separate
//! review. The reader skips fields it doesn't use.
//!
//! **It refuses instead of guessing.** The whole export is checked before
//! anything is written, and any of these stops it: input that isn't that
//! JSON (a dotenv, YAML or CSV export, an object), no secrets, more than an
//! environment holds, a name Klav doesn't take (Infisical allows `-` and
//! `.`, a variable doesn't), a name that repeats, a personal override (Klav
//! environments have no personal values), a value Infisical hid, a value
//! that still holds a `${…}` reference, and secrets from more than one
//! folder. Nothing is renamed, merged or flattened.
//!
//! **No error carries a value**: only the entry's position and, when it
//! prints safely, its name. Values go into buffers wiped on drop. The parser
//! of `serde_json` may leave a copy of a value that had escapes in its own
//! scratch buffer, as with the Bitwarden export (residual risk 38).

use std::collections::BTreeSet;

use klav_core::model::environment::{MAX_VARIABLES, validate_variable_name};
use serde::Deserialize;
use serde::de::{self, Deserializer, SeqAccess, Visitor};
use zeroize::Zeroizing;

use crate::dotenv::DotenvVariable;

/// The command that makes the export this module reads.
pub(crate) const EXPORT_COMMAND: &str = "infisical export --format json --include-imports=false --secret-overriding=false --expand=false";

/// The custom error of the list visitor when it is too long: its own words,
/// never a value.
const TOO_MANY: &str = "klav: too many secrets";

/// Problems listed before "and N more".
const MAX_PROBLEMS: usize = 20;

/// One secret of the export. Not `Debug`: it holds a value.
#[derive(Deserialize)]
struct Entry {
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    workspace: Option<String>,
    #[serde(default)]
    value: Option<Zeroizing<String>>,
    #[serde(default, rename = "type")]
    kind: Option<String>,
    #[serde(default, rename = "secretPath")]
    secret_path: Option<String>,
    #[serde(default, rename = "secretValueHidden")]
    hidden: Option<bool>,
}

/// The export's list, read element by element and stopped past what one
/// environment holds: `[{},{},…]` never grows into a huge list.
struct Secrets(Vec<Entry>);

impl<'de> Deserialize<'de> for Secrets {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct List;
        impl<'de> Visitor<'de> for List {
            type Value = Secrets;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a list of secrets")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Secrets, A::Error> {
                let mut out = Vec::new();
                while let Some(entry) = seq.next_element::<Entry>()? {
                    if out.len() == MAX_VARIABLES {
                        return Err(de::Error::custom(TOO_MANY));
                    }
                    out.push(entry);
                }
                Ok(Secrets(out))
            }

            // `json.Marshal` of an empty Go slice that is nil.
            fn visit_unit<E: de::Error>(self) -> Result<Secrets, E> {
                Ok(Secrets(Vec::new()))
            }
        }
        d.deserialize_any(List)
    }
}

/// Why an export does not import: a list of problems, none with a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InfisicalError {
    pub(crate) problems: Vec<String>,
}

impl InfisicalError {
    fn one(problem: impl Into<String>) -> Self {
        Self {
            problems: vec![problem.into()],
        }
    }
}

impl std::fmt::Display for InfisicalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.problems.as_slice() {
            [one] => f.write_str(one),
            many => {
                f.write_str("the export was not imported:")?;
                for p in many.iter().take(MAX_PROBLEMS) {
                    write!(f, "\n  - {p}")?;
                }
                if many.len() > MAX_PROBLEMS {
                    write!(f, "\n  - and {} more", many.len() - MAX_PROBLEMS)?;
                }
                Ok(())
            }
        }
    }
}

/// `text`, when it prints safely on a terminal: visible ASCII only, and
/// short. A variable name always does; a malformed key or a folder may not.
fn printable(text: &str) -> Option<&str> {
    (!text.is_empty() && text.len() <= 128 && text.bytes().all(|b| b.is_ascii_graphic()))
        .then_some(text)
}

/// How a problem names entry `index` (1-based): by its key when that prints
/// safely.
fn which(index: usize, key: Option<&str>) -> String {
    match key.and_then(printable) {
        Some(k) => format!("entry {index} ({k})"),
        None => format!("entry {index}"),
    }
}

/// Whether `value` still holds an Infisical secret reference: `${KEY}`,
/// `${env.KEY}` or `${env.folder.KEY}`. Expanded by Infisical, none is left.
fn has_reference(value: &str) -> bool {
    value
        .find("${")
        .is_some_and(|start| value[start + 2..].contains('}'))
}

/// Reads and checks an export. Either every secret is good and comes back,
/// in order, or nothing does.
pub(crate) fn parse(text: &str) -> Result<Vec<DotenvVariable>, InfisicalError> {
    let secrets = match serde_json::from_str::<Secrets>(text) {
        Ok(s) => s.0,
        Err(e) if e.is_data() && e.to_string().starts_with(TOO_MANY) => {
            return Err(InfisicalError::one(format!(
                "the export has more than {MAX_VARIABLES} secrets, more than one environment \
                 holds: export one folder at a time (--path)"
            )));
        }
        // The error's own text may quote a value: only where it is.
        Err(e) if e.is_eof() && text.trim().is_empty() => {
            return Err(InfisicalError::one(format!(
                "stdin is empty: did `{EXPORT_COMMAND}` fail?"
            )));
        }
        Err(e) => {
            return Err(InfisicalError::one(format!(
                "not an Infisical JSON export (line {}, column {}): pipe `{EXPORT_COMMAND}`",
                e.line(),
                e.column()
            )));
        }
    };
    if secrets.is_empty() {
        return Err(InfisicalError::one(
            "the export has no secrets: check its --env, --path and --tags",
        ));
    }
    let mut problems = Vec::new();
    let mut seen = BTreeSet::new();
    let mut repeated = BTreeSet::new();
    let mut folders = BTreeSet::new();
    let mut workspaces = BTreeSet::new();
    let mut out = Vec::with_capacity(secrets.len());
    for (i, entry) in secrets.into_iter().enumerate() {
        let index = i + 1;
        let Entry {
            key,
            workspace,
            value,
            kind,
            secret_path,
            hidden,
        } = entry;
        let at = which(index, key.as_deref());
        let Some(key) = key else {
            problems.push(format!("{at}: no key"));
            continue;
        };
        let Some(value) = value else {
            problems.push(format!("{at}: no value"));
            continue;
        };
        let mut good = true;
        if let Some(id) = workspace.filter(|id| !id.trim().is_empty()) {
            workspaces.insert(id);
        } else {
            problems.push(format!("{at}: missing source workspace"));
            good = false;
        }
        if validate_variable_name(&key).is_err() {
            problems.push(format!(
                "{at}: not a variable name Klav takes ([A-Za-z_][A-Za-z0-9_]{{0,127}}): rename \
                 it in Infisical"
            ));
            good = false;
        } else if !seen.insert(key.clone()) {
            repeated.insert(key.clone());
            good = false;
        }
        match kind.as_deref() {
            Some("shared") => {}
            Some("personal") => {
                problems.push(format!(
                    "{at}: a personal override, and Klav environments hold no personal values: \
                     export with --secret-overriding=false"
                ));
                good = false;
            }
            Some(_) | None => {
                problems.push(format!("{at}: an unknown secret type"));
                good = false;
            }
        }
        match hidden {
            Some(false) => {}
            Some(true) => {
                problems.push(format!(
                    "{at}: Infisical hid its value: export with an identity that can read values"
                ));
                good = false;
            }
            None => {
                problems.push(format!("{at}: missing value visibility"));
                good = false;
            }
        }
        match secret_path.as_deref() {
            None | Some("") => {
                problems.push(format!(
                    "{at}: no source folder. Export with --include-imports=false and review linked secrets separately"
                ));
                good = false;
            }
            Some(path)
                if path != "/"
                    && (!path.starts_with('/')
                        || path.chars().any(char::is_control)
                        || path[1..].split('/').any(|s| matches!(s, "" | "." | ".."))) =>
            {
                problems.push(format!("{at}: invalid source folder"));
                good = false;
            }
            Some(path) => {
                folders.insert(path.to_owned());
            }
        }
        if has_reference(&value) {
            problems.push(format!(
                "{at}: its value still holds an Infisical reference (${{…}}). Review the link and use `klav env set`"
            ));
            good = false;
        }
        if good {
            out.push(DotenvVariable { name: key, value });
        }
    }
    for name in &repeated {
        problems.push(format!(
            "{name} appears more than once (a shared and a personal value, or two folders): \
             nothing is merged"
        ));
    }
    if workspaces.len() > 1 {
        problems.push("secrets from several workspaces: export one project at a time".into());
    }
    if folders.len() > 1 {
        let names: Vec<&str> = folders
            .iter()
            .map(|f| printable(f).unwrap_or("a folder"))
            .collect();
        problems.push(format!(
            "secrets from {} folders ({}): export one folder at a time (--path)",
            folders.len(),
            names.join(", ")
        ));
    }
    if problems.is_empty() {
        Ok(out)
    } else {
        Err(InfisicalError { problems })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "sk_live_MARKER_infisical_never_printed";

    /// One secret as `json.Marshal` writes a `SingleEnvironmentVariable`.
    fn secret(key: &str, value: &str, kind: &str, path: &str) -> serde_json::Value {
        serde_json::json!({
            "key": key,
            "workspace": "5f1c0b0e-0000-4000-8000-000000000001",
            "value": value,
            "type": kind,
            "_id": "65a0c0ffee0000000000000a",
            "secretPath": path,
            "tags": null,
            "comment": "",
            "Etag": "",
            "skipMultilineEncoding": false,
            "secretValueHidden": false,
        })
    }

    fn export(secrets: &[serde_json::Value]) -> String {
        serde_json::to_string(secrets).unwrap()
    }

    fn read(text: &str) -> Vec<(String, String)> {
        parse(text)
            .unwrap()
            .into_iter()
            .map(|v| (v.name, v.value.to_string()))
            .collect()
    }

    #[track_caller]
    fn refused(text: &str) -> InfisicalError {
        let Err(e) = parse(text) else {
            panic!("it read")
        };
        let shown = format!("{e} {e:?}");
        assert!(!shown.contains(SECRET), "a value reached the error");
        e
    }

    #[test]
    fn reads_the_official_shape() {
        let mut tagged = secret("DATABASE_URL", "postgres://u:p@db/app", "shared", "/");
        tagged["tags"] = serde_json::json!([
            {"id": "t1", "name": "Backend", "slug": "backend", "color": "#000"}
        ]);
        tagged["comment"] = serde_json::json!("not imported");
        tagged["someFieldOfANewerCli"] = serde_json::json!({"nested": [1, 2]});
        let text = export(&[
            tagged,
            secret("MULTI_LINE", "line one\nline two\n", "shared", "/"),
            secret("EMPTY", "", "shared", "/"),
        ]);
        assert_eq!(
            read(&text),
            vec![
                ("DATABASE_URL".into(), "postgres://u:p@db/app".into()),
                ("MULTI_LINE".into(), "line one\nline two\n".into()),
                ("EMPTY".into(), String::new()),
            ]
        );
        let pretty = serde_json::to_string_pretty(&[secret("A", "1", "shared", "/")]).unwrap();
        assert_eq!(read(&pretty), vec![("A".into(), "1".into())]);
    }

    #[test]
    fn scope_and_visibility_must_be_explicit() {
        for field in ["type", "secretValueHidden", "secretPath", "workspace"] {
            let mut item = secret("A", SECRET, "shared", "/");
            item.as_object_mut().unwrap().remove(field);
            refused(&export(&[item]));
        }
        let mut other = secret("B", SECRET, "shared", "/");
        other["workspace"] = serde_json::json!("other-workspace");
        let err = refused(&export(&[secret("A", SECRET, "shared", "/"), other]));
        assert!(err.to_string().contains("several workspaces"));
        let err = refused(&export(&[secret("LINKED", SECRET, "shared", "")]));
        assert!(err.to_string().contains("--include-imports=false"));
        for path in ["relative", "/../other", "/./", "/a//b", "/line\nbreak"] {
            let err = refused(&export(&[secret("A", SECRET, "shared", path)]));
            assert!(err.to_string().contains("invalid source folder"));
        }
    }

    #[test]
    fn other_formats_and_shapes_are_refused_without_quoting_them() {
        for text in [
            format!("API_KEY='{SECRET}'\n"),
            format!("export API_KEY='{SECRET}'\n"),
            format!("API_KEY: {SECRET}\n"),
            format!("Key,Value\nAPI_KEY,{SECRET}\n"),
            format!("{{\"API_KEY\":\"{SECRET}\"}}"),
            format!("[\"{SECRET}\"]"),
            format!("[{{\"key\":\"A\",\"value\":{{\"v\":\"{SECRET}\"}}}}]"),
            format!("[{{\"key\":\"A\",\"value\":\"{SECRET}\",\"secretValueHidden\":\"no\"}}]"),
            format!("[{{\"key\":\"A\",\"value\":\"{SECRET}\",\"value\":\"x\"}}]"),
            format!("[{{\"key\":\"A\",\"value\":\"{SECRET}\""),
        ] {
            let e = refused(&text);
            assert_eq!(e.problems.len(), 1);
            assert!(
                e.problems[0].starts_with("not an Infisical JSON export (line "),
                "{e}"
            );
        }
        assert!(refused("").problems[0].starts_with("stdin is empty"));
        assert!(refused("[]").problems[0].contains("no secrets"));
        assert!(refused("null").problems[0].contains("no secrets"));
    }

    #[test]
    fn names_klav_does_not_take_are_refused_not_renamed() {
        // Infisical's own end-to-end tests use names like these.
        let e = refused(&export(&[
            secret("STAGING-SECRET-1", SECRET, "shared", "/"),
            secret("a.b", SECRET, "shared", "/"),
            secret("1ST", SECRET, "shared", "/"),
            secret("\u{1b}[31mX", SECRET, "shared", "/"),
            secret("GOOD", SECRET, "shared", "/"),
        ]));
        assert_eq!(e.problems.len(), 4, "{e}");
        assert!(e.problems[0].starts_with("entry 1 (STAGING-SECRET-1): not a variable name"));
        assert!(e.problems[1].starts_with("entry 2 (a.b): "));
        assert!(e.problems[2].starts_with("entry 3 (1ST): "));
        // A name with control characters is not printed.
        assert!(e.problems[3].starts_with("entry 4: not a variable name"));
        assert!(!e.to_string().contains('\u{1b}'));
        let e = refused(&format!("[{{\"value\":\"{SECRET}\"}}]"));
        assert_eq!(e.problems, vec!["entry 1: no key".to_owned()]);
        let e = refused("[{\"key\":\"A\"}]");
        assert_eq!(e.problems, vec!["entry 1 (A): no value".to_owned()]);
    }

    #[test]
    fn ambiguous_input_is_refused_not_merged() {
        // The same name twice: a shared and a personal value.
        let e = refused(&export(&[
            secret("API_KEY", SECRET, "shared", "/"),
            secret("API_KEY", "other", "personal", "/"),
            secret("TOKEN", "t", "shared", "/"),
            secret("TOKEN", "u", "shared", "/"),
        ]));
        assert!(
            e.problems
                .iter()
                .any(|p| p.starts_with("entry 2 (API_KEY): a personal override")),
            "{e}"
        );
        assert!(
            e.problems
                .iter()
                .any(|p| p.starts_with("API_KEY appears more than once")),
            "{e}"
        );
        assert!(
            e.problems
                .iter()
                .any(|p| p.starts_with("TOKEN appears more than once")),
            "{e}"
        );
        // A personal override alone, an unknown type, a hidden value.
        let mut hidden = secret("HIDDEN", "<hidden-by-infisical>", "shared", "/");
        hidden["secretValueHidden"] = serde_json::json!(true);
        let e = refused(&export(&[
            secret("MINE", SECRET, "personal", "/"),
            secret("ODD", SECRET, "rotated", "/"),
            hidden,
        ]));
        assert_eq!(e.problems.len(), 3, "{e}");
        assert!(e.problems[0].starts_with("entry 1 (MINE): a personal override"));
        assert_eq!(e.problems[1], "entry 2 (ODD): an unknown secret type");
        assert!(e.problems[2].starts_with("entry 3 (HIDDEN): Infisical hid its value"));
        // Two folders: never flattened into one environment.
        let e = refused(&export(&[
            secret("A", SECRET, "shared", "/backend"),
            secret("B", SECRET, "shared", "/frontend"),
        ]));
        assert_eq!(
            e.problems,
            vec![
                "secrets from 2 folders (/backend, /frontend): export one folder at a time \
                 (--path)"
                    .to_owned()
            ]
        );
        // One folder that isn't the root reads.
        let one = export(&[
            secret("A", "1", "shared", "/backend"),
            secret("B", "2", "shared", "/backend"),
        ]);
        assert_eq!(read(&one).len(), 2);
    }

    #[test]
    fn unresolved_references_are_refused() {
        for value in [
            "${DB_PASSWORD}".to_owned(),
            format!("postgres://app:${{env.DB_PASSWORD}}@db/{SECRET}"),
            "${prod.backend.KEY}".to_owned(),
        ] {
            let e = refused(&export(&[secret("URL", &value, "shared", "/")]));
            assert_eq!(e.problems.len(), 1);
            assert!(
                e.problems[0].starts_with("entry 1 (URL): its value still holds an Infisical"),
                "{e}"
            );
        }
        // A lone `$` or `${` with no end is a plain value.
        let plain = export(&[
            secret("PRICE", "$5", "shared", "/"),
            secret("OPEN", "a ${ b", "shared", "/"),
        ]);
        assert_eq!(read(&plain).len(), 2);
    }

    #[test]
    fn more_than_an_environment_holds_is_refused_while_reading() {
        let many: Vec<serde_json::Value> = (0..=MAX_VARIABLES)
            .map(|i| secret(&format!("V{i}"), "x", "shared", "/"))
            .collect();
        let e = refused(&export(&many));
        assert!(e.problems[0].starts_with("the export has more than 512 secrets"));
        let text = format!("[{}{{}}]", "{},".repeat(100_000));
        assert!(refused(&text).problems[0].starts_with("the export has more than"));
        assert_eq!(read(&export(&many[..MAX_VARIABLES])).len(), MAX_VARIABLES);
    }

    #[test]
    fn a_long_list_of_problems_is_cut() {
        let many: Vec<serde_json::Value> = (0..30)
            .map(|i| secret(&format!("BAD-{i}"), SECRET, "shared", "/"))
            .collect();
        let shown = refused(&export(&many)).to_string();
        assert!(shown.starts_with("the export was not imported:"));
        assert!(shown.ends_with("and 10 more"), "{shown}");
    }
}
