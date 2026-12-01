//! The SQL guard against `docs/vectores/sql-guard.json`, its invariants,
//! and property tests (ADR 0052 §9.4).

use klav_core::policy::SqlClass;
use proptest::prelude::*;
use serde_json::Value;

use super::allowlist::{
    ALL_KEYWORDS, COL_NAME_NOT_FUNCTIONS, EXCLUDED, FUNCTION_ALLOWLIST, RESERVED_NOT_FUNCTIONS,
    REVIEWED_VOLATILE,
};
use super::{Classification, MAX_STATEMENT_BYTES, SqlVerb, classify, classify_bytes};

fn vectors() -> Value {
    serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/vectores/sql-guard.json"
    )))
    .expect("sql-guard.json parses")
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .expect("an array")
        .iter()
        .map(|s| s.as_str().expect("a string").to_owned())
        .collect()
}

fn sorted(list: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = list.iter().map(|s| (*s).to_owned()).collect();
    v.sort_unstable();
    v
}

fn class_name(c: SqlClass) -> &'static str {
    c.as_str()
}

#[test]
fn the_vectors_carry_the_guards_lists() {
    let v = vectors();
    assert_eq!(v["version"], 1);
    assert_eq!(
        strings(&v["function_allowlist"]),
        sorted(FUNCTION_ALLOWLIST)
    );
    assert_eq!(strings(&v["excluded"]), EXCLUDED);
    assert_eq!(
        strings(&v["reserved_not_functions"]),
        RESERVED_NOT_FUNCTIONS
    );
    assert_eq!(
        strings(&v["col_name_not_functions"]),
        COL_NAME_NOT_FUNCTIONS
    );
    assert_eq!(strings(&v["all_keywords"]), ALL_KEYWORDS);
    let volatile: Vec<(String, String)> = v["reviewed_volatile"]
        .as_array()
        .expect("an array")
        .iter()
        .map(|e| {
            (
                e["name"].as_str().expect("name").to_owned(),
                e["reason"].as_str().expect("reason").to_owned(),
            )
        })
        .collect();
    let expected: Vec<(String, String)> = REVIEWED_VOLATILE
        .iter()
        .map(|(n, r)| ((*n).to_owned(), (*r).to_owned()))
        .collect();
    assert_eq!(volatile, expected);
}

#[test]
fn every_vector_classifies_as_written() {
    let v = vectors();
    let mut failures = Vec::new();
    for case in v["cases"].as_array().expect("cases") {
        let name = case["name"].as_str().expect("name");
        let sql = case["sql"].as_str().expect("sql");
        let got = classify(sql);
        let want_verbs = strings(&case["verbs"]);
        let ok = class_name(got.class) == case["class"].as_str().expect("class")
            && got.claim_verbs() == want_verbs
            && Some(got.statements as u64) == case["statements"].as_u64()
            && Some(got.pinned) == case["pinned"].as_bool()
            && Some(got.transaction_control) == case["transaction_control"].as_bool();
        if !ok {
            failures.push(format!(
                "{name}: got {} {:?} statements={} pinned={} txn={}",
                class_name(got.class),
                got.claim_verbs(),
                got.statements,
                got.pinned,
                got.transaction_control
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn the_corpus_covers_every_class_and_the_bypasses() {
    let v = vectors();
    let cases = v["cases"].as_array().expect("cases");
    for class in SqlClass::ALL {
        assert!(
            cases.iter().any(|c| c["class"] == class.as_str()),
            "no {class} vector"
        );
    }
    let has = |name: &str| cases.iter().any(|c| c["name"] == name);
    for name in [
        "writable-cte-delete",
        "select-into",
        "select-for-update",
        "explain-analyze-delete",
        "copy-from-stdin",
        "set-config",
        "dblink-exec",
        "pg-terminate-backend",
        "query-to-xml",
        "query-to-xmlschema",
        "query-to-xml-and-xmlschema",
        "cursor-to-xml",
        "ts-stat",
        "select-nested-comment-hides-statement",
        "escape-string-continuation-breakout",
        "begin-read-write",
        "batch-select-then-drop",
    ] {
        assert!(has(name), "{name}");
    }
}

/// Every verb the guard can produce is one a claim may carry.
#[test]
fn every_verb_is_a_valid_claim_verb() {
    for verb in SqlVerb::all() {
        let text = verb.to_string();
        assert!(klav_proto::agent::pg_verb_ok(&text), "{text}");
    }
}

fn invariants(sql: &str, c: &Classification) {
    if c.class != SqlClass::Read {
        assert!(!c.verbs.is_empty(), "{sql:?}: non-read without a verb");
    }
    if c.pinned {
        assert_ne!(c.class, SqlClass::Read, "{sql:?}: pinned read");
    }
    assert!(c.verbs.len() <= super::MAX_VERBS);
    assert!(c.verbs.len() <= c.statements.max(1));
}

#[test]
fn caps_and_encodings() {
    // Over 1 MiB: unknown, even when it would be a read.
    let big = format!("SELECT '{}'", "a".repeat(MAX_STATEMENT_BYTES));
    assert_eq!(classify(&big).class, SqlClass::Unknown);
    let fits = format!("SELECT '{}'", "a".repeat(MAX_STATEMENT_BYTES - 16));
    assert_eq!(classify(&fits).class, SqlClass::Read);
    // Not UTF-8: unknown.
    assert_eq!(classify_bytes(b"SELECT '\xff'").class, SqlClass::Unknown);
    assert_eq!(classify_bytes(b"SELECT 1").class, SqlClass::Read);
}

/// Hostile shapes at the 1 MiB cap stay linear: deep parentheses, deep
/// comments, many CTEs and many calls.
#[test]
fn worst_cases_stay_fast() {
    let n = MAX_STATEMENT_BYTES / 16;
    let cases = [
        format!("SELECT {}1{}", "(".repeat(n), ")".repeat(n)),
        format!("SELECT 1 {}{}", "/*".repeat(n), "*/".repeat(n)),
        format!(
            "WITH {} SELECT 1",
            (0..n / 16)
                .map(|i| format!("c{i}(a) AS (SELECT 1)"))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        format!("SELECT {}1", "lower(".repeat(n / 8) + &")".repeat(n / 8)),
        "SELECT 1; ".repeat(n / 2),
        format!("SELECT ${}", "$".repeat(n)),
        format!("SELECT {}", "x.".repeat(n) + "f(1)"),
    ];
    for sql in &cases {
        let start = std::time::Instant::now();
        let c = classify(sql);
        invariants(sql, &c);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "{} bytes took {:?}",
            sql.len(),
            start.elapsed()
        );
    }
}

fn read_vectors() -> Vec<String> {
    vectors()["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .filter(|c| c["class"] == "read" && c["statements"].as_u64() != Some(0))
        .map(|c| c["sql"].as_str().expect("sql").to_owned())
        .collect()
}

fn non_read_vectors() -> Vec<(String, SqlClass)> {
    vectors()["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .filter(|c| c["class"] != "read")
        .map(|c| {
            (
                c["sql"].as_str().expect("sql").to_owned(),
                classify(c["sql"].as_str().expect("sql")).class,
            )
        })
        .collect()
}

/// Whitespace and comments PostgreSQL skips between tokens.
fn filler() -> impl Strategy<Value = String> {
    let piece = prop_oneof![
        Just(" ".to_owned()),
        Just("\t".to_owned()),
        Just("\n".to_owned()),
        Just("\u{c}".to_owned()),
        Just("\u{b}".to_owned()),
        "[a-zA-Z ;]{0,12}".prop_map(|s| format!("/* {s} */")),
        "[a-zA-Z ;]{0,12}".prop_map(|s| format!("/* a /* {s} */ b */")),
        "[a-zA-Z ;]{0,12}".prop_map(|s| format!("-- {s}\n")),
    ];
    proptest::collection::vec(piece, 1..4).prop_map(|v| v.concat())
}

/// Replaces each single space outside quotes in `sql` with filler. The
/// vectors' quoted parts hold no lone space that matters to this: spaces
/// are only replaced where the lexer would skip them.
fn respace(sql: &str, fill: &[String]) -> String {
    let mut out = String::new();
    let mut quote: Option<char> = None;
    let mut k = 0;
    for ch in sql.chars() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => {}
            None if ch == '\'' || ch == '"' || ch == '$' => quote = Some(ch),
            None => {}
        }
        if ch == ' ' && quote.is_none() {
            out.push_str(&fill[k % fill.len()]);
            k += 1;
        } else {
            out.push(ch);
        }
    }
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn never_panics_on_any_text(s in any::<String>()) {
        let c = classify(&s);
        invariants(&s, &c);
    }

    #[test]
    fn never_panics_on_any_bytes(b in proptest::collection::vec(any::<u8>(), 0..256)) {
        let _ = classify_bytes(&b);
    }

    #[test]
    fn never_panics_on_sql_shaped_text(s in "[a-zA-Z0-9_ ;,.()'\"$\\\\/*&:=+\n-]{0,80}") {
        let c = classify(&s);
        invariants(&s, &c);
    }

    /// Comments and whitespace never lower a class.
    #[test]
    fn filler_keeps_reads_reads(fill in proptest::collection::vec(filler(), 1..6)) {
        for sql in read_vectors() {
            if sql.contains('\n') || sql.contains("--") {
                continue;
            }
            let wrapped = format!("{}{}{}", fill[0], respace(&sql, &fill), fill[fill.len() - 1]);
            prop_assert_eq!(classify(&wrapped).class, SqlClass::Read, "{:?}", wrapped);
        }
    }

    #[test]
    fn filler_never_lowers_a_class(fill in proptest::collection::vec(filler(), 1..6)) {
        for (sql, class) in non_read_vectors() {
            if sql.contains('\n') || sql.contains("--") || class == SqlClass::Unknown {
                continue;
            }
            let wrapped = format!("{}{}", respace(&sql, &fill), fill[0]);
            prop_assert!(classify(&wrapped).class >= class, "{:?}", wrapped);
        }
    }

    /// A write after any read, outside quotes, is never a read.
    #[test]
    fn an_appended_write_is_never_read(
        pick in 0usize..64,
        write in prop_oneof![
            Just("DELETE FROM users"),
            Just("DROP TABLE users"),
            Just("UPDATE users SET name = 'x'"),
            Just("SET ROLE postgres"),
            Just("SELECT pg_terminate_backend(1)"),
            Just("COPY users FROM PROGRAM 'id'"),
        ],
        sep in prop_oneof![Just(";"), Just(";\n"), Just("; /* x */ ")],
    ) {
        let reads = read_vectors();
        let sql = format!("{}{sep}{write}", reads[pick % reads.len()]);
        let c = classify(&sql);
        // A read vector that ends in a line comment swallows the write: then
        // PostgreSQL doesn't run it either.
        if !reads[pick % reads.len()].contains("--") {
            prop_assert_ne!(c.class, SqlClass::Read, "{:?}", sql);
        }
    }

    /// An unclosed string, quote, comment or dollar quote after a read is
    /// `unknown`.
    #[test]
    fn unclosed_tails_are_unknown(
        pick in 0usize..64,
        tail in prop_oneof![Just(" '"), Just(" E'"), Just(" \""), Just(" /*"), Just(" $q$"), Just(" U&'")],
        rest in "[a-zA-Z ;]{0,20}",
    ) {
        let reads = read_vectors();
        let base = &reads[pick % reads.len()];
        if base.contains("--") {
            return Ok(());
        }
        let sql = format!("{base}{tail}{rest}");
        prop_assert_eq!(classify(&sql).class, SqlClass::Unknown, "{:?}", sql);
    }

    /// Any text inside a string, a dollar quote or a comment is data.
    #[test]
    fn quoted_content_is_data(s in "[^\u{0}]{0,40}") {
        let single = format!("SELECT '{}'", s.replace('\'', "''"));
        prop_assert_eq!(classify(&single).class, SqlClass::Read, "{:?}", single);
        if !s.contains("$z") {
            let dollar = format!("SELECT $z${s}$z$");
            prop_assert_eq!(classify(&dollar).class, SqlClass::Read, "{:?}", dollar);
        }
        let escaped = format!("SELECT E'{}'", s.replace('\\', "\\\\").replace('\'', "\\'"));
        prop_assert_eq!(classify(&escaped).class, SqlClass::Read, "{:?}", escaped);
        let ident = format!("SELECT 1 AS \"{}\"", s.replace('"', "\"\""));
        if !s.is_empty() {
            prop_assert_eq!(classify(&ident).class, SqlClass::Read, "{:?}", ident);
        }
        let comment = format!("SELECT 1 /* {} */", s.replace(['*', '/'], ""));
        prop_assert_eq!(classify(&comment).class, SqlClass::Read, "{:?}", comment);
    }
}

/// ADR 0052 §9.3, per-transaction Layer A: only one lone statement of
/// transaction control gets a kind the session may act on; a batch,
/// `AND CHAIN`, two-phase commit and `ABORT` are `Other`.
#[test]
fn transaction_control_kinds() {
    use super::classify::{TxnControl, txn_control};
    for (sql, want) in [
        ("BEGIN", TxnControl::Begin),
        ("begin work;", TxnControl::Begin),
        ("BEGIN READ ONLY", TxnControl::Begin),
        (
            "START TRANSACTION ISOLATION LEVEL SERIALIZABLE",
            TxnControl::Begin,
        ),
        ("COMMIT", TxnControl::End),
        ("END TRANSACTION", TxnControl::End),
        ("ROLLBACK", TxnControl::End),
        ("COMMIT AND NO CHAIN", TxnControl::End),
        ("/* x */ commit ;", TxnControl::End),
        ("SAVEPOINT s", TxnControl::Savepoint),
        ("RELEASE SAVEPOINT s", TxnControl::Savepoint),
        ("ROLLBACK TO SAVEPOINT s", TxnControl::Savepoint),
        ("ROLLBACK WORK TO s", TxnControl::Savepoint),
        ("COMMIT AND CHAIN", TxnControl::Other),
        ("ROLLBACK AND CHAIN", TxnControl::Other),
        ("END AND CHAIN", TxnControl::Other),
        ("COMMIT PREPARED 'x'", TxnControl::Other),
        ("PREPARE TRANSACTION 'x'", TxnControl::Other),
        ("ABORT", TxnControl::Other),
        ("COMMIT; SELECT 1", TxnControl::Other),
        ("BEGIN; SELECT 1", TxnControl::Other),
        ("SELECT 1; COMMIT", TxnControl::Other),
        ("COMMIT; COMMIT", TxnControl::Other),
        ("'unterminated", TxnControl::Other),
    ] {
        assert_eq!(txn_control(sql.as_bytes()), want, "{sql}");
    }
    assert_eq!(txn_control(&[0xff, 0xfe]), TxnControl::Other);
}
