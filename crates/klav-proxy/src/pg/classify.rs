//! Layer B of the Postgres guard (ADR 0052 §9.4): the class of a statement
//! text, strict and fail-closed.
//!
//! A statement is `read` only when every rule of §9.4 holds. Everything is
//! decided on the tokens of [`super::lex`]: no grammar, no recursion
//! beyond one level for `EXPLAIN` and `COPY (…)`, and linear in the input.

use std::fmt;

use klav_core::policy::SqlClass;

use super::allowlist::{
    col_name_not_function, function_allowed, is_keyword, reserved_not_function,
};
use super::lex::{Tok, lex};

/// The largest statement text the guard classifies (ADR 0052 §9.5, §13
/// #13). A longer one is `unknown`.
pub const MAX_STATEMENT_BYTES: usize = 1 << 20;

/// The most verbs a classification carries, as `Claims.pg_verbs` allows.
pub const MAX_VERBS: usize = 8;

/// What the guard decided about a statement text (a Simple Query's string
/// or a `Parse`'s).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classification {
    /// The most restrictive class of its statements (`SqlClass`'s order).
    /// Zero statements (empty or comment-only text) is `read`.
    pub class: SqlClass,
    /// The leading verb of each statement, first [`MAX_VERBS`], from a
    /// closed vocabulary. Never empty unless `class` is `read`.
    pub verbs: Vec<SqlVerb>,
    /// How many non-empty statements the text holds (0 when it can't be
    /// lexed). A `Parse` with more than one is a protocol error (§9.4).
    pub statements: usize,
    /// It touches a setting the proxy owns (§9.3 rule 1): refused, and
    /// never approvable, whatever `class` says.
    pub pinned: bool,
    /// It holds transaction control (`BEGIN`, `COMMIT`, `SAVEPOINT`,
    /// `PREPARE TRANSACTION`, …), which an approved write may not (§9.3).
    pub transaction_control: bool,
}

impl Classification {
    /// The verbs as `Claims.pg_verbs` carries them.
    pub fn claim_verbs(&self) -> Vec<String> {
        self.verbs.iter().map(SqlVerb::to_string).collect()
    }

    fn unlexable() -> Self {
        Classification {
            class: SqlClass::Unknown,
            verbs: vec![SqlVerb::lead(Lead::Unknown)],
            statements: 0,
            pinned: false,
            transaction_control: false,
        }
    }
}

/// A statement's leading verb for the approval card and the audit log
/// (ADR 0052 §9.6, T294): words from fixed lists, never text from the
/// statement, so it can't carry data. Each passes
/// `klav_proto::agent::pg_verb_ok`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SqlVerb {
    lead: Lead,
    object: Option<Object>,
}

impl SqlVerb {
    fn lead(lead: Lead) -> Self {
        SqlVerb { lead, object: None }
    }

    /// Every verb the guard can produce, for tests.
    pub fn all() -> Vec<SqlVerb> {
        let mut out: Vec<SqlVerb> = Lead::ALL.iter().map(|&l| SqlVerb::lead(l)).collect();
        for lead in [Lead::Create, Lead::Alter, Lead::Drop, Lead::Refresh] {
            for &object in Object::ALL {
                out.push(SqlVerb {
                    lead,
                    object: Some(object),
                });
            }
        }
        out
    }
}

impl fmt::Display for SqlVerb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.lead.as_str())?;
        if let Some(o) = self.object {
            write!(f, " {}", o.as_str())?;
        }
        Ok(())
    }
}

macro_rules! vocabulary {
    ($name:ident { $($variant:ident => $text:literal,)* }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum $name { $($variant,)* }
        impl $name {
            const ALL: &'static [$name] = &[$($name::$variant,)*];
            const fn as_str(self) -> &'static str {
                match self { $($name::$variant => $text,)* }
            }
        }
    };
}

vocabulary!(Lead {
    Select => "SELECT",
    Values => "VALUES",
    Table => "TABLE",
    With => "WITH",
    Show => "SHOW",
    Explain => "EXPLAIN",
    ExplainAnalyze => "EXPLAIN ANALYZE",
    Begin => "BEGIN",
    StartTransaction => "START TRANSACTION",
    Commit => "COMMIT",
    End => "END",
    Rollback => "ROLLBACK",
    Savepoint => "SAVEPOINT",
    Release => "RELEASE",
    Abort => "ABORT",
    PrepareTransaction => "PREPARE TRANSACTION",
    CommitPrepared => "COMMIT PREPARED",
    RollbackPrepared => "ROLLBACK PREPARED",
    Insert => "INSERT",
    Update => "UPDATE",
    Delete => "DELETE",
    Merge => "MERGE",
    CopyTo => "COPY TO",
    CopyFrom => "COPY FROM",
    Copy => "COPY",
    Create => "CREATE",
    Alter => "ALTER",
    Drop => "DROP",
    Truncate => "TRUNCATE",
    Comment => "COMMENT",
    Reindex => "REINDEX",
    Cluster => "CLUSTER",
    Vacuum => "VACUUM",
    Analyze => "ANALYZE",
    Refresh => "REFRESH",
    Grant => "GRANT",
    Revoke => "REVOKE",
    SecurityLabel => "SECURITY LABEL",
    Do => "DO",
    Call => "CALL",
    Lock => "LOCK",
    Load => "LOAD",
    Checkpoint => "CHECKPOINT",
    ReassignOwned => "REASSIGN OWNED",
    ImportForeignSchema => "IMPORT FOREIGN SCHEMA",
    Prepare => "PREPARE",
    Execute => "EXECUTE",
    Deallocate => "DEALLOCATE",
    Listen => "LISTEN",
    Notify => "NOTIFY",
    Unlisten => "UNLISTEN",
    Discard => "DISCARD",
    Set => "SET",
    Reset => "RESET",
    Declare => "DECLARE",
    Fetch => "FETCH",
    Move => "MOVE",
    Close => "CLOSE",
    Unknown => "UNKNOWN",
});

vocabulary!(Object {
    Table => "TABLE",
    Index => "INDEX",
    View => "VIEW",
    MaterializedView => "MATERIALIZED VIEW",
    Schema => "SCHEMA",
    Sequence => "SEQUENCE",
    Function => "FUNCTION",
    Procedure => "PROCEDURE",
    Trigger => "TRIGGER",
    EventTrigger => "EVENT TRIGGER",
    Type => "TYPE",
    Domain => "DOMAIN",
    Extension => "EXTENSION",
    Database => "DATABASE",
    Role => "ROLE",
    User => "USER",
    Group => "GROUP",
    Policy => "POLICY",
    Rule => "RULE",
    Aggregate => "AGGREGATE",
    Operator => "OPERATOR",
    Collation => "COLLATION",
    Cast => "CAST",
    Server => "SERVER",
    ForeignTable => "FOREIGN TABLE",
    Publication => "PUBLICATION",
    Subscription => "SUBSCRIPTION",
    Tablespace => "TABLESPACE",
    Statistics => "STATISTICS",
    Language => "LANGUAGE",
    DefaultPrivileges => "DEFAULT PRIVILEGES",
    Owned => "OWNED",
    System => "SYSTEM",
});

/// Settings the proxy owns (ADR 0052 §9.3 rule 1). `statement_timeout` is
/// here whatever the value: the guard does not read values, and a value
/// it can't prove to be within the cap counts as beyond it.
const PINNED_SETTINGS: &[&str] = &[
    "client_encoding",
    "default_transaction_read_only",
    "role",
    "search_path",
    "session_authorization",
    "standard_conforming_strings",
    "statement_timeout",
    "transaction_read_only",
];

/// One statement's verdict.
struct Verdict {
    class: SqlClass,
    verb: SqlVerb,
    pinned: bool,
    transaction_control: bool,
}

impl Verdict {
    fn new(class: SqlClass, lead: Lead) -> Self {
        Verdict {
            class,
            verb: SqlVerb::lead(lead),
            pinned: false,
            transaction_control: false,
        }
    }

    fn txn(mut self) -> Self {
        self.transaction_control = true;
        self
    }

    fn pinned(mut self) -> Self {
        self.pinned = true;
        // Refused whatever happens; never let a pinned statement look like
        // a read.
        self.class = self.class.max(SqlClass::Unknown);
        self
    }
}

/// Classifies a statement text received as bytes: it must be UTF-8
/// (`client_encoding` is pinned to `UTF8`).
pub fn classify_bytes(sql: &[u8]) -> Classification {
    match std::str::from_utf8(sql) {
        Ok(s) => classify(s),
        Err(_) => Classification::unlexable(),
    }
}

/// Classifies a statement text: one statement or a batch split on `;`.
pub fn classify(sql: &str) -> Classification {
    if sql.len() > MAX_STATEMENT_BYTES {
        return Classification::unlexable();
    }
    let Ok(toks) = lex(sql) else {
        return Classification::unlexable();
    };
    let Some(matching) = match_parens(&toks) else {
        // Unbalanced parentheses never run; a guess here could hide a
        // statement boundary.
        return Classification::unlexable();
    };
    let mut out = Classification {
        class: SqlClass::Read,
        verbs: Vec::new(),
        statements: 0,
        pinned: false,
        transaction_control: false,
    };
    let mut start = 0;
    for end in toks
        .iter()
        .enumerate()
        .filter(|(_, t)| **t == Tok::Semi)
        .map(|(k, _)| k)
        .chain(std::iter::once(toks.len()))
    {
        if end > start {
            let v = statement(&toks, &matching, start, end, true);
            out.class = out.class.max(v.class);
            out.pinned |= v.pinned;
            out.transaction_control |= v.transaction_control;
            if out.verbs.len() < MAX_VERBS {
                out.verbs.push(v.verb);
            }
            out.statements += 1;
        }
        start = end + 1;
    }
    out
}

/// What a text holding transaction control does to a transaction block,
/// for the per-transaction mode of Layer A (ADR 0052 §9.3): only a text
/// that is exactly one such statement gets a kind other than
/// [`TxnControl::Other`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TxnControl {
    /// `BEGIN` or `START TRANSACTION`, alone.
    Begin,
    /// `COMMIT`, `END` or `ROLLBACK` (without `AND CHAIN`), alone.
    End,
    /// `SAVEPOINT`, `RELEASE` or `ROLLBACK TO`, alone.
    Savepoint,
    /// Anything else: several statements, `AND CHAIN` (whose new
    /// transaction keeps read-only but drops `SET LOCAL`), two-phase
    /// commit, `ABORT`, or a text that does not lex.
    Other,
}

/// The kind of a statement text's transaction control (see
/// [`TxnControl`]). Callers ask only for texts whose classification says
/// `transaction_control`.
pub(crate) fn txn_control(sql: &[u8]) -> TxnControl {
    let Ok(sql) = std::str::from_utf8(sql) else {
        return TxnControl::Other;
    };
    let Ok(toks) = lex(sql) else {
        return TxnControl::Other;
    };
    let mut parts = toks.split(|t| *t == Tok::Semi).filter(|s| !s.is_empty());
    let (Some(t), None) = (parts.next(), parts.next()) else {
        return TxnControl::Other;
    };
    // `AND NO CHAIN` is the default; `AND CHAIN` is not.
    let chains =
        (0..t.len()).any(|i| is_word(t.get(i), "chain") && !(i > 0 && is_word(t.get(i - 1), "no")));
    match word(t.first()) {
        Some("begin") => TxnControl::Begin,
        Some("start") if is_word(t.get(1), "transaction") => TxnControl::Begin,
        Some("savepoint" | "release") => TxnControl::Savepoint,
        Some("rollback") if is_word(t.get(1), "to") => TxnControl::Savepoint,
        Some("rollback")
            if matches!(word(t.get(1)), Some("work" | "transaction"))
                && is_word(t.get(2), "to") =>
        {
            TxnControl::Savepoint
        }
        Some("commit" | "end" | "rollback") if !chains && !is_word(t.get(1), "prepared") => {
            TxnControl::End
        }
        _ => TxnControl::Other,
    }
}

/// For each `(`, the index of its `)` (and the reverse); `None` when they
/// don't balance within each statement. `usize::MAX` for other tokens.
fn match_parens(toks: &[Tok]) -> Option<Vec<usize>> {
    let mut matching = vec![usize::MAX; toks.len()];
    let mut stack = Vec::new();
    for (k, t) in toks.iter().enumerate() {
        match t {
            Tok::LParen => stack.push(k),
            Tok::RParen => {
                let open = stack.pop()?;
                matching[open] = k;
                matching[k] = open;
            }
            Tok::Semi if !stack.is_empty() => return None,
            _ => {}
        }
    }
    stack.is_empty().then_some(matching)
}

fn word(t: Option<&Tok>) -> Option<&str> {
    match t {
        Some(Tok::Word(w)) => Some(w.as_str()),
        _ => None,
    }
}

fn is_word(t: Option<&Tok>, w: &str) -> bool {
    word(t) == Some(w)
}

/// One statement, `toks[a..b]`. `outer` is false inside `EXPLAIN` or
/// `COPY (…)`, where a nested `EXPLAIN` or `COPY` is `unknown` (one level,
/// never recursion).
fn statement(toks: &[Tok], m: &[usize], a: usize, b: usize, outer: bool) -> Verdict {
    let t = &toks[..b];
    let w0 = word(t.get(a));
    let mut v = match w0 {
        Some("select" | "values" | "table" | "with" | "show") => {
            let lead = match w0 {
                Some("select") => Lead::Select,
                Some("values") => Lead::Values,
                Some("table") => Lead::Table,
                Some("with") => Lead::With,
                _ => Lead::Show,
            };
            Verdict::new(SqlClass::Read, lead)
        }
        None if t.get(a) == Some(&Tok::LParen) => {
            // `(SELECT …) UNION (SELECT …)`.
            let mut k = a;
            while t.get(k) == Some(&Tok::LParen) {
                k += 1;
            }
            match word(t.get(k)) {
                Some("select") => Verdict::new(SqlClass::Read, Lead::Select),
                Some("values") => Verdict::new(SqlClass::Read, Lead::Values),
                Some("table") => Verdict::new(SqlClass::Read, Lead::Table),
                Some("with") => Verdict::new(SqlClass::Read, Lead::With),
                _ => Verdict::new(SqlClass::Unknown, Lead::Unknown),
            }
        }
        Some("explain") if outer => return explain(toks, m, a, b),
        Some("copy") if outer => return copy(toks, m, a, b),
        Some("begin") => transaction_start(t, a + 1, Lead::Begin),
        Some("start") if is_word(t.get(a + 1), "transaction") => {
            transaction_start(t, a + 2, Lead::StartTransaction)
        }
        Some("commit" | "end") => {
            let lead = if w0 == Some("end") {
                Lead::End
            } else {
                Lead::Commit
            };
            if is_word(t.get(a + 1), "prepared") {
                Verdict::new(SqlClass::Unknown, Lead::CommitPrepared).txn()
            } else if only_words(t, a + 1, &["work", "transaction", "and", "no", "chain"]) {
                Verdict::new(SqlClass::Read, lead).txn()
            } else {
                Verdict::new(SqlClass::Unknown, lead).txn()
            }
        }
        Some("rollback") => {
            if is_word(t.get(a + 1), "prepared") {
                Verdict::new(SqlClass::Unknown, Lead::RollbackPrepared).txn()
            } else if names_only(t, a + 1) {
                Verdict::new(SqlClass::Read, Lead::Rollback).txn()
            } else {
                Verdict::new(SqlClass::Unknown, Lead::Rollback).txn()
            }
        }
        Some("savepoint" | "release") => {
            let lead = if w0 == Some("release") {
                Lead::Release
            } else {
                Lead::Savepoint
            };
            let class = if names_only(t, a + 1) {
                SqlClass::Read
            } else {
                SqlClass::Unknown
            };
            Verdict::new(class, lead).txn()
        }
        Some("abort") => Verdict::new(SqlClass::Unknown, Lead::Abort).txn(),
        Some("prepare") if is_word(t.get(a + 1), "transaction") => {
            Verdict::new(SqlClass::Unknown, Lead::PrepareTransaction).txn()
        }
        Some("set") => set(t, a + 1),
        Some("reset") => {
            let v = Verdict::new(SqlClass::Unknown, Lead::Reset);
            if reset_target_pinned(t, a + 1) {
                v.pinned()
            } else {
                v
            }
        }
        Some("discard") => {
            let v = Verdict::new(SqlClass::Unknown, Lead::Discard);
            // DISCARD ALL runs RESET ALL.
            if is_word(t.get(a + 1), "all") {
                v.pinned()
            } else {
                v
            }
        }
        Some("insert") => Verdict::new(SqlClass::Write, Lead::Insert),
        Some("update") => Verdict::new(SqlClass::Write, Lead::Update),
        Some("delete") => Verdict::new(SqlClass::Write, Lead::Delete),
        Some("merge") => Verdict::new(SqlClass::Write, Lead::Merge),
        Some("create" | "alter" | "drop") => schema_change(t, m, a),
        Some("refresh") => {
            let object = object_at(t, a + 1).map(|(o, _)| o);
            Verdict {
                verb: SqlVerb {
                    lead: Lead::Refresh,
                    object,
                },
                ..Verdict::new(SqlClass::Ddl, Lead::Refresh)
            }
        }
        Some("truncate") => Verdict::new(SqlClass::Ddl, Lead::Truncate),
        Some("comment") => Verdict::new(SqlClass::Ddl, Lead::Comment),
        Some("reindex") => Verdict::new(SqlClass::Ddl, Lead::Reindex),
        Some("cluster") => Verdict::new(SqlClass::Ddl, Lead::Cluster),
        Some("vacuum") => Verdict::new(SqlClass::Ddl, Lead::Vacuum),
        Some("analyze" | "analyse") => Verdict::new(SqlClass::Ddl, Lead::Analyze),
        Some("grant") => Verdict::new(SqlClass::Admin, Lead::Grant),
        Some("revoke") => Verdict::new(SqlClass::Admin, Lead::Revoke),
        Some("security") => Verdict::new(SqlClass::Admin, Lead::SecurityLabel),
        Some("do") => Verdict::new(SqlClass::Admin, Lead::Do),
        Some("call") => Verdict::new(SqlClass::Admin, Lead::Call),
        Some("lock") => Verdict::new(SqlClass::Admin, Lead::Lock),
        Some("load") => Verdict::new(SqlClass::Admin, Lead::Load),
        Some("checkpoint") => Verdict::new(SqlClass::Admin, Lead::Checkpoint),
        Some("reassign") => Verdict::new(SqlClass::Admin, Lead::ReassignOwned),
        Some("import") => Verdict::new(SqlClass::Admin, Lead::ImportForeignSchema),
        Some("prepare") => Verdict::new(SqlClass::Unknown, Lead::Prepare),
        Some("execute") => Verdict::new(SqlClass::Unknown, Lead::Execute),
        Some("deallocate") => Verdict::new(SqlClass::Unknown, Lead::Deallocate),
        Some("listen") => Verdict::new(SqlClass::Unknown, Lead::Listen),
        Some("notify") => Verdict::new(SqlClass::Unknown, Lead::Notify),
        Some("unlisten") => Verdict::new(SqlClass::Unknown, Lead::Unlisten),
        Some("declare") => Verdict::new(SqlClass::Unknown, Lead::Declare),
        Some("fetch") => Verdict::new(SqlClass::Unknown, Lead::Fetch),
        Some("move") => Verdict::new(SqlClass::Unknown, Lead::Move),
        Some("close") => Verdict::new(SqlClass::Unknown, Lead::Close),
        _ => Verdict::new(SqlClass::Unknown, Lead::Unknown),
    };
    // The token rules hold for every statement, whatever its verb: they
    // can only make it stricter. The function allowlist is a rule of
    // reads (§9.4), and it holds for writes too, so a lease on `INSERT`
    // never covers `INSERT … SELECT pg_terminate_backend(…)`. Schema and
    // admin statements keep their verb's class: their grammar is not
    // expressions, and they ask unless a lease covers them (the one that
    // runs a query, `CREATE TABLE … AS`, is checked in `schema_change`).
    let check_calls = v.class <= SqlClass::Write;
    let (class, pinned) = token_rules(toks, m, a, b, check_calls);
    v.class = v.class.max(class);
    if pinned {
        v = v.pinned();
    }
    v
}

/// The rules of §9.4 that look at every token outside strings, comments
/// and quoted identifiers: data-modifying words, row locks, and function
/// calls off the allowlist. Returns the class they force and whether a
/// call touches a pinned setting (`set_config`).
fn token_rules(
    toks: &[Tok],
    m: &[usize],
    a: usize,
    b: usize,
    check_calls: bool,
) -> (SqlClass, bool) {
    let t = &toks[..b];
    let mut class = SqlClass::Read;
    let mut pinned = false;
    let ctes = if check_calls {
        cte_names(t, m, a)
    } else {
        Vec::new()
    };
    for k in a..b {
        if let Tok::Word(w) = &t[k] {
            match w.as_str() {
                "insert" | "update" | "delete" | "merge" | "into" => {
                    class = class.max(SqlClass::Write);
                }
                // FOR UPDATE is caught by `update`; FOR SHARE and FOR KEY
                // SHARE here.
                "for"
                    if is_word(t.get(k + 1), "share")
                        || (is_word(t.get(k + 1), "key") && is_word(t.get(k + 2), "share")) =>
                {
                    class = class.max(SqlClass::Write);
                }
                _ => {}
            }
        }
        if t.get(k + 1) != Some(&Tok::LParen) || !matches!(t[k], Tok::Word(_) | Tok::QIdent { .. })
        {
            continue;
        }
        // `set_config(` changes a setting, maybe a pinned one: refused in
        // any statement, whatever the call shape (§9.3 rule 1).
        // A `U&"…"` name isn't decoded, so it may spell `set_config`.
        let name_is_set_config = match &t[k] {
            Tok::Word(w) => w == "set_config",
            Tok::QIdent {
                text,
                unicode: false,
            } => text == "set_config",
            Tok::QIdent { unicode: true, .. } => true,
            _ => false,
        };
        if name_is_set_config {
            pinned = true;
            class = class.max(SqlClass::Unknown);
        }
        if !check_calls {
            continue;
        }
        // `OPERATOR(schema.op)` names an operator by schema, the one way
        // to reach a user's operator explicitly: not a read.
        if matches!(&t[k], Tok::Word(w) if w == "operator") {
            class = class.max(SqlClass::Unknown);
            continue;
        }
        // `k` names something followed by `(`. Its qualified chain starts
        // at `start` (`a.b.c(`).
        let mut start = k;
        while start >= a + 2
            && t[start - 1] == Tok::Dot
            && matches!(t[start - 2], Tok::Word(_) | Tok::QIdent { .. })
        {
            start -= 2;
        }
        if ctes.get(k - a).copied().unwrap_or(false) || !is_call(t, a, start, k) {
            continue;
        }
        match called_function(t, start, k) {
            Some(name) if name != "set_config" && function_allowed(name) => {}
            _ => class = class.max(SqlClass::Unknown),
        }
    }
    (class, pinned)
}

/// Whether the name `t[start..=k]`, followed by `(`, is a function call.
/// It isn't only where PostgreSQL can't read it as one; in doubt, it is.
fn is_call(t: &[Tok], a: usize, start: usize, k: usize) -> bool {
    let prev = if start > a { t.get(start - 1) } else { None };
    // After an operand (a name, a constant, `)` or `]`), a call can't
    // start: `FROM t x(a, b)`, `count(*) OVER (`, `) FILTER (`, `a JOIN (`.
    let after_operand = match prev {
        Some(Tok::Word(w)) => !is_keyword(w),
        Some(
            Tok::QIdent { .. }
            | Tok::Str { .. }
            | Tok::Num
            | Tok::Param
            | Tok::RParen
            | Tok::RBracket,
        ) => true,
        _ => false,
    };
    // `AS t(a, b)`, `CAST(x AS numeric(10, 2))`, `x::varchar(10)`, and a
    // table with its columns: `INSERT INTO t (a, b)`.
    let after_as_or_cast = is_word(prev, "as") || is_word(prev, "into") || prev == Some(&Tok::Cast);
    if after_operand || after_as_or_cast {
        return false;
    }
    if start != k {
        // Qualified: always a call.
        return true;
    }
    let Tok::Word(w) = &t[k] else {
        // A quoted name is a call.
        return true;
    };
    let prev_word = word(prev);
    let prev2_word = if start > a + 1 {
        word(t.get(start - 2))
    } else {
        None
    };
    let grammar = reserved_not_function(w)
        || col_name_not_function(w)
        || match w.as_str() {
            "join" => matches!(
                prev_word,
                Some("left" | "right" | "full" | "inner" | "cross" | "outer" | "natural")
            ),
            "like" | "ilike" => prev_word == Some("not"),
            "by" => matches!(prev_word, Some("group" | "order" | "partition")),
            "zone" => prev_word == Some("time"),
            "varying" => matches!(prev_word, Some("character" | "char" | "bit" | "nchar")),
            "sets" => prev_word == Some("grouping"),
            "rollup" | "cube" => prev_word == Some("by") && prev2_word == Some("group"),
            // `ON CONFLICT (col)`, `MERGE … THEN INSERT (cols)`.
            "conflict" => prev_word == Some("on"),
            "insert" => prev_word == Some("then"),
            _ => false,
        };
    !grammar
}

/// The function a call names, when the guard can name it: unqualified, or
/// qualified exactly as `pg_catalog`. A `U&"…"` name never matches.
fn called_function(t: &[Tok], start: usize, k: usize) -> Option<&str> {
    let name = match &t[k] {
        Tok::Word(w) => w.as_str(),
        Tok::QIdent {
            text,
            unicode: false,
        } => text.as_str(),
        _ => return None,
    };
    match k - start {
        0 => Some(name),
        2 => {
            let schema = match &t[start] {
                Tok::Word(w) => w.as_str(),
                Tok::QIdent {
                    text,
                    unicode: false,
                } => text.as_str(),
                _ => return None,
            };
            (schema == "pg_catalog").then_some(name)
        }
        _ => None,
    }
}

/// The tokens that name a CTE with a column list (`WITH t(a, b) AS (…)`),
/// found by walking each `WITH` list from its `WITH`: `name [(cols)] AS
/// [NOT] [MATERIALIZED] (body)`, then `,` and the next, until anything
/// else. A `WITH` that doesn't start such a list (`WITH ORDINALITY`,
/// `WITH TIME ZONE`) marks nothing.
fn cte_names(t: &[Tok], m: &[usize], a: usize) -> Vec<bool> {
    let mut out = vec![false; t.len() - a];
    for w in a..t.len() {
        if !is_word(t.get(w), "with") {
            continue;
        }
        let mut k = w + 1;
        if is_word(t.get(k), "recursive") {
            k += 1;
        }
        loop {
            let name = k;
            let named = match t.get(k) {
                Some(Tok::Word(x)) => !reserved_not_function(x),
                Some(Tok::QIdent { .. }) => true,
                _ => false,
            };
            if !named {
                break;
            }
            k += 1;
            let has_cols = t.get(k) == Some(&Tok::LParen);
            if has_cols {
                k = m[k] + 1;
            }
            if !is_word(t.get(k), "as") {
                break;
            }
            k += 1;
            if is_word(t.get(k), "not") {
                k += 1;
            }
            let materialized = is_word(t.get(k), "materialized").then_some(k);
            if materialized.is_some() {
                k += 1;
            }
            if t.get(k) != Some(&Tok::LParen) {
                break;
            }
            if has_cols {
                out[name - a] = true;
            }
            // `AS NOT MATERIALIZED (`: the word before the body is grammar.
            if let Some(w) = materialized {
                out[w - a] = true;
            }
            k = m[k] + 1;
            if t.get(k) != Some(&Tok::Comma) {
                break;
            }
            k += 1;
        }
    }
    out
}

/// Whether `t[k..]` is only words from `allowed` and commas.
fn only_words(t: &[Tok], k: usize, allowed: &[&str]) -> bool {
    t[k.min(t.len())..].iter().all(|x| match x {
        Tok::Word(w) => allowed.contains(&w.as_str()),
        Tok::Comma => true,
        _ => false,
    })
}

/// Whether `t[k..]` is only names (words or quoted identifiers): the tail
/// of `ROLLBACK TO SAVEPOINT s`, `RELEASE s`.
fn names_only(t: &[Tok], k: usize) -> bool {
    t[k.min(t.len())..]
        .iter()
        .all(|x| matches!(x, Tok::Word(_) | Tok::QIdent { .. }))
}

/// `BEGIN` or `START TRANSACTION` and its modes, from `k`. `READ WRITE`
/// is the proxy's (§9.3): pinned.
fn transaction_start(t: &[Tok], k: usize, lead: Lead) -> Verdict {
    const MODES: &[&str] = &[
        "work",
        "transaction",
        "isolation",
        "level",
        "serializable",
        "repeatable",
        "read",
        "committed",
        "uncommitted",
        "only",
        "write",
        "not",
        "deferrable",
    ];
    let v = if only_words(t, k, MODES) {
        Verdict::new(SqlClass::Read, lead).txn()
    } else {
        Verdict::new(SqlClass::Unknown, lead).txn()
    };
    if read_write(t, k) { v.pinned() } else { v }
}

fn read_write(t: &[Tok], k: usize) -> bool {
    (k..t.len()).any(|i| is_word(t.get(i), "read") && is_word(t.get(i + 1), "write"))
}

/// Whether a setting name token is one the proxy owns. A `U&"…"` name
/// can't be read, so it counts as one.
fn setting_pinned(t: Option<&Tok>, next: Option<&Tok>) -> bool {
    let name = match t {
        Some(Tok::Word(w)) => w.to_ascii_lowercase(),
        Some(Tok::QIdent {
            text,
            unicode: false,
        }) => text.to_ascii_lowercase(),
        Some(Tok::QIdent { unicode: true, .. }) => return true,
        _ => return false,
    };
    // `a.b` is a custom setting, never one of these.
    next != Some(&Tok::Dot) && PINNED_SETTINGS.contains(&name.as_str())
}

/// `SET …` from `k` (after `SET`).
fn set(t: &[Tok], mut k: usize) -> Verdict {
    let v = Verdict::new(SqlClass::Unknown, Lead::Set);
    if is_word(t.get(k), "session")
        && matches!(
            word(t.get(k + 1)),
            Some("authorization" | "characteristics")
        )
    {
        return v.pinned();
    }
    if matches!(word(t.get(k)), Some("session" | "local")) {
        k += 1;
    }
    let pinned = match word(t.get(k)) {
        Some("role" | "schema" | "names") => true,
        Some("session") => is_word(t.get(k + 1), "authorization"),
        Some("transaction") => read_write(t, k),
        Some("time") if is_word(t.get(k + 1), "zone") => false,
        _ => setting_pinned(t.get(k), t.get(k + 1)),
    };
    if pinned { v.pinned() } else { v }
}

/// Whether `RESET …` from `k` (after `RESET`) resets a pinned setting.
fn reset_target_pinned(t: &[Tok], k: usize) -> bool {
    match word(t.get(k)) {
        Some("all" | "role") => true,
        Some("session") => is_word(t.get(k + 1), "authorization"),
        _ => setting_pinned(t.get(k), t.get(k + 1)),
    }
}

/// The object type at `k` (after `CREATE`, `ALTER`, `DROP` or `REFRESH`
/// and their modifiers): the object and the index past it.
fn object_at(t: &[Tok], mut k: usize) -> Option<(Object, usize)> {
    const MODIFIERS: &[&str] = &[
        "or",
        "replace",
        "temp",
        "temporary",
        "unlogged",
        "global",
        "local",
        "unique",
        "trusted",
        "procedural",
        "recursive",
        "constraint",
    ];
    while word(t.get(k)).is_some_and(|w| MODIFIERS.contains(&w)) {
        k += 1;
    }
    let two = match (word(t.get(k)), word(t.get(k + 1))) {
        (Some("materialized"), Some("view")) => Some(Object::MaterializedView),
        (Some("event"), Some("trigger")) => Some(Object::EventTrigger),
        (Some("foreign"), Some("table")) => Some(Object::ForeignTable),
        (Some("default"), Some("privileges")) => Some(Object::DefaultPrivileges),
        _ => None,
    };
    if let Some(o) = two {
        return Some((o, k + 2));
    }
    let one = match word(t.get(k))? {
        "table" => Object::Table,
        "index" => Object::Index,
        "view" => Object::View,
        "schema" => Object::Schema,
        "sequence" => Object::Sequence,
        "function" => Object::Function,
        "procedure" => Object::Procedure,
        "trigger" => Object::Trigger,
        "type" => Object::Type,
        "domain" => Object::Domain,
        "extension" => Object::Extension,
        "database" => Object::Database,
        "role" => Object::Role,
        "user" => Object::User,
        "group" => Object::Group,
        "policy" => Object::Policy,
        "rule" => Object::Rule,
        "aggregate" => Object::Aggregate,
        "operator" => Object::Operator,
        "collation" => Object::Collation,
        "cast" => Object::Cast,
        "server" => Object::Server,
        "publication" => Object::Publication,
        "subscription" => Object::Subscription,
        "tablespace" => Object::Tablespace,
        "statistics" => Object::Statistics,
        "language" => Object::Language,
        "owned" => Object::Owned,
        "system" => Object::System,
        _ => return None,
    };
    Some((one, k + 1))
}

/// `CREATE`, `ALTER` or `DROP` at `a`.
fn schema_change(t: &[Tok], m: &[usize], a: usize) -> Verdict {
    let lead = match word(t.get(a)) {
        Some("create") => Lead::Create,
        Some("alter") => Lead::Alter,
        _ => Lead::Drop,
    };
    let object = object_at(t, a + 1);
    let class = match object.map(|(o, _)| o) {
        Some(
            Object::Role
            | Object::User
            | Object::Group
            | Object::Extension
            | Object::System
            | Object::DefaultPrivileges
            | Object::Owned,
        ) => SqlClass::Admin,
        _ => SqlClass::Ddl,
    };
    let mut v = Verdict {
        verb: SqlVerb {
            lead,
            object: object.map(|(o, _)| o),
        },
        ..Verdict::new(class, lead)
    };
    // `CREATE TABLE … AS <query>` and `CREATE MATERIALIZED VIEW … AS
    // <query>` run their query now: it meets the call rules of a read.
    if let (Lead::Create, Some((Object::Table | Object::MaterializedView, next))) = (lead, object)
        && let Some(q) = (next..t.len()).find(|&k| {
            is_word(t.get(k), "as")
                && (matches!(
                    word(t.get(k + 1)),
                    Some("select" | "values" | "with" | "table")
                ) || t.get(k + 1) == Some(&Tok::LParen))
        })
    {
        v.class = v.class.max(token_rules(t, m, q + 1, t.len(), true).0);
    }
    // `ALTER ROLE … SET search_path`, `ALTER DATABASE … RESET ALL`,
    // `ALTER SYSTEM SET …`: a pinned setting in any form (§9.3 rule 1).
    if let (
        Lead::Alter,
        Some((
            Object::Role | Object::User | Object::Group | Object::Database | Object::System,
            next,
        )),
    ) = (lead, object)
    {
        for k in next..t.len() {
            let hit = match word(t.get(k)) {
                Some("set") => {
                    let mut n = k + 1;
                    if matches!(word(t.get(n)), Some("session" | "local")) {
                        n += 1;
                    }
                    matches!(word(t.get(n)), Some("role" | "schema" | "names"))
                        || setting_pinned(t.get(n), t.get(n + 1))
                }
                Some("reset") => reset_target_pinned(t, k + 1),
                _ => false,
            };
            if hit {
                v = v.pinned();
                break;
            }
        }
    }
    v
}

/// `EXPLAIN [ (options) | ANALYZE | VERBOSE ]… statement` at `a`. Without
/// `ANALYZE` in any form it plans only; with it, it runs the statement.
/// Either way the class is the statement's: a plain `EXPLAIN DELETE` holds
/// `DELETE`, which §9.4 never lets be `read`.
fn explain(toks: &[Tok], m: &[usize], a: usize, b: usize) -> Verdict {
    let t = &toks[..b];
    let mut k = a + 1;
    let mut analyze = false;
    if t.get(k) == Some(&Tok::LParen) {
        let close = m[k];
        analyze = (k..close).any(|i| matches!(word(t.get(i)), Some("analyze" | "analyse")));
        k = close + 1;
    } else {
        while let Some(w @ ("analyze" | "analyse" | "verbose")) = word(t.get(k)) {
            analyze |= w != "verbose";
            k += 1;
        }
    }
    let lead = if analyze {
        Lead::ExplainAnalyze
    } else {
        Lead::Explain
    };
    if k >= b {
        return Verdict::new(SqlClass::Unknown, lead);
    }
    // The option list holds names and values, never SQL.
    let inner = statement(toks, m, k, b, false);
    let v = Verdict {
        class: inner.class,
        verb: SqlVerb::lead(lead),
        pinned: false,
        transaction_control: inner.transaction_control,
    };
    if inner.pinned { v.pinned() } else { v }
}

/// `COPY` at `a` (§9.4): `TO STDOUT` from a table, or from a query that
/// meets the read rules, is `read`; `FROM STDIN` is `write`; a file or a
/// `PROGRAM` is `admin`.
fn copy(toks: &[Tok], m: &[usize], a: usize, b: usize) -> Verdict {
    let t = &toks[..b];
    let mut k = a + 1;
    let mut query: Option<Verdict> = None;
    if t.get(k) == Some(&Tok::LParen) {
        let close = m[k];
        if close == k + 1 {
            return Verdict::new(SqlClass::Unknown, Lead::Copy);
        }
        query = Some(statement(toks, m, k + 1, close, false));
        k = close + 1;
    } else {
        // A table name, maybe qualified, and maybe a column list.
        if !matches!(t.get(k), Some(Tok::Word(_) | Tok::QIdent { .. })) {
            return Verdict::new(SqlClass::Unknown, Lead::Copy);
        }
        k += 1;
        while t.get(k) == Some(&Tok::Dot)
            && matches!(t.get(k + 1), Some(Tok::Word(_) | Tok::QIdent { .. }))
        {
            k += 2;
        }
        if t.get(k) == Some(&Tok::LParen) {
            let close = m[k];
            if !(k + 1..close)
                .all(|i| matches!(t[i], Tok::Word(_) | Tok::QIdent { .. } | Tok::Comma))
            {
                return Verdict::new(SqlClass::Unknown, Lead::Copy);
            }
            k = close + 1;
        }
    }
    let dir = word(t.get(k));
    let target = t.get(k + 1);
    let mut v = match (dir, target) {
        (Some("to"), Some(Tok::Word(w))) if w == "stdout" => {
            let mut v = Verdict::new(SqlClass::Read, Lead::CopyTo);
            if let Some(q) = &query {
                v.class = q.class;
                v.transaction_control = q.transaction_control;
                if q.pinned {
                    v = v.pinned();
                }
            }
            v
        }
        (Some("from"), Some(Tok::Word(w))) if w == "stdin" && query.is_none() => {
            Verdict::new(SqlClass::Write, Lead::CopyFrom)
        }
        (Some("to"), Some(Tok::Str { .. })) => Verdict::new(SqlClass::Admin, Lead::CopyTo),
        (Some("to"), Some(Tok::Word(w))) if w == "program" => {
            Verdict::new(SqlClass::Admin, Lead::CopyTo)
        }
        (Some("from"), Some(Tok::Str { .. })) => Verdict::new(SqlClass::Admin, Lead::CopyFrom),
        (Some("from"), Some(Tok::Word(w))) if w == "program" => {
            Verdict::new(SqlClass::Admin, Lead::CopyFrom)
        }
        _ => Verdict::new(SqlClass::Unknown, Lead::Copy),
    };
    // After the target: options (`WITH (FORMAT csv)`) or, for `FROM`, a
    // `WHERE` filter. Data-modifying words still count; option names are
    // not calls, but a `WHERE` can call a function.
    let rest = (k + 2).min(b);
    if rest < b {
        let writes = t[rest..b].iter().any(|x| {
            matches!(x, Tok::Word(w)
                if matches!(w.as_str(), "insert" | "update" | "delete" | "merge" | "into"))
        });
        if writes {
            v.class = v.class.max(SqlClass::Write);
        }
        if (rest..b).any(|i| is_word(t.get(i), "where")) {
            let (class, pinned) = token_rules(toks, m, rest, b, true);
            v.class = v.class.max(class);
            if pinned {
                v = v.pinned();
            }
        }
    }
    v
}
