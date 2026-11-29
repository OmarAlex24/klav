//! The SQL guard's vectors against a real PostgreSQL (ADR 0052 §9.4 and
//! §15, layer 11). The guard lives in `klav-proxy`; this test lives here
//! because the `test (postgres)` CI task runs `klav-server`'s tests with
//! `KLAV_TEST_DATABASE_URL`, and `klav-server` already has `sqlx`.
//!
//! It reads `docs/vectores/sql-guard.json` (whose lists `klav-proxy`'s
//! unit tests pin to the guard's own) and checks, on a fresh database
//! and as a role without superuser:
//! - every `read` vector runs inside `BEGIN TRANSACTION READ ONLY`
//!   without error (the ADR's check: no `25006`);
//! - every `read` vector, run again inside a read-write transaction that
//!   is rolled back, leaves no trace: no transaction ID assigned, no
//!   setting changed, no advisory lock held, no temporary relation, and
//!   the fixture unchanged. Negative controls prove each detector trips;
//! - each function on the allowlist exists in `pg_catalog`, every
//!   overload is a plain, aggregate or window function, and each is
//!   immutable or stable unless reviewed;
//! - the keyword lists match `pg_get_keywords()`, and the words the guard
//!   reads as grammar before `(` really are: tripwire functions named
//!   after them in `public` never run on the read vectors, while
//!   `SELECT word(1)` does reach them.
//!
//! Layer 11's stop rule: a read vector that writes here stops the layer
//! until the rule that let it through is fixed.
//!
//! Without `KLAV_TEST_DATABASE_URL` it says so and passes, unless
//! `KLAV_SQL_GUARD_REQUIRE_POSTGRES=1` (set by the CI task) makes that a
//! failure.

use serde_json::Value;
use sqlx::postgres::{PgConnectOptions, PgConnection};
use sqlx::{AssertSqlSafe, Connection, Row};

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

const FIXTURE: &str = r#"
CREATE TABLE users (
    id int PRIMARY KEY, name text, email text, role text,
    created_at timestamptz NOT NULL DEFAULT now(), "update" int, data jsonb
);
CREATE TABLE posts (
    id int PRIMARY KEY, user_id int, title text, body text,
    comment text, lock int, tags text[]
);
CREATE TABLE orders (
    id int PRIMARY KEY, user_id int, total numeric(10, 2),
    created_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO users (id, name, email, role, "update", data) VALUES
    (1, 'ada', 'ada@example.com', 'admin', 0, '{"k": "v"}'),
    (2, 'bob', 'bob@example.com', 'user', 1, '{"k": "w"}');
INSERT INTO posts VALUES
    (1, 1, 'hello', 'first post', 'ok', 0, '{a,b}'),
    (2, 2, 'again', 'second post', 'meh', 1, '{c}');
INSERT INTO orders (id, user_id, total) VALUES (1, 1, 12.50), (2, 1, 3.00), (3, 2, 40.00);
CREATE TABLE scratch (a int);
"#;

/// What every read must leave as it was, inside one transaction.
const STATE: &str = "SELECT \
    (SELECT string_agg(name || '=' || setting, ',' ORDER BY name) FROM pg_settings) AS settings, \
    (SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid()) AS advisory, \
    (SELECT count(*) FROM pg_class WHERE relpersistence = 't') AS temp, \
    (SELECT md5(string_agg(t::text, '|' ORDER BY t::text)) FROM ( \
        SELECT u::text AS t FROM users u UNION ALL SELECT p::text FROM posts p \
        UNION ALL SELECT o::text FROM orders o) x) AS fixture";

#[derive(Debug, PartialEq, Eq)]
struct State {
    settings: String,
    advisory: i64,
    temp: i64,
    fixture: String,
}

async fn state(conn: &mut PgConnection) -> State {
    let row = sqlx::query(STATE)
        .fetch_one(&mut *conn)
        .await
        .expect("read state");
    State {
        settings: row.get("settings"),
        advisory: row.get("advisory"),
        temp: row.get("temp"),
        fixture: row.get("fixture"),
    }
}

async fn xid_assigned(conn: &mut PgConnection) -> bool {
    sqlx::query_scalar::<_, Option<String>>("SELECT pg_current_xact_id_if_assigned()::text")
        .fetch_one(&mut *conn)
        .await
        .expect("read xid")
        .is_some()
}

async fn exec(conn: &mut PgConnection, sql: &str) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(AssertSqlSafe(sql.to_owned()))
        .execute(&mut *conn)
        .await
        .map(|_| ())
}

/// Runs a vector: `COPY … TO STDOUT` through the copy-out protocol, the
/// rest as one Simple Query.
async fn run(conn: &mut PgConnection, sql: &str) -> Result<(), sqlx::Error> {
    if sql.trim_start().to_ascii_uppercase().starts_with("COPY") {
        use futures_util::StreamExt;
        let mut stream = conn.copy_out_raw(sql).await?;
        while let Some(chunk) = stream.next().await {
            chunk?;
        }
        Ok(())
    } else {
        exec(conn, sql).await
    }
}

/// The words `klav-proxy`'s guard reads as grammar before `(` in context,
/// plus alias names the read vectors give column lists.
fn tripwire_words(v: &Value) -> Vec<String> {
    let mut words = strings(&v["context_not_functions"]);
    for alias in ["u", "g", "t", "n", "b", "x", "e", "p"] {
        words.push(alias.to_owned());
    }
    words
}

struct Db {
    admin_url: String,
    name: String,
    role: String,
}

impl Db {
    async fn create(admin_url: &str) -> (Db, PgConnectOptions) {
        let suffix = format!(
            "{:016x}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos() as u64
                ^ u64::from(std::process::id())
        );
        let db = Db {
            admin_url: admin_url.to_owned(),
            name: format!("klav_sql_guard_{suffix}"),
            role: format!("klav_sql_guard_{suffix}"),
        };
        let password = format!("p{suffix}");
        let mut admin = PgConnection::connect(admin_url)
            .await
            .expect("connect to KLAV_TEST_DATABASE_URL");
        // Fixed prefixes plus hex digits: safe to interpolate.
        exec(&mut admin, &format!("CREATE DATABASE {}", db.name))
            .await
            .expect("create database");
        exec(
            &mut admin,
            &format!(
                "CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '{password}'",
                db.role
            ),
        )
        .await
        .expect("create role");
        admin.close().await.ok();

        let opts: PgConnectOptions = admin_url.parse().expect("admin URL");
        let mut owner = PgConnection::connect_with(&opts.clone().database(&db.name))
            .await
            .expect("connect to the test database");
        exec(&mut owner, FIXTURE).await.expect("fixture");
        let v = vectors();
        for word in tripwire_words(&v) {
            // Quoted, so keywords are fine as names; the names are ours.
            exec(
                &mut owner,
                &format!(
                    "CREATE FUNCTION public.\"{word}\"(anyelement) RETURNS int LANGUAGE plpgsql \
                     AS $f$BEGIN RAISE EXCEPTION 'tripwire {word}'; END$f$"
                ),
            )
            .await
            .expect("tripwire");
        }
        exec(
            &mut owner,
            &format!(
                "REVOKE CREATE ON SCHEMA public FROM PUBLIC; \
                 GRANT USAGE ON SCHEMA public TO {role}; \
                 GRANT SELECT ON ALL TABLES IN SCHEMA public TO {role}; \
                 GRANT INSERT ON scratch TO {role}",
                role = db.role
            ),
        )
        .await
        .expect("grants");
        owner.close().await.ok();
        let user = opts
            .database(&db.name)
            .username(&db.role)
            .password(&password);
        (db, user)
    }

    async fn remove(self) {
        let Ok(mut admin) = PgConnection::connect(&self.admin_url).await else {
            return;
        };
        let _ = exec(
            &mut admin,
            &format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", self.name),
        )
        .await;
        let _ = exec(&mut admin, &format!("DROP ROLE IF EXISTS {}", self.role)).await;
        admin.close().await.ok();
    }
}

// The skip says so, instead of passing as if it had run.
#[allow(clippy::print_stderr)]
fn admin_url() -> Option<String> {
    match std::env::var("KLAV_TEST_DATABASE_URL") {
        Ok(url) if url.starts_with("postgres") => Some(url),
        _ => {
            assert!(
                std::env::var("KLAV_SQL_GUARD_REQUIRE_POSTGRES").as_deref() != Ok("1"),
                "KLAV_SQL_GUARD_REQUIRE_POSTGRES=1 but KLAV_TEST_DATABASE_URL names no Postgres"
            );
            eprintln!("sql_guard_postgres: skipped, needs Postgres (KLAV_TEST_DATABASE_URL)");
            None
        }
    }
}

#[tokio::test]
async fn read_vectors_never_write_and_the_lists_hold_on_real_postgres() {
    let Some(admin) = admin_url() else {
        return;
    };
    let (db, user) = Db::create(&admin).await;
    let failures = checks(&user).await;
    db.remove().await;
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

// Names the server's version in the log: the lists were checked against it.
#[allow(clippy::print_stderr)]
async fn checks(user: &PgConnectOptions) -> Vec<String> {
    let v = vectors();
    let mut failures = Vec::new();
    let mut conn = PgConnection::connect_with(user)
        .await
        .expect("connect as the test role");
    let version: String = sqlx::query_scalar("SHOW server_version")
        .fetch_one(&mut conn)
        .await
        .expect("version");
    eprintln!("sql_guard_postgres: PostgreSQL {version}");
    let before = state(&mut conn).await;

    // --- The detectors have teeth. ---
    for (name, sql) in [
        (
            "an insert assigns a transaction ID",
            "INSERT INTO scratch VALUES (1)",
        ),
        ("a temporary table", "CREATE TEMP TABLE klav_tmp (a int)"),
        ("an advisory lock", "SELECT pg_advisory_xact_lock(1)"),
        (
            "a setting",
            "SELECT set_config('application_name', 'tripped', true)",
        ),
    ] {
        exec(&mut conn, "BEGIN").await.expect("begin");
        let s0 = state(&mut conn).await;
        let tripped = match exec(&mut conn, sql).await {
            Ok(()) => xid_assigned(&mut conn).await || state(&mut conn).await != s0,
            Err(e) => {
                failures.push(format!("negative control {name} failed: {e}"));
                true
            }
        };
        exec(&mut conn, "ROLLBACK").await.expect("rollback");
        if !tripped {
            failures.push(format!("negative control did not trip: {name}"));
        }
    }
    exec(&mut conn, "BEGIN TRANSACTION READ ONLY")
        .await
        .expect("begin");
    match exec(
        &mut conn,
        "CREATE TEMP TABLE klav_ro (a int); DELETE FROM users",
    )
    .await
    {
        Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("25006") => {}
        other => failures.push(format!("a write in a read-only transaction: {other:?}")),
    }
    exec(&mut conn, "ROLLBACK").await.expect("rollback");

    // --- Every read vector. ---
    for case in v["cases"].as_array().expect("cases") {
        if case["class"] != "read" || case["statements"].as_u64() == Some(0) {
            continue;
        }
        let name = case["name"].as_str().expect("name");
        let sql = case["sql"].as_str().expect("sql");
        if case["transaction_control"].as_bool() == Some(true) {
            // It ends any transaction around it: run it on its own, in a
            // read-only session as the proxy's Layer A sets up, and check
            // the trace after.
            exec(&mut conn, "SET default_transaction_read_only = on")
                .await
                .expect("read-only session");
            let s0 = state(&mut conn).await;
            if let Err(e) = run(&mut conn, sql).await {
                failures.push(format!("{name}: failed in a read-only session: {e}"));
                let _ = exec(&mut conn, "ROLLBACK").await;
            }
            let s1 = state(&mut conn).await;
            exec(&mut conn, "RESET default_transaction_read_only")
                .await
                .expect("reset");
            if s1 != s0 {
                failures.push(format!("{name}: left a trace: {s0:?} -> {s1:?}"));
            }
            continue;
        }
        // The ADR's check: no 25006 in a read-only transaction. What
        // outlives the transaction (a session lock, a session setting)
        // shows in the state after it.
        let pre = state(&mut conn).await;
        exec(&mut conn, "BEGIN TRANSACTION READ ONLY")
            .await
            .expect("begin");
        if let Err(e) = run(&mut conn, sql).await {
            failures.push(format!("{name}: failed in a read-only transaction: {e}"));
        }
        exec(&mut conn, "ROLLBACK").await.expect("rollback");
        let post = state(&mut conn).await;
        if post != pre {
            failures.push(format!(
                "{name}: outlived its read-only transaction: {pre:?} -> {post:?}"
            ));
        }
        // Stronger: read-write, then look for any trace.
        exec(&mut conn, "BEGIN").await.expect("begin");
        let s0 = state(&mut conn).await;
        match run(&mut conn, sql).await {
            Ok(()) => {
                if xid_assigned(&mut conn).await {
                    failures.push(format!("{name}: assigned a transaction ID (it wrote)"));
                }
                let s1 = state(&mut conn).await;
                if s1 != s0 {
                    failures.push(format!("{name}: left a trace: {s0:?} -> {s1:?}"));
                }
            }
            Err(e) => failures.push(format!("{name}: failed in a read-write transaction: {e}")),
        }
        exec(&mut conn, "ROLLBACK").await.expect("rollback");
    }
    let after = state(&mut conn).await;
    if after != before {
        failures.push(format!("the session changed: {before:?} -> {after:?}"));
    }

    // --- The words read as grammar in context are calls at an expression's
    // start, which reach the tripwires. ---
    for word in strings(&v["context_not_functions"]) {
        match exec(&mut conn, &format!("SELECT {word}(1)")).await {
            Err(e) if e.to_string().contains(&format!("tripwire {word}")) => {}
            other => failures.push(format!(
                "SELECT {word}(1) did not call the tripwire: {other:?}"
            )),
        }
    }

    // --- The allowlist against pg_proc. ---
    let reviewed: Vec<String> = v["reviewed_volatile"]
        .as_array()
        .expect("reviewed_volatile")
        .iter()
        .map(|e| e["name"].as_str().expect("name").to_owned())
        .collect();
    for name in strings(&v["function_allowlist"]) {
        let row = sqlx::query(
            "SELECT count(*) AS n, \
                    coalesce(bool_and(prokind IN ('f', 'a', 'w')), false) AS kinds, \
                    coalesce(bool_and(provolatile IN ('i', 's')), false) AS stable \
             FROM pg_proc WHERE pronamespace = 'pg_catalog'::regnamespace AND proname = $1",
        )
        .bind(&name)
        .fetch_one(&mut conn)
        .await
        .expect("pg_proc");
        let n: i64 = row.get("n");
        let kinds: bool = row.get("kinds");
        let stable: bool = row.get("stable");
        if n == 0 {
            failures.push(format!("allowlist: {name} is not in pg_catalog"));
        } else if !kinds {
            failures.push(format!("allowlist: {name} has a procedure overload"));
        } else if stable == reviewed.contains(&name) {
            failures.push(format!(
                "allowlist: {name} is {} but {} on the reviewed-volatile list",
                if stable {
                    "immutable or stable"
                } else {
                    "volatile"
                },
                if stable { "is" } else { "is not" }
            ));
        }
    }

    // --- The keywords against pg_get_keywords(). ---
    let rows = sqlx::query("SELECT word, catcode::text AS cat FROM pg_get_keywords()")
        .fetch_all(&mut conn)
        .await
        .expect("keywords");
    let server: Vec<(String, String)> =
        rows.iter().map(|r| (r.get("word"), r.get("cat"))).collect();
    let mut words: Vec<String> = server.iter().map(|(w, _)| w.clone()).collect();
    words.sort_unstable();
    let mut ours = strings(&v["all_keywords"]);
    ours.sort_unstable();
    if words != ours {
        failures.push("all_keywords differs from pg_get_keywords()".to_owned());
    }
    let cat = |word: &str| {
        server
            .iter()
            .find(|(w, _)| w == word)
            .map(|(_, c)| c.as_str())
    };
    let reserved = strings(&v["reserved_not_functions"]);
    for w in &reserved {
        if cat(w) != Some("R") {
            failures.push(format!("{w} is not a reserved keyword here"));
        }
    }
    for (w, c) in &server {
        if c == "R" && !reserved.contains(w) && w != "system_user" {
            failures.push(format!(
                "reserved keyword {w} is missing from reserved_not_functions"
            ));
        }
    }
    for w in strings(&v["col_name_not_functions"]) {
        if cat(&w) != Some("C") {
            failures.push(format!("{w} is not a column-name keyword here"));
        }
    }
    for w in strings(&v["context_not_functions"]) {
        if cat(&w).is_none() {
            failures.push(format!("{w} is not a keyword here"));
        }
    }
    conn.close().await.ok();
    failures
}
