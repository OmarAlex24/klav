//! The Postgres credential proxy's SQL guard (ADR 0052 §9.4): a strict
//! PostgreSQL lexer and the classifier that gives every statement text the
//! sandbox sends a class (`read`, `write`, `ddl`, `admin`, `unknown`), a
//! verb from a closed vocabulary, and whether it touches a setting the
//! proxy owns or holds transaction control.
//!
//! Layer B only: the engine's read-only transaction (Layer A, §9.3) and a
//! read-only role stay the barriers behind it. What it doesn't see (user
//! code reached without call syntax: operators, views, casts, field
//! selection such as `t.f`) is risk 117.

pub mod allowlist;
mod classify;
mod lex;

pub use classify::{
    Classification, MAX_STATEMENT_BYTES, MAX_VERBS, SqlVerb, classify, classify_bytes,
};

#[cfg(test)]
mod tests;
