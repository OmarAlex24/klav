//! Database connection URL parsing and composition (ADR 0054 §2).
//!
//! These functions are pure metadata helpers. The canonical connection URL a
//! person pasted remains the item's `url` field verbatim; parsing only fills
//! the structured fields that live beside it.

use percent_encoding::{AsciiSet, CONTROLS, percent_decode_str, utf8_percent_encode};
use url::Url;
use zeroize::Zeroizing;

/// Longest accepted connection URL, in bytes.
pub const MAX_CONNECTION_URL_LEN: usize = 4096;
/// Longest parsed engine token, in characters.
pub const MAX_DATABASE_ENGINE_LEN: usize = 32;
/// Longest parsed host, in characters.
pub const MAX_DATABASE_HOST_LEN: usize = 255;
/// Longest parsed database name, in characters.
pub const MAX_DATABASE_NAME_LEN: usize = 128;
/// Longest parsed username, in characters.
pub const MAX_DATABASE_USERNAME_LEN: usize = 128;
/// Longest parsed password, in bytes.
pub const MAX_DATABASE_PASSWORD_LEN: usize = 1024;
/// Longest parsed SSL mode, in characters.
pub const MAX_DATABASE_SSL_MODE_LEN: usize = 32;

/// Structured metadata parsed from a database connection URL.
///
/// Not `Debug`: `password` is secret.
#[derive(Clone)]
pub struct ParsedDatabaseUrl {
    /// Normalized engine (`postgres`, `mysql`, `redis`, `mongodb`, …).
    pub engine: String,
    /// Percent-decoded username, empty when absent.
    pub username: String,
    /// Percent-decoded password, zeroized on drop.
    pub password: Option<Zeroizing<String>>,
    /// Hostname or IP address. IPv6 addresses have no brackets here.
    pub host: String,
    /// Explicit port, when the URL carries one.
    pub port: Option<u16>,
    /// Percent-decoded database name or index, without the leading `/`.
    pub database: String,
    /// SSL/TLS mode from the URL's query string, or required by the scheme.
    pub ssl_mode: Option<String>,
}

/// Structured fields from which [`compose_connection_url`] builds a URL.
///
/// Not `Debug`: `password` is secret.
#[derive(Clone)]
pub struct DatabaseParts {
    /// Normalized engine (`postgres`, `mysql`, `redis`, `mongodb`, …).
    pub engine: String,
    /// Username, empty when absent.
    pub username: String,
    /// Password, zeroized on drop.
    pub password: Option<Zeroizing<String>>,
    /// Hostname or IP address. IPv6 addresses may be written with or without brackets.
    pub host: String,
    /// TCP port.
    pub port: Option<u16>,
    /// Database name or index, without the leading `/`.
    pub database: String,
    /// SSL/TLS mode.
    pub ssl_mode: Option<String>,
}

fn normalized_engine(scheme: &str) -> Option<(&'static str, bool)> {
    Some(match scheme {
        "postgres" | "postgresql" => ("postgres", false),
        "mysql" | "mariadb" => ("mysql", false),
        "redis" => ("redis", false),
        "rediss" => ("redis", true),
        "mongodb" => ("mongodb", false),
        "mongodb+srv" => ("mongodb", true),
        "clickhouse" => ("clickhouse", false),
        "libsql" => ("libsql", false),
        "mssql" | "sqlserver" => ("mssql", false),
        _ => return None,
    })
}

fn valid_metadata(text: &str, max_chars: usize) -> bool {
    text.chars().count() <= max_chars && !text.chars().any(crate::text::is_hidden)
}

fn decode_component(raw: &str) -> Option<String> {
    percent_decode_str(raw)
        .decode_utf8()
        .ok()?
        .into_owned()
        .into()
}

fn decode_metadata(raw: &str, max_chars: usize) -> Option<String> {
    let decoded = decode_component(raw)?;
    valid_metadata(&decoded, max_chars).then_some(decoded)
}

fn ssl_value(key: &str, value: &str) -> Option<String> {
    match key {
        "sslmode" => Some(value.to_string()),
        "ssl" | "tls" => Some(match value.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "required" | "require" => "require".to_string(),
            "false" | "0" | "no" | "disable" | "disabled" => "disable".to_string(),
            _ => value.to_string(),
        }),
        _ => None,
    }
}

/// Parses a database connection URL into structured metadata.
///
/// Returns `None` for an unknown scheme, malformed URL, hidden/control
/// characters in parsed metadata, or values beyond the module's length caps.
/// Query parameters are read for `sslmode`/`ssl`/`tls` but are never removed
/// or rewritten: the canonical URL field is stored separately, verbatim.
pub fn parse_connection_url(raw: &str) -> Option<ParsedDatabaseUrl> {
    if raw.is_empty() || raw.len() > MAX_CONNECTION_URL_LEN {
        return None;
    }
    let parsed = Url::parse(raw).ok()?;
    let (engine, scheme_requires_ssl) = normalized_engine(parsed.scheme())?;

    let username = decode_metadata(parsed.username(), MAX_DATABASE_USERNAME_LEN)?;
    let password = match parsed.password() {
        Some(raw_password) => {
            let decoded = decode_component(raw_password)?;
            if decoded.len() > MAX_DATABASE_PASSWORD_LEN
                || decoded.chars().any(crate::text::is_hidden)
            {
                return None;
            }
            Some(Zeroizing::new(decoded))
        }
        None => None,
    };
    let host = parsed.host_str()?.trim_matches(['[', ']']).to_string();
    if host.is_empty() || !valid_metadata(&host, MAX_DATABASE_HOST_LEN) {
        return None;
    }
    let database = decode_metadata(
        parsed.path().strip_prefix('/').unwrap_or(parsed.path()),
        MAX_DATABASE_NAME_LEN,
    )?;

    let mut ssl_mode = None;
    for (key, value) in parsed.query_pairs() {
        if ssl_mode.is_none()
            && let Some(mode) = ssl_value(&key, &value)
        {
            if !valid_metadata(&mode, MAX_DATABASE_SSL_MODE_LEN) {
                return None;
            }
            ssl_mode = Some(mode);
        }
    }
    if scheme_requires_ssl && matches!(ssl_mode.as_deref(), None | Some("disable")) {
        ssl_mode = Some("require".to_string());
    }

    Some(ParsedDatabaseUrl {
        engine: engine.to_string(),
        username,
        password,
        host,
        port: parsed.port(),
        database,
        ssl_mode,
    })
}

const USERINFO_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b':')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

const PATH_ENCODE_SET: &AsciiSet = &USERINFO_ENCODE_SET.add(b';').add(b'=').add(b'&').add(b'+');

const QUERY_ENCODE_SET: &AsciiSet = &USERINFO_ENCODE_SET.add(b'&').add(b'=').add(b'+');

fn encode_userinfo(text: &str) -> String {
    utf8_percent_encode(text, USERINFO_ENCODE_SET).to_string()
}

fn valid_parts(parts: &DatabaseParts) -> bool {
    normalized_engine(&parts.engine).is_some()
        && valid_metadata(&parts.engine, MAX_DATABASE_ENGINE_LEN)
        && valid_metadata(&parts.username, MAX_DATABASE_USERNAME_LEN)
        && valid_metadata(&parts.host, MAX_DATABASE_HOST_LEN)
        && valid_metadata(&parts.database, MAX_DATABASE_NAME_LEN)
        && parts
            .ssl_mode
            .as_deref()
            .is_none_or(|m| valid_metadata(m, MAX_DATABASE_SSL_MODE_LEN))
        && parts.password.as_deref().is_none_or(|p| {
            p.len() <= MAX_DATABASE_PASSWORD_LEN && !p.chars().any(crate::text::is_hidden)
        })
}

fn ssl_query(engine: &str, mode: &str) -> Option<(&'static str, String)> {
    Some(match engine {
        "postgres" | "mysql" | "clickhouse" | "libsql" | "mssql" => ("sslmode", mode.to_string()),
        "redis" => (
            "ssl",
            match mode {
                "require" => "true".to_string(),
                "disable" => "false".to_string(),
                other => other.to_string(),
            },
        ),
        "mongodb" => (
            "tls",
            match mode {
                "require" => "true".to_string(),
                "disable" => "false".to_string(),
                other => other.to_string(),
            },
        ),
        _ => return None,
    })
}

/// Builds a percent-encoded database connection URL from structured fields.
///
/// The scheme is the normalized engine (`postgres`, not `postgresql`;
/// `redis`, not `rediss`). Returns `None` for unknown schemes, empty or
/// invalid hosts, hidden/control characters, or values beyond the length caps.
pub fn compose_connection_url(parts: &DatabaseParts) -> Option<Zeroizing<String>> {
    if !valid_parts(parts) || parts.host.is_empty() {
        return None;
    }
    let host = parts.host.trim_matches(['[', ']']);
    if host.is_empty()
        || host
            .chars()
            .any(|c| crate::text::is_hidden(c) || matches!(c, '/' | '\\' | '?' | '#' | '@' | ' '))
    {
        return None;
    }
    let host = match host.parse::<std::net::Ipv6Addr>() {
        Ok(ip) => format!("[{ip}]"),
        Err(_) => {
            if host.parse::<std::net::Ipv4Addr>().is_err()
                && !host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
            {
                return None;
            }
            host.to_ascii_lowercase()
        }
    };

    let (engine, _) = normalized_engine(&parts.engine)?;
    let mut out = String::new();
    out.push_str(engine);
    out.push_str("://");
    if !parts.username.is_empty() || parts.password.is_some() {
        out.push_str(&encode_userinfo(&parts.username));
        if let Some(password) = &parts.password {
            out.push(':');
            out.push_str(&encode_userinfo(password));
        }
        out.push('@');
    }
    out.push_str(&host);
    if let Some(port) = parts.port {
        out.push(':');
        out.push_str(&port.to_string());
    }
    if !parts.database.is_empty() {
        out.push('/');
        out.push_str(&utf8_percent_encode(&parts.database, PATH_ENCODE_SET).to_string());
    }
    if let Some(mode) = &parts.ssl_mode
        && let Some((key, value)) = ssl_query(engine, mode)
    {
        out.push('?');
        out.push_str(&utf8_percent_encode(key, QUERY_ENCODE_SET).to_string());
        out.push('=');
        out.push_str(&utf8_percent_encode(&value, QUERY_ENCODE_SET).to_string());
    }
    Some(Zeroizing::new(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    static_assertions::assert_not_impl_any!(ParsedDatabaseUrl: std::fmt::Debug, std::fmt::Display);
    static_assertions::assert_not_impl_any!(DatabaseParts: std::fmt::Debug, std::fmt::Display);

    fn parse(raw: &str) -> ParsedDatabaseUrl {
        parse_connection_url(raw).expect(raw)
    }

    #[test]
    fn parses_and_normalizes_standard_schemes() {
        let postgres = parse(
            "postgresql://bea:secret@db.example.com:5432/app?sslmode=verify-full&application_name=klav",
        );
        assert_eq!(postgres.engine, "postgres");
        assert_eq!(postgres.username, "bea");
        assert_eq!(
            postgres.password.as_deref().map(String::as_str),
            Some("secret")
        );
        assert_eq!(postgres.host, "db.example.com");
        assert_eq!(postgres.port, Some(5432));
        assert_eq!(postgres.database, "app");
        assert_eq!(postgres.ssl_mode.as_deref(), Some("verify-full"));

        assert_eq!(parse("mariadb://u@host/db").engine, "mysql");
        assert_eq!(parse("sqlserver://u@host/db").engine, "mssql");
        let redis = parse("rediss://u@host/0");
        assert_eq!(redis.engine, "redis");
        assert_eq!(redis.ssl_mode.as_deref(), Some("require"));
        let mongo = parse("mongodb+srv://u@cluster.example.com/app");
        assert_eq!(mongo.engine, "mongodb");
        assert_eq!(mongo.ssl_mode.as_deref(), Some("require"));
    }

    #[test]
    fn percent_decodes_userinfo_and_database() {
        let parsed =
            parse("postgres://user%40corp:p%40ss%3Aword%2Fwith%25@db.example.com/app%2Fmain");
        assert_eq!(parsed.username, "user@corp");
        assert_eq!(
            parsed.password.as_deref().map(String::as_str),
            Some("p@ss:word/with%")
        );
        assert_eq!(parsed.database, "app/main");
    }

    #[test]
    fn parses_ipv6_hosts() {
        let parsed = parse("postgres://bea:secret@[2001:db8::10]:5432/app");
        assert_eq!(parsed.host, "2001:db8::10");
        assert_eq!(parsed.port, Some(5432));
    }

    #[test]
    fn reads_ssl_tls_and_sslmode_query_parameters() {
        assert_eq!(
            parse("postgres://u@h/db?application_name=x&sslmode=require")
                .ssl_mode
                .as_deref(),
            Some("require")
        );
        assert_eq!(
            parse("redis://u@h/0?ssl=true").ssl_mode.as_deref(),
            Some("require")
        );
        assert_eq!(
            parse("mongodb://u@h/db?tls=false").ssl_mode.as_deref(),
            Some("disable")
        );
        assert_eq!(
            parse("mongodb+srv://u@h/db?tls=false").ssl_mode.as_deref(),
            Some("require")
        );
        assert_eq!(
            parse("rediss://u@h/0?ssl=false").ssl_mode.as_deref(),
            Some("require")
        );
    }

    #[test]
    fn rejects_unknown_schemes_missing_hosts_and_bad_input() {
        for bad in [
            "",
            "http://user:pass@example.com/db",
            "sqlite:///tmp/db.sqlite",
            "postgres:///db",
            "not a url",
        ] {
            assert!(parse_connection_url(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn rejects_hidden_characters_and_overlong_metadata() {
        assert!(parse_connection_url("postgres://u%E2%80%AE@h/db").is_none());
        assert!(parse_connection_url("postgres://u@h/db%0A").is_none());
        assert!(parse_connection_url("postgres://u@h/db?sslmode=req%E2%80%AE").is_none());
        let long_user = "a".repeat(MAX_DATABASE_USERNAME_LEN + 1);
        assert!(parse_connection_url(&format!("postgres://{long_user}@h/db")).is_none());
    }

    fn parts(parsed: &ParsedDatabaseUrl) -> DatabaseParts {
        DatabaseParts {
            engine: parsed.engine.clone(),
            username: parsed.username.clone(),
            password: parsed.password.clone(),
            host: parsed.host.clone(),
            port: parsed.port,
            database: parsed.database.clone(),
            ssl_mode: parsed.ssl_mode.clone(),
        }
    }

    #[test]
    fn compose_percent_encodes_and_round_trips() {
        let parsed = parse(
            "postgres://user%40corp:p%40ss%3Aword%2Fwith%25@[2001:db8::10]:5432/app%2Fmain?sslmode=require",
        );
        let composed = compose_connection_url(&parts(&parsed)).expect("compose");
        assert_eq!(
            composed.as_str(),
            "postgres://user%40corp:p%40ss%3Aword%2Fwith%25@[2001:db8::10]:5432/app%2Fmain?sslmode=require"
        );
        let again = parse(&composed);
        assert_eq!(again.username, parsed.username);
        assert_eq!(
            again.password.as_deref().map(String::as_str),
            parsed.password.as_deref().map(String::as_str)
        );
        assert_eq!(again.host, parsed.host);
        assert_eq!(again.port, parsed.port);
        assert_eq!(again.database, parsed.database);
        assert_eq!(again.ssl_mode, parsed.ssl_mode);
    }

    #[test]
    fn compose_normalizes_tls_query_for_redis_and_mongodb() {
        let redis = parse("rediss://u:p@h/0");
        assert_eq!(
            compose_connection_url(&parts(&redis))
                .as_deref()
                .map(String::as_str),
            Some("redis://u:p@h/0?ssl=true")
        );
        let mongo = parse("mongodb+srv://u:p@h/db");
        assert_eq!(
            compose_connection_url(&parts(&mongo))
                .as_deref()
                .map(String::as_str),
            Some("mongodb://u:p@h/db?tls=true")
        );

        let mut aliased = parts(&parse("postgres://u:p@h/db"));
        aliased.engine = "postgresql".into();
        assert_eq!(
            compose_connection_url(&aliased)
                .as_deref()
                .map(String::as_str),
            Some("postgres://u:p@h/db")
        );
    }

    #[test]
    fn compose_rejects_bad_parts() {
        let mut bad = parts(&parse("postgres://u:p@h/db"));
        bad.engine = "http".into();
        assert!(compose_connection_url(&bad).is_none());
        let mut bad = parts(&parse("postgres://u:p@h/db"));
        bad.host = "evil host".into();
        assert!(compose_connection_url(&bad).is_none());
        let mut bad = parts(&parse("postgres://u:p@h/db"));
        bad.password = Some(Zeroizing::new("bad\u{202e}password".into()));
        assert!(compose_connection_url(&bad).is_none());
    }
}
