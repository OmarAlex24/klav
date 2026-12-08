//! `klav proxy grant ITEM --preset postgres …` (ADR 0052 §7, layer 15): a
//! Postgres profile. Reads go through; writes, schema changes, admin and
//! unknown statements ask (`--read-only`: are refused). The flags only fill
//! a [`PgSpec`]: the grant signs it, and the sheet shows it before
//! presence.

use klav_client::proxy_admin::{PgSpec, ProxyCredentialSpec};
use klav_proto::agent::{PgTls, PgTransport};

use crate::cli::ProxyGrantArgs;
use crate::error::{CliResult, usage};

/// The preset's name.
pub(crate) const PRESET: &str = "postgres";
/// The profile it makes unless `--profile` names another.
pub(crate) const DEFAULT_PROFILE: &str = "postgres";
/// The Northflank profile whose token opens an addon's tunnel by default.
pub(crate) const DEFAULT_VIA: &str = super::sandbox::NORTHFLANK_PROFILE;

/// What the person reads before the profile.
pub(crate) const NOTE: &str = "The postgres preset: the sandbox connects to 127.0.0.1 with no password, and Klav's proxy logs in to the database with this item (the role from its field, the password from its main secret) and checks every statement. Reads (SELECT and the like) go through; writes, schema changes, admin and anything it can't classify ask you first, each with its exact SQL on the card, or with --read-only are refused. A flag you add replaces that part of the preset, and the profile below is what you sign.";

/// Whether any Postgres flag was given.
fn any_pg_flag(args: &ProxyGrantArgs) -> bool {
    args.read_only
        || args.pg_direct.is_some()
        || args.pg_northflank_addon.is_some()
        || !args.pg_databases.is_empty()
        || args.pg_user.is_some()
        || args.pg_tls.is_some()
        || args.pg_write_item.is_some()
        || args.pg_cleartext
}

/// Whether `args` ask for `--preset postgres`.
pub(crate) fn wanted(args: &ProxyGrantArgs) -> bool {
    args.preset
        .as_deref()
        .is_some_and(|p| p.trim().eq_ignore_ascii_case(PRESET))
}

/// The refusal of Postgres flags without `--preset postgres`.
pub(crate) fn check_flags(args: &ProxyGrantArgs) -> CliResult<()> {
    if !wanted(args) && any_pg_flag(args) {
        return Err(usage(
            "--read-only and the --pg-… flags go with --preset postgres",
        ));
    }
    Ok(())
}

/// The spec of `--preset postgres`.
pub(crate) fn spec(args: &ProxyGrantArgs) -> CliResult<ProxyCredentialSpec> {
    let http = args.upstream.is_some()
        || args.header.is_some()
        || args.prefix.is_some()
        || args.field.is_some()
        || !args.methods.is_empty()
        || !args.path_prefixes.is_empty()
        || args.ask
        || !args.ask_methods.is_empty()
        || args.rate.is_some()
        || args.mcp_url.is_some()
        || args.tunnels
        || args.tunnels_ask
        || !args.tunnel_hosts.is_empty();
    if http {
        return Err(usage(
            "--preset postgres takes no HTTP flags (--upstream, --header, --prefix, --field, --method, --path-prefix, --ask, --rate, --mcp-url, --tunnels): the database is named with --pg-direct or --pg-northflank-addon",
        ));
    }
    let transport = match (&args.pg_direct, &args.pg_northflank_addon) {
        (Some(direct), None) => direct_transport(direct)?,
        (None, Some(addon)) => addon_transport(args, addon)?,
        (None, None) => PgTransport::Direct {
            host: String::new(),
            port: 0,
        },
        _ => {
            return Err(usage(
                "--preset postgres takes only one of --pg-direct or --pg-northflank-addon",
            ));
        }
    };
    let tunnel = matches!(transport, PgTransport::NorthflankAddon { .. });
    // Through a private bridge (ADR 0058 §2.4): `--bridge` names the
    // transport and `--pg-tls` takes `pinned-spki:HEX` too; both are
    // filled in once the bridge is found by name
    // (`super::bridge::apply_grant_flags`).
    let tls = match args.pg_tls.as_deref().map(str::trim) {
        _ if args.bridge.is_some() => super::bridge::parse_pg_bridge_tls(args.pg_tls.as_deref())?,
        // Inside a Northflank tunnel too: the addon's certificate is checked
        // for its instance's internal host name (Northflank addons have TLS
        // on by default). `none` is for an addon with TLS turned off, whose
        // hop the tunnel's own TLS protects (ADR 0052 §7, §15).
        None | Some("verify-full") => PgTls::VerifyFull,
        Some("none") if tunnel => PgTls::Off,
        Some("none") => {
            return Err(usage(
                "--pg-tls none goes only with --pg-northflank-addon, whose tunnel is TLS already: a direct database is always verify-full",
            ));
        }
        Some(other) => {
            return Err(usage(format!(
                "--pg-tls {other:?}: write verify-full or none"
            )));
        }
    };
    Ok(ProxyCredentialSpec {
        profile: args
            .profile
            .clone()
            .unwrap_or_else(|| DEFAULT_PROFILE.to_owned()),
        pg: Some(PgSpec {
            transport,
            databases: args.pg_databases.clone(),
            user_field: args.pg_user.clone().unwrap_or_default(),
            tls,
            write_item: args.pg_write_item.clone(),
            allow_cleartext: args.pg_cleartext,
            read_only: args.read_only,
        }),
        ..ProxyCredentialSpec::default()
    })
}

/// `db.example.com:5432`.
fn direct_transport(text: &str) -> CliResult<PgTransport> {
    let bad = || {
        usage(format!(
            "--pg-direct {text:?}: write it as HOST:PORT, the database's public host name (db.example.com:5432)"
        ))
    };
    let (host, port) = text.trim().rsplit_once(':').ok_or_else(bad)?;
    let port: u16 = port.parse().ok().filter(|p| *p != 0).ok_or_else(bad)?;
    if host.is_empty() || host.contains(['/', '[', ']', '@']) {
        return Err(bad());
    }
    Ok(PgTransport::Direct {
        host: host.trim_end_matches('.').to_ascii_lowercase(),
        port,
    })
}

/// `project/addon`, with `--pg-via`, `--pg-team` and `--pg-addon-port`.
fn addon_transport(args: &ProxyGrantArgs, text: &str) -> CliResult<PgTransport> {
    let (project, addon) = text
        .trim()
        .split_once('/')
        .filter(|(p, a)| !p.is_empty() && !a.is_empty() && !a.contains('/'))
        .ok_or_else(|| {
            usage(format!(
                "--pg-northflank-addon {text:?}: write it as PROJECT/ADDON"
            ))
        })?;
    Ok(PgTransport::NorthflankAddon {
        profile: args
            .pg_via
            .clone()
            .unwrap_or_else(|| DEFAULT_VIA.to_owned()),
        project: project.to_owned(),
        addon: addon.to_owned(),
        team: args.pg_team.clone(),
        port: args.pg_addon_port.unwrap_or(5432),
    })
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;
    use crate::cli::{Cli, Command, ProxyCommand};

    fn args(line: &str) -> ProxyGrantArgs {
        let words = std::iter::once("klav").chain(line.split_whitespace());
        match Cli::try_parse_from(words).expect("parses").command {
            Command::Proxy(ProxyCommand::Grant(a)) => *a,
            _ => panic!("not a grant"),
        }
    }

    #[test]
    fn the_postgres_preset_fills_a_direct_profile() {
        let a = args(
            "proxy grant AppDB --preset postgres --pg-direct DB.Example.com:6432 --pg-database app --pg-database logs --read-only",
        );
        assert!(wanted(&a));
        let spec = spec(&a).expect("spec");
        assert_eq!(spec.profile, "postgres");
        assert!(spec.upstream.is_empty() && spec.methods.is_empty());
        let pg = spec.pg.expect("pg");
        assert_eq!(
            pg.transport,
            PgTransport::Direct {
                host: "db.example.com".into(),
                port: 6432
            }
        );
        assert_eq!(pg.databases, ["app", "logs"]);
        assert!(pg.user_field.is_empty());
        assert_eq!(pg.tls, PgTls::VerifyFull);
        assert!(pg.read_only && !pg.allow_cleartext && pg.write_item.is_none());
    }

    #[test]
    fn the_postgres_preset_fills_a_northflank_addon_profile() {
        let a = args(
            "proxy grant AppDB --preset postgres --profile horizon --pg-northflank-addon horizon-stack/postgres --pg-database app --pg-user role --pg-tls none --pg-write-item AppDBWriter",
        );
        let spec = spec(&a).expect("spec");
        assert_eq!(spec.profile, "horizon");
        let pg = spec.pg.expect("pg");
        assert_eq!(
            pg.transport,
            PgTransport::NorthflankAddon {
                profile: "northflank".into(),
                project: "horizon-stack".into(),
                addon: "postgres".into(),
                team: None,
                port: 5432,
            }
        );
        assert_eq!(pg.tls, PgTls::Off);
        assert_eq!(pg.user_field, "role");
        assert_eq!(pg.write_item.as_deref(), Some("AppDBWriter"));
        assert!(!pg.read_only);
        let plain = super::spec(&args(
            "proxy grant AppDB --preset postgres --pg-northflank-addon p/a --pg-database app",
        ))
        .expect("spec");
        assert_eq!(
            plain.pg.expect("pg").tls,
            PgTls::VerifyFull,
            "a tunnel's default"
        );
        let full = super::spec(&args(
            "proxy grant AppDB --preset postgres --pg-northflank-addon p/a --pg-database app --pg-tls verify-full",
        ))
        .expect("spec");
        assert_eq!(full.pg.expect("pg").tls, PgTls::VerifyFull);
    }

    #[test]
    fn the_postgres_preset_leaves_database_item_parts_empty() {
        let spec = spec(&args("proxy grant AppDB --preset postgres")).expect("spec");
        let pg = spec.pg.expect("pg");
        assert_eq!(
            pg.transport,
            PgTransport::Direct {
                host: String::new(),
                port: 0
            }
        );
        assert!(pg.databases.is_empty());
        assert!(pg.user_field.is_empty());
    }

    #[test]
    fn the_postgres_preset_refuses_what_it_cannot_sign() {
        for line in [
            "proxy grant AppDB --preset postgres --pg-direct db.example.com --pg-database app",
            "proxy grant AppDB --preset postgres --pg-direct db.example.com:5432 --pg-database app --pg-tls none",
            "proxy grant AppDB --preset postgres --pg-direct db.example.com:5432 --pg-database app --method GET",
            "proxy grant AppDB --preset postgres --pg-northflank-addon justone --pg-database app",
            "proxy grant AppDB --preset postgres --pg-northflank-addon p/a --pg-database app --pg-tls plain",
        ] {
            assert!(spec(&args(line)).is_err(), "{line}");
        }
        assert!(
            check_flags(&args(
                "proxy grant X --profile p --upstream https://a.example.com --header authorization --read-only"
            ))
            .is_err()
        );
    }
}
