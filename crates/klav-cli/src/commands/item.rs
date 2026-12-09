//! `item …` and `totp`.

use std::io::IsTerminal;

use klav_client::ItemFilter;
use klav_client::ops::{FieldInput, ItemPatch, ItemView, NewItem, SecretText};
use klav_core::model::database::{DatabaseParts, compose_connection_url};
use klav_core::model::item::ItemKind;
use klav_core::model::{expiry_from_ttl, validate_item_expiry};
use secrecy::ExposeSecret;
use zeroize::Zeroizing;

use crate::cli::{FieldArgs, ItemCommand, KindArg, ListKindArg, TotpArgs};
use crate::context::Ctx;
use crate::error::{CliError, CliResult, usage};
use crate::input::Input;
use crate::output;

pub(crate) fn kind(arg: KindArg) -> ItemKind {
    match arg {
        KindArg::Login => ItemKind::Login,
        KindArg::Card => ItemKind::Card,
        KindArg::Identity => ItemKind::Identity,
        KindArg::SshKey => ItemKind::SshKey,
        KindArg::Totp => ItemKind::Totp,
        KindArg::Note => ItemKind::Note,
        KindArg::ApiKey => ItemKind::ApiKey,
        KindArg::Database => ItemKind::Database,
    }
}

pub(crate) fn list_kind(arg: ListKindArg) -> ItemKind {
    match arg {
        ListKindArg::Login => ItemKind::Login,
        ListKindArg::Card => ItemKind::Card,
        ListKindArg::Identity => ItemKind::Identity,
        ListKindArg::SshKey => ItemKind::SshKey,
        ListKindArg::File => ItemKind::File,
        ListKindArg::Totp => ItemKind::Totp,
        ListKindArg::Note => ItemKind::Note,
        ListKindArg::ApiKey => ItemKind::ApiKey,
        ListKindArg::Database => ItemKind::Database,
    }
}

/// The type filters of `item ls`. One type goes in `kind`, which every
/// klavd understands; several, in `kinds`.
fn kind_filter(args: &[ListKindArg]) -> (Option<ItemKind>, Vec<ItemKind>) {
    let mut kinds: Vec<ItemKind> = Vec::new();
    for k in args.iter().copied().map(list_kind) {
        if !kinds.contains(&k) {
            kinds.push(k);
        }
    }
    match kinds.as_slice() {
        [one] => (Some(*one), Vec::new()),
        _ => (None, kinds),
    }
}

fn kind_name(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::Login => "login",
        ItemKind::Card => "card",
        ItemKind::Identity => "identity",
        ItemKind::SshKey => "ssh-key",
        ItemKind::File => "file",
        ItemKind::Totp => "totp",
        ItemKind::Note => "note",
        ItemKind::ApiKey => "api-key",
        ItemKind::Database => "database",
        ItemKind::GeneratorHistory => "generator-history",
        ItemKind::Preferences => "preferences",
        ItemKind::AgentLabels => "agent-labels",
        ItemKind::Environment => "environment",
        ItemKind::OAuth => "oauth",
    }
}

/// Collects field values: plain ones from argv, secret ones from the TTY,
/// stdin or the generator. Values are read in a fixed order: secrets on the
/// TTY, then `--secret-stdin` lines, then the notes.
fn collect(
    input: &mut Input,
    args: &FieldArgs,
) -> CliResult<(Vec<FieldInput>, Option<SecretText>)> {
    let mut out = Vec::new();
    for pair in &args.fields {
        let (name, value) = pair
            .split_once('=')
            .ok_or_else(|| usage(format!("--field expects NAME=VALUE, got {pair:?}")))?;
        out.push(FieldInput {
            name: name.trim().to_owned(),
            value: SecretText::new(value),
            kind: None,
            secret: false,
        });
    }
    for name in &args.secrets {
        let value = input.prompt_hidden(&format!("{name}: "))?;
        out.push(FieldInput {
            name: name.clone(),
            value: SecretText::new(value.as_str()),
            kind: None,
            secret: true,
        });
    }
    for name in &args.secrets_stdin {
        let value = input.stdin_line(&format!("value of {name}"))?;
        out.push(FieldInput {
            name: name.clone(),
            value: SecretText::new(value.as_str()),
            kind: None,
            secret: true,
        });
    }
    // A generated password follows the rules of the item's site (smart).
    let site = klav_core::generator::SiteHints {
        host: args.urls.iter().find_map(|u| klav_core::site::item_host(u)),
        ..Default::default()
    };
    for name in &args.generate {
        let value = klav_core::generator::generate(&Default::default(), &site)
            .map_err(|e| CliError::Other(e.to_string()))?
            .value;
        out.push(FieldInput {
            name: name.clone(),
            value: SecretText::new(value.expose_secret()),
            kind: None,
            secret: true,
        });
    }
    let notes = if args.notes_stdin {
        Some(SecretText::new(input.stdin_rest()?.as_str()))
    } else {
        None
    };
    Ok((out, notes))
}

fn input_value<'a>(inputs: &'a [FieldInput], name: &str) -> Option<&'a str> {
    inputs
        .iter()
        .rev()
        .find(|f| f.name == name && !f.value.expose().is_empty())
        .map(|f| f.value.expose())
}

fn compose_database_url_input(inputs: &mut Vec<FieldInput>) -> CliResult<()> {
    if input_value(inputs, "url").is_some() {
        return Ok(());
    }
    let missing = |name: &str| usage(format!("--build-url needs the {name} field"));
    let port = match input_value(inputs, "port") {
        Some(value) => Some(
            value
                .parse::<u16>()
                .ok()
                .filter(|port| *port != 0)
                .ok_or_else(|| usage("--build-url needs a numeric, nonzero port field"))?,
        ),
        None => None,
    };
    let parts = DatabaseParts {
        engine: input_value(inputs, "engine")
            .ok_or_else(|| missing("engine"))?
            .to_owned(),
        username: input_value(inputs, "username").unwrap_or("").to_owned(),
        password: input_value(inputs, "password").map(|p| Zeroizing::new(p.to_owned())),
        host: input_value(inputs, "host")
            .ok_or_else(|| missing("host"))?
            .to_owned(),
        port,
        database: input_value(inputs, "database").unwrap_or("").to_owned(),
        ssl_mode: input_value(inputs, "ssl_mode").map(str::to_owned),
    };
    let url = compose_connection_url(&parts)
        .ok_or_else(|| usage("--build-url could not compose a connection URL from those fields"))?;
    inputs.push(FieldInput {
        name: "url".into(),
        value: SecretText::new(url.as_str()),
        kind: None,
        secret: true,
    });
    Ok(())
}

fn leap_year(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn month_days(year: i64, month: i64) -> Option<i64> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 if leap_year(year) => Some(29),
        2 => Some(28),
        _ => None,
    }
}

fn number(text: &str, min: i64, max: i64) -> Option<i64> {
    let n: i64 = text.parse().ok()?;
    (min..=max).contains(&n).then_some(n)
}

/// A bare `YYYY-MM-DD` (midnight UTC) or a UTC date-time
/// `YYYY-MM-DDTHH:MM[:SS[.fff]]Z` (a trailing `Z` is optional in the CLI).
/// Other RFC 3339 offsets are rejected: the flag is explicitly UTC.
fn parse_expiry_date(text: &str) -> Option<i64> {
    let text = text.trim().trim_end_matches(['Z', 'z']);
    let (date, time) = match text.split_once(['T', 't', ' ']) {
        Some((date, time)) => (date, Some(time)),
        None => (text, None),
    };
    let mut date_parts = date.split('-');
    let (Some(y), Some(m), Some(d), None) = (
        date_parts.next(),
        date_parts.next(),
        date_parts.next(),
        date_parts.next(),
    ) else {
        return None;
    };
    let year = number(y, 1970, 9999)?;
    let month = number(m, 1, 12)?;
    let day = number(d, 1, month_days(year, month)?)?;
    let (hour, minute, second, fraction_ms) = match time {
        None => (0, 0, 0, 0),
        Some(time) => {
            let mut parts = time.split(':');
            let hour = parts.next().and_then(|v| number(v, 0, 23))?;
            let minute = parts.next().and_then(|v| number(v, 0, 59))?;
            let second_text = parts.next().unwrap_or("0");
            if parts.next().is_some() {
                return None;
            }
            let (second_text, fraction) = match second_text.split_once('.') {
                Some((s, f))
                    if !f.is_empty() && f.len() <= 9 && f.bytes().all(|b| b.is_ascii_digit()) =>
                {
                    (s, f)
                }
                Some(_) => return None,
                None => (second_text, ""),
            };
            let second = number(second_text, 0, 59)?;
            let mut ms = fraction
                .as_bytes()
                .iter()
                .take(3)
                .fold(0_i64, |n, b| n * 10 + i64::from(b - b'0'));
            for _ in fraction.len()..3 {
                ms *= 10;
            }
            (hour, minute, second, ms)
        }
    };
    let canonical = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}");
    crate::time::parse_when(&canonical, false)
        .ok()?
        .checked_add(fraction_ms)
}

fn parse_expiry(text: &str) -> CliResult<i64> {
    let now = crate::time::now_ms();
    if let Ok(expires) = expiry_from_ttl(now, text) {
        return Ok(expires);
    }
    let expires = parse_expiry_date(text).ok_or_else(|| {
        usage(format!(
            "invalid expiry {text:?}: use a TTL like 1h, 8h, 24h or 7d, or a UTC date-time like 2027-01-02T03:04:05Z"
        ))
    })?;
    validate_item_expiry(expires, now).map_err(|e| usage(e.to_string()))?;
    Ok(expires)
}

fn expiry_text(expires_at_ms: Option<i64>) -> String {
    expires_at_ms.map_or_else(String::new, crate::time::format_utc_minutes)
}

/// The name of the agent that wrote an item's current version, for its
/// pending sites (the ID if the agents cannot be listed).
async fn agent_name(ctx: &mut Ctx, agent: Option<klav_core::ids::AgentId>) -> Option<String> {
    let agent = agent?;
    let name = match super::agent::agents(ctx).await {
        Ok(all) => all.into_iter().find(|a| a.id == agent).map(|a| a.name),
        Err(_) => None,
    };
    Some(name.unwrap_or_else(|| agent.to_string()))
}

/// Confirmed sites, then those an agent added (ADR 0030 §7).
fn print_sites(s: &klav_client::ItemSummary, added_by: Option<&str>) {
    if !s.confirmed_urls.is_empty() {
        output::line(&format!("urls:      {}", s.confirmed_urls.join(", ")));
    }
    if !s.pending_urls.is_empty() {
        output::line(&format!(
            "sites added by {} (not confirmed, never filled): {}",
            added_by.unwrap_or("an agent"),
            s.pending_urls.join(", ")
        ));
        output::line(&format!(
            "           confirm: klav item sites {} --confirm · remove: klav item sites {} --remove URL",
            s.id, s.id
        ));
    }
}

fn print_view(view: &ItemView, added_by: Option<&str>) {
    let s = &view.summary;
    output::line(&format!("{}  ({})", s.title, kind_name(s.kind)));
    output::line(&s.reference);
    output::line(&format!("id:        {}", s.id));
    output::line(&format!("version:   {}", s.version));
    if let Some(expires) = s.expires_at_ms {
        output::line(&format!(
            "expires:   {} UTC",
            crate::time::format_utc_minutes(expires)
        ));
    }
    if s.trashed {
        output::line("state:     in the trash");
    }
    // ADR 0032 §3.1: copying or showing it asks for presence every time.
    if !s.protected_by.is_empty() {
        output::line(&format!(
            "protected: by {} (presence every time; agents ask once)",
            protected_names(&s.protected_by)
        ));
    }
    for f in &view.fields {
        let attachment = (f.kind == klav_core::model::item::FieldKind::File)
            .then(|| {
                view.attachments.iter().find(|a| {
                    f.value
                        .as_ref()
                        .is_some_and(|v| v.expose() == a.id.to_string())
                })
            })
            .flatten();
        let shown = match (&f.value, f.filled, f.secret) {
            (_, false, _) => "(empty)".to_owned(),
            _ if attachment.is_some() => {
                let a = attachment.expect("checked");
                format!(
                    "file {} ({} bytes; use klav inject -r)",
                    a.file_name, a.size
                )
            }
            (Some(v), _, _) => v.expose().to_owned(),
            (None, true, true) => "•••••••• (hidden; use --reveal)".to_owned(),
            (None, true, false) => String::new(),
        };
        output::line(&format!("{:<10} {shown}", format!("{}:", f.name)));
    }
    print_sites(s, added_by);
    if !s.tags.is_empty() {
        output::line(&format!("tags:      {}", s.tags.join(", ")));
    }
    match (&view.notes, view.has_notes) {
        (Some(n), _) => output::line(&format!("notes:\n{}", n.expose())),
        (None, true) => output::line("notes:     (hidden; use --reveal)"),
        (None, false) => {}
    }
}

fn protected_names(names: &[String]) -> String {
    names
        .iter()
        .map(|n| format!("“{n}”"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn print_list(items: &[klav_client::ItemSummary]) {
    let any_protected = items.iter().any(|i| !i.protected_by.is_empty());
    let any_expiry = items.iter().any(|i| i.expires_at_ms.is_some());
    let rows: Vec<Vec<String>> = items
        .iter()
        .map(|i| {
            let mut row = vec![
                i.reference.clone(),
                kind_name(i.kind).to_owned(),
                i.username.clone().unwrap_or_default(),
            ];
            if any_protected {
                row.push(if i.protected_by.is_empty() {
                    String::new()
                } else {
                    format!("protected by {}", protected_names(&i.protected_by))
                });
            }
            if any_expiry {
                row.push(expiry_text(i.expires_at_ms));
            }
            row
        })
        .collect();
    let mut headers = vec!["ITEM", "TYPE", "USERNAME"];
    if any_protected {
        headers.push("");
    }
    if any_expiry {
        headers.push("EXPIRES UTC");
    }
    output::table(&headers, &rows);
}

/// Splits `klav://v/p/i/field` into the item part and the field.
fn split_field_ref(item: &str) -> Option<(String, String)> {
    let scheme = klav_core::model::reference::SCHEME;
    let rest = item
        .get(..scheme.len())
        .filter(|p| p.eq_ignore_ascii_case(scheme))
        .map(|_| &item[scheme.len()..])?;
    let parts: Vec<&str> = rest.split('/').collect();
    (parts.len() == 4).then(|| {
        (
            format!("klav://{}", parts[..3].join("/")),
            parts[3].to_owned(),
        )
    })
}

pub(crate) async fn item_cmd(ctx: &mut Ctx, cmd: ItemCommand) -> CliResult<()> {
    match cmd {
        ItemCommand::Add {
            kind: k,
            title,
            vault,
            project,
            username,
            from_url,
            from_url_stdin,
            build_url,
            allow_duplicate,
            expires,
            fields,
            json,
        } => {
            let item_kind = kind(k);
            if item_kind != ItemKind::Database && (from_url || from_url_stdin || build_url) {
                return Err(usage(
                    "--from-url, --from-url-stdin and --build-url go only with `item add database`",
                ));
            }
            if item_kind == ItemKind::Database && !fields.urls.is_empty() {
                return Err(usage(
                    "--url adds website autofill URLs, which database items never have (T313); give the connection URL with --from-url, --from-url-stdin, --secret url or --secret-stdin url",
                ));
            }
            let url_inputs = usize::from(from_url)
                + usize::from(from_url_stdin)
                + fields.secrets.iter().filter(|name| *name == "url").count()
                + fields
                    .secrets_stdin
                    .iter()
                    .filter(|name| *name == "url")
                    .count();
            if item_kind == ItemKind::Database && url_inputs > 1 {
                return Err(usage("give the database connection URL only once"));
            }
            let mut fields = fields;
            if from_url {
                fields.secrets.push("url".into());
            }
            if from_url_stdin {
                fields.secrets_stdin.push("url".into());
            }
            let (mut inputs, notes) = collect(&mut ctx.input, &fields)?;
            if let Some(u) = username {
                inputs.insert(
                    0,
                    FieldInput {
                        name: "username".into(),
                        value: SecretText::new(u),
                        kind: None,
                        secret: false,
                    },
                );
            }
            if item_kind == ItemKind::Database && build_url {
                compose_database_url_input(&mut inputs)?;
            }
            let new = NewItem {
                kind: item_kind,
                title,
                vault,
                project,
                fields: inputs,
                urls: fields.urls,
                tags: fields.tags,
                notes,
                expires_at_ms: expires.as_deref().map(parse_expiry).transpose()?,
                allow_duplicate,
            };
            // Validate locally before asking for the password.
            klav_client::ops::build_item(&new)?;
            let summary = ctx.backend().await?.create(&new).await?;
            if json.json {
                return output::json(&summary);
            }
            output::info(&format!("Added {}", summary.reference));
        }
        ItemCommand::Get {
            item,
            reveal,
            field,
            json,
        } => {
            let (item, field) = match (field, split_field_ref(&item)) {
                (Some(f), _) => (item, Some(f)),
                (None, Some((i, f))) => (i, Some(f)),
                (None, None) => (item, None),
            };
            let backend = ctx.backend().await?;
            let view = backend.view(&item, reveal).await?;
            if let Some(name) = field {
                let f = view
                    .fields
                    .iter()
                    .find(|f| f.name == name || f.id.to_string() == name)
                    .ok_or_else(|| {
                        usage(format!("no field {name:?} in {}", view.summary.reference))
                    })?;
                let value = match &f.value {
                    Some(v) => v.expose().to_owned(),
                    None if f.secret && f.filled => {
                        return Err(usage(format!("{name} is secret: add --reveal to print it")));
                    }
                    None => String::new(),
                };
                if json.json {
                    return output::json(&serde_json::json!({
                        "reference": format!("{}/{}", view.summary.reference, f.name),
                        "kind": f.kind,
                        "value": value,
                    }));
                }
                output::line(&value);
                return Ok(());
            }
            if json.json {
                return output::json(&view);
            }
            let added_by = agent_name(ctx, view.summary.author_agent_id).await;
            print_view(&view, added_by.as_deref());
        }
        ItemCommand::Edit {
            item,
            title,
            allow_duplicate,
            expires,
            permanent,
            remove,
            fields,
            json,
        } => {
            let (set, notes) = collect(&mut ctx.input, &fields)?;
            let patch = ItemPatch {
                title,
                set,
                remove,
                add_urls: fields.urls,
                remove_urls: Vec::new(),
                add_tags: fields.tags,
                notes,
                expires_at_ms: if permanent {
                    Some(None)
                } else {
                    expires.as_deref().map(parse_expiry).transpose()?.map(Some)
                },
                allow_duplicate,
            };
            let summary = ctx.backend().await?.edit(&item, &patch).await?;
            if json.json {
                return output::json(&summary);
            }
            output::info(&format!(
                "Updated {} (version {})",
                summary.reference, summary.version
            ));
        }
        ItemCommand::Attach {
            item,
            field,
            path,
            name,
            json,
        } => {
            let meta =
                std::fs::metadata(&path).map_err(|e| usage(format!("{}: {e}", path.display())))?;
            if meta.len() > klav_client::MAX_ATTACHMENT_BYTES as u64 {
                return Err(usage(format!(
                    "{} is too large (limit {} MiB)",
                    path.display(),
                    klav_client::MAX_ATTACHMENT_BYTES / (1024 * 1024)
                )));
            }
            let content = zeroize::Zeroizing::new(std::fs::read(&path)?);
            let file_name = match name {
                Some(n) => n,
                None => path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .ok_or_else(|| usage("give the file a name with --name"))?,
            };
            let summary = ctx
                .backend()
                .await?
                .attach(&item, &field, &file_name, &content)
                .await?;
            if json.json {
                return output::json(&summary);
            }
            output::info(&format!(
                "Attached {file_name} ({} bytes) to {}/{field}",
                content.len(),
                summary.reference
            ));
        }
        ItemCommand::Sites {
            item,
            confirm,
            remove,
            json,
        } => {
            let summary = if confirm || !remove.is_empty() {
                // Confirming is an ordinary edit by the person: the new
                // version is hers, so all its sites are confirmed.
                let patch = ItemPatch {
                    remove_urls: remove,
                    ..ItemPatch::default()
                };
                ctx.backend().await?.edit(&item, &patch).await?
            } else {
                ctx.backend().await?.view(&item, false).await?.summary
            };
            if json.json {
                return output::json(&summary);
            }
            output::line(&summary.reference);
            let added_by = agent_name(ctx, summary.author_agent_id).await;
            print_sites(&summary, added_by.as_deref());
            if summary.urls.is_empty() {
                output::line("(no sites)");
            }
        }
        ItemCommand::Move {
            item,
            vault,
            project,
            allow_duplicate,
            json,
        } => {
            let summary = ctx
                .backend()
                .await?
                .move_item(&item, vault.as_deref(), project.as_deref(), allow_duplicate)
                .await?;
            if json.json {
                return output::json(&summary);
            }
            output::info(&format!(
                "Moved {} to {} (the old item is in the trash).",
                summary.title, summary.reference
            ));
        }
        ItemCommand::Rm { item } => {
            let summary = ctx.backend().await?.trash(&item).await?;
            output::info(&format!(
                "Moved {} to the trash (kept 30 days).",
                summary.reference
            ));
        }
        ItemCommand::Restore { item } => {
            let summary = ctx.backend().await?.restore(&item).await?;
            output::info(&format!("Restored {} from the trash.", summary.reference));
        }
        ItemCommand::Purge { item, yes } => {
            if !yes {
                if !std::io::stdin().is_terminal() {
                    return Err(usage(
                        "`klav item purge` permanently deletes the item: pass --yes to confirm",
                    ));
                }
                crate::commands::agent::confirm_approval(
                    "Permanently delete this item? This cannot be undone.",
                    false,
                )?;
            }
            let summary = ctx.backend().await?.purge(&item).await?;
            output::info(&format!("Permanently deleted {}.", summary.reference));
        }
        ItemCommand::Ls {
            vault,
            project,
            kind: k,
            codes,
            tag,
            trash,
            json,
        } => {
            let (kind, kinds) = kind_filter(&k);
            let filter = ItemFilter {
                vault,
                project,
                kind,
                kinds,
                codes,
                tag,
                query: None,
                trash,
            };
            let items = ctx.backend().await?.list(&filter).await?;
            if json.json {
                return output::json(&items);
            }
            print_list(&items);
        }
        ItemCommand::Search { query, json } => {
            let filter = ItemFilter {
                query: Some(query),
                ..ItemFilter::default()
            };
            let items = ctx.backend().await?.list(&filter).await?;
            if json.json {
                return output::json(&items);
            }
            print_list(&items);
        }
        ItemCommand::History { item, reveal, json } => {
            let backend = ctx.backend().await?;
            if let Some(index) = reveal {
                let value = backend.previous_password(&item, index).await?;
                output::line(value.expose());
                return Ok(());
            }
            let history = backend.password_history(&item).await?;
            if json.json {
                return output::json(&history);
            }
            if history.entries.is_empty() {
                output::info("No previous passwords.");
            } else {
                let rows: Vec<Vec<String>> = history
                    .entries
                    .iter()
                    .map(|p| {
                        vec![
                            p.index.to_string(),
                            if p.unconfirmed {
                                format!("{} (generated, not confirmed)", p.label)
                            } else {
                                p.label.clone()
                            },
                            p.from_ms.map(crate::time::format_utc).unwrap_or_default(),
                            crate::time::format_utc(p.to_ms),
                            "••••••••".to_owned(),
                        ]
                    })
                    .collect();
                output::table(&["N", "FIELD", "FROM", "UNTIL", "VALUE"], &rows);
                output::info("Use --reveal N to print one.");
            }
            if history.pending {
                output::info(
                    "An assisted change left a new password pending: decide in the item's card (extension or app) whether the site took it.",
                );
            }
        }
    }
    Ok(())
}

pub(crate) async fn totp_cmd(ctx: &mut Ctx, args: TotpArgs) -> CliResult<()> {
    let code = ctx
        .backend()
        .await?
        .totp(&args.item, args.field.as_deref())
        .await?;
    if args.json.json {
        return output::json(&code);
    }
    output::line(code.code.expose());
    output::info(&format!("(valid for {} s)", code.remaining));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_references_split() {
        assert_eq!(
            split_field_ref("klav://a/b/c/password"),
            Some(("klav://a/b/c".into(), "password".into()))
        );
        assert_eq!(split_field_ref("klav://a/b/c"), None);
        assert_eq!(split_field_ref("GitHub"), None);
    }

    #[test]
    fn one_kind_goes_in_kind_and_several_in_kinds() {
        use ListKindArg as L;
        assert_eq!(kind_filter(&[]), (None, vec![]));
        assert_eq!(kind_filter(&[L::Login]), (Some(ItemKind::Login), vec![]));
        assert_eq!(
            kind_filter(&[L::Login, L::Login]),
            (Some(ItemKind::Login), vec![])
        );
        assert_eq!(
            kind_filter(&[L::SshKey, L::Note, L::SshKey]),
            (None, vec![ItemKind::SshKey, ItemKind::Note])
        );
    }

    #[test]
    fn kinds_parse_with_commas_and_plurals() {
        use clap::Parser;
        let cli = crate::cli::Cli::try_parse_from([
            "klav",
            "item",
            "ls",
            "--kind",
            "logins,ssh",
            "--kind",
            "api-key",
            "--codes",
        ])
        .expect("parses");
        let crate::cli::Command::Item(ItemCommand::Ls { kind, codes, .. }) = cli.command else {
            panic!("not item ls");
        };
        assert_eq!(
            kind,
            vec![ListKindArg::Login, ListKindArg::SshKey, ListKindArg::ApiKey]
        );
        assert!(codes);
        assert!(
            crate::cli::Cli::try_parse_from(["klav", "item", "ls", "--kind", "codes"]).is_err()
        );
    }
}
