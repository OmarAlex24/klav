//! `secret-request` (person side) and `agent secret-request` (agent side),
//! ADR 0046.
//!
//! Secret values are read only on the person's side via a hidden TTY prompt or
//! `--secret-stdin` (never from argv) and are never printed to stdout or
//! stderr.

use std::time::Duration;

use klav_client::issuers::IssuerReport;
use klav_client::ops::SecretText;
use klav_client::sandbox_revoke::RevokeOutcome;
use klav_client::secret_requests::{
    FulfillSecretRequest, FulfillSecretResult, SecretRequestCard, SecretRequestSandbox,
};
use klav_core::ids::SecretRequestId;
use klav_core::model::item::ItemKind;
use klav_core::secret_request::{EnvLinkProposal, ProxyProposal, SecretRequestMode};
use klav_daemon::protocol::Request;
use klav_proto::secret_request::SecretRequestState;
use klav_sdk::{Agent, SecretRequestOutcome, SecretRequestSpec, Session};

use crate::backend::{Backend, call};
use crate::cli::{
    AgentSecretRequestCommand, AgentSecretRequestCreateArgs, SecretRequestCommand,
    SecretRequestFulfillArgs, SecretRequestKindArg, SecretRequestModeArg,
};
use crate::commands::agent::with_presence;
use crate::context::Ctx;
use crate::error::{CliError, CliResult, EXIT_DENIED, EXIT_EXPIRED, EXIT_PENDING, usage};
use crate::output;
use crate::time::format_utc;

// ---------------------------------------------------------------- person side

pub(crate) async fn secret_request_cmd(ctx: &mut Ctx, cmd: SecretRequestCommand) -> CliResult<()> {
    match cmd {
        SecretRequestCommand::List { all, json } => {
            let cards = cards(ctx, all).await?;
            if json.json {
                return output::json(&cards);
            }
            if cards.is_empty() {
                output::info(if all {
                    "No secret requests."
                } else {
                    "No pending secret requests."
                });
                return Ok(());
            }
            let rows: Vec<Vec<String>> = cards
                .iter()
                .map(|c| {
                    let permissions = c.asks_permissions();
                    let target = if permissions {
                        super::permission_request::wants(c)
                    } else {
                        card_target(c)
                    };
                    vec![
                        c.id.to_string(),
                        c.status.as_str().to_owned(),
                        c.agent.clone(),
                        if permissions {
                            "permissions".to_owned()
                        } else {
                            c.mode.as_str().to_owned()
                        },
                        target,
                        c.reason.clone(),
                    ]
                })
                .collect();
            output::table(
                &["ID", "STATUS", "AGENT", "MODE", "TARGET", "REASON"],
                &rows,
            );
            Ok(())
        }
        SecretRequestCommand::Show { id, json } => {
            let all = cards(ctx, true).await?;
            let card = klav_client::secret_requests::find_secret_request(&all, &id)?;
            if json.json {
                return output::json(card);
            }
            if card.asks_permissions() {
                super::permission_request::print_card(card);
            } else {
                print_card(card);
            }
            Ok(())
        }
        SecretRequestCommand::Fulfill(args) => fulfill(ctx, *args).await,
        SecretRequestCommand::Deny { id, json } => {
            let pending = cards(ctx, false).await?;
            let card = klav_client::secret_requests::find_secret_request(&pending, &id)?.clone();
            if !card.is_pending() {
                return Err(usage(format!(
                    "secret request {} is {}, not pending",
                    card.id,
                    card.status.as_str()
                )));
            }
            let decided = deny(ctx, &card).await?;
            if json.json {
                return output::json(&decided);
            }
            output::info(&format!(
                "Denied secret request {} from «{}».",
                decided.id, decided.agent
            ));
            Ok(())
        }
        SecretRequestCommand::StopSandbox { id, json } => stop_sandbox(ctx, &id, json.json).await,
        SecretRequestCommand::StopIssuer { id, json } => stop_issuer(ctx, &id, json.json).await,
    }
}

/// The sandbox a card names, as the verified log shows it, or why the
/// quick action can't run.
fn card_sandbox(card: &SecretRequestCard) -> CliResult<&SecretRequestSandbox> {
    if !card.from_sandbox() {
        return Err(usage(format!(
            "secret request {} is not from a sandbox",
            card.id
        )));
    }
    card.sandbox.as_ref().ok_or_else(|| {
        CliError::Other(format!(
            "secret request {} names a sandbox the verified audit log does not show: {}",
            card.id,
            card.proposal_error
                .as_deref()
                .unwrap_or("check `klav log verify`")
        ))
    })
}

/// "Stop this sandbox" (ADR 0053 §3.3): the person's revocation of the one
/// sandbox, without presence, as `klav sandbox revoke`.
async fn stop_sandbox(ctx: &mut Ctx, id: &str, json: bool) -> CliResult<()> {
    let all = cards(ctx, true).await?;
    let card = klav_client::secret_requests::find_secret_request(&all, id)?.clone();
    let sandbox = card_sandbox(&card)?.clone();
    let outcome: RevokeOutcome = match ctx.backend().await? {
        Backend::Direct(u) => u.stop_secret_request_sandbox(card.id).await?,
        Backend::Daemon(d) => {
            call(
                d,
                Request::SandboxRevoke {
                    proxy: card.agent_id,
                    scope: sandbox.sandbox_id.to_string(),
                },
            )
            .await?
        }
    };
    if json {
        return output::json(&outcome);
    }
    match outcome {
        RevokeOutcome::Revoked { .. } => output::info(&format!(
            "Stopped sandbox «{}» ({}): the server refuses it now; the proxy logs its end.",
            sandbox.label, sandbox.sandbox_id
        )),
        RevokeOutcome::NotApplied { .. } => output::warn(
            "Not applied: the server has a later revocation of this sandbox, too far ahead of this device's clock.",
        ),
    }
    Ok(())
}

/// "Don't let ISSUER's sandboxes ask again" (ADR 0053 §3.3, T297): re-signs
/// the proxy's grant with that issuer's opt-in off, with presence.
async fn stop_issuer(ctx: &mut Ctx, id: &str, json: bool) -> CliResult<()> {
    let all = cards(ctx, true).await?;
    let card = klav_client::secret_requests::find_secret_request(&all, id)?.clone();
    let sandbox = card_sandbox(&card)?.clone();
    let report: IssuerReport = match ctx.backend().await? {
        Backend::Direct(u) => {
            let prepared = u.prepare_secret_request_issuer_off(card.id).await?;
            u.commit_issuer_change(prepared).await?
        }
        Backend::Daemon(_) => {
            with_presence(ctx, |password| Request::SecretRequestIssuerOff {
                request: card.id.to_string(),
                password,
            })
            .await?
        }
    };
    if json {
        output::json(&report)?;
    } else if report.complete() {
        output::info(&format!(
            "The sandboxes of «{}» can no longer ask you for secrets.",
            sandbox.issuer.as_deref().unwrap_or("the issuer")
        ));
    }
    if report.complete() {
        Ok(())
    } else {
        Err(CliError::Other(format!(
            "the change is not finished: {}",
            report.failed.as_deref().unwrap_or("run it again")
        )))
    }
}

pub(super) async fn cards(ctx: &mut Ctx, all: bool) -> CliResult<Vec<SecretRequestCard>> {
    Ok(match ctx.backend().await? {
        Backend::Direct(u) => u.secret_requests(all).await?,
        Backend::Daemon(d) => call(d, Request::SecretRequests { all }).await?,
    })
}

pub(super) async fn deny(ctx: &mut Ctx, card: &SecretRequestCard) -> CliResult<SecretRequestCard> {
    let id = card.id;
    let digest = card.proposal_digest.clone();
    Ok(match ctx.backend().await? {
        Backend::Direct(u) => u.deny_secret_request(id, &digest).await?,
        Backend::Daemon(d) => {
            call(
                d,
                Request::DenySecretRequest {
                    request: id.to_string(),
                    digest,
                },
            )
            .await?
        }
    })
}

async fn fulfill(ctx: &mut Ctx, args: SecretRequestFulfillArgs) -> CliResult<()> {
    let pending = cards(ctx, false).await?;
    let card = klav_client::secret_requests::find_secret_request(&pending, &args.id)?.clone();
    if !card.is_pending() {
        return Err(usage(format!(
            "secret request {} is {}, not pending",
            card.id,
            card.status.as_str()
        )));
    }
    if card.asks_permissions() {
        return Err(usage(format!(
            "request {} asks for permissions, not for a secret: `klav permission-request approve {}`",
            card.id, card.id
        )));
    }
    if let Some(err) = &card.proposal_error {
        return Err(CliError::Other(format!(
            "secret request {} cannot be fulfilled: {err}",
            card.id
        )));
    }
    let proposal = card.proposal.as_ref().ok_or_else(|| {
        CliError::Other(format!(
            "secret request {} has no decrypted proposal",
            card.id
        ))
    })?;

    if !args.json.json {
        print_card(&card);
    }

    if args.grant_proxy && proposal.proxy_proposal.is_none() {
        return Err(usage(
            "this secret request does not carry a proxy proposal; omit --grant-proxy",
        ));
    }
    // What the proxy has is checked with the answer, which says why not.
    let existing = args.existing_item.is_some() || args.existing_profile.is_some();
    if args.attach_sandbox && !card.attach_available && !existing {
        return Err(usage(match &card.sandbox {
            None => "this secret request is not from a sandbox you can attach to; omit --attach-sandbox".to_owned(),
            Some(s) if !s.live => format!(
                "sandbox «{}» has ended; omit --attach-sandbox (a new sandbox gets the profile once you add it to its issuer)",
                s.label
            ),
            Some(_) => "this sandbox can't get the profile now (the account's proxy is not the one that asked, or the name is taken); omit --attach-sandbox".to_owned(),
        }));
    }

    if args.future_sandboxes && !args.attach_sandbox && args.existing_profile.is_none() {
        return Err(usage(
            "--future-sandboxes goes with --attach-sandbox, or with --existing-profile",
        ));
    }
    if args.future_sandboxes && !card.future_available && args.existing_profile.is_none() {
        return Err(usage(
            "this sandbox's issuer can't get the profile for its future sandboxes (it is no longer an active issuer of the account's proxy, or it has no room for another profile); omit --future-sandboxes",
        ));
    }

    let grant_to_issuers = args
        .issuers
        .iter()
        .map(|wanted| issuer_id(&card, wanted))
        .collect::<CliResult<Vec<_>>>()?;
    let existing_item = match &args.existing_item {
        Some(wanted) => Some(existing_item(ctx, wanted).await?),
        None => None,
    };
    let field_name = args.field.clone().unwrap_or_else(|| proposal.field.clone());

    // T234: never auto-save agent-suggested `login` URLs unless the person
    // explicitly passes `--url` or `--confirm-suggested-urls`.
    let urls = if !args.urls.is_empty() {
        Some(args.urls.clone())
    } else if args.confirm_suggested_urls {
        Some(proposal.urls.clone())
    } else {
        None
    };

    let proposed_link = proposal.env_link.clone();
    let env_link = if args.no_env_link || existing {
        None
    } else {
        let explicit =
            args.env_link || args.env_environment.is_some() || args.env_variable.is_some();
        let destination_changed = args.vault.is_some() || args.project.is_some();
        let checked_by_default =
            !destination_changed && card.env_link.as_ref().is_some_and(|link| !link.protected);
        if explicit || checked_by_default {
            let environment = args
                .env_environment
                .clone()
                .or_else(|| proposed_link.as_ref().map(|link| link.environment.clone()));
            let variable = args
                .env_variable
                .clone()
                .or_else(|| proposed_link.as_ref().map(|link| link.variable.clone()));
            match (environment, variable) {
                (Some(environment), Some(variable)) => Some(EnvLinkProposal {
                    environment,
                    variable,
                }),
                _ => {
                    return Err(usage(
                        "linking an environment needs --env-environment and --env-variable when the proposal does not name both",
                    ));
                }
            }
        } else {
            None
        }
    };

    if !args.json.json && !args.secret_stdin {
        let question = match (&existing_item, &args.existing_profile) {
            (Some(item), _) => format!(
                "Share your {} through your credential proxy with {}?",
                item.reference,
                proposal
                    .proxy_proposal
                    .as_ref()
                    .map_or("the service it asks for", |pp| pp.upstream.as_str())
            ),
            (_, Some(profile)) => {
                format!("Give your credential proxy's profile `{profile}` to who asked?")
            }
            _ => "Save this secret into your vault?".to_owned(),
        };
        crate::commands::agent::confirm_approval(&question, args.yes)?;
    }

    let secret = if existing {
        SecretText::default()
    } else if args.secret_stdin {
        let line = ctx.input.stdin_line(&format!("value for {field_name}"))?;
        SecretText::new(line.as_str())
    } else {
        let prompt = match proposal.placeholder.as_deref() {
            Some(ph) if !ph.is_empty() => format!("{field_name} ({ph}): "),
            _ => format!("{field_name}: "),
        };
        let value = ctx.input.prompt_hidden(&prompt)?;
        SecretText::new(value.as_str())
    };

    let input = FulfillSecretRequest {
        digest: card.proposal_digest.clone(),
        secret,
        vault: args.vault,
        project: args.project,
        title: args.title,
        field: args.field,
        urls,
        notes: args.notes.map(SecretText::new),
        allow_duplicate: args.allow_duplicate,
        grant_proxy: args.grant_proxy,
        proxy_base_version: card.proxy_base_version.filter(|_| existing),
        every_device_updated: args.every_device_updated,
        shown_words: args.words,
        proxy_credential: None,
        env_link,
        proxy_profile: args.proxy_profile,
        attach_sandbox: args.attach_sandbox,
        future_sandboxes: args.future_sandboxes,
        existing_item: existing_item.map(|i| i.id),
        existing_profile: args.existing_profile,
        accept_other_site: args.accept_other_site,
        grant_to_issuers,
    };

    let id = card.id;
    let existing_profile = input.existing_profile.is_some();
    let result: FulfillSecretResult = match ctx.backend().await? {
        Backend::Direct(u) => u.fulfill_secret_request(id, &input).await?,
        Backend::Daemon(_) if input.grant_proxy || input.env_link.is_some() => {
            with_presence(ctx, |password| Request::FulfillSecretRequest {
                request: id.to_string(),
                input: input.clone(),
                password,
            })
            .await?
        }
        Backend::Daemon(d) => {
            call(
                d,
                Request::FulfillSecretRequest {
                    request: id.to_string(),
                    input,
                    password: None,
                },
            )
            .await?
        }
    };

    for warning in &result.proxy_warnings {
        output::warn(warning);
    }
    if args.json.json {
        return output::json(&result);
    }
    if existing {
        output::info(&format!(
            "Answered with {}: nothing was copied or changed in your vault.",
            result.item.reference
        ));
    } else {
        output::info(&format!(
            "Saved {} (field `{}`).",
            result.item.reference,
            result
                .card
                .decision
                .as_ref()
                .and_then(|d| d.field.as_deref())
                .unwrap_or(&field_name),
        ));
    }
    if result.in_grant {
        output::info(&format!(
            "Shared with «{}» (agent received the item reference).",
            result.card.agent
        ));
    } else {
        output::info(&format!(
            "Not in «{}»'s grant (vault/project/item IDs were omitted from the signed decision).",
            result.card.agent
        ));
    }
    if let Some(profile) = &result.proxy_profile {
        output::info(&if existing_profile {
            format!("Your credential proxy's profile `{profile}` stays as it was.")
        } else {
            format!("Granted credential proxy profile `{profile}`.")
        });
    }
    if result.attached_sandbox.is_some() {
        let label = result
            .card
            .sandbox
            .as_ref()
            .map_or("the sandbox", |s| s.label.as_str());
        output::info(&format!(
            "«{label}» may use it now, until it ends (added by you for this sandbox)."
        ));
    }
    if result.future_issuer.is_some() {
        output::info(&format!(
            "The sandboxes «{}» starts from now on may use it too.",
            card_issuer(&result.card)
        ));
    }
    if !result.issuers.is_empty() {
        let names: Vec<String> = result
            .issuers
            .iter()
            .map(|id| {
                card.proxy_issuers
                    .iter()
                    .find(|i| i.agent_id == *id)
                    .map_or_else(|| id.to_string(), |i| format!("«{}»", i.name))
            })
            .collect();
        output::info(&format!(
            "The sandboxes that {} start from now on may use it.",
            names.join(", ")
        ));
    }
    Ok(())
}

/// The sandbox issuer `wanted` (a name or an ID) among those the card offers.
fn issuer_id(card: &SecretRequestCard, wanted: &str) -> CliResult<klav_core::ids::AgentId> {
    let wanted = wanted.trim();
    let found: Vec<_> = card
        .proxy_issuers
        .iter()
        .filter(|i| i.agent_id.to_string() == wanted || i.name == wanted)
        .collect();
    match found.as_slice() {
        [one] => Ok(one.agent_id),
        [] => Err(usage(format!(
            "{wanted:?} is not a sandbox issuer this request can give the profile to (`klav proxy status` lists them; a sandbox's request takes --future-sandboxes instead)"
        ))),
        _ => Err(usage(format!(
            "several sandbox issuers are called {wanted:?}: give its ID ({})",
            found
                .iter()
                .map(|i| i.agent_id.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

/// The item the person names to answer with, without its values.
async fn existing_item(ctx: &mut Ctx, wanted: &str) -> CliResult<klav_client::ItemSummary> {
    Ok(ctx.backend().await?.view(wanted, false).await?.summary)
}

/// The issuer that started the card's sandbox, as the card names it.
fn card_issuer(card: &SecretRequestCard) -> &str {
    card.sandbox
        .as_ref()
        .and_then(|s| s.issuer.as_deref())
        .unwrap_or("its issuer")
}

fn card_target(card: &SecretRequestCard) -> String {
    match card.mode {
        SecretRequestMode::Update => card
            .target_reference
            .clone()
            .or_else(|| card.target_title.clone())
            .or_else(|| card.target_item_id.map(|i| i.to_string()))
            .unwrap_or_else(|| "(unknown item)".into()),
        SecretRequestMode::Create => card
            .proposal
            .as_ref()
            .and_then(|p| p.title.clone())
            .unwrap_or_else(|| "(encrypted)".into()),
    }
}

/// The part every request's card starts with: who asks, why and until when.
pub(super) fn print_request_header(card: &SecretRequestCard, what: &str) {
    output::line(&format!(
        "{}  {}  ({} · {}){}",
        card.id,
        card.status.as_str(),
        what,
        card.agent_id,
        if card.from_sandbox() {
            "  [From a sandbox]"
        } else {
            ""
        }
    ));
    if card.from_sandbox() {
        match &card.sandbox {
            Some(s) => {
                output::line(&format!(
                    "  sandbox: «{}» (a sandbox started by «{}», according to the proxy) · {}",
                    s.label,
                    s.issuer
                        .as_deref()
                        .unwrap_or("an issuer the server no longer lists"),
                    s.sandbox_id
                ));
                if !s.live {
                    output::warn(
                        "This sandbox has ended: you can still save the item, but not attach the profile to it.",
                    );
                }
            }
            None => {
                output::warn("This request names a sandbox the verified audit log does not show.")
            }
        }
        output::line(&format!(
            "  proxy:   «{}» asks on the sandbox's behalf",
            card.agent
        ));
    } else {
        output::line(&format!(
            "  agent:   «{}» (name set by the agent)",
            card.agent
        ));
    }
    output::line(&format!(
        "  reason:  {} (according to the agent)",
        card.reason
    ));
    output::line(&format!("  created: {}", format_utc(card.created_at)));
    output::line(&format!("  expires: {}", format_utc(card.expires_at)));
    if let Some(decided_at) = card.decided_at {
        output::line(&format!("  decided: {}", format_utc(decided_at)));
    }
}

fn print_card(card: &SecretRequestCard) {
    print_request_header(card, card.mode.as_str());
    if let Some(err) = &card.proposal_error {
        output::warn(&format!("proposal error: {err}"));
        return;
    }
    if let Some(proposal) = &card.proposal {
        match proposal.mode {
            SecretRequestMode::Create => {
                if let Some(kind) = proposal.kind {
                    output::line(&format!("  kind:    {kind:?}"));
                }
                if let Some(title) = &proposal.title {
                    output::line(&format!("  title:   {title}"));
                }
                output::line(&format!("  field:   {}", proposal.field));
                if let (Some(v), Some(p)) = (proposal.vault_id, proposal.project_id) {
                    let shared = card.agent_projects.contains(&(v, p));
                    output::line(&format!(
                        "  project: {v}/{p} ({})",
                        if shared {
                            format!("shared with «{}»", card.agent)
                        } else {
                            format!("not shared with «{}»", card.agent)
                        }
                    ));
                }
                if let Some(base_url) = &proposal.base_url {
                    output::line(&format!(
                        "  base_url: {base_url} (suggested by «{}»)",
                        card.agent
                    ));
                }
                if !proposal.urls.is_empty() {
                    output::line(&format!(
                        "  urls (suggested by «{}», NOT saved by default — pass --confirm-suggested-urls or --url to save):",
                        card.agent
                    ));
                    for url in &proposal.urls {
                        output::line(&format!("    - {url}"));
                    }
                }
                if let Some(notes) = &proposal.notes {
                    output::line(&format!(
                        "  notes:   {notes} (suggested by «{}»)",
                        card.agent
                    ));
                }
            }
            SecretRequestMode::Update => {
                let target = card
                    .target_reference
                    .as_deref()
                    .or(card.target_title.as_deref())
                    .unwrap_or("(not found in this device's vault)");
                output::line(&format!(
                    "  target:  Replace `{}` of {target} (previous value stays in password history)",
                    proposal.field
                ));
            }
        }
        if let Some(link) = &card.env_link {
            output::line(&format!(
                "  env_link: {} in {} ({})",
                link.variable,
                link.environment,
                if link.exists {
                    "existing environment"
                } else {
                    "new environment"
                }
            ));
            if link.protected {
                output::warn(
                    "Protected environment — linking this item makes it require presence every time. Off by default; pass --env-link to apply it.",
                );
            } else {
                output::line(
                    "  env_link is on by default for this unprotected target; pass --no-env-link to skip it.",
                );
            }
        }
        if let Some(setup) = &card.setup_url {
            output::line(&format!(
                "  setup_url: {}  [host: {}]",
                setup.url, setup.host
            ));
            output::warn(&format!(
                "Link suggested by «{}» — check the domain before opening.",
                card.agent
            ));
            if setup.has_punycode {
                output::warn(
                    "setup_url contains punycode (IDN) labels — verify the domain carefully.",
                );
            }
        }
        if let Some(pp) = &proposal.proxy_proposal {
            output::line(
                "  proxy_proposal (unchecked by default; pass --grant-proxy to grant with presence):",
            );
            output::line(&format!("    profile:  {}", pp.profile));
            output::line(&format!("    upstream: {}", pp.upstream));
            output::line(&format!(
                "    header:   {} (prefix {:?})",
                pp.header, pp.prefix
            ));
            if !pp.methods.is_empty() {
                output::line(&format!("    allow:    {}", pp.methods.join(", ")));
            }
            if !pp.ask_methods.is_empty() {
                output::line(&format!("    ask:      {}", pp.ask_methods.join(", ")));
            }
            output::line(&format!("    paths:    {}", pp.path_prefixes.join(", ")));
            if let Some(rate) = pp.rate_per_minute {
                output::line(&format!("    rate:     {rate}/min"));
            }
            if card.proxy_profile_taken {
                output::warn(&format!(
                    "Your credential proxy already has a profile named `{}`: a sandbox can't take it (T300). {}",
                    pp.profile,
                    match &card.proxy_profile_suggested {
                        Some(s) => format!(
                            "--grant-proxy grants it as `{s}` (or pick another with --proxy-profile)."
                        ),
                        None => "Pick a free name with --proxy-profile.".to_owned(),
                    }
                ));
                if !card.proxy_issuers_keeping.is_empty() {
                    output::line(&format!(
                        "    `{}` is used by the sandboxes of: {}",
                        pp.profile,
                        card.proxy_issuers_keeping.join(", ")
                    ));
                }
            }
            for p in &card.existing_profiles {
                output::line(&format!(
                    "    you have: profile `{}` (your «{}», {}); --grant-proxy --existing-profile {} {}",
                    p.name,
                    p.title,
                    p.upstream,
                    p.name,
                    match (card.from_sandbox(), p.attachable) {
                        (false, _) => "--issuer AGENT".to_owned(),
                        (true, true) => "--attach-sandbox shares it, with nothing to type".to_owned(),
                        (true, false) =>
                            "--future-sandboxes gives it to its issuer's next ones (only a new sandbox can use it)".to_owned(),
                    }
                ));
            }
            for i in &card.existing_items {
                output::line(&format!(
                    "    you have: item «{}» in {} for that site; --grant-proxy --existing-item {} shares it, with nothing to type",
                    i.title, i.place, i.item_id
                ));
            }
            if !card.proxy_issuers.is_empty() {
                output::line(&format!(
                    "    issuers:  off by default; --issuer AGENT gives it to the sandboxes of {}",
                    card.proxy_issuers
                        .iter()
                        .map(|i| format!("«{}»", i.name))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if card.attach_available {
                output::line(&format!(
                    "    attach:   off by default; pass --attach-sandbox to let «{}» use it now, until it ends",
                    card.sandbox
                        .as_ref()
                        .map_or("the sandbox", |s| s.label.as_str())
                ));
            }
            if card.future_available {
                output::line(&format!(
                    "    future:   off by default; add --future-sandboxes to let the sandboxes «{}» starts from now on use it too",
                    card_issuer(card)
                ));
            }
        }
    }
    if let Some(decision) = &card.decision {
        output::line(&format!(
            "  decision: {} (in_grant: {}{}{})",
            decision.status.as_str(),
            decision.in_grant,
            decision
                .proxy_profile
                .as_deref()
                .map(|p| format!(", proxy_profile: {p}"))
                .unwrap_or_default(),
            if decision.attach_sandbox.is_some() {
                ", attached to the sandbox"
            } else {
                ""
            }
        ));
        if let Some(link) = &decision.env_linked {
            output::line(&format!(
                "  env_linked: {} in {}",
                link.variable, link.environment
            ));
        }
    }
}

// ----------------------------------------------------------------- agent side

pub(crate) async fn agent_secret_request_cmd(
    ctx: &mut Ctx,
    cmd: AgentSecretRequestCommand,
) -> CliResult<()> {
    match cmd {
        AgentSecretRequestCommand::Create(args) => agent_create(ctx, *args).await,
        AgentSecretRequestCommand::Wait {
            id,
            timeout,
            agent,
            json,
        } => {
            let id = secret_request_id(&id)?;
            let mut session = open_session(ctx, agent.as_deref()).await?;
            if !json.json {
                output::info(&format!(
                    "Waiting for the person to decide on secret request {id}…"
                ));
            }
            let outcome = session.wait_secret_request(id, timeout).await?;
            report_outcome(&outcome, json.json)
        }
        AgentSecretRequestCommand::Show { id, agent, json } => {
            let id = secret_request_id(&id)?;
            let mut session = open_session(ctx, agent.as_deref()).await?;
            let outcome = session.wait_secret_request(id, Duration::ZERO).await?;
            report_outcome(&outcome, json.json)
        }
    }
}

async fn agent_create(ctx: &mut Ctx, args: AgentSecretRequestCreateArgs) -> CliResult<()> {
    let mut session = open_session(ctx, args.agent.as_deref()).await?;
    let scope = crate::commands::agent::toml_scope()?;
    let scope = scope.as_ref().map(|(v, p)| (v.as_str(), p.as_str()));
    let mode = match args.mode {
        SecretRequestModeArg::Create => SecretRequestMode::Create,
        SecretRequestModeArg::Update => SecretRequestMode::Update,
    };
    let kind = args.kind.map(kind_from_arg);
    let field = match args.field.clone() {
        Some(f) => f,
        None if mode == SecretRequestMode::Create => {
            default_field_for_kind(kind.unwrap_or(ItemKind::ApiKey)).to_owned()
        }
        None => {
            return Err(usage("--field is required when --mode update"));
        }
    };
    let proxy_proposal = build_proxy_proposal(&args)?;
    let env_link = match (args.env_environment.clone(), args.env_variable.clone()) {
        (None, None) => None,
        (Some(environment), Some(variable)) => Some(EnvLinkProposal {
            environment,
            variable,
        }),
        _ => {
            return Err(usage(
                "--env-environment and --env-variable must be passed together",
            ));
        }
    };
    let wait = args.wait.unwrap_or(Duration::ZERO);
    let spec = SecretRequestSpec {
        mode,
        kind,
        title: args.title,
        reference: args.reference,
        project: args.project,
        field,
        reason: args.reason,
        placeholder: args.placeholder,
        setup_url: args.setup_url,
        base_url: args.base_url,
        urls: args.urls,
        notes: args.notes,
        proxy_proposal,
        env_link,
        wait,
    };
    let outcome = session.request_secret(&spec, scope).await?;
    report_outcome(&outcome, args.json.json)
}

fn default_field_for_kind(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::ApiKey => "api_key",
        ItemKind::Login => "password",
        ItemKind::SshKey => "private_key",
        ItemKind::Totp => "totp",
        ItemKind::Database => "url",
        _ => "secret",
    }
}

fn kind_from_arg(arg: SecretRequestKindArg) -> ItemKind {
    match arg {
        SecretRequestKindArg::ApiKey => ItemKind::ApiKey,
        SecretRequestKindArg::Database => ItemKind::Database,
        SecretRequestKindArg::Login => ItemKind::Login,
        SecretRequestKindArg::Note => ItemKind::Note,
        SecretRequestKindArg::SshKey => ItemKind::SshKey,
        SecretRequestKindArg::Totp => ItemKind::Totp,
    }
}

fn build_proxy_proposal(args: &AgentSecretRequestCreateArgs) -> CliResult<Option<ProxyProposal>> {
    let any = args.proxy_profile.is_some()
        || args.proxy_upstream.is_some()
        || args.proxy_header.is_some()
        || args.proxy_prefix.is_some()
        || !args.proxy_methods.is_empty()
        || !args.proxy_ask_methods.is_empty()
        || !args.proxy_path_prefixes.is_empty()
        || args.proxy_rate.is_some();
    if !any {
        return Ok(None);
    }
    let profile = args
        .proxy_profile
        .clone()
        .ok_or_else(|| usage("--proxy-profile is required when proposing a proxy grant"))?;
    let upstream = args
        .proxy_upstream
        .clone()
        .ok_or_else(|| usage("--proxy-upstream is required when proposing a proxy grant"))?;
    let header = args
        .proxy_header
        .clone()
        .unwrap_or_else(|| "authorization".into());
    let prefix = args
        .proxy_prefix
        .clone()
        .unwrap_or_else(|| "Bearer ".into());
    let methods = if args.proxy_methods.is_empty() && args.proxy_ask_methods.is_empty() {
        vec!["GET".into(), "POST".into()]
    } else {
        args.proxy_methods.clone()
    };
    let path_prefixes = if args.proxy_path_prefixes.is_empty() {
        vec!["/".into()]
    } else {
        args.proxy_path_prefixes.clone()
    };
    let proposal = ProxyProposal {
        preset: None,
        profile,
        upstream,
        header,
        prefix,
        methods,
        ask_methods: args.proxy_ask_methods.clone(),
        path_prefixes,
        rate_per_minute: args.proxy_rate,
    };
    proposal
        .validate()
        .map_err(|e| usage(format!("invalid proxy proposal: {e}")))?;
    Ok(Some(proposal))
}

pub(super) async fn open_session(ctx: &Ctx, agent: Option<&str>) -> CliResult<Session> {
    let name = klav_sdk::config::pick(&ctx.home, agent)?;
    let agent = Agent::load(&ctx.home, &name)?;
    Ok(Session::open(agent).await?)
}

pub(super) fn secret_request_id(text: &str) -> CliResult<SecretRequestId> {
    text.trim()
        .parse()
        .map_err(|_| usage(format!("{text:?} is not a secret request ID")))
}

fn report_outcome(outcome: &SecretRequestOutcome, json: bool) -> CliResult<()> {
    if json {
        output::json(outcome)?;
    } else {
        match outcome {
            SecretRequestOutcome::Pending {
                request_id,
                expires_at,
            } => {
                output::line(&format!("{request_id}  pending"));
                output::line(&format!("  expires: {}", format_utc(*expires_at)));
                output::info(&format!(
                    "Waiting for the person: `klav secret-request fulfill {request_id}` (wait with `klav agent secret-request wait {request_id}`)."
                ));
            }
            SecretRequestOutcome::Fulfilled {
                request_id,
                in_grant,
                reference,
                field,
                proxy_profile,
                env_linked,
                ..
            } => {
                output::line(&format!("{request_id}  fulfilled"));
                if let Some(reference) = reference {
                    output::line(&format!("  ref:     {reference}"));
                } else {
                    output::line(&format!("  field:   {field} (in_grant: {in_grant})"));
                }
                if let Some(profile) = proxy_profile {
                    output::line(&format!("  proxy:   {profile}"));
                }
                if let Some(link) = env_linked {
                    output::line(&format!(
                        "  env:     {} in {}",
                        link.variable, link.environment
                    ));
                }
            }
            SecretRequestOutcome::Denied { request_id } => {
                output::line(&format!("{request_id}  denied"));
                output::info("The person denied this secret request. Do not try another way.");
            }
            SecretRequestOutcome::Expired { request_id } => {
                output::line(&format!("{request_id}  expired"));
                output::info("This secret request expired without a decision.");
            }
        }
    }
    match outcome {
        SecretRequestOutcome::Fulfilled { .. } => Ok(()),
        SecretRequestOutcome::Pending { .. } => Err(CliError::Exit(EXIT_PENDING)),
        SecretRequestOutcome::Denied { .. } => Err(CliError::Exit(EXIT_DENIED)),
        SecretRequestOutcome::Expired { .. } => Err(CliError::Exit(EXIT_EXPIRED)),
    }
}

#[allow(dead_code)]
fn _state_check(state: SecretRequestState) -> &'static str {
    state.as_str()
}
