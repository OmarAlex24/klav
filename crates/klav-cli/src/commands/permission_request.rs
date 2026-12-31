//! `permission-request` (person side) and `agent permission-request` (agent
//! side), ADR 0067.
//!
//! A permission request travels as a secret request, so listing and denying
//! use the same operations. Approving signs a new grant that only adds to
//! the one in force, with presence.

use std::time::Duration;

use klav_client::permission_requests::{
    ApprovePermissions, ApprovePermissionsResult, AskState, PermissionsCard,
};
use klav_client::secret_requests::{SecretRequestCard, find_secret_request};
use klav_core::ids::SecretRequestId;
use klav_core::permission_request::{PermissionRequestProposal, WantedPermission, WantedProject};
use klav_core::policy::{Effect, Permission};
use klav_daemon::protocol::Request;
use klav_sdk::{AgentAccess, PermissionRequestOutcome, PermissionRequestSpec};

use super::secret_request::{cards, deny, open_session, print_request_header, secret_request_id};
use crate::backend::Backend;
use crate::cli::{
    AgentPermissionRequestCommand, AgentPermissionRequestCreateArgs, PermissionRequestApproveArgs,
    PermissionRequestCommand,
};
use crate::commands::agent::{confirm_approval, with_presence};
use crate::context::Ctx;
use crate::error::{CliError, CliResult, EXIT_DENIED, EXIT_EXPIRED, EXIT_PENDING, usage};
use crate::output;
use crate::time::format_utc;

const fn word(effect: Effect) -> &'static str {
    match effect {
        Effect::Allow => "allow",
        Effect::Ask => "ask",
        Effect::Deny => "deny",
    }
}

// --------------------------------------------------------------- person side

pub(crate) async fn permission_request_cmd(
    ctx: &mut Ctx,
    cmd: PermissionRequestCommand,
) -> CliResult<()> {
    match cmd {
        PermissionRequestCommand::List { all, json } => {
            let mut cards = cards(ctx, all).await?;
            cards.retain(SecretRequestCard::asks_permissions);
            if json.json {
                return output::json(&cards);
            }
            if cards.is_empty() {
                output::info(if all {
                    "No permission requests."
                } else {
                    "No pending permission requests."
                });
                return Ok(());
            }
            let rows: Vec<Vec<String>> = cards
                .iter()
                .map(|c| {
                    vec![
                        c.id.to_string(),
                        c.status.as_str().to_owned(),
                        c.agent.clone(),
                        wants(c),
                        c.reason.clone(),
                    ]
                })
                .collect();
            output::table(&["ID", "STATUS", "AGENT", "WANTS", "REASON"], &rows);
            Ok(())
        }
        PermissionRequestCommand::Show { id, json } => {
            let card = find(ctx, true, &id).await?;
            if json.json {
                return output::json(&card);
            }
            print_card(&card);
            Ok(())
        }
        PermissionRequestCommand::Approve(args) => approve(ctx, *args).await,
        PermissionRequestCommand::Deny { id, json } => {
            let card = find(ctx, false, &id).await?;
            let decided = deny(ctx, &card).await?;
            if json.json {
                return output::json(&decided);
            }
            output::info(&format!(
                "Denied the permission request {} from «{}». Nothing changed.",
                decided.id, decided.agent
            ));
            Ok(())
        }
    }
}

async fn find(ctx: &mut Ctx, all: bool, id: &str) -> CliResult<SecretRequestCard> {
    let cards = cards(ctx, all).await?;
    let card = find_secret_request(&cards, id)?.clone();
    if card.asks_permissions() {
        Ok(card)
    } else {
        Err(usage(format!(
            "request {} asks for a secret, not for permissions: see `klav secret-request show {}`",
            card.id, card.id
        )))
    }
}

/// What a card asks for, in one line.
pub(crate) fn wants(card: &SecretRequestCard) -> String {
    let Some(p) = &card.permission_proposal else {
        return "permissions".to_owned();
    };
    let mut parts: Vec<String> = p.projects.iter().map(ToString::to_string).collect();
    parts.extend(
        p.permissions
            .iter()
            .map(|w| format!("{} ({})", w.permission, word(w.effect))),
    );
    parts.extend(p.fill_sites.iter().map(ToString::to_string));
    if p.any_hour {
        parts.push("any hour".into());
    }
    if let Some(days) = p.extend_days {
        parts.push(format!("{days} more days"));
    }
    parts.join(", ")
}

/// The body of a permission request's card.
pub(crate) fn print_card(card: &SecretRequestCard) {
    print_request_header(card, "permissions");
    let Some(ask) = &card.permissions else {
        if let Some(decision) = &card.decision {
            output::line(&format!("  decision: {}", decision.status.as_str()));
        }
        return;
    };
    output::line(&format!(
        "  has now: {}",
        if ask.current_projects.is_empty() {
            "no projects".to_owned()
        } else {
            ask.current_projects.join(", ")
        }
    ));
    output::line("  asks for:");
    for p in &ask.projects {
        output::line(&match p.state {
            AskState::Changes => format!(
                "    + project {}",
                p.project.as_ref().map_or(p.wanted.as_str(), |c| &c.name)
            ),
            AskState::Already => format!("    = project {} (it has it)", p.wanted),
            AskState::Ambiguous => format!(
                "    ? project {}: you have several with that name; choose one with --project \"{}=Vault/Project\"",
                p.wanted, p.wanted
            ),
            _ => format!(
                "    ? project {}: you have none with that name; choose another with --project \"{}=Vault/Project\", or leave it out",
                p.wanted, p.wanted
            ),
        });
    }
    let mark = |s: AskState| match s {
        AskState::Changes => "+",
        AskState::Already => "=",
        _ => "x",
    };
    for p in &ask.policy.permissions {
        output::line(&format!(
            "    {} {}: {} -> {}{}",
            mark(p.state),
            p.permission,
            word(p.before),
            word(p.wanted),
            if p.state == AskState::Changes && p.sensitive {
                format!("  (off unless you pass --also {})", p.permission)
            } else {
                String::new()
            }
        ));
    }
    if let Some(s) = &ask.policy.sites {
        output::line(&format!(
            "    {} fill on: {}",
            mark(s.state),
            s.wanted.join(", ")
        ));
    }
    if let Some(h) = &ask.policy.hours {
        output::line(&format!(
            "    {} any hour (now: {})",
            mark(h.state),
            if h.before.is_empty() {
                "any hour".to_owned()
            } else {
                h.before.join(", ")
            }
        ));
    }
    if let Some(e) = &ask.policy.end {
        let when = |t: Option<u64>| {
            t.and_then(|s| i64::try_from(s).ok())
                .map_or_else(|| "never".to_owned(), |s| format_utc(s * 1000))
        };
        output::line(&format!(
            "    {} {} more days: ends {} -> {}",
            mark(e.state),
            e.days,
            when(e.before),
            when(e.after.or(e.before))
        ));
    }
    if ask.policy.states().any(|s| s == AskState::Unavailable) {
        output::warn(
            "What is marked with x can't be granted from here: this agent's rules were written by hand (`klav agent approve --policy-file`), or would contradict it.",
        );
    }
    if ask.blocked.is_some() {
        output::warn(
            "This agent's permissions can't change from here: it isn't active, or it is your credential proxy.",
        );
    }
}

async fn approve(ctx: &mut Ctx, args: PermissionRequestApproveArgs) -> CliResult<()> {
    let card = find(ctx, false, &args.id).await?;
    let Some(ask) = card.permissions.clone() else {
        return Err(CliError::Other(
            card.proposal_error
                .clone()
                .unwrap_or(format!("request {} can't be read", card.id)),
        ));
    };
    if !args.json.json {
        print_card(&card);
    }
    let input = choose(&card.proposal_digest, &ask, &args)?;
    if !args.json.json {
        confirm_approval("Give the agent these permissions?", args.yes)?;
    }
    let id = card.id;
    let result: ApprovePermissionsResult = match ctx.backend().await? {
        // The master password opened this process: that is the presence.
        Backend::Direct(u) => {
            let prepared = u.prepare_permission_approval(id, &input).await?;
            for warning in prepared.warnings() {
                output::warn(warning);
            }
            u.commit_permission_approval(prepared).await?
        }
        Backend::Daemon(_) => {
            with_presence(ctx, |password| Request::ApprovePermissionRequest {
                request: id.to_string(),
                input: input.clone(),
                password,
            })
            .await?
        }
    };
    if args.json.json {
        return output::json(&result);
    }
    for line in &result.lines {
        output::line(&format!("  {}", line.text().replace("  [widens]", "")));
    }
    output::info(&format!(
        "Done: «{}» has it now, and keeps what it had.",
        result.card.agent
    ));
    Ok(())
}

/// The choice the options make: everything that changes, minus what is off
/// by default or left out, plus what the person adds.
fn choose(
    digest: &str,
    ask: &PermissionsCard,
    args: &PermissionRequestApproveArgs,
) -> CliResult<ApprovePermissions> {
    let mut input = ApprovePermissions::all_of(digest, ask, true);
    let sensitive: Vec<Permission> = ask
        .policy
        .permissions
        .iter()
        .filter(|p| p.sensitive)
        .map(|p| p.permission)
        .collect();
    for p in &args.also {
        if !input.permissions.iter().any(|w| w.permission == *p) {
            return Err(usage(format!("this request doesn't ask for `{p}`")));
        }
    }
    input
        .permissions
        .retain(|w| !sensitive.contains(&w.permission) || args.also.contains(&w.permission));
    for p in &args.ask {
        let Some(w) = input.permissions.iter_mut().find(|w| w.permission == *p) else {
            return Err(usage(format!("this request doesn't change `{p}`")));
        };
        w.effect = Effect::Ask;
    }
    for text in &args.projects {
        let (wanted, name) = text.split_once('=').ok_or_else(|| {
            usage("--project takes the name the agent asked for and yours: \"Personal/Atlas=Personal/General\"")
        })?;
        let row = ask
            .projects
            .iter()
            .find(|p| p.wanted.eq_ignore_ascii_case(wanted.trim()))
            .ok_or_else(|| usage(format!("this request doesn't ask for project {wanted:?}")))?;
        let name = name.trim();
        let choice = ask
            .choices
            .iter()
            .find(|c| c.name.eq_ignore_ascii_case(name) || c.id.to_string() == name)
            .ok_or_else(|| {
                usage(format!(
                    "no project {name:?} to share: you can choose {}",
                    if ask.choices.is_empty() {
                        "none (the agent has them all, or the request found its project)".to_owned()
                    } else {
                        ask.choices
                            .iter()
                            .map(|c| c.name.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    }
                ))
            })?;
        if let Some(found) = &row.project {
            input.projects.retain(|p| *p != found.id);
        }
        input.projects.push(choice.id);
    }
    for out in &args.without {
        let out = out.trim().to_ascii_lowercase();
        match out.as_str() {
            "sites" => input.fill_sites.clear(),
            "hours" => input.any_hour = false,
            "end" => input.expires_at = None,
            _ => {
                let project = ask.projects.iter().find(|p| {
                    p.wanted.eq_ignore_ascii_case(&out)
                        || p.project
                            .as_ref()
                            .is_some_and(|c| c.name.eq_ignore_ascii_case(&out))
                });
                let permission = ask
                    .policy
                    .permissions
                    .iter()
                    .find(|p| p.permission.as_str() == out);
                match (project, permission) {
                    (Some(p), _) => {
                        if let Some(found) = &p.project {
                            input.projects.retain(|id| *id != found.id);
                        }
                    }
                    (None, Some(p)) => input.permissions.retain(|w| w.permission != p.permission),
                    (None, None) => {
                        return Err(usage(format!(
                            "this request doesn't ask for {out:?} (a project, a permission, sites, hours or end)"
                        )));
                    }
                }
            }
        }
    }
    Ok(input)
}

// ---------------------------------------------------------------- agent side

pub(crate) async fn agent_permission_request_cmd(
    ctx: &mut Ctx,
    cmd: AgentPermissionRequestCommand,
) -> CliResult<()> {
    match cmd {
        AgentPermissionRequestCommand::Create(args) => create(ctx, *args).await,
        AgentPermissionRequestCommand::Wait {
            id,
            timeout,
            agent,
            json,
        } => {
            let id: SecretRequestId = secret_request_id(&id)?;
            let mut session = open_session(ctx, agent.as_deref()).await?;
            if !json.json {
                output::info(&format!(
                    "Waiting for the person to decide on permission request {id}…"
                ));
            }
            let outcome = session.wait_permission_request(id, timeout).await?;
            report(&outcome, json.json)
        }
    }
}

async fn create(ctx: &mut Ctx, args: AgentPermissionRequestCreateArgs) -> CliResult<()> {
    let mut permissions = Vec::new();
    for (list, effect) in [(&args.allow, Effect::Allow), (&args.ask, Effect::Ask)] {
        permissions.extend(list.iter().map(|p| WantedPermission {
            permission: *p,
            effect,
        }));
    }
    let wanted = PermissionRequestProposal {
        projects: args
            .projects
            .iter()
            .map(|p| WantedProject::parse(p))
            .collect(),
        permissions,
        fill_sites: args.fill_sites,
        any_hour: args.any_hour,
        extend_days: args.extend_days,
        ..PermissionRequestProposal::default()
    };
    let mut session = open_session(ctx, args.agent.as_deref()).await?;
    let outcome = session
        .request_permissions(&PermissionRequestSpec {
            reason: args.reason,
            wanted,
            wait: args.wait.unwrap_or(Duration::ZERO),
        })
        .await?;
    report(&outcome, args.json.json)
}

fn print_access(access: &AgentAccess) {
    output::line(&format!("  projects: {}", access.projects.join(", ")));
    if !access.permissions.is_empty() {
        output::line(&format!(
            "  permissions: {}",
            access
                .permissions
                .iter()
                .map(|(p, e)| format!("{p} {}", word(*e)))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !access.fill_sites.is_empty() {
        output::line(&format!("  fills only: {}", access.fill_sites.join(", ")));
    }
}

fn report(outcome: &PermissionRequestOutcome, json: bool) -> CliResult<()> {
    if json {
        output::json(outcome)?;
    } else {
        match outcome {
            PermissionRequestOutcome::AlreadyGranted { access } => {
                output::info("This agent has all of that already: the person was not asked.");
                print_access(access);
            }
            PermissionRequestOutcome::Pending {
                request_id,
                expires_at,
            } => {
                output::line(&format!("{request_id}  pending"));
                output::line(&format!("  expires: {}", format_utc(*expires_at)));
                output::info(&format!(
                    "Waiting for the person: they decide in Klav on their iPhone or Mac, or with `klav permission-request approve {request_id}` (wait with `klav agent permission-request wait {request_id}`)."
                ));
            }
            PermissionRequestOutcome::Approved { request_id, access } => {
                output::line(&format!("{request_id}  approved"));
                print_access(access);
                output::info("The person may have granted only part of what you asked for.");
            }
            PermissionRequestOutcome::Denied { request_id } => {
                output::line(&format!("{request_id}  denied"));
                output::info("The person denied it. Do not ask for the same thing again.");
            }
            PermissionRequestOutcome::Expired { request_id } => {
                output::line(&format!("{request_id}  expired"));
                output::info("Nobody decided in time.");
            }
        }
    }
    match outcome {
        PermissionRequestOutcome::AlreadyGranted { .. }
        | PermissionRequestOutcome::Approved { .. } => Ok(()),
        PermissionRequestOutcome::Pending { .. } => Err(CliError::Exit(EXIT_PENDING)),
        PermissionRequestOutcome::Denied { .. } => Err(CliError::Exit(EXIT_DENIED)),
        PermissionRequestOutcome::Expired { .. } => Err(CliError::Exit(EXIT_EXPIRED)),
    }
}
