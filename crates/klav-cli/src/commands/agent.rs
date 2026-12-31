//! `agent`: registration (agent side) and approval (person side), design
//! §5.1 and ADR 0014.

use std::io::{BufRead, IsTerminal, Write};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use klav_client::agents::{AgentView, ApprovalView, GrantRequest};
use klav_client::grant_change::{ChangePolicy, GrantChange, GrantChangePreview, GrantChangeReport};
use klav_client::ops::SecretText;
use klav_client::revoke::{Exposure, PendingRevocation, RevokeReport};
use klav_core::ids::AgentId;
use klav_core::policy::{Effect, Permission, Policy, Rule, Scope, TimeWindow};
use klav_daemon::client::DaemonClient;
use klav_daemon::protocol::{ErrorCode, PauseInEffect, Request};
use klav_proto::agent::AgentStatus;
use klav_sdk::{Agent, AgentState, KeyStore, KeyStoreChoice, Registration};

use crate::backend::{Backend, call};
use crate::cli::{
    AgentApproveArgs, AgentCommand, AgentLabelArgs, AgentPauseArgs, AgentRegisterArgs,
    AgentResumeArgs, AgentSearchArgs, AgentStatusArgs, AgentTotpArgs, ApprovalCommand, KeyStoreArg,
};
use crate::context::Ctx;
use crate::error::{CliError, CliResult, usage};
use crate::output;

pub(crate) async fn agent_cmd(ctx: &mut Ctx, cmd: AgentCommand) -> CliResult<()> {
    match cmd {
        AgentCommand::Register(args) => register(ctx, args).await,
        AgentCommand::Status(args) => status(ctx, args).await,
        AgentCommand::List(flag) => {
            let agents = agents(ctx).await?;
            if flag.json {
                return output::json(&agents);
            }
            let labels = agent_labels(ctx).await;
            print_agents(&agents, &labels);
            Ok(())
        }
        AgentCommand::Approve(args) => approve(ctx, args).await,
        AgentCommand::Search(args) => agent_search(ctx, args).await,
        AgentCommand::Totp(args) => agent_totp(ctx, args).await,
        AgentCommand::Run(args) => super::agent_actions::run_cmd(ctx, args).await,
        AgentCommand::Inject(args) => super::agent_actions::inject_cmd(ctx, args).await,
        AgentCommand::Fill(args) => super::agent_actions::fill_cmd(ctx, args).await,
        AgentCommand::Browser(cmd) => super::agent_actions::browser_cmd(ctx, cmd),
        AgentCommand::Task(cmd) => super::task::agent_task_cmd(ctx, cmd).await,
        AgentCommand::SecretRequest(cmd) => {
            super::secret_request::agent_secret_request_cmd(ctx, cmd).await
        }
        AgentCommand::PermissionRequest(cmd) => {
            super::permission_request::agent_permission_request_cmd(ctx, cmd).await
        }
        AgentCommand::Show { agent, json } => {
            let found = find(ctx, &agent).await?;
            let exposure: Exposure = match ctx.backend().await? {
                Backend::Direct(u) => u.agent_exposure(found.id).await?,
                Backend::Daemon(d) => call(d, Request::AgentExposure { agent: found.id }).await?,
            };
            if json.json {
                return output::json(&exposure);
            }
            let labels = agent_labels(ctx).await;
            print_agents(std::slice::from_ref(&exposure.agent), &labels);
            if let Some(entry) = labels.get(&exposure.agent.id) {
                if let Some(label) = &entry.label {
                    output::info(&format!("Your label: {label}"));
                }
                if let Some(host) = &entry.host {
                    output::info(&format!("Your host:  {host}"));
                }
            }
            if let Some(grant) = &exposure.agent.grant {
                output::info(&format!(
                    "Grant v{} ({} rules{}).",
                    grant.version,
                    grant.policy.rules.len(),
                    grant
                        .policy
                        .expires_at
                        .map(|t| format!(
                            ", expires {}",
                            crate::time::format_utc(
                                i64::try_from(t).unwrap_or(i64::MAX / 1000) * 1000
                            )
                        ))
                        .unwrap_or_default()
                ));
            }
            print_exposure(&exposure);
            if exposure.agent.status == AgentStatus::Revoked {
                print_revocation_left(ctx, &exposure.agent).await;
            }
            Ok(())
        }
        AgentCommand::Label(args) => label_agent(ctx, args).await,
        AgentCommand::Revoke {
            agent,
            rotate,
            yes,
            json,
        } => revoke(ctx, &agent, rotate, yes, json.json).await,
        AgentCommand::Pause(args) => pause(ctx, args).await,
        AgentCommand::Resume(args) => resume(ctx, args).await,
        AgentCommand::Deny { agent } => {
            let found = find(ctx, &agent).await?;
            match ctx.backend().await? {
                Backend::Direct(u) => u.deny_agent(found.id).await?,
                Backend::Daemon(d) => {
                    let _: serde_json::Value =
                        call(d, Request::DenyAgent { agent: found.id }).await?;
                }
            }
            output::info(&format!("Agent {} denied.", found.name));
            Ok(())
        }
    }
}

// ---------------------------------------------------------------- agent side

async fn register(ctx: &mut Ctx, args: AgentRegisterArgs) -> CliResult<()> {
    let account = klav_client::account(&ctx.home).ok();
    let server = match args
        .server
        .or_else(|| account.as_ref().map(|a| a.server.clone()))
    {
        Some(server) => server,
        None => crate::commands::account::choose_server(None)?,
    };
    let email = args
        .email
        .or_else(|| account.as_ref().map(|a| a.email.clone()))
        .ok_or_else(|| usage("give the account e-mail with --email"))?;
    let choice = match args.key_store {
        KeyStoreArg::Auto => KeyStoreChoice::Auto,
        KeyStoreArg::Keychain => KeyStoreChoice::Keychain,
        KeyStoreArg::File => KeyStoreChoice::File,
    };
    let key_store = KeyStore::choose(&ctx.home, &args.name, choice, args.key_file.as_deref())?;
    let (_, registered) = Agent::register(
        &ctx.home,
        Registration {
            name: args.name,
            server,
            email: email.clone(),
            note: args.note,
            key_store,
        },
    )
    .await?;
    if args.json {
        return output::json(&registered);
    }
    output::info(&format!(
        "Agent {:?} registered ({}); its key is in the {}.",
        registered.name, registered.agent_id, registered.key_store
    ));
    output::info(&format!(
        "Ask the owner of {email} to approve it within {} with the command for what it does, and to check that the words match:\n",
        human_minutes(registered.expires_at)
    ));
    output::line(&format!("    {}", registered.pairing_code));
    output::info(&format!(
        "\nIf it reads projects:\n\n    klav agent approve {name} --project <vault/project>\n\nIf it starts sandboxes (never give it projects):\n\n    klav proxy issuer add {name} --profile … --url …\n\nA credential proxy registers with `klav-proxy init`, not with this command.\nThen check it with `klav agent status --wait`.",
        name = registered.name
    ));
    Ok(())
}

fn human_minutes(until_ms: i64) -> String {
    let left = (until_ms - now_ms()).max(0) / 60_000;
    format!("{left} minutes")
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

async fn status(ctx: &mut Ctx, args: AgentStatusArgs) -> CliResult<()> {
    let name = klav_sdk::config::pick(&ctx.home, args.agent.as_deref())?;
    let mut agent = Agent::load(&ctx.home, &name)?;
    let mut state = agent.state().await?;
    if args.wait {
        let mut announced = false;
        while state.status == AgentStatus::Pending {
            if !announced {
                output::info(&format!(
                    "Waiting for approval (pairing words: {})…",
                    state.pairing_code
                ));
                announced = true;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
            state = agent.state().await?;
        }
    }
    if args.json.json {
        output::json(&state)?;
    } else {
        print_state(&state);
        if let Some(note) = crate::commands::skill::outdated_note(ctx) {
            output::info(&note);
        }
    }
    if args.wait && state.status != AgentStatus::Active {
        if state.lapsed {
            return Err(CliError::Other(format!(
                "the request of agent {} lapsed without a decision: nobody approved or denied it. `klav client connect` asks again",
                state.name
            )));
        }
        return Err(CliError::Other(format!(
            "agent {} is {}",
            state.name,
            state.status.as_str()
        )));
    }
    // Approved, but paused: it cannot work yet (exit 7, ADR 0033 §7.4).
    if args.wait && state.paused.is_some() {
        return Err(klav_client::ClientError::Paused(state.paused).into());
    }
    // The account waits to be deleted: it never will work (exit 8, ADR
    // 0037 §3).
    if args.wait && state.account_delete_at.is_some() {
        return Err(klav_client::ClientError::AccountDeleting(state.account_delete_at).into());
    }
    Ok(())
}

fn print_state(s: &AgentState) {
    output::line(&format!("agent:     {} ({})", s.name, s.agent_id));
    output::line(&format!("server:    {}", s.server));
    output::line(&format!(
        "status:    {}{}",
        s.status.as_str(),
        if s.lapsed {
            " (the request lapsed without a decision)"
        } else {
            ""
        }
    ));
    output::line(&format!("words:     {}", s.pairing_code));
    if let Some(code) = &s.account_code {
        output::line(&format!("account:   {code}"));
    }
    if let Some(p) = &s.paused {
        output::line(&format!(
            "paused:    {} since {}{}",
            match p.scope {
                klav_proto::agent::PauseScope::All => "every agent",
                klav_proto::agent::PauseScope::Agent => "this agent",
            },
            crate::time::format_utc(p.since),
            p.until
                .map(|t| format!(", until {}", crate::time::format_utc(t)))
                .unwrap_or_else(|| ", until the person resumes".into())
        ));
    }
    if let Some(at) = s.account_delete_at {
        output::line(&format!(
            "deleting:  the person asked Klav to delete the account on {} UTC; every action is refused until then",
            crate::time::format_utc(at)
        ));
    }
    if let Some(version) = s.grant_version {
        output::line(&format!(
            "grant:     version {version}, {} project(s){}",
            s.projects,
            s.expires_at
                .map(|t| format!(", expires at {t} (Unix)"))
                .unwrap_or_default()
        ));
    }
}

// --------------------------------------------------------------- person side

pub(crate) async fn agents(ctx: &mut Ctx) -> CliResult<Vec<AgentView>> {
    match ctx.backend().await? {
        Backend::Direct(u) => Ok(u.agents().await?),
        Backend::Daemon(d) => call(d, Request::Agents).await,
    }
}

async fn find(ctx: &mut Ctx, wanted: &str) -> CliResult<AgentView> {
    let all = agents(ctx).await?;
    Ok(klav_client::agents::find_agent(all, wanted)?)
}

/// The "what it saw" report.
fn print_exposure(exposure: &Exposure) {
    let name = &exposure.agent.name;
    if !exposure.projects.is_empty() {
        output::info(&format!(
            "{name} held the keys of: {}. It could read the titles, usernames and URLs of their items.",
            exposure
                .projects
                .iter()
                .map(|p| format!("{}/{}", p.vault, p.project))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if let Some(warning) = &exposure.log_warning {
        output::warn(warning);
        return;
    }
    if exposure.items.is_empty() {
        output::info(&format!(
            "The audit log shows no item used by {name} ({} denied attempts).",
            exposure.denied
        ));
        return;
    }
    let rows: Vec<Vec<String>> = exposure
        .items
        .iter()
        .map(|i| {
            let id = i.item_id.to_string();
            let mut item = i.reference.clone().unwrap_or_else(|| id.clone());
            if i.deleted {
                item.push_str(" (deleted)");
            } else if i.trashed {
                item.push_str(" (in trash)");
            }
            vec![
                id.chars().take(8).collect(),
                item,
                i.permissions.join(","),
                match (i.secret, i.attachments) {
                    (true, 0) => "yes",
                    (true, _) => "yes (file)",
                    (false, _) => "no",
                }
                .to_owned(),
                i.uses.to_string(),
                crate::time::format_utc(i.last_at),
            ]
        })
        .collect();
    output::info(&format!("What {name} used (from the audit log):"));
    output::table(
        &["ID", "ITEM", "PERMISSIONS", "SECRET", "USES", "LAST"],
        &rows,
    );
    if exposure.denied > 0 {
        output::info(&format!("{} attempts were denied.", exposure.denied));
    }
    if exposure.items.iter().any(|i| i.secret) {
        output::warn(
            "It obtained the secrets marked `yes`: change them where they are used (the site, the API) if you no longer trust it.",
        );
    }
}

/// What a key change still owes for `agent`, from this device's record
/// (ADR 0033, amendment of 2026-11-10, F4 `agent_revocations`): a
/// revocation's, or a narrowing's. Says nothing when nothing is left, or
/// when an older `klavd` cannot tell; a record that cannot be read is said.
async fn print_revocation_left(ctx: &mut Ctx, agent: &AgentView) {
    let pending: Vec<PendingRevocation> = match ctx.backend().await {
        Ok(Backend::Direct(u)) => match u.pending_revocations() {
            Ok(list) => list,
            Err(e) => {
                output::warn(&e.to_string());
                return;
            }
        },
        Ok(Backend::Daemon(d)) => match d.call(Request::AgentRevocations).await {
            Ok((list, _)) => list,
            // An older klavd does not know the request.
            Err(e) if e.code == ErrorCode::BadRequest => return,
            Err(e) => {
                output::warn(&e.message);
                return;
            }
        },
        Err(_) => return,
    };
    let Some(left) = pending.iter().find(|p| p.agent_id == agent.id) else {
        return;
    };
    if let Some(text) = revocation_left_text(left, &agent.id.to_string()) {
        output::warn(&text);
    }
}

/// Whether the person asked for the projects' keys to change (P7 of the
/// ADR 0033 amendment of 2026-11-10). `without_key_change` says they
/// declined. A `klavd` older than it doesn't send the field, but it counts
/// projects, and writes unknown projects, an unread log or grants to issue
/// again, only for a revocation with the key change. Nothing to tell it
/// from: declined, so no hint ever changes a key nobody asked for.
fn key_change_asked(left: &PendingRevocation) -> bool {
    !left.without_key_change
        && !left.narrowed
        && (!left.projects.is_empty()
            || left.unknown_projects
            || left.log_unchecked
            || !left.regrants.is_empty())
}

/// [`print_revocation_left`]'s words. `None` when nothing is left to say.
/// A hint to finish it runs `klav agent revoke` with `--rotate` only when
/// the person asked for the projects' keys to change.
fn revocation_left_text(left: &PendingRevocation, agent: &str) -> Option<String> {
    let asked = key_change_asked(left);
    if left.unknown_projects && asked {
        return Some(
            "This device does not know which projects the agent had, so their keys did not change. Check the audit log with `klav log verify`, then revoke it again with `--rotate`.".into(),
        );
    }
    let mut parts = Vec::new();
    if !left.pending.is_empty() || !left.regrants.is_empty() || !left.rotated.is_empty() {
        let mut text = if left.narrowed {
            format!(
                "Keys of the projects taken away from it still to change: {} of {} changed",
                left.rotated.len(),
                left.projects.len()
            )
        } else {
            format!(
                "Keys still to change: {} of {} projects rotated",
                left.rotated.len(),
                left.projects.len()
            )
        };
        if !left.pending.is_empty() {
            text.push_str(&format!("; left: {}", left.pending.join(", ")));
        }
        if !left.regrants.is_empty() {
            text.push_str(&format!(
                "; other agents still waiting for a grant with the new key of: {}",
                left.regrants.join(", ")
            ));
        }
        if !left.pending.is_empty() || !left.regrants.is_empty() {
            parts.push(text);
        }
    }
    if left.items > 0 {
        parts.push(format!(
            "{} item(s) shared with it one by one still need a new key",
            left.items
        ));
    }
    if left.log_unchecked {
        parts.push(
            "the audit log, which lists every project it was granted, has not been read for this key change yet, so it is not done".into(),
        );
    }
    let working = !parts.is_empty();
    if !left.skipped.is_empty() {
        parts.push(format!(
            "these keys cannot change from this device: {}",
            left.skipped.join("; ")
        ));
    }
    if parts.is_empty() {
        return None;
    }
    let mut text = parts.join(". ");
    if let Some(why) = &left.last_error {
        text.push_str(&format!(". It stopped: {why}"));
    }
    if working {
        if left.narrowed {
            text.push_str(". klavd goes on by itself when it unlocks.");
        } else if asked {
            text.push_str(&format!(
                ". klavd finishes it by itself when it unlocks; or run `klav agent revoke {agent} --rotate`."
            ));
        } else if left.without_key_change {
            // Declined: only the items shared one by one are owed, and
            // `--rotate` would change every project key the person kept.
            text.push_str(&format!(
                ". klavd finishes it by itself when it unlocks; or run `klav agent revoke {agent}` (without `--rotate`: you chose not to change its projects' keys)."
            ));
        } else {
            // Asked, with no project to change (a credential proxy holds
            // only items): nothing says the person declined anything.
            text.push_str(&format!(
                ". klavd finishes it by itself when it unlocks; or run `klav agent revoke {agent}`."
            ));
        }
    } else {
        text.push('.');
    }
    Some(text)
}

async fn revoke(ctx: &mut Ctx, wanted: &str, rotate: bool, yes: bool, json: bool) -> CliResult<()> {
    let found = find(ctx, wanted).await?;
    if !yes && std::io::stdin().is_terminal() {
        eprint!(
            "Revoke agent {:?} ({})? It must register again to come back. [y/N] ",
            found.name, found.id
        );
        let _ = std::io::stderr().flush();
        let mut answer = String::new();
        std::io::stdin().lock().read_line(&mut answer)?;
        if !matches!(
            answer.trim().to_lowercase().as_str(),
            "y" | "yes" | "s" | "si" | "sí"
        ) {
            return Err(CliError::Other("not revoked".into()));
        }
    }
    let report: RevokeReport = match ctx.backend().await? {
        Backend::Direct(u) => u.revoke_agent(found.id, rotate).await?,
        Backend::Daemon(d) => {
            call(
                d,
                Request::RevokeAgent {
                    agent: found.id,
                    rotate,
                    background: false,
                },
            )
            .await?
        }
    };
    if json {
        output::json(&report)?;
        if !report.complete() {
            return Err(CliError::Other("the rotation is not finished".into()));
        }
        return Ok(());
    }
    output::info(&format!(
        "Revoked {}: the server refuses its next request.",
        report.agent.name
    ));
    print_exposure(&report.exposure);
    for r in &report.rotated {
        output::info(&format!(
            "Rotated the key of {}: {} items and {} stored versions re-wrapped.",
            r.project, r.items, r.versions
        ));
    }
    if !report.already_rotated.is_empty() {
        output::info(&format!(
            "Already rotated by an earlier run (not rotated again): {}.",
            report.already_rotated.join(", ")
        ));
    }
    if !report.regranted.is_empty() {
        output::info(&format!(
            "New grants with the new keys for: {}.",
            report.regranted.join(", ")
        ));
    }
    if !report.not_regranted.is_empty() {
        output::warn(&format!(
            "No new grant for: {}. They still hold the old keys; run `klav agent revoke {}` again.",
            report.not_regranted.join("; "),
            report.agent.name
        ));
    }
    if let Some(failed) = &report.failed {
        output::warn(&format!("The rotation stopped: {failed}."));
    }
    if !report.pending.is_empty() {
        output::warn(&format!(
            "Still to rotate: {}. Run `klav agent revoke {} --rotate` again to finish.",
            report.pending.join(", "),
            report.agent.name
        ));
    }
    if let Some(text) = skipped_text(&report.skipped) {
        output::warn(&text);
    }
    if !report.complete() {
        return Err(CliError::Other("the rotation is not finished".into()));
    }
    if rotate {
        output::info(
            "Rotation protects items created from now on. Item keys do not change: if the server also leaks, the revoked agent could still open what was in these projects.",
        );
    } else if !report.exposure.projects.is_empty() {
        output::info("To also rotate its projects' keys: run again with --rotate.");
    }
    Ok(())
}

/// `klav agent pause` (ADR 0033 §7, P2): no presence. Every agent goes
/// through a running `klavd` as it is, locked or not; one agent needs the
/// account unlocked, to find it.
async fn pause(ctx: &mut Ctx, args: AgentPauseArgs) -> CliResult<()> {
    let until = args
        .duration
        .map(|d| now_ms().saturating_add(i64::try_from(d.as_millis()).unwrap_or(i64::MAX)));
    let daemon = if args.agent.is_none() && !ctx.no_daemon {
        DaemonClient::connect(&ctx.home).await
    } else {
        None
    };
    let (pauses, who, id): (Vec<PauseInEffect>, String, Option<AgentId>) = match daemon {
        Some(mut d) => (
            call(&mut d, Request::PauseAgents { agent: None, until }).await?,
            "Every agent".to_owned(),
            None,
        ),
        None => {
            let found = match &args.agent {
                Some(a) => Some(find(ctx, a).await?),
                None => None,
            };
            let id = found.as_ref().map(|a| a.id);
            let pauses = match ctx.backend().await? {
                Backend::Direct(u) => {
                    let signed = u.pause_agents(id, until.unwrap_or(0)).await?;
                    signed.iter().map(PauseInEffect::signed).collect()
                }
                Backend::Daemon(d) => call(d, Request::PauseAgents { agent: id, until }).await?,
            };
            let who =
                found.map_or_else(|| "Every agent".to_owned(), |a| format!("Agent {}", a.name));
            (pauses, who, id)
        }
    };
    if args.json.json {
        return output::json(&pauses);
    }
    let when = until.map_or_else(
        || "until you resume".to_owned(),
        |t| format!("until {}", crate::time::format_utc(t)),
    );
    // The pause of this scope as `klavd` answered: only here when the
    // server did not take it (locked, offline, or an older server).
    let ours = pauses.iter().find(|p| p.agent_id == id);
    output::info(&pause_said(&who, id.is_none(), &when, ours));
    output::info(&format!(
        "Resume with `klav agent resume {}`.",
        args.agent.as_deref().unwrap_or("--all")
    ));
    Ok(())
}

/// What `klav agent pause` says: the server refuses the agents, or, for a
/// pause that holds only here (`local`), only what `klavd` mediates stops
/// for now. `klavd` adds why in a warning (locked, offline, an older
/// server).
fn pause_said(who: &str, every: bool, when: &str, ours: Option<&PauseInEffect>) -> String {
    let (they, them) = if every {
        ("they", "them")
    } else {
        ("it", "it")
    };
    match ours {
        Some(p) if p.local && p.server_unsupported => format!(
            "{who} paused {when} on this computer only: klavd refuses what it mediates for {them} (browser fills, password changes and passkeys), but this server does not support pausing agents, so what {they} ask the server still goes through. Update the server."
        ),
        Some(p) if p.local => format!(
            "{who} paused {when} on this computer only, for now: klavd refuses what it mediates for {them} (browser fills, password changes and passkeys), and the server refuses the rest once klavd tells it."
        ),
        _ => format!("{who} paused {when}: the server refuses what {they} ask until then."),
    }
}

/// `klav agent resume`: Touch ID through `klavd`, else the master password
/// that unlocks this process (ADR 0033 P2).
async fn resume(ctx: &mut Ctx, args: AgentResumeArgs) -> CliResult<()> {
    let found = match &args.agent {
        Some(a) => Some(find(ctx, a).await?),
        None => None,
    };
    let id = found.as_ref().map(|a| a.id);
    let pauses: Vec<PauseInEffect> = match ctx.backend().await? {
        Backend::Direct(u) => {
            let signed = u.resume_agents(id).await?;
            signed.iter().map(PauseInEffect::signed).collect()
        }
        Backend::Daemon(_) => {
            with_presence(ctx, |password| Request::ResumeAgents {
                agent: id,
                password,
            })
            .await?
        }
    };
    if args.json.json {
        return output::json(&pauses);
    }
    output::info(&format!(
        "{} resumed.",
        found.map_or_else(|| "Every agent".to_owned(), |a| format!("Agent {}", a.name))
    ));
    // Resuming every agent leaves the single pauses alone (and one agent's
    // resume, the pause of every agent).
    let still: Vec<String> = pauses
        .iter()
        .filter(|p| id.is_none() || p.agent_id.is_none() || p.agent_id == id)
        .map(|p| {
            p.agent_id
                .map_or_else(|| "every agent".to_owned(), |a| format!("agent {a}"))
        })
        .collect();
    if !still.is_empty() {
        output::warn(&format!("still paused: {}", still.join(", ")));
    }
    Ok(())
}

async fn agent_labels(ctx: &mut Ctx) -> klav_core::model::agent_labels::AgentLabels {
    match ctx.backend().await {
        Ok(Backend::Direct(u)) => u.agent_labels().unwrap_or_default(),
        Ok(Backend::Daemon(d)) => d
            .call(Request::AgentLabels)
            .await
            .map(|(l, _)| l)
            .unwrap_or_default(),
        Err(_) => Default::default(),
    }
}

async fn label_agent(ctx: &mut Ctx, args: AgentLabelArgs) -> CliResult<()> {
    if !args.clear && args.label.is_none() && args.host.is_none() {
        return Err(usage("give --label, --host, or --clear"));
    }
    let found = find(ctx, &args.agent).await?;
    let current = agent_labels(ctx).await;
    let existing = current.get(&found.id).cloned().unwrap_or_default();
    let (label, host) = if args.clear {
        (None, None)
    } else {
        (args.label.or(existing.label), args.host.or(existing.host))
    };
    let updated: klav_core::model::agent_labels::AgentLabels = match ctx.backend().await? {
        Backend::Direct(u) => {
            let entry = klav_core::model::agent_labels::AgentLabel {
                label: label.clone(),
                host: host.clone(),
                role_hint: existing.role_hint.filter(|_| !args.clear),
            };
            let entry = (!entry.is_empty()).then_some(entry);
            u.set_agent_label(found.id, entry).await?
        }
        Backend::Daemon(d) => {
            call(
                d,
                Request::SetAgentLabel {
                    agent: found.id,
                    label: label.clone(),
                    host: host.clone(),
                },
            )
            .await?
        }
    };
    if args.json.json {
        return output::json(&updated.get(&found.id));
    }
    match updated.get(&found.id) {
        Some(entry) => {
            let mut parts = Vec::new();
            if let Some(l) = &entry.label {
                parts.push(format!("label {l:?}"));
            }
            if let Some(h) = &entry.host {
                parts.push(format!("host {h:?}"));
            }
            output::info(&format!(
                "Updated {} ({}): {}.",
                found.name,
                found.id,
                parts.join(", ")
            ));
        }
        None => output::info(&format!("Cleared label for {} ({}).", found.name, found.id)),
    }
    Ok(())
}

fn print_agents(agents: &[AgentView], labels: &klav_core::model::agent_labels::AgentLabels) {
    let any_labeled = agents.iter().any(|a| labels.get(&a.id).is_some());
    let rows: Vec<Vec<String>> = agents
        .iter()
        .map(|a| {
            let mut row = vec![a.name.clone()];
            if any_labeled {
                let text = labels
                    .get(&a.id)
                    .map(|l| match (&l.label, &l.host) {
                        (Some(lbl), Some(h)) => format!("{lbl} ({h})"),
                        (Some(lbl), None) => lbl.clone(),
                        (None, Some(h)) => h.clone(),
                        (None, None) => String::new(),
                    })
                    .unwrap_or_default();
                row.push(text);
            }
            row.extend([
                a.status.as_str().to_owned(),
                a.paused.as_ref().map_or_else(String::new, |p| {
                    p.until.map_or_else(
                        || "yes".to_owned(),
                        |t| format!("until {}", crate::time::format_utc(t)),
                    )
                }),
                a.grant.as_ref().map_or_else(String::new, |g| {
                    g.projects
                        .iter()
                        .map(|p| format!("{}/{}", p.vault, p.project))
                        .collect::<Vec<_>>()
                        .join(", ")
                }),
                a.pairing_code.clone(),
                a.id.to_string(),
            ]);
            row
        })
        .collect();
    if any_labeled {
        output::table(
            &[
                "AGENT",
                "LABEL / HOST",
                "STATUS",
                "PAUSED",
                "PROJECTS",
                "WORDS",
                "ID",
            ],
            &rows,
        );
    } else {
        output::table(
            &["AGENT", "STATUS", "PAUSED", "PROJECTS", "WORDS", "ID"],
            &rows,
        );
    }
}

fn permissions(list: &[String]) -> CliResult<Vec<Permission>> {
    list.iter()
        .filter(|p| !p.trim().is_empty())
        .map(|p| {
            let permission: Permission =
                serde_json::from_value(serde_json::Value::String(p.trim().to_lowercase()))
                    .map_err(|_| {
                        usage(format!(
                            "unknown permission {p:?} (list, fill, inject, totp, reveal, create, update, delete)"
                        ))
                    })?;
            if permission.requires_task() {
                return Err(usage(format!(
                    "`{permission}` cannot go in a grant: it only exists inside a task the agent asks for (klav agent task request) and you approve"
                )));
            }
            Ok(permission)
        })
        .collect()
}

/// The policy from `--policy-file` and the flags, with the rules of the
/// resolved `--env` flags (`envs`) before `--hours` applies its window.
pub(crate) fn build_policy(
    args: &AgentApproveArgs,
    now_secs: u64,
    envs: &[super::agent_env::EnvRule],
) -> CliResult<Policy> {
    let mut policy = match &args.policy_file {
        Some(path) => {
            let text = std::fs::read(path)
                .map_err(|e| usage(format!("cannot read {}: {e}", path.display())))?;
            serde_json::from_slice(&text)
                .map_err(|e| usage(format!("{}: invalid policy: {e}", path.display())))?
        }
        None => Policy::default(),
    };
    for (list, effect) in [
        (&args.allow, Effect::Allow),
        (&args.ask, Effect::Ask),
        (&args.deny, Effect::Deny),
    ] {
        for permission in permissions(list)? {
            policy.rules.push(Rule::new(permission, effect));
        }
    }
    if !args.fill_domains.is_empty() {
        let domains = args
            .fill_domains
            .iter()
            .map(|d| klav_core::policy::DomainPattern::parse(d))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| usage(e.to_string()))?;
        policy.rules.push(Rule {
            scope: Scope {
                domains,
                ..Scope::default()
            },
            ..Rule::new(Permission::Fill, Effect::Allow)
        });
    }
    super::agent_env::add_rules(&mut policy, envs);
    if !args.hours.is_empty() {
        let windows = args
            .hours
            .iter()
            .map(|h| {
                h.parse::<TimeWindow>().map_err(|_| {
                    usage(format!(
                        "invalid --hours {h:?}: use DAYS HH:MM-HH:MM OFFSET, e.g. \"mon-fri 09:00-18:00 -06:00\""
                    ))
                })
            })
            .collect::<CliResult<Vec<_>>>()?;
        // Every permission gets a rule (its default when it had none), and
        // every rule the window: outside it nothing applies, so everything
        // is denied.
        for permission in Permission::GRANTABLE {
            if !policy.rules.iter().any(|r| r.permission == permission) {
                policy
                    .rules
                    .push(Rule::new(permission, permission.default_effect()));
            }
        }
        for rule in &mut policy.rules {
            if rule.scope.hours.is_empty() {
                rule.scope.hours.clone_from(&windows);
            }
        }
    }
    if let Some(expires) = args.expires {
        policy.expires_at = Some(now_secs + expires.as_secs());
    }
    policy.check_grantable().map_err(|e| usage(e.to_string()))?;
    Ok(policy)
}

/// Asks on the terminal whether the words match (or checks `--words`).
fn confirm_words(agent: &AgentView, given: Option<&str>) -> CliResult<String> {
    if let Some(words) = given {
        return Ok(words.to_owned());
    }
    if !std::io::stdin().is_terminal() {
        return Err(usage(
            "pass the six words the agent shows with --words \"…\" (no terminal to confirm them)",
        ));
    }
    output::info(&format!(
        "Agent {:?} ({}) asks for access.{}\nIts pairing words are:\n\n    {}\n",
        agent.name,
        agent.id,
        agent
            .note
            .as_ref()
            .map(|n| format!("\nNote: {n}"))
            .unwrap_or_default(),
        agent.pairing_code
    ));
    eprint!("Are they exactly the words the agent shows? [y/N] ");
    let _ = std::io::stderr().flush();
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer)?;
    if matches!(
        answer.trim().to_lowercase().as_str(),
        "y" | "yes" | "s" | "si" | "sí"
    ) {
        Ok(agent.pairing_code.clone())
    } else {
        Err(CliError::Other(
            "not approved: the words did not match (deny it with `klav agent deny`)".into(),
        ))
    }
}

async fn approve(ctx: &mut Ctx, args: AgentApproveArgs) -> CliResult<()> {
    let now = u64::try_from(now_ms() / 1000).unwrap_or(0);
    let envs = super::agent_env::env_rules(ctx, &args).await?;
    let policy = build_policy(&args, now, &envs)?;
    super::agent_env::check_rules(&policy, &envs, now)?;
    if !envs.is_empty() {
        let granted: Vec<klav_client::ProjectSummary> = ctx
            .backend()
            .await?
            .projects(None)
            .await?
            .into_iter()
            .filter(|p| {
                args.projects.iter().any(|w| {
                    w.split_once('/').is_some_and(|(v, n)| {
                        v.eq_ignore_ascii_case(&p.vault) && n.eq_ignore_ascii_case(&p.name)
                    })
                }) || args.vaults.iter().any(|v| v.eq_ignore_ascii_case(&p.vault))
            })
            .collect();
        for warning in
            super::agent_env::reference_warnings(ctx, &policy, &envs, &granted, now).await?
        {
            output::warn(&warning);
        }
    }
    let found = find(ctx, &args.agent).await?;
    if found.status == AgentStatus::Active {
        return change_grant(ctx, &args, &found, policy).await;
    }
    if args.rotate_removed {
        return Err(usage(
            "--rotate-removed is for an active agent, whose grant loses projects",
        ));
    }
    let pairing_code = confirm_words(&found, args.words.as_deref())?;
    let grant = GrantRequest {
        projects: args.projects.clone(),
        vaults: args.vaults.clone(),
        policy,
    };
    let view = match ctx.backend().await? {
        Backend::Direct(u) => {
            let prepared = u.prepare_grant(found.id, grant, &pairing_code).await?;
            for warning in prepared.warnings() {
                output::warn(warning);
            }
            u.grant_prepared(prepared).await?
        }
        Backend::Daemon(_) => {
            with_presence(ctx, |password| Request::ApproveAgent {
                agent: found.id,
                grant: grant.clone(),
                pairing_code: pairing_code.clone(),
                password,
            })
            .await?
        }
    };
    let projects = view
        .grant
        .as_ref()
        .map(|g| {
            g.projects
                .iter()
                .map(|p| format!("{}/{}", p.vault, p.project))
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    output::info(&format!(
        "Agent {} approved (grant version {}): {projects}.",
        view.name,
        view.grant.as_ref().map_or(0, |g| g.version)
    ));
    Ok(())
}

/// `klav agent approve` on an active agent (ADR 0033, amendment of
/// 2026-11-10, F4): the differences, `[y/N]`, and presence only when the
/// change widens (P8), as `klavd` computes it. The agent's words are not
/// asked again: its identity is inside the signature of its grant in force
/// (F3).
async fn change_grant(
    ctx: &mut Ctx,
    args: &AgentApproveArgs,
    found: &AgentView,
    policy: Policy,
) -> CliResult<()> {
    let change = GrantChange {
        projects: args.projects.clone(),
        vaults: args.vaults.clone(),
        policy: ChangePolicy::Rules(policy),
        rotate_removed: args.rotate_removed,
    };
    let preview: GrantChangePreview = match ctx.backend().await? {
        Backend::Direct(u) => u
            .prepare_grant_change(found.id, &change)
            .await?
            .preview()
            .clone(),
        Backend::Daemon(d) => call(
            d,
            Request::GrantChangePrepare {
                agent: found.id,
                change: change.clone(),
            },
        )
        .await
        .map_err(|e| match &e {
            // A klavd from before this answers with «malformed request».
            CliError::Daemon(body) if body.code == ErrorCode::BadRequest => CliError::Other(
                "The klavd running is older than changing an active agent's grant. Update klavd to this klav's version and restart it (`klav lock --stop`, then `klav unlock`), or run this with --no-daemon.".into(),
            ),
            _ => e,
        })?,
    };
    output::info(&format!(
        "Agent {:?} is active. What changes in its grant (version {}):",
        preview.name, preview.version
    ));
    for line in &preview.lines {
        output::info(&format!("  {}", line.text()));
    }
    for warning in &preview.warnings {
        output::warn(warning);
    }
    if !preview.removed_projects.is_empty() && !preview.rotate_removed {
        output::info(
            "It already has the keys of the projects taken away: with an honest server it can no longer use them. --rotate-removed also changes those keys.",
        );
    }
    output::info(if preview.widens {
        "This widens what it can do: confirm with Touch ID or the master password."
    } else {
        "This only narrows what it can do: no Touch ID needed."
    });
    output::info("A new grant version expires the agent's pending requests.");
    if !args.yes && std::io::stdin().is_terminal() {
        eprint!("Sign it? [y/N] ");
        let _ = std::io::stderr().flush();
        let mut answer = String::new();
        std::io::stdin().lock().read_line(&mut answer)?;
        if !matches!(
            answer.trim().to_lowercase().as_str(),
            "y" | "yes" | "s" | "si" | "sí"
        ) {
            return Err(CliError::Other("not changed".into()));
        }
    }
    let apply = |password| Request::GrantChangeApply {
        agent: found.id,
        change: change.clone(),
        digest: preview.digest.clone(),
        password,
    };
    let report: GrantChangeReport = match ctx.backend().await? {
        // The master password that opened this process is the presence.
        Backend::Direct(u) => u.change_grant(found.id, &change, &preview.digest).await?,
        Backend::Daemon(_) if preview.widens => with_presence(ctx, apply).await?,
        Backend::Daemon(d) => call(d, apply(None)).await?,
    };
    output::info(&format!(
        "Grant of agent {} changed (version {}).",
        report.agent.name,
        report.agent.grant.as_ref().map_or(0, |g| g.version)
    ));
    for r in &report.rotated {
        output::info(&format!(
            "Changed the key of {}: {} items and {} stored versions re-wrapped.",
            r.project, r.items, r.versions
        ));
    }
    if !report.regranted.is_empty() {
        output::info(&format!(
            "New grants with the new keys for: {}.",
            report.regranted.join(", ")
        ));
    }
    if !report.not_regranted.is_empty() {
        output::warn(&format!(
            "No new grant for: {}. They still hold the old keys.",
            report.not_regranted.join("; ")
        ));
    }
    if let Some(failed) = &report.failed {
        output::warn(&format!("The key change stopped: {failed}."));
    }
    if !report.pending.is_empty() {
        output::warn(&format!(
            "The new grant is signed, but these keys did not change: {}. Their items are as safe as before the change.",
            report.pending.join(", ")
        ));
    }
    if let Some(text) = skipped_text(&report.skipped) {
        output::warn(&text);
    }
    if !report.complete() {
        return Err(CliError::Other("the key change is not finished".into()));
    }
    Ok(())
}

/// A daemon request that needs presence: Touch ID first, then the master
/// password if Touch ID is unavailable or fails.
pub(crate) async fn with_presence<T: serde::de::DeserializeOwned>(
    ctx: &mut Ctx,
    request: impl Fn(Option<SecretText>) -> Request,
) -> CliResult<T> {
    with_presence_skipping(ctx, request, |_| false).await
}

/// [`with_presence`], leaving out of klavd's warnings those `said` marks:
/// what this command already printed before presence.
pub(crate) async fn with_presence_skipping<T: serde::de::DeserializeOwned>(
    ctx: &mut Ctx,
    request: impl Fn(Option<SecretText>) -> Request,
    said: impl Fn(&str) -> bool,
) -> CliResult<T> {
    let Backend::Daemon(d) = ctx.backend().await? else {
        return Err(CliError::Other("klavd is not running".into()));
    };
    output::info("Confirm with Touch ID…");
    // `klavd`'s warnings: cleaned with the presence gate on, as every other
    // text of the gate; with it off, byte for byte as before (the ADR's own
    // choice 41; the second review of layer 3).
    let gate = d.presence_gate();
    let warn = |warnings: &[String]| {
        for w in warnings.iter().filter(|w| !said(w)) {
            if gate {
                output::warn(&crate::presence::said(w));
            } else {
                output::warn(w);
            }
        }
    };
    match d.call::<T>(request(None)).await {
        Ok((value, warnings)) => {
            warn(&warnings);
            Ok(value)
        }
        Err(e)
            if matches!(
                e.code,
                ErrorCode::BiometryFailed | ErrorCode::BiometryUnavailable
            ) =>
        {
            let message = if gate {
                crate::presence::said(&e.message)
            } else {
                e.message
            };
            output::warn(&format!("{message}; confirm with the master password"));
            let account = klav_client::account(&ctx.home)?;
            // With the presence gate on, a question typed on the terminal
            // names it and says what the answer opens: this one action
            // (layer 3's review, finding 1). From stdin, as before.
            let password = if gate && !ctx.input.password_from_stdin() {
                crate::presence::confirm_password(&account.email)?
            } else {
                ctx.input
                    .password(&format!("Master password for {}: ", account.email))?
            };
            let Backend::Daemon(d) = ctx.backend().await? else {
                unreachable!("daemon backend")
            };
            let (value, warnings) = d
                .call::<T>(request(Some(SecretText::new(password.as_str()))))
                .await
                .map_err(|e| crate::presence::refused(e, crate::presence::Busy::Password))?;
            warn(&warnings);
            Ok(value)
        }
        // With the presence gate on, another dialog is open (ADR 0041
        // §2.4): said in the CLI's words, as for a value.
        Err(e) => Err(crate::presence::refused(e, crate::presence::Busy::Dialog)),
    }
}

/// The `project` of the nearest `klav.toml`, as `(vault, project)`.
pub(crate) fn toml_scope() -> CliResult<Option<(String, String)>> {
    let Some(config) = crate::project::load(None)? else {
        return Ok(None);
    };
    Ok(config.project_scope())
}

/// `klav agent search`: what `search_items` finds, with the standard field
/// names of each item's type. Listing is checked by the grant's `list`
/// permission on this side and asks the server for nothing but the sync,
/// so it takes no reason, like `search_items`.
async fn agent_search(ctx: &mut Ctx, args: AgentSearchArgs) -> CliResult<()> {
    use klav_core::model::item::template;

    let name = klav_sdk::config::pick(&ctx.home, args.agent.as_deref())?;
    let agent = Agent::load(&ctx.home, &name)?;
    let session = klav_sdk::Session::open(agent).await?;
    let scope = toml_scope()?;
    let scope = scope.as_ref().map(|(v, p)| (v.as_str(), p.as_str()));
    let cwd = std::env::current_dir()?;
    let filter = crate::search::Filter {
        query: args.query.filter(|q| !q.trim().is_empty()),
        vault: args.vault,
        project: args.project,
        kind: args.kind.map(super::item::list_kind),
        repo_only: args.repo_only,
        limit: Some(args.limit),
    };
    let found = crate::search::search(&session, scope, &cwd, &filter);
    let fields =
        |kind| -> Vec<&'static str> { template(kind).iter().map(|(n, _, _)| *n).collect() };
    if args.json.json {
        let mut out = found.to_json();
        if let Some(items) = out["items"].as_array_mut() {
            for (value, item) in items.iter_mut().zip(&found.items) {
                value["fields"] = serde_json::json!(fields(item.kind));
            }
        }
        return output::json(&out);
    }
    if let Some((repo, projects)) = &found.repo_context {
        output::info(&format!(
            "This repository ({repo}) is linked to {}: its items come first.",
            projects.join(", ")
        ));
    }
    if found.items.is_empty() {
        output::info("No items match (only the items this agent may list are searched).");
        return Ok(());
    }
    for item in &found.items {
        output::line(&item.reference);
        let kind = serde_json::to_value(item.kind)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        let mut about = format!(
            "  {} ({kind}); fields: {}",
            item.title,
            fields(item.kind).join(", ")
        );
        if item.attachments > 0 {
            about.push_str(&format!("; {} attached file(s)", item.attachments));
        }
        output::line(&about);
    }
    if found.truncated {
        output::info(&format!("Truncated: {}.", found.note()));
    }
    Ok(())
}

async fn agent_totp(ctx: &mut Ctx, args: AgentTotpArgs) -> CliResult<()> {
    let name = klav_sdk::config::pick(&ctx.home, args.agent.as_deref())?;
    let agent = Agent::load(&ctx.home, &name)?;
    let mut session = klav_sdk::Session::open(agent).await?;
    let scope = toml_scope()?;
    let scope = scope.as_ref().map(|(v, p)| (v.as_str(), p.as_str()));
    let (item, _) = session.locate(&args.reference, scope)?;
    if let Some(id) = &args.approval {
        session.claim_approval(approval_id(id)?).await?;
    }
    let wait = args.wait.unwrap_or_default();
    if !wait.is_zero() {
        output::info("Waiting for the person's approval if needed…");
    }
    let (code, remaining) = session
        .totp(item, args.field.as_deref(), &args.reason, wait)
        .await?;
    output::line(code.expose());
    output::info(&format!("valid for {remaining}s"));
    Ok(())
}

// ------------------------------------------------------------- approvals

pub(crate) async fn approval_cmd(ctx: &mut Ctx, cmd: ApprovalCommand) -> CliResult<()> {
    match cmd {
        ApprovalCommand::List { all, json } => {
            let list: Vec<ApprovalView> = match ctx.backend().await? {
                Backend::Direct(u) => u.approvals(all).await?,
                Backend::Daemon(d) => call(d, Request::Approvals { all }).await?,
            };
            if json.json {
                return output::json(&list);
            }
            if list.is_empty() {
                output::info("No requests waiting.");
                return Ok(());
            }
            let profiles = mcp_profiles(ctx, &list).await;
            let rows: Vec<Vec<String>> = list
                .iter()
                .map(|a| {
                    vec![
                        a.id.to_string(),
                        if a.security.is_some() {
                            "security".to_owned()
                        } else {
                            a.status.as_str().to_owned()
                        },
                        match caller(a) {
                            Some(c) => format!("{} (for {c})", a.agent),
                            None => a.agent.clone(),
                        },
                        wants(a, &profiles),
                        a.target.clone(),
                        a.domain.clone().unwrap_or_default(),
                        a.reason.clone(),
                        a.task
                            .as_ref()
                            .map(|t| {
                                format!(
                                    "outside «{}»{}",
                                    t.task,
                                    if t.can_add { " (--add-to-task)" } else { "" }
                                )
                            })
                            .unwrap_or_default(),
                    ]
                })
                .collect();
            output::table(
                &[
                    "ID",
                    "STATUS",
                    "AGENT",
                    "WANTS",
                    "ON",
                    "SITE (AGENT SAYS)",
                    "REASON",
                    "TASK",
                ],
                &rows,
            );
            Ok(())
        }
        ApprovalCommand::Approve {
            id,
            lease,
            add_to_task,
            yes,
        } => {
            let view = pending_approval(ctx, &id).await?;
            let profiles = mcp_profiles(ctx, std::slice::from_ref(&view)).await;
            print_approval(&view, &profiles);
            refuse_security(&view)?;
            // A SQL statement (ADR 0052 §9.6): its exact SQL first, and
            // nothing approved that the card can't show whole, nor a lease
            // on admin or unknown SQL. `klav-client` checks both again
            // where it signs.
            if let Some(pg) = &view.pg {
                let statement = approval_statement(ctx, &view).await?;
                for line in statement_lines(&statement) {
                    output::line(&line);
                }
                if let Some(problem) = statement.problem {
                    return Err(usage(format!(
                        "{}: run `klav approval deny {}`",
                        problem.text(),
                        view.id
                    )));
                }
                if lease.is_some()
                    && let Some(class) = pg.class
                    && matches!(
                        class,
                        klav_core::policy::SqlClass::Admin | klav_core::policy::SqlClass::Unknown
                    )
                {
                    return Err(usage(format!(
                        "a lease never covers {} SQL: approve this statement once (without --for), or deny it",
                        class
                    )));
                }
                if add_to_task {
                    return Err(usage(
                        "a SQL statement is approved once or for a while, never into a task",
                    ));
                }
            }
            // ADR 0032 §4.2: a protected target is approved once, never for
            // a while and never into a task.
            if view.always_asks && (lease.is_some() || add_to_task) {
                return Err(usage(
                    "this request always asks for approval: approve it once (without --for or --add-to-task) or deny it",
                ));
            }
            if add_to_task {
                confirm_approval("Add it to the task and approve it once?", yes)?;
                return add_approval_to_task(ctx, &view).await;
            }
            let question = match (lease, view.mcp_tool.is_some()) {
                (Some(d), _) if view.pg.is_some() => format!(
                    "Approve {} statements on this database for {} min, with any SQL?",
                    view.pg
                        .as_ref()
                        .and_then(|p| p.verbs.first())
                        .map_or("these", String::as_str),
                    d.as_secs() / 60
                ),
                (None, _) if view.pg.is_some() => {
                    "Approve this exact statement once, with these parameters only?".to_owned()
                }
                (Some(d), true) => format!(
                    "Approve this tool for {} min, with any arguments?",
                    d.as_secs() / 60
                ),
                (Some(d), false) => format!("Approve it for {} min?", d.as_secs() / 60),
                (None, true) => "Approve this call once, with these arguments only?".to_owned(),
                (None, false) => "Approve it once?".to_owned(),
            };
            confirm_approval(&question, yes)?;
            decide(ctx, &view, true, lease).await
        }
        ApprovalCommand::Show { id, json } => {
            let view = pending_approval(ctx, &id).await?;
            // A SQL statement's exact SQL (ADR 0052 §9.6), from its sealed
            // statement, checked against the digest "once" binds.
            let statement = match &view.pg {
                Some(_) if view.security.is_none() => Some(approval_statement(ctx, &view).await?),
                _ => None,
            };
            if json.json {
                let mut out =
                    serde_json::to_value(&view).map_err(|e| CliError::Other(e.to_string()))?;
                if let Some(s) = &statement {
                    out["statement"] =
                        serde_json::to_value(s).map_err(|e| CliError::Other(e.to_string()))?;
                }
                return output::json(&out);
            }
            let profiles = mcp_profiles(ctx, std::slice::from_ref(&view)).await;
            print_approval(&view, &profiles);
            if let Some(s) = &statement {
                for line in statement_lines(s) {
                    output::line(&line);
                }
            }
            Ok(())
        }
        ApprovalCommand::Deny { id } => {
            let view = pending_approval(ctx, &id).await?;
            let profiles = mcp_profiles(ctx, std::slice::from_ref(&view)).await;
            print_approval(&view, &profiles);
            refuse_security(&view)?;
            decide(ctx, &view, false, None).await
        }
        ApprovalCommand::Wait {
            id,
            timeout,
            agent,
            json,
        } => approval_wait(ctx, &id, timeout, agent.as_deref(), json.json).await,
    }
}

/// The exact SQL of a SQL statement's approval (ADR 0052 §9.6), or why it
/// can only be denied.
async fn approval_statement(
    ctx: &mut Ctx,
    view: &ApprovalView,
) -> CliResult<klav_client::proxy_admin::SealedStatementView> {
    Ok(match ctx.backend().await? {
        Backend::Direct(u) => u.approval_statement_view(view.id).await?,
        Backend::Daemon(d) => call(
            d,
            Request::ApprovalStatement {
                approval: view.id.to_string(),
            },
        )
        .await
        .map_err(super::proxy::older_klavd)?,
    })
}

/// The card's statement lines (T294): every line of the exact SQL, escaped
/// and marked as the agent's, then each parameter; or why it can only be
/// denied.
fn statement_lines(s: &klav_client::proxy_admin::SealedStatementView) -> Vec<String> {
    if let Some(problem) = s.problem {
        return vec![format!("  sql:     {}", problem.text())];
    }
    let mut lines = vec![format!(
        "  statement ({} bytes, exactly as the agent sent it; \\u{{…}} and \\x.. mark characters a terminal would hide):",
        s.length
    )];
    for line in s.statement.as_deref().unwrap_or_default().split('\n') {
        lines.push(format!("    │ {line}"));
    }
    if s.params.is_empty() {
        lines.push("  params:  none".to_owned());
    }
    for (i, p) in s.params.iter().enumerate() {
        lines.push(format!("  ${}:      {p}", i + 1));
    }
    lines
}

/// The pending approval `wanted` (ID or unique prefix), as the person sees
/// it: the card printed and the digest sent come from the same answer.
async fn pending_approval(ctx: &mut Ctx, wanted: &str) -> CliResult<ApprovalView> {
    Ok(match ctx.backend().await? {
        Backend::Direct(u) => u.find_approval(wanted).await?,
        Backend::Daemon(d) => {
            let list: Vec<ApprovalView> = call(d, Request::Approvals { all: false }).await?;
            klav_client::agents::pick_approval(list, wanted)?
        }
    })
}

/// The MCP profiles of the account's proxy, by item (ADR 0049 §5.4), when
/// some approval names a tool: best effort, from `klav proxy status`.
async fn mcp_profiles(
    ctx: &mut Ctx,
    list: &[ApprovalView],
) -> std::collections::HashMap<klav_core::ids::ItemId, String> {
    let mut out = std::collections::HashMap::new();
    if !list.iter().any(|a| a.mcp_tool.is_some()) {
        return out;
    }
    if let Ok(status) = super::proxy::status(ctx).await {
        for c in status.credentials {
            if let Some(p) = c.profile.filter(|p| p.mcp.is_some()) {
                out.insert(c.item_id, p.name);
            }
        }
    }
    out
}

/// Who a proxied call is for, according to the proxy: the local client,
/// or the sandbox (ADR 0049 §5.4).
fn caller(a: &ApprovalView) -> Option<String> {
    match (&a.local_client, a.sandbox) {
        (Some(c), _) => Some(c.clone()),
        (None, Some(s)) => Some(format!("sandbox {s}")),
        _ => None,
    }
}

/// `proxy maple · query_logs` for an MCP tool call; the permission
/// otherwise.
fn wants(
    a: &ApprovalView,
    profiles: &std::collections::HashMap<klav_core::ids::ItemId, String>,
) -> String {
    let permission = klav_sdk::session::permission_name(a.permission);
    match (&a.mcp_tool, &a.tunnel) {
        (Some(tool), _) => format!("{permission} {} · {tool}", profile_of(a, profiles)),
        (None, Some(t)) => format!("{permission} WebSocket tunnel {}{}", t.host, t.path),
        (None, None) => permission,
    }
}

/// The MCP profile of an approval's item, or `MCP` when not known here.
fn profile_of(
    a: &ApprovalView,
    profiles: &std::collections::HashMap<klav_core::ids::ItemId, String>,
) -> String {
    a.item_id
        .and_then(|i| profiles.get(&i).cloned())
        .unwrap_or_else(|| "MCP".to_owned())
}

/// Nothing is decided on a security card (ADR 0049 §5.4): it was printed.
fn refuse_security(a: &ApprovalView) -> CliResult<()> {
    match &a.security {
        Some(card) => Err(CliError::Client(klav_client::ClientError::Security(
            card.clone(),
        ))),
        None => Ok(()),
    }
}

/// The whole request before deciding (ADR 0030 §5): what the agent says
/// (reason, site) is labelled as such.
fn print_approval(
    a: &ApprovalView,
    profiles: &std::collections::HashMap<klav_core::ids::ItemId, String>,
) {
    for line in approval_lines(a, profiles) {
        output::line(&line);
    }
}

/// The card's lines. An MCP tool call (ADR 0049 §5.4) adds the caller,
/// the profile, the tool and what "once" and `--for` bind; a request whose
/// MCP fields break their grammars shows only the fixed security text
/// (T260), never the fields.
fn approval_lines(
    a: &ApprovalView,
    profiles: &std::collections::HashMap<klav_core::ids::ItemId, String>,
) -> Vec<String> {
    let id = a.agent_id.to_string();
    let mut lines = vec![format!("Request {}", a.id)];
    let agent = format!("  agent:   {}  ({}…)", a.agent, id.get(..8).unwrap_or(&id));
    if let Some(card) = &a.security {
        lines.push(format!("  SECURITY: {card}"));
        lines.push(agent);
        return lines;
    }
    lines.push(agent);
    if let Some(c) = caller(a) {
        lines.push(format!("  caller:  {c}   (according to the proxy)"));
    }
    lines.push(format!(
        "  wants:   {}",
        klav_sdk::session::permission_name(a.permission)
    ));
    if let Some(tool) = &a.mcp_tool {
        lines.push(format!("  profile: {}", profile_of(a, profiles)));
        lines.push(format!("  tool:    {tool}   (according to the MCP server)"));
        lines.push(
            "  args:    not shown. Approving once binds these exact arguments; --for lets this tool run with any arguments for that long".to_owned(),
        );
    }
    if let Some(pg) = &a.pg {
        // ADR 0052 §9.6: the class and verbs from a closed vocabulary; the
        // exact SQL follows the card, from the sealed statement.
        let profile = a
            .item_id
            .and_then(|i| profiles.get(&i).cloned())
            .unwrap_or_else(|| "not in this proxy's grant".to_owned());
        lines.push(format!("  profile: {profile}"));
        let class_label = pg.class.map_or("session", |c| c.as_str());
        lines.push(format!(
            "  sql:     {} · {}   (according to the proxy)",
            class_label,
            if pg.verbs.is_empty() {
                "no verb".to_owned()
            } else {
                pg.verbs.join(", ")
            }
        ));
        lines.push(format!("  database: {}", pg.database));
        lines.push(
            if matches!(
                pg.class,
                Some(klav_core::policy::SqlClass::Admin | klav_core::policy::SqlClass::Unknown)
            ) {
                "  covers:  approving once runs exactly this statement with these parameters; --for never covers admin or unknown SQL".to_owned()
            } else {
                format!(
                    "  covers:  approving once runs exactly this statement with these parameters; --for lets {} ({}) statements on this database run for that long, with any SQL",
                    pg.verbs.first().map_or("these", String::as_str),
                    class_label
                )
            },
        );
    }
    if let Some(t) = &a.tunnel {
        // ADR 0052 §3: one handshake, the proxy's word of where.
        lines.push(format!(
            "  tunnel:  WebSocket to {}{}   (according to the proxy)",
            t.host, t.path
        ));
        lines.push(
            "  covers:  approving once opens this one tunnel; --for lets tunnels to this host open for that long".to_owned(),
        );
    }
    lines.push(format!("  on:      {}", a.target));
    for item in &a.items {
        lines.push(format!(
            "  and:     {}   (one use, in the same call)",
            item.target
        ));
    }
    if let Some(warning) = &a.items_warning {
        lines.push(format!("  WARNING: {warning}"));
    }
    if a.always_asks {
        lines.push(
            "  asks:    Always asks for approval: once only, no --for and no --add-to-task"
                .to_owned(),
        );
    }
    lines.push(match &a.domain {
        Some(site) => format!("  site:    {site}   (according to the agent)"),
        None => "  site:    none given".to_owned(),
    });
    lines.push(format!(
        "  reason:  {}   (according to the agent)",
        a.reason
    ));
    if let Some(task) = &a.task {
        lines.push(format!(
            "  task:    outside its running task «{}» (until {}){}",
            task.task,
            crate::time::format_utc(task.expires_at),
            if task.can_add {
                "; --add-to-task adds it"
            } else {
                ""
            }
        ));
    }
    lines.push(format!(
        "  decide:  before {}",
        crate::time::format_utc(a.expires_at)
    ));
    lines
}

/// Asks on the terminal before signing; `--yes` or no terminal skip it
/// (like `klav agent revoke`).
pub(crate) fn confirm_approval(question: &str, yes: bool) -> CliResult<()> {
    if yes || !std::io::stdin().is_terminal() {
        return Ok(());
    }
    eprint!("{question} [y/N] ");
    let _ = std::io::stderr().flush();
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer)?;
    if matches!(
        answer.trim().to_lowercase().as_str(),
        "y" | "yes" | "s" | "si" | "sí"
    ) {
        Ok(())
    } else {
        Err(CliError::Other("not approved".into()))
    }
}

async fn add_approval_to_task(ctx: &mut Ctx, view: &ApprovalView) -> CliResult<()> {
    let card: klav_client::tasks::TaskCard = match ctx.backend().await? {
        Backend::Direct(u) => u.add_to_task(view.id, &view.request_digest).await?,
        Backend::Daemon(_) => {
            with_presence(ctx, |password| Request::AddToTask {
                approval: view.id.to_string(),
                digest: view.request_digest.clone(),
                password,
            })
            .await?
        }
    };
    output::info(&format!(
        "Added to the task «{}» (until {}) and approved once.",
        card.task,
        card.expires_at
            .map(crate::time::format_utc)
            .unwrap_or_default()
    ));
    Ok(())
}

/// An approval ID given by an agent (in full).
pub(crate) fn approval_id(text: &str) -> CliResult<klav_core::ids::ApprovalId> {
    text.trim()
        .parse()
        .map_err(|_| usage(format!("{text:?} is not an approval ID")))
}

/// `klav approval wait`, agent side (ADR 0015 §4): signed requests with
/// the agent's own key, never the person's vault.
async fn approval_wait(
    ctx: &Ctx,
    id: &str,
    timeout: Duration,
    agent: Option<&str>,
    json: bool,
) -> CliResult<()> {
    use klav_proto::agent::ApprovalStatus;

    let id = approval_id(id)?;
    let name = klav_sdk::config::pick(&ctx.home, agent)?;
    let agent = Agent::load(&ctx.home, &name)?;
    if !json {
        output::info(&format!("Waiting for the person to decide on {id}…"));
    }
    let info = agent.wait_decision(id, timeout).await?;
    let lease = info.lease_until.unwrap_or(0);
    let used = lease == 0 && info.used_at.is_some();
    if json {
        output::line(
            &serde_json::json!({
                "approval_id": id,
                "status": info.status.as_str(),
                "lease_until": info.lease_until,
                "used": used,
                "expires_at": info.expires_at,
            })
            .to_string(),
        );
    } else {
        output::line(info.status.as_str());
        output::info(&match info.status {
            ApprovalStatus::Approved if used => "Approved, but already used: ask again.".to_owned(),
            ApprovalStatus::Approved => {
                format!("Approved: retry the action with approval_id {id} (--approval {id}).")
            }
            ApprovalStatus::Pending => "No decision yet.".to_owned(),
            ApprovalStatus::Denied => "The person denied it: do not try another way.".to_owned(),
            ApprovalStatus::Expired => "It expired without a decision.".to_owned(),
        });
    }
    match info.status {
        ApprovalStatus::Approved => Ok(()),
        ApprovalStatus::Pending => Err(CliError::Exit(crate::error::EXIT_PENDING)),
        ApprovalStatus::Denied => Err(CliError::Exit(crate::error::EXIT_DENIED)),
        ApprovalStatus::Expired => Err(CliError::Exit(crate::error::EXIT_EXPIRED)),
    }
}

async fn decide(
    ctx: &mut Ctx,
    shown: &ApprovalView,
    approve: bool,
    lease: Option<Duration>,
) -> CliResult<()> {
    let id = shown.id;
    let digest = shown.request_digest.clone();
    let view: ApprovalView = match ctx.backend().await? {
        Backend::Direct(u) => u.decide_approval(id, approve, lease, &digest).await?,
        Backend::Daemon(_) if approve => {
            with_presence(ctx, |password| Request::DecideApproval {
                approval: id.to_string(),
                approve,
                digest: digest.clone(),
                lease_secs: lease.map(|d| d.as_secs()),
                password,
            })
            .await?
        }
        Backend::Daemon(d) => {
            call(
                d,
                Request::DecideApproval {
                    approval: id.to_string(),
                    approve,
                    digest,
                    lease_secs: None,
                    password: None,
                },
            )
            .await?
        }
    };
    let what = klav_sdk::session::permission_name(view.permission);
    output::info(&match (approve, lease) {
        (false, _) => format!("Denied: {} wanted `{what}` on {}.", view.agent, view.target),
        (true, None) => format!(
            "Approved once: {} may `{what}` {}.",
            view.agent, view.target
        ),
        (true, Some(d)) => format!(
            "Approved for {} min: {} may `{what}` {}.",
            d.as_secs() / 60,
            view.agent,
            view.target
        ),
    });
    Ok(())
}

/// What a key change skipped because Klav can't reach it: a report can be
/// complete with skips, and must never read as "every key changed".
fn skipped_text(skipped: &[String]) -> Option<String> {
    (!skipped.is_empty()).then(|| {
        format!(
            "Not every key changed: Klav can't reach these, so their keys did not change: {}.",
            skipped.join("; ")
        )
    })
}

#[cfg(test)]
mod tests {
    use super::{
        ApprovalView, approval_lines, refuse_security, revocation_left_text, skipped_text, wants,
    };
    use klav_client::revoke::PendingRevocation;

    fn left(projects: &[&str], items: usize, without_key_change: bool) -> PendingRevocation {
        let projects: Vec<String> = projects.iter().map(|p| (*p).to_owned()).collect();
        PendingRevocation {
            agent_id: "6f1c1b2e-0c1d-4a7b-9e55-1f2a3b4c5d6e".parse().expect("id"),
            name: "bot".into(),
            pending: projects.clone(),
            projects,
            rotated: Vec::new(),
            regrants: Vec::new(),
            unknown_projects: false,
            narrowed: false,
            items,
            log_unchecked: false,
            without_key_change,
            skipped: Vec::new(),
            last_error: None,
        }
    }

    /// P7: a person who declined the key change is never told to run
    /// `--rotate`, which would change every project key they kept.
    #[test]
    fn show_suggests_rotate_only_when_the_key_change_was_asked() {
        let asked =
            revocation_left_text(&left(&["Personal/General"], 0, false), "bot").expect("said");
        assert!(asked.contains("klav agent revoke bot --rotate"), "{asked}");

        let declined = revocation_left_text(&left(&[], 1, true), "bot").expect("said");
        assert!(!declined.contains("revoke bot --rotate"), "{declined}");
        assert!(declined.contains("`klav agent revoke bot`"), "{declined}");

        // An older klavd sends no `without_key_change`, and counts projects
        // only for a revocation with the key change: none counted, declined.
        let older = revocation_left_text(&left(&[], 1, false), "bot").expect("said");
        assert!(!older.contains("revoke bot --rotate"), "{older}");

        // Unknown projects are written only for a key change; a declined
        // entry that carries them gets no `--rotate` either.
        let mut odd = left(&[], 1, true);
        odd.unknown_projects = true;
        let odd = revocation_left_text(&odd, "bot").expect("said");
        assert!(
            !odd.contains("again with `--rotate`") && !odd.contains("revoke bot --rotate"),
            "{odd}"
        );
    }

    /// A credential proxy revoked with `--rotate` holds only items: no
    /// project counts as asked, and nothing says the person declined
    /// (review of #315, 1).
    #[test]
    fn show_never_says_declined_to_a_person_who_asked() {
        let proxy = revocation_left_text(&left(&[], 1, false), "proxy").expect("said");
        assert!(
            proxy.ends_with("or run `klav agent revoke proxy`."),
            "{proxy}"
        );
        assert!(!proxy.contains("you chose not"), "{proxy}");

        let declined = revocation_left_text(&left(&[], 1, true), "bot").expect("said");
        assert!(declined.contains("you chose not to change"), "{declined}");
    }

    /// The other entries #315 left untested: a narrowing (klavd goes on,
    /// no command), and a revocation with the key change asked that only
    /// has an unread log or grants to issue again (`--rotate`).
    #[test]
    fn show_hints_each_kind_of_entry() {
        let mut narrowing = left(&["Personal/Work"], 0, false);
        narrowing.narrowed = true;
        let narrowing = revocation_left_text(&narrowing, "bot").expect("said");
        assert!(
            narrowing.ends_with("klavd goes on by itself when it unlocks."),
            "{narrowing}"
        );
        assert!(!narrowing.contains("klav agent revoke"), "{narrowing}");

        let mut log = left(&[], 0, false);
        log.log_unchecked = true;
        let log = revocation_left_text(&log, "bot").expect("said");
        assert!(log.contains("klav agent revoke bot --rotate"), "{log}");

        let mut regrants = left(&[], 0, false);
        regrants.regrants = vec!["Personal/General".into()];
        let regrants = revocation_left_text(&regrants, "bot").expect("said");
        assert!(
            regrants.contains("klav agent revoke bot --rotate"),
            "{regrants}"
        );
    }

    #[test]
    fn a_complete_key_change_with_skips_says_them() {
        assert_eq!(skipped_text(&[]), None);
        let text =
            skipped_text(&["Personal/Old: the project was deleted".to_owned()]).expect("said");
        assert!(text.starts_with("Not every key changed"), "{text}");
        assert!(
            text.contains("Personal/Old: the project was deleted"),
            "{text}"
        );
    }

    fn mcp_view(security: Option<String>) -> ApprovalView {
        ApprovalView {
            tunnel: None,
            id: klav_core::ids::ApprovalId::generate(),
            status: klav_proto::agent::ApprovalStatus::Pending,
            agent_id: klav_core::ids::AgentId::generate(),
            agent: "klav-proxy".into(),
            permission: klav_core::policy::Permission::Proxy,
            target: "klav://Personal/General/Maple".into(),
            target_name: Some("Maple".into()),
            reason: "credential proxy call".into(),
            domain: Some("api.maple.dev".into()),
            created_at: 0,
            expires_at: 0,
            lease_until: None,
            task: None,
            request_digest: String::new(),
            mcp_tool: Some("delete_dashboard".into()),
            sandbox: None,
            local_client: Some("claude-code".into()),
            security,
            item_id: Some(klav_core::ids::ItemId::from_bytes([3; 16])),
            items: Vec::new(),
            items_warning: None,
            always_asks: false,
            pg: None,
        }
    }

    /// ADR 0052 §9.6, T294: a SQL statement's card names the class, verbs
    /// and database (the proxy's word), what "once" and `--for` bind, and
    /// then the exact SQL from the sealed statement, escaped; a statement
    /// too large or tampered says only why it can be denied.
    #[test]
    fn a_sql_approval_card_shows_the_exact_statement() {
        use klav_client::pg_approval::{PgApproval, PgStatementState};
        use klav_client::proxy_admin::{SealedProblem, SealedStatementView};
        use klav_core::policy::SqlClass;
        let mut view = mcp_view(None);
        view.mcp_tool = None;
        view.local_client = None;
        view.sandbox = Some(klav_core::ids::SandboxId::from_bytes([5; 16]));
        view.pg = Some(PgApproval {
            database: "app".into(),
            class: Some(SqlClass::Write),
            verbs: vec!["DELETE".into()],
            state: PgStatementState::Shown,
            sql: Some("DELETE FROM t WHERE id = $1".into()),
            params: vec!["42".into()],
            param_count: 1,
            statement_len: 27,
            can_approve: true,
            can_lease: true,
        });
        let lines = approval_lines(&view, &std::collections::HashMap::new());
        for shown in [
            "  sql:     write · DELETE   (according to the proxy)",
            "  database: app",
        ] {
            assert!(lines.iter().any(|l| l == shown), "{shown}: {lines:#?}");
        }
        assert!(
            lines
                .iter()
                .any(|l| l.contains("--for lets DELETE (write) statements"))
        );
        view.pg.as_mut().unwrap().class = Some(SqlClass::Unknown);
        view.pg.as_mut().unwrap().can_lease = false;
        let lines = approval_lines(&view, &std::collections::HashMap::new());
        assert!(
            lines
                .iter()
                .any(|l| l.contains("--for never covers admin or unknown SQL"))
        );

        let statement = SealedStatementView {
            problem: None,
            database: Some("app".into()),
            statement: Some(klav_client::proxy_admin::visible_sql(
                "DELETE FROM t\nWHERE id = $1 -- \u{202E}".as_bytes(),
            )),
            length: 35,
            params: vec!["42".into()],
        };
        let lines = crate::commands::agent::statement_lines(&statement);
        assert!(lines[0].contains("35 bytes"));
        assert_eq!(lines[1], "    │ DELETE FROM t");
        assert_eq!(lines[2], "    │ WHERE id = $1 -- \\u{202E}");
        assert_eq!(lines[3], "  $1:      42");
        for problem in [
            SealedProblem::TooLarge,
            SealedProblem::Tampered,
            SealedProblem::Missing,
        ] {
            let lines = crate::commands::agent::statement_lines(&SealedStatementView {
                problem: Some(problem),
                database: None,
                statement: None,
                length: 0,
                params: Vec::new(),
            });
            assert_eq!(lines, [format!("  sql:     {}", problem.text())]);
        }
    }

    /// ADR 0049 §5.4: an MCP card names the caller, profile and tool, each
    /// with whose word it is, and what "once" and `--for` bind; a security
    /// card shows only its fixed text and can never be decided.
    #[test]
    fn an_mcp_approval_card_says_caller_profile_and_tool() {
        let profiles: std::collections::HashMap<_, _> = [(
            klav_core::ids::ItemId::from_bytes([3; 16]),
            "maple".to_owned(),
        )]
        .into();
        let view = mcp_view(None);
        let lines = approval_lines(&view, &profiles);
        for shown in [
            "  caller:  claude-code   (according to the proxy)",
            "  profile: maple",
            "  tool:    delete_dashboard   (according to the MCP server)",
            "Approving once binds these exact arguments",
        ] {
            assert!(
                lines.iter().any(|l| l.contains(shown)),
                "{shown}: {lines:?}"
            );
        }
        assert_eq!(wants(&view, &profiles), "proxy maple · delete_dashboard");
        assert_eq!(
            wants(&view, &Default::default()),
            "proxy MCP · delete_dashboard"
        );
        assert!(refuse_security(&view).is_ok());

        let card = mcp_view(Some(klav_client::agents::MCP_SECURITY_CARD.into()));
        let lines = approval_lines(&card, &profiles);
        assert!(lines[1].starts_with("  SECURITY: "), "{lines:?}");
        assert!(
            !lines
                .iter()
                .any(|l| l.contains("delete_dashboard") || l.contains("claude-code")),
            "{lines:?}"
        );
        assert!(refuse_security(&card).is_err());
    }

    /// ADR 0052 §3: a WebSocket tunnel's card names the host and path as
    /// the proxy's word, and what "once" and `--for` cover.
    #[test]
    fn a_tunnel_approval_card_says_host_and_path() {
        let mut view = mcp_view(None);
        view.mcp_tool = None;
        view.local_client = None;
        view.tunnel = Some(klav_client::agents::TunnelClaim {
            upgrade: "websocket".into(),
            host: "t1.example.net".into(),
            path: "/tunnel/projects/p".into(),
        });
        let lines = approval_lines(&view, &Default::default());
        for shown in [
            "  tunnel:  WebSocket to t1.example.net/tunnel/projects/p   (according to the proxy)",
            "approving once opens this one tunnel",
        ] {
            assert!(
                lines.iter().any(|l| l.contains(shown)),
                "{shown}: {lines:?}"
            );
        }
        assert_eq!(
            wants(&view, &Default::default()),
            "proxy WebSocket tunnel t1.example.net/tunnel/projects/p"
        );
    }
}
