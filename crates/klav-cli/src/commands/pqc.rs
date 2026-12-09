//! `klav pqc`: the post-quantum migration's cutover (ADR 0057 stage B).

use klav_client::cutover::{CutoverReport, PqcStatus, ProviderInventory};
use klav_daemon::protocol::Request;

use crate::backend::{Backend, call};
use crate::cli::{JsonFlag, PqcCommand, PqcCutoverArgs};
use crate::commands::agent::with_presence;
use crate::context::Ctx;
use crate::error::{CliError, CliResult, usage};
use crate::output;
use crate::time::format_utc_minutes as format_ms;

/// What the person types to start the cutover without `--yes`.
const CONFIRM: &str = "Start the cutover";

pub(crate) async fn pqc_cmd(ctx: &mut Ctx, cmd: PqcCommand) -> CliResult<()> {
    match cmd {
        PqcCommand::Status(json) => status_cmd(ctx, json).await,
        PqcCommand::Cutover(args) => cutover_cmd(ctx, args).await,
        PqcCommand::Inventory(json) => inventory_cmd(ctx, json).await,
    }
}

async fn status(ctx: &mut Ctx) -> CliResult<PqcStatus> {
    Ok(match ctx.backend().await? {
        Backend::Direct(u) => u.pqc_status().await?,
        Backend::Daemon(d) => call(d, Request::PqcStatus).await?,
    })
}

fn list(label: &str, names: &[String]) {
    if !names.is_empty() {
        output::line(&format!("{label}: {}", names.join(", ")));
    }
}

fn show_status(s: &PqcStatus) {
    if !s.server_tracks_formats {
        output::line(
            "Post-quantum cutover: this Klav server does not track formats; update it first.",
        );
        return;
    }
    let state = if s.complete {
        "done".to_owned()
    } else if s.format_version_floor >= 2 {
        "done, with work left (run `klav pqc cutover` again)".to_owned()
    } else if s.ready_for_cutover {
        "ready to start (`klav pqc cutover`)".to_owned()
    } else {
        "not ready".to_owned()
    };
    output::line(&format!("Post-quantum cutover: {state}"));
    output::line(&format!(
        "Account format floor: {}{}",
        s.format_version_floor,
        s.cutover_at
            .map(|at| format!(" (since {})", format_ms(at)))
            .unwrap_or_default()
    ));
    list("Devices to update", &s.devices_to_update);
    list("Agents to update", &s.agents_to_update);
    list("Agents with version-1 keys", &s.agents_with_v1_keys);
    list("Vaults to rotate", &s.vaults_to_rotate);
    list("Projects to rotate", &s.projects_to_rotate);
    if s.items_to_rekey > 0 {
        output::line(&format!("Items to rekey: {}", s.items_to_rekey));
    }
    for blocker in &s.blockers {
        output::warn(blocker);
    }
}

async fn status_cmd(ctx: &mut Ctx, json: JsonFlag) -> CliResult<()> {
    let s = status(ctx).await?;
    if json.json {
        return output::json(&s);
    }
    show_status(&s);
    Ok(())
}

async fn cutover_cmd(ctx: &mut Ctx, args: PqcCutoverArgs) -> CliResult<()> {
    let s = status(ctx).await?;
    if s.complete {
        if args.json.json {
            return output::json(&CutoverReport {
                format_version_floor: s.format_version_floor,
                cutover_at: s.cutover_at,
                ..CutoverReport::default()
            });
        }
        output::info("The post-quantum cutover is already done.");
        return Ok(());
    }
    if !s.blockers.is_empty() {
        show_status(&s);
        return Err(CliError::Other(
            "the post-quantum cutover cannot start yet (see above)".into(),
        ));
    }
    if !args.yes {
        output::info(
            "This rotates every vault key (deleting its classical HPKE copy), every project key and the keys of items an agent holds alone, grants your agents again with post-quantum keys, and raises your account's format floor: Klav apps older than this one stop opening the account. It cannot be undone.",
        );
        let answer = ctx
            .input
            .question(&format!("Type `{CONFIRM}` to continue: "))?
            .ok_or_else(|| usage("no terminal to confirm the cutover: pass --yes"))?;
        if answer != CONFIRM {
            return Err(usage("cutover not started"));
        }
    }
    let report: CutoverReport = match ctx.backend().await? {
        // Direct mode unlocked with the master password just now.
        Backend::Direct(u) => u.pqc_cutover().await?,
        Backend::Daemon(_) => {
            with_presence(ctx, |password| Request::PqcCutover { password }).await?
        }
    };
    if args.json.json {
        return output::json(&report);
    }
    output::info(&format!(
        "Rotated {} vault key(s) ({} item(s) sealed again), {} project key(s) and {} item key(s); granted {} agent(s) again.",
        report.vaults_rotated.len(),
        report.items_resealed,
        report.projects_rotated,
        report.items_rekeyed,
        report.agents_regranted.len()
    ));
    output::info(&format!(
        "Account format floor: {}{}",
        report.format_version_floor,
        report
            .cutover_at
            .map(|at| format!(" (since {})", format_ms(at)))
            .unwrap_or_default()
    ));
    for left in &report.left {
        output::warn(left);
    }
    output::info(
        "Copies of the old ciphertexts may already exist: run `klav pqc inventory` and rotate what still matters at its provider.",
    );
    Ok(())
}

async fn inventory_cmd(ctx: &mut Ctx, json: JsonFlag) -> CliResult<()> {
    let inventory: ProviderInventory = match ctx.backend().await? {
        Backend::Direct(u) => u.pqc_inventory().await?,
        Backend::Daemon(d) => call(d, Request::PqcInventory).await?,
    };
    if json.json {
        return output::json(&inventory);
    }
    output::line(&inventory.note);
    if inventory.cutover_at.is_none() {
        output::line("The cutover has not run yet: every item is listed.");
    }
    for group in &inventory.groups {
        output::line("");
        output::line(&format!(
            "{} ({}): {}",
            group.label,
            group.items.len(),
            group.advice
        ));
        output::table(
            &["TITLE", "WHERE", "SITES", "CHANGED"],
            &group
                .items
                .iter()
                .map(|i| {
                    vec![
                        i.title.clone(),
                        i.place.clone(),
                        i.hosts.join(", "),
                        format_ms(i.updated_at),
                    ]
                })
                .collect::<Vec<_>>(),
        );
    }
    if inventory.total == 0 {
        output::line("Nothing to rotate.");
    }
    Ok(())
}
