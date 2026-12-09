//! `klav bridge …` and the bridge flags of `klav proxy grant` (ADR 0058
//! §2.1, §3, §5.1; layer 7): the person's side of private bridges. Every
//! check is `klav-client`'s, run by `klavd` when it is running: the CLI
//! shows what it signs, and `klavd` checks it all again before presence.
//! Pairing, the switch and widening ask for Touch ID (or the master
//! password); pausing, unexposing and revoking never do. Nothing printed is
//! a secret: a `kbr1_` descriptor carries the account, the proxy's ID, pin
//! and address, and the bridge's ID, never a key.

use std::io::{BufRead, IsTerminal, Read, Write};

use klav_client::bridges::{
    AuthNoneSpec, BridgeChange, BridgeChangeView, BridgeDescriptorView, BridgeList,
    BridgePairReport, BridgePairView, BridgePairing, BridgeRevokeReport, BridgeView,
    OLDER_CLIENTS_BRIDGES, find_bridge,
};
use klav_client::item_grants::ItemGrantReport;
use klav_client::proxy_admin::{PairingCheck, ProxyCredentialSpec};
use klav_core::bridge::BridgeTls;
use klav_core::ids::AgentId;
use klav_daemon::protocol::{BridgeTargetsMac, PauseInEffect, Request};
use klav_proto::agent::{BridgeProfileTarget, PgTls, PgTransport};

use super::agent::with_presence;
use super::proxy::older_klavd;
use crate::backend::{Backend, call};
use crate::cli::{
    BridgeArgs, BridgeCommand, BridgeExposeArgs, BridgePairArgs, BridgeReconnectArgs,
    BridgeSetupArgs, BridgeSignTargetsArgs, BridgeTargetsArgs, ProxyGrantArgs,
    ProxyTunnelsEnableArgs,
};
use crate::context::Ctx;
use crate::error::{CliError, CliResult, usage};
use crate::output;

pub(crate) async fn bridge_cmd(ctx: &mut Ctx, cmd: BridgeCommand) -> CliResult<()> {
    match cmd {
        BridgeCommand::Setup(args) => setup(ctx, args).await,
        BridgeCommand::Enable(args) => enable(ctx, &args).await.map(drop),
        BridgeCommand::Pair(args) => pair(ctx, *args).await,
        BridgeCommand::Ls(flag) => ls(ctx, flag.json).await,
        BridgeCommand::Expose(args) => expose(ctx, args).await,
        BridgeCommand::Unexpose(args) => unexpose(ctx, args).await,
        BridgeCommand::Revoke(args) => revoke(ctx, args).await,
        BridgeCommand::Pause(args) => pause(ctx, args, true).await,
        BridgeCommand::Resume(args) => pause(ctx, args, false).await,
        BridgeCommand::Reconnect(args) => reconnect(ctx, args).await,
        BridgeCommand::SignTargets(args) => sign_targets(ctx, args).await,
    }
}

// ---------------------------------------------------------------- switch ----

/// The account's `private_bridges` switch: `Some(on)`, or `None` from a
/// server older than it.
async fn switch_state(ctx: &mut Ctx) -> CliResult<Option<bool>> {
    Ok(match ctx.backend().await? {
        Backend::Direct(u) => u.private_bridges_state().await?,
        Backend::Daemon(d) => call(d, Request::PrivateBridges)
            .await
            .map_err(older_klavd)?,
    })
}

fn switch_line(state: Option<bool>) -> &'static str {
    match state {
        Some(true) => "Private bridges: on (they can't be turned off)",
        Some(false) => {
            "Private bridges: off. `klav bridge enable` or `klav bridge pair … --every-device-is-updated` turns them on"
        }
        None => "Private bridges: this Klav server is older than them (ADR 0058)",
    }
}

/// `klav bridge enable` (ADR 0058 §7): refused without the person's word
/// when the account may hold something older; `klavd` asks for Touch ID
/// and checks it all again. Answers whether they are on.
async fn enable(ctx: &mut Ctx, args: &ProxyTunnelsEnableArgs) -> CliResult<bool> {
    match switch_state(ctx).await? {
        None => {
            return Err(CliError::Other(
                "this Klav server is older than private bridges (ADR 0058): update the server first".into(),
            ));
        }
        Some(true) => {
            if args.json.json {
                output::json(&serde_json::json!({ "private_bridges": true }))?;
            } else {
                output::info("Private bridges are already on.");
            }
            return Ok(true);
        }
        Some(false) => {}
    }
    let older = match ctx.backend().await? {
        Backend::Direct(u) => u.may_hold_older_than_private_bridges().await,
        Backend::Daemon(d) => call::<bool>(d, Request::PrivateBridgesOlder)
            .await
            .unwrap_or(true),
    };
    if older {
        output::warn(OLDER_CLIENTS_BRIDGES);
        if !args.every_device_updated {
            return Err(usage(
                "update every device and klav-proxy first (see the warning above), then run it again with --every-device-is-updated",
            ));
        }
    }
    let on: bool = match ctx.backend().await? {
        Backend::Direct(u) => u.turn_private_bridges_on().await?.private_bridges,
        Backend::Daemon(_) => with_presence(ctx, |password| Request::PrivateBridgesOn {
            every_device_updated: args.every_device_updated,
            password,
        })
        .await
        .map_err(older_klavd)?,
    };
    if args.json.json {
        output::json(&serde_json::json!({ "private_bridges": on }))?;
    } else {
        output::info(switch_line(Some(on)));
    }
    Ok(on)
}

/// `klav bridge setup`: the switch (turned on with
/// `--every-device-is-updated`), the account's proxy and its bridges, and
/// the exact commands that pair the next one.
async fn setup(ctx: &mut Ctx, args: BridgeSetupArgs) -> CliResult<()> {
    let mut state = switch_state(ctx).await?;
    if state == Some(false) && args.every_device_updated {
        let quiet = ProxyTunnelsEnableArgs {
            every_device_updated: true,
            json: crate::cli::JsonFlag {
                json: args.json.json,
            },
        };
        state = Some(enable(ctx, &quiet).await?);
    }
    let list = list(ctx).await?;
    if args.json.json {
        return output::json(&list);
    }
    output::line(switch_line(state));
    match (&list.proxy, list.proxy_id) {
        (Some(name), Some(id)) => output::line(&format!(
            "Credential proxy: {} ({id}){}",
            quoted(name),
            if list.hosted { ", Klav Cloud" } else { "" }
        )),
        _ => {
            output::line(
                "Credential proxy: none. A bridge attaches to the account's proxy: set one up first with `klav proxy use klav` or `klav proxy use own AGENT`.",
            );
            return Ok(());
        }
    }
    for line in list_lines(&list) {
        output::line(&line);
    }
    output::line("\nTo pair a bridge:");
    output::line(
        "  1. On the bridge's host:   klav-bridge init --name home-lan --json > bridge.json",
    );
    output::line("     (it shows 6 words; on Linux run it as the klav-bridge service user)");
    output::line(
        "  2. Here:                   klav bridge pair --from bridge.json --target TARGET",
    );
    if !list.hosted {
        output::line(
            "                             (add --proxy-url tls://HOST:PORT: where the bridge reaches `klav-proxy serve --channel`)",
        );
    }
    output::line(
        "  3. On the bridge's host:   klav-bridge pair --descriptor kbr1_…  (the one step 2 prints)",
    );
    output::line(
        "  4. On the bridge's host:   sudo klav-bridge expose TARGET http://IP:PORT, then run `klav-bridge serve`",
    );
    output::line(
        "  5. Here:                   klav proxy grant --auth-none --bridge home-lan/TARGET --method POST --path-prefix /v1",
    );
    output::line(
        "                             or klav proxy grant ITEM --bridge home-lan/TARGET --bridge-tls verify …",
    );
    Ok(())
}

// ------------------------------------------------------------------ list ----

async fn list(ctx: &mut Ctx) -> CliResult<BridgeList> {
    Ok(match ctx.backend().await? {
        Backend::Direct(u) => u.bridges().await?,
        Backend::Daemon(d) => call(d, Request::Bridges).await.map_err(older_klavd)?,
    })
}

/// The bridge `wanted` names.
pub(crate) async fn resolve(ctx: &mut Ctx, wanted: &str) -> CliResult<BridgeView> {
    let list = list(ctx).await?;
    Ok(find_bridge(&list.bridges, wanted)?)
}

/// A name from outside, escaped.
fn quoted(text: &str) -> String {
    format!("{text:?}")
}

fn list_lines(list: &BridgeList) -> Vec<String> {
    let mut lines = Vec::new();
    if list.bridges.is_empty() {
        lines.push("No private bridges.".to_owned());
    }
    for b in &list.bridges {
        lines.push(format!(
            "{}  {}  {}{}",
            &b.id.to_string()[..8],
            quoted(&b.name),
            b.state.as_str(),
            if b.listed {
                String::new()
            } else {
                "  (not in the proxy's grant)".to_owned()
            }
        ));
        if let Some(label) = b.label.as_ref().filter(|l| **l != b.name) {
            lines.push(format!("      label     {}", quoted(label)));
        }
        if let Some(proxy) = &b.proxy {
            lines.push(format!("      proxy     {}", quoted(proxy)));
        }
        if !b.targets.is_empty() {
            lines.push(format!("      targets   {}", b.targets.join(", ")));
        }
        for p in &b.profiles {
            lines.push(format!(
                "      profile   {} → {} ({}, TLS {}{}){}",
                p.profile,
                p.target,
                p.kind,
                p.tls,
                if p.auth_none { ", no credential" } else { "" },
                p.request_timeout_secs
                    .map(|s| format!(", waits {s} s"))
                    .unwrap_or_default()
            ));
        }
        lines.push(format!("      words     {}", b.pairing_code));
    }
    if list.hosted && list.bridges.iter().filter(|b| b.listed).count() > 4 {
        lines.push(
            "Klav Cloud's proxy attaches at most 4 bridges of an account at once; revoke the ones you replaced.".into(),
        );
    }
    lines
}

async fn ls(ctx: &mut Ctx, json: bool) -> CliResult<()> {
    let list = list(ctx).await?;
    if json {
        return output::json(&list);
    }
    output::line(switch_line(list.private_bridges));
    if let Some(proxy) = &list.proxy {
        output::line(&format!("Credential proxy: {}", quoted(proxy)));
    }
    for line in list_lines(&list) {
        output::line(&line);
    }
    for w in &list.warnings {
        output::warn(w);
    }
    Ok(())
}

// ------------------------------------------------------------------ pair ----

/// The bridge `--from` (the JSON `klav-bridge init --json` printed, or its
/// `bridge.json`) or the explicit flags name. Never its words.
fn pairing_input(args: &BridgePairArgs) -> CliResult<(AgentId, String, String)> {
    if let Some(from) = &args.from {
        let mut text = String::new();
        if from == "-" {
            std::io::stdin().take(64 * 1024).read_to_string(&mut text)?;
        } else {
            std::fs::File::open(from)
                .map_err(|e| CliError::Other(format!("{from}: {e}")))?
                .take(64 * 1024)
                .read_to_string(&mut text)?;
        }
        let value: serde_json::Value = serde_json::from_str(&text).map_err(|e| {
            usage(format!(
                "--from {from}: not the JSON of `klav-bridge init --json` or bridge.json: {e}"
            ))
        })?;
        let field = |names: &[&str]| {
            names
                .iter()
                .find_map(|n| value.get(*n).and_then(serde_json::Value::as_str))
                .map(str::to_owned)
        };
        let id = field(&["bridge_agent_id", "agent_id"])
            .ok_or_else(|| usage(format!("--from {from}: no bridge_agent_id")))?;
        let public = field(&["public_identity"])
            .ok_or_else(|| usage(format!("--from {from}: no public_identity")))?;
        let name = args
            .name
            .clone()
            .or_else(|| field(&["name"]))
            .ok_or_else(|| usage(format!("--from {from}: no name")))?;
        let id = id
            .parse()
            .map_err(|_| usage(format!("--from {from}: bridge_agent_id is not an ID")))?;
        return Ok((id, name, public));
    }
    match (&args.agent_id, &args.public_identity, &args.name) {
        (Some(id), Some(public), Some(name)) => Ok((
            id.parse()
                .map_err(|_| usage("--agent-id is not an agent ID"))?,
            name.clone(),
            public.clone(),
        )),
        _ => Err(usage(
            "name the bridge with --from bridge.json (what `klav-bridge init --json` printed), or with --agent-id, --public-identity and --name",
        )),
    }
}

/// The words the person compared with the bridge's screen: `--words`, or a
/// question showing the words of the key this pairing signs for.
fn confirm_bridge_words(name: &str, pairing_code: &str, given: Option<&str>) -> CliResult<String> {
    let norm = |w: &str| {
        w.split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase()
    };
    if let Some(words) = given {
        if norm(words) != norm(pairing_code) {
            return Err(CliError::Client(klav_client::ClientError::Security(
                format!(
                    "nothing paired: the words of bridge {} do not match its key; do not pair it",
                    quoted(name)
                ),
            )));
        }
        return Ok(words.to_owned());
    }
    if !std::io::stdin().is_terminal() {
        return Err(usage(
            "pass the six words `klav-bridge init` showed on the bridge's host with --words \"…\"",
        ));
    }
    output::info(&format!(
        "\nThe pairing words of the bridge {} are:\n\n    {pairing_code}\n",
        quoted(name)
    ));
    eprint!("Are they exactly the words `klav-bridge init` showed on its host? [y/N] ");
    let _ = std::io::stderr().flush();
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer)?;
    if matches!(
        answer.trim().to_lowercase().as_str(),
        "y" | "yes" | "s" | "si" | "sí"
    ) {
        Ok(pairing_code.to_owned())
    } else {
        Err(CliError::Other(
            "nothing paired: the words did not match".into(),
        ))
    }
}

fn pair_view_lines(view: &BridgePairView) -> Vec<String> {
    let mut lines = vec![
        format!(
            "Pair the private bridge {} ({})",
            quoted(&view.name),
            view.bridge_id
        ),
        format!("  words     {}", view.pairing_code),
        format!("  proxy     {} ({})", quoted(&view.proxy), view.proxy_id),
        format!("  address   {}", view.proxy_url),
    ];
    if !view.targets.is_empty() {
        lines.push(format!("  serves    {}", view.targets.join(", ")));
    }
    if view.registers {
        lines.push("  (registers it with the account first)".into());
    }
    lines
}

fn print_descriptor(d: &BridgeDescriptorView) {
    output::line(&format!(
        "Descriptor (no secret in it): {}\nOn the bridge's host run:\n\n    klav-bridge pair --descriptor {}\n",
        d.descriptor, d.descriptor
    ));
    output::info(&format!(
        "It attaches to the proxy {} at {} (pin {}).",
        d.proxy_id, d.proxy_url, d.proxy_pin
    ));
}

async fn pair(ctx: &mut Ctx, args: BridgePairArgs) -> CliResult<()> {
    let (agent_id, name, public_identity) = pairing_input(&args)?;
    let public = data_encoding::BASE64URL_NOPAD
        .decode(public_identity.trim().as_bytes())
        .ok()
        .and_then(|b: Vec<u8>| klav_core::crypto::identity::PublicIdentity::decode(&b).ok())
        .ok_or_else(|| usage("the bridge's public identity is not one (base64url of kind 0x05)"))?;
    let pairing_code = klav_core::crypto::agent::pairing_code(&public);
    let words = confirm_bridge_words(&name, &pairing_code, args.words.as_deref())?;
    let pairing = BridgePairing {
        agent_id,
        name,
        public_identity,
        words,
        targets: args.targets.clone(),
        label: args.label.clone(),
        proxy_url: args.proxy_url.clone(),
    };
    let view: BridgePairView = match ctx.backend().await? {
        Backend::Direct(u) => u.prepare_bridge_pair(&pairing).await?.view().clone(),
        Backend::Daemon(d) => call(
            d,
            Request::BridgePairPreview {
                pairing: pairing.clone(),
            },
        )
        .await
        .map_err(older_klavd)?,
    };
    if let Some(wanted) = &args.proxy
        && *wanted != view.proxy
        && *wanted != view.proxy_id.to_string()
    {
        return Err(CliError::Other(format!(
            "the account's proxy is {} ({}), not {}: a bridge attaches to the account's proxy (`klav proxy use`)",
            quoted(&view.proxy),
            view.proxy_id,
            quoted(wanted)
        )));
    }
    for line in pair_view_lines(&view) {
        output::info(&line);
    }
    for w in &view.warnings {
        output::warn(w);
    }
    if view.bridges_first && !args.every_device_updated {
        return Err(usage(
            "pairing turns the account's private bridges on: update every device and klav-proxy first (see the warning above), then run it again with --every-device-is-updated",
        ));
    }
    let report: BridgePairReport = match ctx.backend().await? {
        Backend::Direct(u) => {
            let prepared = u.prepare_bridge_pair(&pairing).await?;
            prepared.require_updated_devices(args.every_device_updated)?;
            u.commit_bridge_pair(prepared).await?
        }
        Backend::Daemon(_) => {
            let said: Vec<String> = view.warnings.clone();
            super::agent::with_presence_skipping(
                ctx,
                |password| Request::BridgePair {
                    pairing: pairing.clone(),
                    every_device_updated: args.every_device_updated,
                    password,
                },
                |w| said.iter().any(|s| s == w),
            )
            .await
            .map_err(older_klavd)?
        }
    };
    if args.json.json {
        output::json(&report)?;
    } else {
        output::info(&format!(
            "Paired the private bridge {} ({}).",
            quoted(&report.bridge.name),
            report.bridge.id
        ));
        if let Some(e) = &report.grant_error {
            output::warn(&format!(
                "The proxy's grant does not list its targets yet: {e}"
            ));
        }
        print_descriptor(&report.descriptor);
    }
    if report.grant_error.is_some() {
        return Err(CliError::Other(
            "the bridge is paired, but its targets are not in the proxy's grant: run `klav bridge expose` (above)".into(),
        ));
    }
    Ok(())
}

// --------------------------------------------------------------- changes ----

fn change_lines(view: &BridgeChangeView) -> Vec<String> {
    let mut lines = vec![format!(
        "Credential proxy {} (grant version {})",
        quoted(&view.agent),
        view.base_version
    )];
    if let Some(bridge) = &view.bridge {
        lines.push(format!(
            "  bridge    {}{}",
            quoted(bridge),
            view.bridge_id
                .map(|id| format!(" ({id})"))
                .unwrap_or_default()
        ));
        if view.targets_before != view.targets_after {
            lines.push(format!(
                "  targets   {} → {}",
                if view.targets_before.is_empty() {
                    "(none)".to_owned()
                } else {
                    view.targets_before.join(", ")
                },
                if view.targets_after.is_empty() {
                    "(leaves the grant)".to_owned()
                } else {
                    view.targets_after.join(", ")
                }
            ));
        }
    }
    if let Some(p) = &view.profile {
        let profile = &p.profile;
        lines.push(format!(
            "  profile   {} (no credential)   upstream {}",
            profile.name, profile.upstream
        ));
        if let Some(b) = &profile.bridge {
            lines.push(format!(
                "  through   target {}   TLS {}",
                b.target,
                tls_words(&b.tls)
            ));
        }
        if let Some(s) = profile.request_timeout_secs {
            lines.push(format!("  waits     {s} s for the response headers"));
        }
        for r in &p.rules {
            lines.push(format!(
                "  rule      {:?} {} on {} under {}",
                r.effect,
                r.methods.join(","),
                r.hosts.join(","),
                r.path_prefixes.join(",")
            ));
        }
    }
    if !view.profiles_removed.is_empty() {
        lines.push(format!("  removes   {}", view.profiles_removed.join(", ")));
    }
    lines
}

/// How TLS toward a bridge target reads.
fn tls_words(tls: &BridgeTls) -> String {
    match tls {
        BridgeTls::VerifyFull { sni } => format!("verify-full ({sni})"),
        BridgeTls::PinnedSpki { sni, spki_sha256 } => format!(
            "pinned-spki ({sni}, {})",
            data_encoding::HEXLOWER.encode(spki_sha256)
        ),
        BridgeTls::Off => "none (plaintext on the bridge's host)".into(),
    }
}

/// Shows a bridge change, then signs it: with presence when it widens,
/// never when it only takes away.
async fn apply_change(
    ctx: &mut Ctx,
    change: BridgeChange,
    every_device_updated: bool,
    words: Option<&str>,
    json: bool,
) -> CliResult<ItemGrantReport> {
    let view: BridgeChangeView = match ctx.backend().await? {
        Backend::Direct(u) => u
            .prepare_bridge_change(&change, PairingCheck::InPrompt)
            .await?
            .view()
            .clone(),
        Backend::Daemon(d) => call(
            d,
            Request::BridgeChangePreview {
                change: change.clone(),
            },
        )
        .await
        .map_err(older_klavd)?,
    };
    for line in change_lines(&view) {
        output::info(&line);
    }
    for w in &view.warnings {
        output::warn(w);
    }
    if view.bridges_first && !every_device_updated {
        return Err(usage(
            "this is the proxy's first grant with private bridges: update every device and klav-proxy first (see the warning above), then run it again with --every-device-is-updated",
        ));
    }
    let shown_words = if view.first {
        Some(super::proxy::confirm_change_words(
            &view.agent,
            &view.pairing_code,
            words,
        )?)
    } else {
        None
    };
    let report: ItemGrantReport = match ctx.backend().await? {
        Backend::Direct(u) => {
            let prepared = u
                .prepare_bridge_change(&change, PairingCheck::Typed(shown_words.as_deref()))
                .await?;
            if prepared.view().base_version != view.base_version {
                return Err(CliError::Other(format!(
                    "the grant of the proxy {} changed meanwhile; run it again",
                    quoted(&view.agent)
                )));
            }
            prepared.require_updated_devices(every_device_updated)?;
            u.commit_bridge_change(prepared).await?
        }
        Backend::Daemon(d) if !change.widens() => call(
            d,
            Request::BridgeChangeApply {
                change: change.clone(),
                base_version: view.base_version,
                every_device_updated,
                shown_words: view.first.then(|| view.pairing_code.clone()),
                password: None,
            },
        )
        .await
        .map_err(older_klavd)?,
        Backend::Daemon(_) => {
            let said = view.warnings.clone();
            super::agent::with_presence_skipping(
                ctx,
                |password| Request::BridgeChangeApply {
                    change: change.clone(),
                    base_version: view.base_version,
                    every_device_updated,
                    shown_words: view.first.then(|| view.pairing_code.clone()),
                    password,
                },
                |w| said.iter().any(|s| s == w),
            )
            .await
            .map_err(older_klavd)?
        }
    };
    if json {
        output::json(&report)?;
    } else if report.complete() {
        output::info(&format!(
            "Signed the proxy {}'s new grant (version {}).",
            quoted(&view.agent),
            report.agent.grant.as_ref().map_or(0, |g| g.version)
        ));
    }
    if !report.complete() {
        return Err(CliError::Other(format!(
            "the proxy's grant is not finished: {}; run it again",
            report.failed.as_deref().unwrap_or("see above")
        )));
    }
    Ok(report)
}

async fn expose(ctx: &mut Ctx, args: BridgeExposeArgs) -> CliResult<()> {
    let bridge = resolve(ctx, &args.bridge).await?;
    apply_change(
        ctx,
        BridgeChange::Expose {
            bridge: bridge.id,
            targets: args.targets,
            label: args.label,
        },
        args.every_device_updated,
        None,
        args.json.json,
    )
    .await
    .map(drop)
}

async fn unexpose(ctx: &mut Ctx, args: BridgeTargetsArgs) -> CliResult<()> {
    let bridge = resolve(ctx, &args.bridge).await?;
    apply_change(
        ctx,
        BridgeChange::Unexpose {
            bridge: bridge.id,
            targets: args.targets,
        },
        false,
        None,
        args.json.json,
    )
    .await
    .map(drop)
}

async fn revoke(ctx: &mut Ctx, args: BridgeArgs) -> CliResult<()> {
    let bridge = resolve(ctx, &args.bridge).await?;
    let report: BridgeRevokeReport = match ctx.backend().await? {
        Backend::Direct(u) => u.revoke_bridge(bridge.id).await?,
        Backend::Daemon(d) => call(d, Request::BridgeRevoke { bridge: bridge.id })
            .await
            .map_err(older_klavd)?,
    };
    if args.json.json {
        output::json(&report)?;
    } else {
        output::info(&format!(
            "Revoked the private bridge {} ({}): the proxy cuts it within 35 seconds and it never attaches again.",
            quoted(&bridge.name),
            bridge.id
        ));
        if let Some(change) = &report.change {
            for line in change_lines(change) {
                output::info(&line);
            }
        }
    }
    if let Some(e) = &report.grant_error {
        return Err(CliError::Other(format!(
            "the bridge is revoked, but the proxy's grant still lists it: {e}. Run `klav bridge revoke {}` again",
            bridge.id
        )));
    }
    Ok(())
}

async fn pause(ctx: &mut Ctx, args: BridgeArgs, pause: bool) -> CliResult<()> {
    let bridge = resolve(ctx, &args.bridge).await?;
    let pauses: Vec<PauseInEffect> = match ctx.backend().await? {
        Backend::Direct(u) => {
            let signed = if pause {
                u.pause_agents(Some(bridge.id), 0).await?
            } else {
                u.resume_agents(Some(bridge.id)).await?
            };
            signed.iter().map(PauseInEffect::signed).collect()
        }
        Backend::Daemon(d) if pause => {
            call(
                d,
                Request::PauseAgents {
                    agent: Some(bridge.id),
                    until: None,
                },
            )
            .await?
        }
        Backend::Daemon(_) => {
            with_presence(ctx, |password| Request::ResumeAgents {
                agent: Some(bridge.id),
                password,
            })
            .await?
        }
    };
    if args.json.json {
        return output::json(&pauses);
    }
    output::info(&if pause {
        format!(
            "Paused the private bridge {}: the proxy cuts it within 35 seconds. `klav bridge resume` lets it attach again.",
            quoted(&bridge.name)
        )
    } else {
        format!("Resumed the private bridge {}.", quoted(&bridge.name))
    });
    Ok(())
}

async fn reconnect(ctx: &mut Ctx, args: BridgeReconnectArgs) -> CliResult<()> {
    let bridge = resolve(ctx, &args.bridge).await?;
    let d: BridgeDescriptorView = match ctx.backend().await? {
        Backend::Direct(u) => {
            u.bridge_descriptor(bridge.id, args.proxy_url.as_deref())
                .await?
        }
        Backend::Daemon(d) => call(
            d,
            Request::BridgeDescriptor {
                bridge: bridge.id,
                proxy_url: args.proxy_url.clone(),
            },
        )
        .await
        .map_err(older_klavd)?,
    };
    if args.json.json {
        return output::json(&d);
    }
    print_descriptor(&d);
    Ok(())
}

/// `klav bridge sign-targets FILE` (a Mac): `klavd` checks the file as
/// `klav-bridge` would, compares it with the bridge's `targets.json` it
/// reads and verifies itself, signs the exact bytes after Touch ID (naming
/// every target added, moved or turned on, or every enabled one when the
/// file on disk does not verify, as after an edit in place), and
/// `FILE.mac` is written next to the file (`0600`).
async fn sign_targets(ctx: &mut Ctx, args: BridgeSignTargetsArgs) -> CliResult<()> {
    let path = &args.file;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(|e| CliError::Other(format!("{}: {e}", path.display())))?
        .take(klav_core::crypto::bridge::MAX_TARGETS_FILE as u64 + 1)
        .read_to_end(&mut bytes)?;
    let text = String::from_utf8(bytes)
        .map_err(|_| CliError::Other(format!("{}: not UTF-8", path.display())))?;
    if !matches!(ctx.backend().await?, Backend::Daemon(_)) {
        return Err(CliError::Other(
            "signing a bridge's targets needs klavd on a Mac (its key is in the keychain)".into(),
        ));
    }
    let signed: BridgeTargetsMac = with_presence(ctx, |password| Request::BridgeTargetsMac {
        targets_json: text.clone(),
        password,
    })
    .await
    .map_err(older_klavd)?;
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".mac");
    let mac_path = path.with_file_name(name);
    write_private(&mac_path, signed.mac.as_bytes())?;
    if args.json.json {
        return output::json(&serde_json::json!({
            "file": mac_path.display().to_string(),
            "targets": signed.targets,
        }));
    }
    output::info(&format!(
        "Wrote {} for {}. Restart the bridge to load it.",
        mac_path.display(),
        signed.targets.join(", ")
    ));
    Ok(())
}

/// Writes `bytes` to `path` through a new `0600` file renamed over it, never
/// following a link.
fn write_private(path: &std::path::Path, bytes: &[u8]) -> CliResult<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension("mac.tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(&tmp)
        .map_err(|e| CliError::Other(format!("{}: {e}", tmp.display())))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    std::fs::rename(&tmp, path).map_err(|e| CliError::Other(format!("{}: {e}", path.display())))?;
    Ok(())
}

// ------------------------------------------------ klav proxy grant flags ----

/// `BRIDGE/TARGET`, split at its last `/`.
fn split_target(text: &str) -> CliResult<(&str, &str)> {
    text.trim()
        .rsplit_once('/')
        .filter(|(b, t)| !b.is_empty() && !t.is_empty())
        .ok_or_else(|| usage(format!("--bridge {text:?}: write it as BRIDGE/TARGET")))
}

/// The host of `https://host[:port]`.
fn upstream_host(upstream: &str) -> Option<String> {
    let rest = upstream.trim().strip_prefix("https://")?;
    let host = rest.rsplit_once(':').map_or(rest, |(h, _)| h);
    (!host.is_empty() && !host.contains('/')).then(|| host.to_owned())
}

/// `--bridge-tls`: `verify[:SNI]`, `pinned-spki:HEX[:SNI]` or `none`; the
/// SNI defaults to `upstream`'s host.
pub(crate) fn parse_bridge_tls(text: &str, upstream: &str) -> CliResult<BridgeTls> {
    let text = text.trim();
    let default_sni = || {
        upstream_host(upstream).ok_or_else(|| {
            usage("--bridge-tls: name the TLS server name (verify:SNI), or give --upstream https://HOST")
        })
    };
    if text == "none" {
        return Ok(BridgeTls::Off);
    }
    let (mode, rest) = text.split_once(':').unwrap_or((text, ""));
    match mode {
        "verify" | "verify-full" => Ok(BridgeTls::VerifyFull {
            sni: if rest.is_empty() {
                default_sni()?
            } else {
                rest.to_owned()
            },
        }),
        "pinned-spki" => {
            let (hex, sni) = rest.split_once(':').unwrap_or((rest, ""));
            Ok(BridgeTls::PinnedSpki {
                sni: if sni.is_empty() {
                    default_sni()?
                } else {
                    sni.to_owned()
                },
                spki_sha256: spki_pin(hex)?,
            })
        }
        _ => Err(usage(format!(
            "--bridge-tls {text:?}: write verify[:SNI], pinned-spki:HEX[:SNI] or none"
        ))),
    }
}

/// A SHA-256 SPKI pin: 64 hex digits.
fn spki_pin(hex: &str) -> CliResult<[u8; 32]> {
    data_encoding::HEXLOWER_PERMISSIVE
        .decode(hex.trim().as_bytes())
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or_else(|| usage("pinned-spki: the pin is the SHA-256 of the leaf's SubjectPublicKeyInfo, 64 hex digits (openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | sha256sum)"))
}

/// `--pg-tls` through a bridge: `verify-full`, `pinned-spki:HEX` or `none`.
pub(crate) fn parse_pg_bridge_tls(text: Option<&str>) -> CliResult<PgTls> {
    match text.map(str::trim) {
        None | Some("verify-full") => Ok(PgTls::VerifyFull),
        Some("none") => Ok(PgTls::Off),
        Some(other) => match other.strip_prefix("pinned-spki:") {
            Some(hex) => Ok(PgTls::PinnedSpki {
                spki_sha256: spki_pin(hex)?,
            }),
            None => Err(usage(format!(
                "--pg-tls {other:?}: through a bridge, write verify-full, pinned-spki:HEX or none"
            ))),
        },
    }
}

/// Fills the bridge parts of `spec` from `--bridge`, `--bridge-tls`,
/// `--pg-bridge-host` and `--request-timeout`, resolving the bridge by name.
pub(crate) async fn apply_grant_flags(
    ctx: &mut Ctx,
    args: &ProxyGrantArgs,
    spec: &mut ProxyCredentialSpec,
) -> CliResult<()> {
    if spec.pg.is_none() {
        spec.request_timeout_secs = args.request_timeout;
    } else if args.request_timeout.is_some() {
        return Err(usage(
            "--request-timeout is for an HTTP profile: a Postgres profile has its own limits",
        ));
    }
    let Some(text) = &args.bridge else {
        if args.pg_bridge_host.is_some() {
            return Err(usage(
                "--pg-bridge-host goes with --preset postgres --bridge",
            ));
        }
        return Ok(());
    };
    let (wanted, target) = split_target(text)?;
    let bridge = resolve(ctx, wanted).await?;
    if let Some(pg) = &mut spec.pg {
        if args.bridge_tls.is_some() {
            return Err(usage(
                "--bridge-tls is for an HTTP profile: a Postgres one takes --pg-tls verify-full, pinned-spki:HEX or none",
            ));
        }
        pg.transport = PgTransport::Bridge {
            bridge_agent_id: bridge.id,
            target: target.to_owned(),
            host: args
                .pg_bridge_host
                .clone()
                .unwrap_or_else(|| target.to_owned()),
        };
        pg.tls = parse_pg_bridge_tls(args.pg_tls.as_deref())?;
        return Ok(());
    }
    if args.pg_bridge_host.is_some() {
        return Err(usage("--pg-bridge-host goes with --preset postgres"));
    }
    let tls = parse_bridge_tls(
        args.bridge_tls.as_deref().unwrap_or("verify"),
        &spec.upstream,
    )?;
    if tls == BridgeTls::Off {
        return Err(usage(
            "--bridge-tls none only with --auth-none: a credential reaches a bridge target only over TLS the proxy terminates (verify or pinned-spki), so the bridge's host never sees it",
        ));
    }
    spec.bridge = Some(BridgeProfileTarget {
        bridge_agent_id: bridge.id,
        target: target.to_owned(),
        tls,
    });
    Ok(())
}

/// `klav proxy grant --auth-none --bridge BRIDGE/TARGET …` (ADR 0058 §3.3):
/// a profile with no credential, signed as a bridge change.
pub(crate) async fn auth_none_grant(ctx: &mut Ctx, args: &ProxyGrantArgs) -> CliResult<()> {
    let refused = args.preset.is_some()
        || args.header.is_some()
        || args.prefix.is_some()
        || args.field.is_some()
        || args.mcp_url.is_some()
        || args.ask
        || !args.ask_methods.is_empty()
        || args.tunnels
        || args.tunnels_ask
        || !args.tunnel_hosts.is_empty()
        || args.read_only
        || args.pg_direct.is_some()
        || args.pg_northflank_addon.is_some()
        || !args.pg_databases.is_empty()
        || args.pg_user.is_some()
        || args.pg_tls.is_some()
        || args.pg_write_item.is_some()
        || args.pg_bridge_host.is_some();
    if refused {
        return Err(usage(
            "--auth-none injects no credential: it takes --bridge, --bridge-tls, --profile, --upstream, --method, --path-prefix, --rate and --request-timeout, and nothing else (no item, header, prefix, field, preset, MCP, tunnel, Postgres or ask)",
        ));
    }
    let text = args
        .bridge
        .as_deref()
        .ok_or_else(|| usage("--auth-none needs --bridge BRIDGE/TARGET"))?;
    let (wanted, target) = split_target(text)?;
    let bridge = resolve(ctx, wanted).await?;
    let upstream = args
        .upstream
        .clone()
        .unwrap_or_else(|| format!("https://{target}"));
    let tls = parse_bridge_tls(args.bridge_tls.as_deref().unwrap_or("none"), &upstream)?;
    let spec = AuthNoneSpec {
        profile: args.profile.clone().unwrap_or_else(|| target.to_owned()),
        bridge: bridge.id,
        target: target.to_owned(),
        tls,
        upstream,
        methods: args.methods.clone(),
        path_prefixes: args.path_prefixes.clone(),
        rate_per_minute: args.rate,
        request_timeout_secs: args.request_timeout,
    };
    apply_change(
        ctx,
        BridgeChange::AuthNone(spec),
        args.every_device_updated,
        args.words.as_deref(),
        args.json.json,
    )
    .await
    .map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bridge_tls_flags_read_as_signed() {
        assert_eq!(
            parse_bridge_tls("verify", "https://api.lan:8443").expect("verify"),
            BridgeTls::VerifyFull {
                sni: "api.lan".into()
            }
        );
        assert_eq!(
            parse_bridge_tls("verify:other.lan", "https://api.lan").expect("sni"),
            BridgeTls::VerifyFull {
                sni: "other.lan".into()
            }
        );
        let hex = "ab".repeat(32);
        assert_eq!(
            parse_bridge_tls(&format!("pinned-spki:{hex}"), "https://api.lan").expect("pin"),
            BridgeTls::PinnedSpki {
                sni: "api.lan".into(),
                spki_sha256: [0xab; 32]
            }
        );
        assert_eq!(
            parse_bridge_tls(&format!("pinned-spki:{hex}:caddy.lan"), "https://api.lan")
                .expect("pin and sni"),
            BridgeTls::PinnedSpki {
                sni: "caddy.lan".into(),
                spki_sha256: [0xab; 32]
            }
        );
        assert_eq!(
            parse_bridge_tls("none", "https://api.lan").expect("none"),
            BridgeTls::Off
        );
        for bad in ["pinned-spki:abcd", "tls", "verify", "pinned-spki:"] {
            assert!(parse_bridge_tls(bad, "").is_err(), "{bad}");
        }
    }

    #[test]
    fn postgres_tls_through_a_bridge() {
        assert_eq!(
            parse_pg_bridge_tls(None).expect("default"),
            PgTls::VerifyFull
        );
        assert_eq!(parse_pg_bridge_tls(Some("none")).expect("none"), PgTls::Off);
        assert_eq!(
            parse_pg_bridge_tls(Some(&format!("pinned-spki:{}", "01".repeat(32)))).expect("pin"),
            PgTls::PinnedSpki {
                spki_sha256: [1; 32]
            }
        );
        assert!(parse_pg_bridge_tls(Some("pinned-spki:zz")).is_err());
        assert!(parse_pg_bridge_tls(Some("verify")).is_err());
    }

    #[test]
    fn a_bridge_target_is_split_at_its_last_slash() {
        assert_eq!(
            split_target("home-lan/qwen4").expect("split"),
            ("home-lan", "qwen4")
        );
        assert!(split_target("home-lan").is_err());
        assert!(split_target("/qwen4").is_err());
        assert!(split_target("home-lan/").is_err());
    }
}
