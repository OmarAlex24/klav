//! `klav device`: listing and QR device linking (ADR 0029).

use std::time::Duration;

use klav_client::unlock_with_password;
use klav_core::crypto::kdf::MasterPassword;
use klav_daemon::protocol::{
    DeviceLinkOfferStateInfo, DeviceLinkPreviewInfo, DeviceLinkSlotInfo, Request,
};
use klav_proto::auth::{DEVICE_FORMAT_V2, DeviceList};
use serde::Serialize;

use crate::backend::{Backend, call, confirmed_call};
use crate::cli::{DeviceAddArgs, DeviceCommand, JsonFlag};
use crate::context::Ctx;
use crate::error::{CliResult, usage};
use crate::output;

fn show_qr(qr_text: &str, text: &str, words: Option<&str>) -> CliResult<()> {
    crate::qr::print(qr_text)?;
    output::info(&format!("Code: {text}"));
    if let Some(words) = words {
        output::info(&format!("Verification words: {words}"));
    }
    Ok(())
}

fn confirm_words(input: &mut crate::input::Input) -> CliResult<()> {
    let answer = input
        .question("Do the six words match on both devices? Type `They match` to approve: ")?
        .ok_or_else(|| usage("no terminal to confirm the device-link words"))?;
    if answer != "They match" {
        return Err(usage("device link not approved"));
    }
    Ok(())
}

#[derive(Serialize)]
struct DeviceRow {
    id: String,
    name: String,
    kind: klav_proto::auth::DeviceKind,
    current: bool,
    revoked: bool,
    added_from_device_name: Option<String>,
    /// The coarse format version the device reported (ADR 0057 §5): 1
    /// until it runs a Klav that reads the post-quantum formats.
    format_version: u32,
}

async fn list(ctx: &mut Ctx, json: JsonFlag) -> CliResult<()> {
    let devices: DeviceList = match ctx.backend().await? {
        Backend::Direct(u) => u.devices().await?,
        Backend::Daemon(d) => call(d, Request::Devices).await?,
    };
    let rows: Vec<DeviceRow> = devices
        .devices
        .iter()
        .map(|d| DeviceRow {
            id: d.id.to_string(),
            name: d.name.clone(),
            kind: d.kind,
            current: d.current,
            revoked: d.revoked_at.is_some(),
            added_from_device_name: d.added_from_device_name.clone(),
            format_version: d.format_version,
        })
        .collect();
    if json.json {
        return output::json(&rows);
    }
    let tracked = devices.oldest_format_version.is_some();
    output::table(
        &["NAME", "KIND", "ID", "STATE", "KLAV", "ADDED"],
        &rows
            .iter()
            .map(|d| {
                vec![
                    d.name.clone(),
                    format!("{:?}", d.kind).to_lowercase(),
                    d.id.clone(),
                    match (d.current, d.revoked) {
                        (true, _) => "this device".into(),
                        (_, true) => "revoked".into(),
                        _ => "active".into(),
                    },
                    klav_state(d, tracked).into(),
                    d.added_from_device_name
                        .as_ref()
                        .map(|n| format!("added with a code from {n}"))
                        .unwrap_or_default(),
                ]
            })
            .collect::<Vec<_>>(),
    );
    update_notice(&rows, devices.oldest_format_version);
    Ok(())
}

/// What the KLAV column says of a device (ADR 0057 §5): nothing for a
/// revoked one, which no longer holds the account back, nor when the server
/// (or `klavd`) does not track format versions (`tracked`), where every
/// device reads as version 1.
fn klav_state(d: &DeviceRow, tracked: bool) -> &'static str {
    if !tracked || d.revoked {
        ""
    } else if d.format_version >= DEVICE_FORMAT_V2 {
        "up to date"
    } else {
        "needs update"
    }
}

/// Says which active devices still have to update Klav before the
/// post-quantum cutover (ADR 0057 §5), which only the person starts. A
/// server that does not track formats says nothing.
fn update_notice(rows: &[DeviceRow], oldest: Option<u32>) {
    if oldest.is_none_or(|v| v >= DEVICE_FORMAT_V2) {
        return;
    }
    let behind: Vec<&str> = rows
        .iter()
        .filter(|d| !d.revoked && d.format_version < DEVICE_FORMAT_V2)
        .map(|d| d.name.as_str())
        .collect();
    output::info(&format!(
        "{} active device(s) still need to update Klav before the post-quantum cutover: {}",
        behind.len(),
        behind.join(", ")
    ));
}

fn preview_warnings(waiting: bool, same_network: Option<bool>) {
    output::warn("Only do this with a device that is in front of you and that you control.");
    if same_network == Some(false) {
        output::warn("the new device does not appear to be on the same network");
    }
    if !waiting {
        output::warn("the new device is not waiting yet; scan the code again once it is");
    }
}

async fn add_direct_a(
    u: &mut klav_client::Unlocked,
    input: &mut crate::input::Input,
    home: &klav_client::Home,
    code: &str,
) -> CliResult<()> {
    let preview = u.inspect_device_link(code).await?;
    preview_warnings(preview.waiting, preview.same_network);
    output::info(&format!("Verification words: {}", preview.words));
    confirm_words(input)?;
    let password = input.password("Master password to approve the new device: ")?;
    unlock_with_password(home, &MasterPassword::new(password.as_str()))?;
    drop(password);
    u.approve_device_link_a(&preview).await?;
    output::info("Device approved. It can finish logging in now.");
    Ok(())
}

async fn add_daemon_a(
    d: &mut klav_daemon::client::DaemonClient,
    input: &mut crate::input::Input,
    home: &klav_client::Home,
    code: &str,
) -> CliResult<()> {
    let preview: DeviceLinkPreviewInfo = call(
        d,
        Request::DeviceLinkInspect {
            qr_text: code.to_owned(),
        },
    )
    .await?;
    preview_warnings(preview.waiting, preview.same_network);
    output::info(&format!("Verification words: {}", preview.words));
    confirm_words(input)?;
    let _: serde_json::Value =
        confirmed_call(d, home, input, |password| Request::DeviceLinkApprove {
            qr_text: code.to_owned(),
            words: preview.words.clone(),
            password,
        })
        .await?;
    output::info("Device approved. It can finish logging in now.");
    Ok(())
}

async fn add_direct_b(
    u: &mut klav_client::Unlocked,
    input: &mut crate::input::Input,
    home: &klav_client::Home,
) -> CliResult<()> {
    let slot = u.open_device_link().await?;
    show_qr(&slot.qr_text, &slot.text, None)?;
    output::info("Waiting for the new device to scan the code…");
    let state = loop {
        let state = u.poll_device_link(&slot).await?;
        if state.ready {
            break state;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    };
    if let Some(name) = &state.device_name {
        output::info(&format!(
            "New device: {name} ({:?}), according to the new device",
            state
                .device_kind
                .unwrap_or(klav_proto::auth::DeviceKind::Other)
        ));
    }
    if state.same_network == Some(false) {
        output::warn("the new device does not appear to be on the same network");
    }
    let words = state
        .words
        .as_deref()
        .ok_or_else(|| usage("the new device did not offer a key"))?;
    output::info(&format!("Verification words: {words}"));
    confirm_words(input)?;
    let password = input.password("Master password to approve the new device: ")?;
    unlock_with_password(home, &MasterPassword::new(password.as_str()))?;
    drop(password);
    u.approve_device_link_b(&slot, &state).await?;
    output::info("Device approved. It can finish logging in now.");
    Ok(())
}

async fn add_daemon_b(
    d: &mut klav_daemon::client::DaemonClient,
    input: &mut crate::input::Input,
    home: &klav_client::Home,
) -> CliResult<()> {
    let slot: DeviceLinkSlotInfo = call(d, Request::DeviceLinkOpen).await?;
    show_qr(&slot.qr_text, &slot.text, None)?;
    output::info("Waiting for the new device to scan the code…");
    let state = loop {
        let state: DeviceLinkOfferStateInfo = call(
            d,
            Request::DeviceLinkPoll {
                qr_text: slot.qr_text.clone(),
            },
        )
        .await?;
        if state.ready {
            break state;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    };
    if let Some(name) = &state.device_name {
        output::info(&format!(
            "New device: {name} ({:?}), according to the new device",
            state
                .device_kind
                .unwrap_or(klav_proto::auth::DeviceKind::Other)
        ));
    }
    if state.same_network == Some(false) {
        output::warn("the new device does not appear to be on the same network");
    }
    let words = state
        .words
        .clone()
        .ok_or_else(|| usage("the new device did not offer a key"))?;
    output::info(&format!("Verification words: {words}"));
    confirm_words(input)?;
    let _: serde_json::Value =
        confirmed_call(d, home, input, |password| Request::DeviceLinkApprove {
            qr_text: slot.qr_text.clone(),
            words: words.clone(),
            password,
        })
        .await?;
    output::info("Device approved. It can finish logging in now.");
    Ok(())
}

async fn add(ctx: &mut Ctx, args: DeviceAddArgs) -> CliResult<()> {
    let show = args.show;
    let code = args.code.clone();
    if !show && code.is_none() {
        return Err(usage("give the new device's `KD1-…` code, or use `--show`"));
    }
    let (backend, input, home) = ctx.parts().await?;
    match (backend, show, code) {
        (Backend::Direct(u), true, _) => add_direct_b(u, input, home).await,
        (Backend::Daemon(d), true, _) => add_daemon_b(d, input, home).await,
        (Backend::Direct(u), false, Some(code)) => add_direct_a(u, input, home, &code).await,
        (Backend::Daemon(d), false, Some(code)) => add_daemon_a(d, input, home, &code).await,
        (_, false, None) => unreachable!("checked above"),
    }
}

pub(crate) async fn device_cmd(ctx: &mut Ctx, command: DeviceCommand) -> CliResult<()> {
    match command {
        DeviceCommand::List(json) => list(ctx, json).await,
        DeviceCommand::Add(args) => add(ctx, args).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(format_version: u32, revoked: bool) -> DeviceRow {
        DeviceRow {
            id: "d".into(),
            name: "phone".into(),
            kind: klav_proto::auth::DeviceKind::Cli,
            current: false,
            revoked,
            added_from_device_name: None,
            format_version,
        }
    }

    #[test]
    fn only_active_devices_on_a_server_that_tracks_formats_are_labelled() {
        assert_eq!(klav_state(&row(1, false), true), "needs update");
        assert_eq!(klav_state(&row(2, false), true), "up to date");
        // A revoked device no longer holds the account back.
        assert_eq!(klav_state(&row(1, true), true), "");
        assert_eq!(klav_state(&row(2, true), true), "");
        // A server or `klavd` that does not track formats lists every
        // device at 1: that says nothing about them.
        assert_eq!(klav_state(&row(1, false), false), "");
    }
}
