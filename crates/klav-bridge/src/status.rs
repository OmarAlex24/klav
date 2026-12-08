//! What `serve` is doing, in `status.json` next to its key, for `klav-bridge
//! status` (and the Mac app, layer 7). Nothing in it is secret: the state,
//! the proxy's boot ID, the targets' names and the last refusal.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use klav_core::ids::BridgeInstanceId;
use serde::{Deserialize, Serialize};

use crate::files::{self, Existing};

/// Format version of `status.json`.
pub const STATUS_VERSION: u32 = 1;

/// What the bridge is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Dialing or attaching.
    Connecting,
    /// Attached: the proxy can open streams.
    Attached,
    /// Waiting before it dials again.
    Waiting,
    /// Stopped for good: the person revoked it.
    Revoked,
    /// Stopped for good: another live instance holds its key.
    Conflict,
    /// Stopped (a signal).
    Stopped,
    /// Never started serving: its key, descriptor, targets or their MAC are
    /// missing or refused (`last_error` says which). Under
    /// `--if-configured` (the Mac app's LaunchAgent) it then exits 0 and
    /// waits for the app to start it again.
    Refused,
}

/// `status.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Status {
    /// Format version ([`STATUS_VERSION`]).
    pub v: u32,
    /// What it is doing.
    pub state: State,
    /// Since when (Unix ms).
    pub since_ms: u64,
    /// The process.
    pub pid: u32,
    /// The bridge instance (random per process).
    pub instance_id: BridgeInstanceId,
    /// The channel's name.
    pub channel: String,
    /// The targets it attaches with.
    pub targets: Vec<String>,
    /// Its current connection's number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conn_seq: Option<u64>,
    /// The proxy's boot ID on its current connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot: Option<String>,
    /// When it dials again (Unix ms), while waiting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_at_ms: Option<u64>,
    /// The last failure or refusal, in words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Writes `status.json` as the state changes (best effort: a failure is
/// logged once and the bridge serves on).
#[derive(Debug)]
pub struct Reporter {
    path: Option<PathBuf>,
    base: Status,
    warned: AtomicBool,
}

/// Unix ms now.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

impl Reporter {
    /// A reporter writing to `path` (or nowhere).
    pub fn new(
        path: Option<PathBuf>,
        instance_id: BridgeInstanceId,
        channel: &str,
        targets: Vec<String>,
    ) -> Self {
        Self {
            path,
            base: Status {
                v: STATUS_VERSION,
                state: State::Connecting,
                since_ms: now_ms(),
                pid: std::process::id(),
                instance_id,
                channel: channel.to_owned(),
                targets,
                conn_seq: None,
                boot: None,
                retry_at_ms: None,
                last_error: None,
            },
            warned: AtomicBool::new(false),
        }
    }

    /// Records `state`, with what goes with it.
    pub fn set(
        &self,
        state: State,
        conn_seq: Option<u64>,
        boot: Option<&str>,
        retry_at_ms: Option<u64>,
        last_error: Option<String>,
    ) {
        let Some(path) = &self.path else {
            return;
        };
        let status = Status {
            state,
            since_ms: now_ms(),
            conn_seq,
            boot: boot.map(str::to_owned),
            retry_at_ms,
            last_error,
            ..self.base.clone()
        };
        let mut json = serde_json::to_vec_pretty(&status).expect("serializes");
        json.push(b'\n');
        if let Err(e) = files::write_atomic(path, &json, 0o600, Existing::Replace, None)
            && !self.warned.swap(true, Ordering::Relaxed)
        {
            tracing::warn!(path = %path.display(), error = %e, "cannot write the bridge's status file; serving on");
        }
    }
}

/// Records that `serve` stopped before serving, and why (`Refused`), for
/// `status` and the Mac app. Best effort, as every status write: a state
/// directory that cannot be written is only logged.
pub fn refused(path: PathBuf, why: &str) {
    Reporter::new(Some(path), BridgeInstanceId::generate(), "", Vec::new()).set(
        State::Refused,
        None,
        None,
        None,
        Some(why.to_owned()),
    );
}

/// Reads `status.json`, if there is one.
pub fn read(path: &std::path::Path) -> Option<Status> {
    let (bytes, _) = files::read_guarded(path, 64 * 1024).ok()?;
    serde_json::from_slice(&bytes).ok()
}
