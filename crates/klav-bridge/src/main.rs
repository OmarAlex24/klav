//! `klav-bridge`: the private bridge's command line (ADR 0058 §5.1).
//!
//! - `init`: a new identity (`kag1_`, `0600`), and what the person needs to
//!   approve it: its agent ID, public identity and 6 words.
//! - `pair`: saves the `kbr1_` descriptor `klav bridge pair` made.
//! - `expose`, `unexpose`, `ls`: edit and show `targets.json` (as root on a
//!   Linux service: the file is `root:klav-bridge` `0640`).
//! - `status`: the identity, the descriptor, the targets and what `serve`
//!   last recorded.
//! - `serve`: the bridge itself, until a signal, a revocation or a clone.
//!
//! What it prints holds no secret: never the key, never a credential (none
//! reaches the bridge).

#![allow(clippy::print_stdout, clippy::print_stderr)]

/// The commit this binary was built from (`klav-daemon/build.rs`): only
/// `--version` reads it.
#[allow(dead_code)]
mod build {
    include!(concat!(env!("OUT_DIR"), "/build_identity.rs"));
}

use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use klav_bridge::daemon::{self, Bridge, Timing};
use klav_bridge::exit;
use klav_bridge::files;
use klav_bridge::state::{STATUS_FILE, StateDir};
use klav_bridge::streams::Served;
use klav_bridge::targets::{self, Kind, Target, TargetsFile, Trust};
use klav_bridge::tunnel::Proxy;
use klav_core::crypto::bridge::BridgeDescriptor;
use serde_json::json;

#[derive(Parser)]
#[command(
    name = "klav-bridge",
    version = crate::build::version(),
    about = "Klav's private bridge: lets your sandboxes reach services on this network through Klav's credential proxy, with no open port and no credential here."
)]
struct Cli {
    /// The bridge's state directory: its key, its descriptor and its status
    /// (default: /var/lib/klav-bridge on Linux, ~/Library/Application
    /// Support/Klav/bridge on a Mac).
    #[arg(long, global = true, env = "KLAV_BRIDGE_STATE_DIR")]
    state_dir: Option<PathBuf>,
    /// The targets file (default: /etc/klav-bridge/targets.json on Linux,
    /// targets.json in the state directory on a Mac).
    #[arg(long, global = true, env = "KLAV_BRIDGE_TARGETS")]
    targets: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Makes the bridge's identity and shows what the person approves.
    Init {
        /// The bridge's name, as the person will see it.
        #[arg(long, default_value = "klav-bridge")]
        name: String,
        /// Replace an existing key (the person then approves the bridge
        /// again).
        #[arg(long)]
        force: bool,
        /// Print the result as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Saves the descriptor (`kbr1_…`) from `klav bridge pair`.
    Pair {
        /// The descriptor, or `-` to read it from standard input.
        #[arg(long)]
        descriptor: String,
        /// Print the result as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Adds or changes a target: NAME and http://ADDRESS or pg://ADDRESS
    /// (IPv4:PORT or [IPv6]:PORT; a host name only with --require-tls).
    Expose {
        /// The target's name, as the grant names it (a-z, 0-9 and -).
        name: String,
        /// http://IP:PORT (HTTP, SSE, MCP and WebSockets) or pg://IP:PORT.
        url: String,
        /// Streams to it at once, at most (1-64).
        #[arg(long, default_value_t = targets::DEFAULT_MAX_STREAMS)]
        max_streams: u16,
        /// Its profile makes the proxy verify the service's certificate
        /// (verify-full or pinned-spki); allows a host name.
        #[arg(long)]
        require_tls: bool,
        /// Keep it listed but not served.
        #[arg(long)]
        disabled: bool,
        /// Sign the change into targets.json.mac with this key (64 hex
        /// digits in a 0600 file).
        #[arg(long)]
        targets_mac_key: Option<PathBuf>,
    },
    /// Removes a target.
    Unexpose {
        /// The target's name.
        name: String,
        /// Sign the change into targets.json.mac with this key.
        #[arg(long)]
        targets_mac_key: Option<PathBuf>,
    },
    /// Lists the targets.
    Ls {
        /// Check targets.json.mac with this key first.
        #[arg(long)]
        targets_mac_key: Option<PathBuf>,
        /// Print the targets as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Shows the bridge's identity, its proxy, its targets and what `serve`
    /// last recorded.
    Status {
        /// Print it as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Serves: dials out to the proxy and relays its streams to the
    /// targets. Exit codes: 0 stopped, 3 another instance of this bridge is
    /// attached, 5 revoked, 78 its files are missing or refused.
    Serve {
        /// Accept a targets file this user owns (local development only:
        /// the bridge's own user could change what it serves).
        #[arg(long)]
        allow_user_config: bool,
        /// Accept the targets file only with a targets.json.mac that this
        /// key (64 hex digits in a 0600 file) verifies.
        #[arg(long)]
        targets_mac_key: Option<PathBuf>,
        /// Tests: the shortest backoff, in ms.
        #[arg(long, hide = true, default_value_t = 5000)]
        backoff_floor_ms: u64,
        /// Tests: the longest backoff, in ms.
        #[arg(long, hide = true, default_value_t = 60_000)]
        backoff_cap_ms: u64,
        /// Tests: the longest Retry-After honoured, in ms.
        #[arg(long, hide = true, default_value_t = 300_000)]
        retry_after_max_ms: u64,
        /// Tests: how often the boot ID is probed, in ms.
        #[arg(long, hide = true, default_value_t = 600_000)]
        probe_every_ms: u64,
        /// Tests: how long a drained connection keeps its streams, in ms.
        #[arg(long, hide = true, default_value_t = 10_000)]
        drain_grace_ms: u64,
    },
}

fn default_state_dir() -> PathBuf {
    if cfg!(target_os = "macos")
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home).join("Library/Application Support/Klav/bridge");
    }
    PathBuf::from("/var/lib/klav-bridge")
}

fn default_targets(state_dir: &Path) -> PathBuf {
    if cfg!(target_os = "macos") {
        return state_dir.join("targets.json");
    }
    PathBuf::from("/etc/klav-bridge/targets.json")
}

/// An error and the exit code it gets.
struct Fail(u8, String);

fn config(e: impl std::fmt::Display) -> Fail {
    Fail(exit::CONFIG, e.to_string())
}

fn failure(e: impl std::fmt::Display) -> Fail {
    Fail(exit::FAILURE, e.to_string())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let state_dir = cli.state_dir.clone().unwrap_or_else(default_state_dir);
    let targets_path = cli
        .targets
        .clone()
        .unwrap_or_else(|| default_targets(&state_dir));
    let state = StateDir::at(&state_dir);
    let result = match cli.command {
        Command::Init { name, force, json } => init(&state, &name, force, json),
        Command::Pair { descriptor, json } => pair(&state, &descriptor, json),
        Command::Expose {
            name,
            url,
            max_streams,
            require_tls,
            disabled,
            targets_mac_key,
        } => expose(
            &targets_path,
            &name,
            &url,
            max_streams,
            require_tls,
            disabled,
            targets_mac_key.as_deref(),
        ),
        Command::Unexpose {
            name,
            targets_mac_key,
        } => unexpose(&targets_path, &name, targets_mac_key.as_deref()),
        Command::Ls {
            targets_mac_key,
            json,
        } => ls(&targets_path, targets_mac_key.as_deref(), json),
        Command::Status { json } => status(&state, &targets_path, json),
        Command::Serve {
            allow_user_config,
            targets_mac_key,
            backoff_floor_ms,
            backoff_cap_ms,
            retry_after_max_ms,
            probe_every_ms,
            drain_grace_ms,
        } => {
            let ms = |v: u64, min: u64| Duration::from_millis(v.max(min));
            let mut timing = Timing {
                backoff_floor: ms(backoff_floor_ms, 100),
                backoff_cap: ms(backoff_cap_ms, 100),
                retry_after_max: ms(retry_after_max_ms, 100),
                probe_every: ms(probe_every_ms, 200),
                ..Timing::default()
            };
            timing.conn.drain_grace = ms(drain_grace_ms, 0);
            serve(
                &state,
                &targets_path,
                allow_user_config,
                targets_mac_key.as_deref(),
                timing,
            )
        }
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(Fail(code, message)) => {
            eprintln!("klav-bridge: {message}");
            ExitCode::from(code)
        }
    }
}

fn print_json(value: &serde_json::Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(value).expect("serializes")
    );
}

fn init(state: &StateDir, name: &str, force: bool, json: bool) -> Result<u8, Fail> {
    // Before the key is made, as `serve` before it is read (ADR 0044 §3.1).
    klav_bridge::memory::harden().map_err(failure)?;
    let made = state.init(name, force).map_err(config)?;
    let key_file = state.file(klav_bridge::state::KEY_FILE);
    if json {
        print_json(&json!({
            "bridge_agent_id": made.info.agent_id.to_string(),
            "name": made.info.name,
            "public_identity": made.info.public_identity,
            "words": made.words,
            "key_file": key_file.display().to_string(),
            "state_dir": state.path().display().to_string(),
        }));
    } else {
        println!("Made the bridge's identity in {}.", state.path().display());
        println!("  name:            {}", made.info.name);
        println!("  bridge agent ID: {}", made.info.agent_id);
        println!("  public identity: {}", made.info.public_identity);
        println!("  words:           {}", made.words.join(" "));
        println!(
            "Approve it from your device with `klav bridge pair` and compare these 6 words; then run `klav-bridge pair --descriptor kbr1_…` here with the descriptor it gives."
        );
    }
    Ok(0)
}

fn pair(state: &StateDir, descriptor: &str, json: bool) -> Result<u8, Fail> {
    let text = if descriptor == "-" {
        let mut text = String::new();
        std::io::stdin()
            .take(16 * 1024)
            .read_to_string(&mut text)
            .map_err(failure)?;
        text
    } else {
        descriptor.to_owned()
    };
    let descriptor =
        BridgeDescriptor::decode(&text).map_err(|e| config(format!("the descriptor: {e}")))?;
    let replaced = state.pair(&descriptor).map_err(config)?;
    let proxy = Proxy::new(descriptor.clone()).map_err(config)?;
    let pin = data_encoding::HEXLOWER.encode(&descriptor.proxy_pin);
    if json {
        print_json(&json!({
            "bridge_agent_id": descriptor.bridge.to_string(),
            "account_id": descriptor.account.to_string(),
            "proxy_agent_id": descriptor.proxy.to_string(),
            "proxy_url": descriptor.proxy_url,
            "proxy_pin": pin,
            "channel": proxy.channel_name(),
            "replaced": replaced,
        }));
    } else {
        println!(
            "{} the descriptor: this bridge attaches to proxy {} at {} (pin {pin}).",
            if replaced { "Replaced" } else { "Saved" },
            descriptor.proxy,
            descriptor.proxy_url
        );
    }
    Ok(0)
}

fn mac_key(
    path: Option<&Path>,
) -> Result<Option<zeroize::Zeroizing<[u8; klav_core::crypto::bridge::TARGETS_MAC_KEY_LEN]>>, Fail>
{
    path.map(targets::read_mac_key).transpose().map_err(config)
}

fn expose(
    path: &Path,
    name: &str,
    url: &str,
    max_streams: u16,
    require_tls: bool,
    disabled: bool,
    mac_key_path: Option<&Path>,
) -> Result<u8, Fail> {
    let usage = |m: String| Fail(exit::USAGE, m);
    let (scheme, addr) = url
        .split_once("://")
        .ok_or_else(|| usage(format!("{url:?} is not http://ADDRESS or pg://ADDRESS")))?;
    let kind = match scheme {
        "http" => Kind::Http,
        "pg" => Kind::Pg,
        other => {
            return Err(usage(format!(
                "{other}:// is not a target kind: http (HTTP, SSE, MCP, WebSockets) or pg (Postgres)"
            )));
        }
    };
    let target = Target {
        name: name.to_owned(),
        kind,
        addr: addr.to_owned(),
        enabled: !disabled,
        max_streams,
        require_tls,
    };
    // The single target first, for a message about it alone.
    TargetsFile {
        v: targets::TARGETS_VERSION,
        targets: vec![target.clone()],
    }
    .check()
    .map_err(usage)?;
    let key = mac_key(mac_key_path)?;
    let mut file = targets::read(path, key.as_deref()).map_err(config)?;
    let replaced = file.upsert(target.clone());
    targets::save(path, &file, key.as_deref()).map_err(config)?;
    println!(
        "{} {} ({} {}, up to {} streams{}) in {}. Restart `klav-bridge serve` to serve it.",
        if replaced { "Changed" } else { "Exposed" },
        target.name,
        target.kind.as_str(),
        target.addr,
        target.max_streams,
        if target.enabled { "" } else { ", disabled" },
        path.display()
    );
    Ok(0)
}

fn unexpose(path: &Path, name: &str, mac_key_path: Option<&Path>) -> Result<u8, Fail> {
    let key = mac_key(mac_key_path)?;
    let mut file = targets::read(path, key.as_deref()).map_err(config)?;
    if !file.remove(name) {
        return Err(Fail(
            exit::FAILURE,
            format!("{} lists no target {name}", path.display()),
        ));
    }
    targets::save(path, &file, key.as_deref()).map_err(config)?;
    println!(
        "Removed {name} from {}. Restart `klav-bridge serve` to stop serving it.",
        path.display()
    );
    Ok(0)
}

fn ls(path: &Path, mac_key_path: Option<&Path>, json: bool) -> Result<u8, Fail> {
    let key = mac_key(mac_key_path)?;
    let file = targets::read(path, key.as_deref()).map_err(config)?;
    if json {
        print_json(&json!({
            "path": path.display().to_string(),
            "targets": file.targets,
        }));
        return Ok(0);
    }
    if file.targets.is_empty() {
        println!("No targets in {}.", path.display());
        return Ok(0);
    }
    println!(
        "{:<32}  {:<4}  {:<40}  {:>7}  STATE",
        "NAME", "KIND", "ADDRESS", "STREAMS"
    );
    for t in &file.targets {
        println!(
            "{:<32}  {:<4}  {:<40}  {:>7}  {}{}",
            t.name,
            t.kind.as_str(),
            t.addr,
            t.max_streams,
            if t.enabled { "enabled" } else { "disabled" },
            if t.require_tls { ", TLS required" } else { "" }
        );
    }
    Ok(0)
}

fn status(state: &StateDir, targets_path: &Path, json: bool) -> Result<u8, Fail> {
    let info = state.info().map_err(config)?;
    let words = info.words().map_err(config)?;
    let descriptor = match state.descriptor() {
        Ok(d) => Some(d),
        Err(klav_bridge::state::StateError::NotPaired(_)) => None,
        Err(e) => return Err(config(e)),
    };
    let (targets, targets_error) = match targets::read(targets_path, None) {
        Ok(file) => (Some(file), None),
        Err(e) => (None, Some(e.to_string())),
    };
    let daemon = klav_bridge::status::read(&state.file(STATUS_FILE));
    if json {
        print_json(&json!({
            "bridge_agent_id": info.agent_id.to_string(),
            "name": info.name,
            "public_identity": info.public_identity,
            "words": words,
            "paired": descriptor.is_some(),
            "descriptor": descriptor.as_ref().map(|d| json!({
                "account_id": d.account.to_string(),
                "proxy_agent_id": d.proxy.to_string(),
                "proxy_url": d.proxy_url,
                "proxy_pin": data_encoding::HEXLOWER.encode(&d.proxy_pin),
            })),
            "targets": {
                "path": targets_path.display().to_string(),
                "enabled": targets.as_ref().map(|f| f.enabled().iter().map(|t| t.name.clone()).collect::<Vec<_>>()),
                "count": targets.as_ref().map(|f| f.targets.len()),
                "error": targets_error,
            },
            "serve": daemon,
        }));
        return Ok(0);
    }
    println!("Bridge {} ({})", info.name, info.agent_id);
    println!("  words:      {}", words.join(" "));
    match &descriptor {
        Some(d) => println!("  proxy:      {} at {}", d.proxy, d.proxy_url),
        None => println!("  proxy:      not paired (run `klav-bridge pair`)"),
    }
    match (&targets, &targets_error) {
        (Some(f), _) => println!(
            "  targets:    {} listed, {} enabled ({})",
            f.targets.len(),
            f.enabled().len(),
            targets_path.display()
        ),
        (None, Some(e)) => println!("  targets:    {e}"),
        (None, None) => {}
    }
    match daemon {
        Some(s) => {
            let mut line = format!("  serve:      {:?}", s.state).to_lowercase();
            if let Some(seq) = s.conn_seq {
                line.push_str(&format!(", connection {seq}"));
            }
            if let Some(boot) = &s.boot {
                line.push_str(&format!(", proxy boot {boot}"));
            }
            if let Some(e) = &s.last_error {
                line.push_str(&format!(" ({e})"));
            }
            println!("{line}");
        }
        None => println!("  serve:      no status recorded"),
    }
    Ok(0)
}

fn serve(
    state: &StateDir,
    targets_path: &Path,
    allow_user_config: bool,
    mac_key_path: Option<&Path>,
    timing: Timing,
) -> Result<u8, Fail> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("KLAV_BRIDGE_LOG")
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .init();
    // Before the key is read (ADR 0044 §3.1).
    klav_bridge::memory::harden().map_err(failure)?;
    // The directories of what it trusts, checked again: `init` and `expose`
    // made them, but anyone may have loosened them since.
    // A missing one is left to the reads below, which say what to run.
    let targets_dir = match targets_path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    for dir in [state.path(), targets_dir] {
        match files::check_dir(dir) {
            Ok(()) | Err(files::FileError::Missing) => {}
            Err(files::FileError::Io(e)) => return Err(config(format!("{}: {e}", dir.display()))),
            Err(refused) => return Err(config(refused)),
        }
    }
    let (_, keys) = state.keys().map_err(config)?;
    let descriptor = state.descriptor().map_err(config)?;
    let trust = Trust {
        allow_user_config,
        mac_key: mac_key(mac_key_path)?,
    };
    let file = targets::load(targets_path, &trust).map_err(config)?;
    let served = Served::new(&file).map_err(config)?;
    let proxy = Proxy::new(descriptor).map_err(config)?;
    let bridge = Bridge {
        keys,
        proxy,
        served: Arc::new(served),
        timing,
        status: Some(state.file(STATUS_FILE)),
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(failure)?;
    let outcome = runtime.block_on(async move {
        let (stop, stopped) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            shutdown().await;
            stop.send_replace(true);
        });
        daemon::run(bridge, stopped).await
    });
    Ok(outcome.exit_code())
}

/// `SIGTERM` or Ctrl-C.
async fn shutdown() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        () = ctrl_c => {}
        () = term => {}
    }
}
