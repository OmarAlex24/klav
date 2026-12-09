//! `klav-bridge`'s command line (ADR 0058 §5.1). The `klav-bridge` binary
//! is only [`main`]; the `klav` binary runs the same [`main`] when it is
//! started as `klav-bridge` (its `argv[0]`), which is how the Mac app runs
//! the bridge from its one `klav` helper, as it runs `klav-proxy` (ADR 0036,
//! layer 11; ADR 0058 §10, the DMG's size).
//!
//! - `init`: a new identity (`kag1_`, `0600`), and what the person needs to
//!   approve it: its agent ID, public identity and 6 words.
//! - `pair`: saves the `kbr1_` descriptor `klav bridge pair` made.
//! - `expose`, `unexpose`, `ls`: edit and show `targets.json` (as root on a
//!   Linux service: the file is `root:klav-bridge` `0640`).
//! - `status`: the identity, the descriptor, the targets and what `serve`
//!   last recorded.
//! - `serve`: the bridge itself, until a signal, a revocation or a clone.
//!   On a Mac, `--targets-mac-keychain` takes the key of `targets.json.mac`
//!   from the login keychain, where `klavd` keeps it, and `--if-configured`
//!   (the Mac app's LaunchAgent) exits 0 while there is nothing to serve
//!   and when it stops for good (revoked, a clone, refused files), so
//!   launchd's `KeepAlive { SuccessfulExit: false }` doesn't start it again
//!   every 30 seconds; without it those keep their codes (3, 5 and 78), which
//!   the Linux unit's `RestartPreventExitStatus` reads.
//!
//! What it prints holds no secret: never the key, never a credential (none
//! reaches the bridge).

#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use klav_core::crypto::bridge::{BridgeDescriptor, TARGETS_MAC_KEY_LEN};
use serde_json::json;
use zeroize::Zeroizing;

use crate::daemon::{self, Bridge, Timing};
use crate::exit;
use crate::files;
use crate::state::{STATUS_FILE, StateDir, StateError};
use crate::streams::Served;
use crate::targets::{self, Kind, Target, TargetsFile, Trust};
use crate::tunnel::Proxy;

#[derive(Parser)]
#[command(
    name = "klav-bridge",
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
    /// attached, 5 revoked, 78 its files are missing or refused; with
    /// --if-configured, 0 for all of these (the reason goes to status.json).
    Serve {
        /// Accept a targets file this user owns (local development only:
        /// the bridge's own user could change what it serves).
        #[arg(long)]
        allow_user_config: bool,
        /// Accept the targets file only with a targets.json.mac that this
        /// key (64 hex digits in a 0600 file) verifies.
        #[arg(long, conflicts_with = "targets_mac_keychain")]
        targets_mac_key: Option<PathBuf>,
        /// Accept the targets file only with a targets.json.mac that the
        /// key klavd keeps in this Mac's login keychain verifies (the Klav
        /// app's bridge; macOS only). The key is never written to a file.
        #[arg(long)]
        targets_mac_keychain: bool,
        /// Exit 0 at once while there is nothing to serve: no identity, no
        /// descriptor, no enabled target or, with --targets-mac-keychain,
        /// no key yet (a LaunchAgent the Klav app set up before pairing).
        /// Exit 0 too when it stops for good (revoked, another instance,
        /// files missing or refused), after recording why in status.json:
        /// launchd must not start it again until the app does.
        #[arg(long)]
        if_configured: bool,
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

/// Where the targets MAC key comes from (`serve`).
enum MacKey<'a> {
    /// None: the file is root's, or `--allow-user-config`.
    None,
    /// `--targets-mac-key FILE`.
    File(&'a Path),
    /// `--targets-mac-keychain`: this Mac's login keychain.
    Keychain,
}

/// How `serve` runs.
struct ServeOptions<'a> {
    allow_user_config: bool,
    mac_key: MacKey<'a>,
    if_configured: bool,
    timing: Timing,
}

/// The whole `klav-bridge` program: called first thing by the binary's
/// `main`, before any thread starts (`init` and `serve` harden the memory
/// before the key, and `serve` before its runtime). `version` is what
/// `--version` prints after the name: the calling binary's own build
/// identity (`klav-daemon/build.rs`), so `klav`, started as `klav-bridge`,
/// says its own.
pub fn main(version: &'static str) -> ExitCode {
    let cli = match Cli::command()
        .version(version)
        .try_get_matches()
        .and_then(|m| Cli::from_arg_matches(&m))
    {
        Ok(cli) => cli,
        Err(e) => e.exit(),
    };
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
            targets_mac_keychain,
            if_configured,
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
            let mac_key = match (targets_mac_key.as_deref(), targets_mac_keychain) {
                (Some(path), _) => MacKey::File(path),
                (None, true) => MacKey::Keychain,
                (None, false) => MacKey::None,
            };
            serve(
                &state,
                &targets_path,
                ServeOptions {
                    allow_user_config,
                    mac_key,
                    if_configured,
                    timing,
                },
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
    crate::memory::harden().map_err(failure)?;
    let made = state.init(name, force).map_err(config)?;
    let key_file = state.file(crate::state::KEY_FILE);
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

fn mac_key(path: Option<&Path>) -> Result<Option<Zeroizing<[u8; TARGETS_MAC_KEY_LEN]>>, Fail> {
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
        Err(StateError::NotPaired(_)) => None,
        Err(e) => return Err(config(e)),
    };
    let (targets, targets_error) = match targets::read(targets_path, None) {
        Ok(file) => (Some(file), None),
        Err(e) => (None, Some(e.to_string())),
    };
    let daemon = crate::status::read(&state.file(STATUS_FILE));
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

fn serve(state: &StateDir, targets_path: &Path, options: ServeOptions<'_>) -> Result<u8, Fail> {
    // `try_init`: a test may run `serve` more than once in one process.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("KLAV_BRIDGE_LOG")
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .try_init();
    if matches!(options.mac_key, MacKey::Keychain) && !cfg!(target_os = "macos") {
        return Err(Fail(exit::USAGE, KEYCHAIN_ON_A_MAC.into()));
    }
    // Before the key is read (ADR 0044 §3.1).
    crate::memory::harden().map_err(failure)?;
    let if_configured = options.if_configured;
    let outcome = run_serve(state, targets_path, options);
    settle(outcome, if_configured, &state.file(STATUS_FILE))
}

/// What `serve` exits with. Without `--if-configured`, its outcome as is:
/// `3`, `5` and `78` are what the Linux unit never restarts
/// (`RestartPreventExitStatus=3 5 78`). With it (the Mac app's LaunchAgent,
/// `KeepAlive { SuccessfulExit: false }`), `0` for every outcome that
/// starting again cannot change: revoked and conflict (`status.json`
/// already says so), and files missing or refused, after writing why to
/// `status.json` (state `refused`) and to standard error. The app starts it
/// again when the person changes something. Other failures (`1`) keep
/// their code: launchd tries again after its throttle.
fn settle(outcome: Result<u8, Fail>, if_configured: bool, status: &Path) -> Result<u8, Fail> {
    if !if_configured {
        return outcome;
    }
    match outcome {
        Ok(code @ (exit::REVOKED | exit::CONFLICT)) => {
            tracing::info!(
                code,
                "stopped for good; exiting 0 so launchd doesn't start it again"
            );
            Ok(0)
        }
        Err(Fail(exit::CONFIG, message)) => {
            eprintln!("klav-bridge: {message}");
            crate::status::refused(status.to_owned(), &message);
            tracing::info!("refused its files; exiting 0 until the Klav app starts it again");
            Ok(0)
        }
        other => other,
    }
}

/// `serve` once the process is hardened: the files, the key, then the loop.
fn run_serve(state: &StateDir, targets_path: &Path, options: ServeOptions<'_>) -> Result<u8, Fail> {
    if options.if_configured
        && let Some(why) = nothing_to_serve(state, targets_path)
    {
        tracing::info!("nothing to serve yet ({why}); exiting");
        return Ok(0);
    }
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
    // The keychain last: a bridge with nothing to serve never reads it (on
    // a Mac, reading it may ask the person once).
    let mac_key = match options.mac_key {
        MacKey::None => None,
        MacKey::File(path) => mac_key(Some(path))?,
        MacKey::Keychain => match keychain_mac_key()? {
            Some(key) => Some(key),
            None if options.if_configured => {
                tracing::info!(
                    "nothing to serve yet (no targets MAC key in the keychain); exiting"
                );
                return Ok(0);
            }
            None => return Err(config(NO_KEYCHAIN_KEY)),
        },
    };
    let trust = Trust {
        allow_user_config: options.allow_user_config,
        mac_key,
    };
    let file = targets::load(targets_path, &trust).map_err(config)?;
    let served = Served::new(&file).map_err(config)?;
    let proxy = Proxy::new(descriptor).map_err(config)?;
    let bridge = Bridge {
        keys,
        proxy,
        served: Arc::new(served),
        timing: options.timing,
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

/// `--targets-mac-keychain` anywhere but on a Mac.
const KEYCHAIN_ON_A_MAC: &str = "--targets-mac-keychain is for the bridge the Klav app runs on a Mac; on Linux, targets.json belongs to root (`sudo klav-bridge expose …`), or name a key file with --targets-mac-key";

/// `--targets-mac-keychain` before the person signed any target.
const NO_KEYCHAIN_KEY: &str = "no targets MAC key in this Mac's login keychain yet: add a local service from the Klav app (Sentinel › Setup), or sign targets.json with `klav bridge sign-targets`";

/// Why `--if-configured` has nothing to serve yet, or `None` when there is
/// something: whatever is wrong with it is then `serve`'s to say, with its
/// exit code. No identity or no descriptor yet (the Mac app pairs the
/// bridge before it adds a target), or a targets file that enables none.
fn nothing_to_serve(state: &StateDir, targets_path: &Path) -> Option<String> {
    if let Err(e @ (StateError::NotInitialized(_) | StateError::NotPaired(_))) = state.descriptor()
    {
        return Some(e.to_string());
    }
    match targets::read(targets_path, None) {
        Ok(file) if file.enabled().is_empty() => {
            Some(format!("{} enables no target", targets_path.display()))
        }
        Ok(_) | Err(_) => None,
    }
}

/// The targets MAC key from this Mac's login keychain, where `klavd` keeps
/// it (ADR 0058 §3.2), read into memory only: never into a file. `None`
/// while there is none (`klavd` makes it the first time it signs).
#[cfg(target_os = "macos")]
fn keychain_mac_key() -> Result<Option<Zeroizing<[u8; TARGETS_MAC_KEY_LEN]>>, Fail> {
    use klav_core::bridge::{TARGETS_MAC_KEYCHAIN_ACCOUNT, TARGETS_MAC_KEYCHAIN_SERVICE};
    let bytes = match klav_touchid::keychain_load(
        TARGETS_MAC_KEYCHAIN_SERVICE,
        TARGETS_MAC_KEYCHAIN_ACCOUNT,
    ) {
        Ok(bytes) => bytes,
        Err(klav_touchid::Error::NotFound) => return Ok(None),
        Err(e) => {
            return Err(config(format!(
                "the targets MAC key in the login keychain ({TARGETS_MAC_KEYCHAIN_SERVICE}): {e}"
            )));
        }
    };
    if bytes.len() != TARGETS_MAC_KEY_LEN {
        return Err(config(format!(
            "the targets MAC key in the login keychain ({TARGETS_MAC_KEYCHAIN_SERVICE}) is not {TARGETS_MAC_KEY_LEN} bytes"
        )));
    }
    let mut key = Zeroizing::new([0u8; TARGETS_MAC_KEY_LEN]);
    key.copy_from_slice(&bytes);
    Ok(Some(key))
}

/// No keychain off a Mac (`serve` refuses the flag before any file).
#[cfg(not(target_os = "macos"))]
fn keychain_mac_key() -> Result<Option<Zeroizing<[u8; TARGETS_MAC_KEY_LEN]>>, Fail> {
    Err(Fail(exit::USAGE, KEYCHAIN_ON_A_MAC.into()))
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

#[cfg(test)]
mod tests {
    use klav_core::crypto::identity::IdentityKeyPair;
    use klav_core::crypto::sandbox::proxy_pin;
    use klav_core::ids::{AccountId, AgentId};

    use super::*;

    /// A paired bridge in `dir` with one enabled target in `targets.json`
    /// and a targets MAC key file: what `serve` needs but the MAC.
    fn configured(dir: &Path) -> (StateDir, PathBuf, PathBuf) {
        let state = StateDir::at(dir.join("bridge"));
        let made = state.init("this-mac", false).expect("init");
        state
            .pair(&BridgeDescriptor {
                account: AccountId::generate(),
                proxy: AgentId::generate(),
                bridge: made.info.agent_id,
                proxy_pin: proxy_pin(IdentityKeyPair::generate().public()),
                proxy_url: "tls://proxy.example:443".into(),
            })
            .expect("pair");
        let path = dir.join("bridge/targets.json");
        let file = TargetsFile {
            v: targets::TARGETS_VERSION,
            targets: vec![Target {
                name: "ollama".into(),
                kind: Kind::Http,
                addr: "127.0.0.1:11434".into(),
                enabled: true,
                max_streams: targets::DEFAULT_MAX_STREAMS,
                require_tls: false,
            }],
        };
        targets::save(&path, &file, None).expect("save");
        let key = dir.join("mac.key");
        files::write_atomic(
            &key,
            format!("{}\n", "07".repeat(32)).as_bytes(),
            0o600,
            files::Existing::Keep,
            None,
        )
        .expect("key");
        (state, path, key)
    }

    fn options(key: &Path, if_configured: bool) -> ServeOptions<'_> {
        ServeOptions {
            allow_user_config: false,
            mac_key: MacKey::File(key),
            if_configured,
            timing: Timing::default(),
        }
    }

    /// Finding 1.5 of the layer-7 review: a `targets.json` with no MAC, or
    /// one that doesn't match, is refused before anything is dialed. Under
    /// `--if-configured` (launchd's `KeepAlive { SuccessfulExit: false }`)
    /// it exits 0, with why in `status.json`, instead of `78` every 30
    /// seconds; without it, still `78` (the Linux unit).
    #[test]
    fn if_configured_exits_0_on_a_missing_or_refused_mac_and_says_why() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (state, path, key) = configured(dir.path());
        let status = state.file(STATUS_FILE);

        let plain = settle(
            run_serve(&state, &path, options(&key, false)),
            false,
            &status,
        );
        assert!(matches!(plain, Err(Fail(exit::CONFIG, _))), "78 without it");
        assert!(crate::status::read(&status).is_none(), "nothing recorded");

        let outcome = settle(run_serve(&state, &path, options(&key, true)), true, &status);
        assert!(matches!(outcome, Ok(0)), "no MAC: exits 0");
        let recorded = crate::status::read(&status).expect("status.json");
        assert_eq!(recorded.state, crate::status::State::Refused);
        let why = recorded.last_error.expect("why");
        assert!(why.contains("targets.json.mac"), "{why}");

        // A MAC made with another key: refused, and 0 again.
        targets::save(
            &path,
            &targets::read(&path, None).expect("read"),
            Some(&[8u8; 32]),
        )
        .expect("signed with another key");
        let outcome = settle(run_serve(&state, &path, options(&key, true)), true, &status);
        assert!(
            matches!(outcome, Ok(0)),
            "a MAC that doesn't match: exits 0"
        );
        let why = crate::status::read(&status)
            .and_then(|s| s.last_error)
            .expect("why");
        assert!(why.contains("does not match"), "{why}");
        let plain = settle(
            run_serve(&state, &path, options(&key, false)),
            false,
            &status,
        );
        assert!(
            matches!(plain, Err(Fail(exit::CONFIG, _))),
            "still 78 without it"
        );
    }

    /// A revoked or cloned bridge stops for good (`daemon::run` already
    /// wrote `revoked` or `conflict` to `status.json`): `5` and `3` for the
    /// Linux unit, `0` under `--if-configured`. A plain failure keeps `1`,
    /// so launchd tries again.
    #[test]
    fn if_configured_exits_0_when_revoked_or_cloned() {
        let dir = tempfile::tempdir().expect("tempdir");
        let status = dir.path().join("status.json");
        for code in [exit::REVOKED, exit::CONFLICT] {
            assert!(matches!(settle(Ok(code), false, &status), Ok(c) if c == code));
            assert!(matches!(settle(Ok(code), true, &status), Ok(0)), "{code}");
        }
        assert!(matches!(settle(Ok(0), true, &status), Ok(0)));
        assert!(matches!(
            settle(Err(Fail(exit::FAILURE, "x".into())), true, &status),
            Err(Fail(exit::FAILURE, _))
        ));
        assert!(matches!(
            settle(Err(Fail(exit::CONFIG, "refused".into())), false, &status),
            Err(Fail(exit::CONFIG, _))
        ));
        assert!(
            crate::status::read(&status).is_none(),
            "nothing written for these"
        );
    }

    /// `--if-configured` (the Mac app's LaunchAgent) waits for an identity,
    /// a descriptor and one enabled target, and leaves the rest to `serve`.
    #[test]
    fn if_configured_waits_for_an_identity_a_descriptor_and_an_enabled_target() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state = StateDir::at(dir.path().join("bridge"));
        let path = dir.path().join("bridge/targets.json");
        let why = nothing_to_serve(&state, &path).expect("no identity");
        assert!(why.contains("klav-bridge init"), "{why}");

        let made = state.init("this-mac", false).expect("init");
        let why = nothing_to_serve(&state, &path).expect("no descriptor");
        assert!(why.contains("klav-bridge pair"), "{why}");

        state
            .pair(&BridgeDescriptor {
                account: AccountId::generate(),
                proxy: AgentId::generate(),
                bridge: made.info.agent_id,
                proxy_pin: proxy_pin(IdentityKeyPair::generate().public()),
                proxy_url: "tls://proxy.example:443".into(),
            })
            .expect("pair");
        let why = nothing_to_serve(&state, &path).expect("no targets file");
        assert!(why.contains("enables no target"), "{why}");

        let mut ollama = Target {
            name: "ollama".into(),
            kind: Kind::Http,
            addr: "127.0.0.1:11434".into(),
            enabled: false,
            max_streams: targets::DEFAULT_MAX_STREAMS,
            require_tls: false,
        };
        let file = |t: &Target| TargetsFile {
            v: targets::TARGETS_VERSION,
            targets: vec![t.clone()],
        };
        targets::save(&path, &file(&ollama), None).expect("save");
        assert!(nothing_to_serve(&state, &path).is_some(), "only disabled");

        ollama.enabled = true;
        targets::save(&path, &file(&ollama), None).expect("save");
        assert_eq!(nothing_to_serve(&state, &path), None);
    }
}
