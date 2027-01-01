//! Command-line syntax. Secrets are never accepted as arguments: they come
//! from a hidden TTY prompt or from stdin.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use klav_core::crypto::invite::InviteCode;

/// Klav: an end-to-end encrypted password manager for people and agents.
#[derive(Debug, Parser)]
#[command(name = "klav", version = crate::build::version(), propagate_version = true)]
pub(crate) struct Cli {
    /// Read the master password from the first line of stdin instead of a
    /// TTY prompt (for scripts). Values for `--secret-stdin` follow, one per
    /// line.
    #[arg(long, global = true)]
    pub(crate) password_stdin: bool,

    /// Do not use `klavd` even if it is running: unlock in this process.
    #[arg(long, global = true, env = "KLAV_NO_DAEMON", value_parser = clap::builder::BoolishValueParser::new())]
    pub(crate) no_daemon: bool,

    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Create an account on a server and set up this device.
    Signup(SignupArgs),
    /// Set up this device for an existing account.
    Login(LoginArgs),
    /// Unlock (keeps `klavd` unlocked; Touch ID when enrolled).
    Unlock(UnlockArgs),
    /// Lock `klavd` now.
    Lock(LockArgs),
    /// Presence before `klavd` hands out a value (ADR 0041): how often it
    /// asks for Touch ID or the master password.
    #[command(subcommand)]
    Presence(PresenceCommand),
    /// Sign this device out and delete its copy of the account from
    /// `$KLAV_HOME` (vaults, session, Secret Key file). The account stays
    /// on the server.
    Logout(LogoutArgs),
    /// Account, device and daemon status (no password needed).
    Status(JsonFlag),
    /// Devices of the account, and adding one with a QR code (ADR 0029).
    #[command(subcommand)]
    Device(DeviceCommand),
    /// The post-quantum migration (ADR 0057): where the account stands,
    /// the cutover you start, and what to rotate at your providers.
    #[command(subcommand)]
    Pqc(PqcCommand),
    /// Pull changes from the server.
    Sync(SyncArgs),
    /// The account on this device: its server and its emergency kit.
    #[command(subcommand)]
    Account(AccountCommand),
    /// Vaults.
    #[command(subcommand)]
    Vault(VaultCommand),
    /// Projects inside vaults.
    #[command(subcommand)]
    Project(ProjectCommand),
    /// Items: add, show, edit, remove, list and search.
    #[command(subcommand)]
    Item(ItemCommand),
    /// Current one-time password of an item.
    Totp(TotpArgs),
    /// Generate a password or a passphrase.
    Generate(GenerateArgs),
    /// The passwords Klav generated.
    #[command(subcommand)]
    Generated(GeneratedCommand),
    /// Vault health: reused, weak and old passwords, and breached ones if
    /// the breach check is on (values never shown).
    Health(HealthArgs),
    /// Import from another password manager or a browser: new items are
    /// created, repeats merged, and no password is lost (ADR 0024).
    Import(ImportArgs),
    /// Environments of a project (ADR 0032): variables per environment,
    /// `.env` import and scan, and the repository link.
    #[command(subcommand)]
    Env(EnvCommand),
    /// Run a command with secrets in its environment (`klav.toml`).
    Run(RunArgs),
    /// Write secrets into a file or a named pipe (template or one reference).
    Inject(InjectArgs),
    /// AI agents: register one (agent side); list, approve or deny them
    /// (person side).
    #[command(subcommand)]
    Agent(AgentCommand),
    /// The credential proxy (ADR 0036): which agent it is, what it holds,
    /// and granting or taking away credentials one by one (person side).
    #[command(subcommand)]
    Proxy(ProxyCommand),
    /// Verified release downloads (ADR 0058 §5.2). Local-only; it never
    /// unlocks the vault or contacts a server.
    #[command(subcommand)]
    Release(ReleaseCommand),
    /// Private bridges (ADR 0058): let sandboxes reach services on your
    /// own network through `klav-bridge`, which dials out to the credential
    /// proxy. Pair one, choose what it serves, list, pause or revoke it.
    #[command(subcommand)]
    Bridge(BridgeCommand),
    /// Sandboxes an issuer agent starts through the account's credential
    /// proxy (ADR 0036 §4): their API keys stay with the proxy (agent side).
    #[command(subcommand)]
    Sandbox(SandboxCommand),
    /// Requests of agents waiting for your approval (`ask` in their policy).
    #[command(subcommand)]
    Approval(ApprovalCommand),
    /// Task requests of agents: several items and permissions for one job,
    /// approved with one card (person side, ADR 0021).
    #[command(subcommand)]
    Task(TaskCommand),
    /// Secret requests from agents: fulfill a missing secret in a hidden prompt
    /// or deny it without the value ever touching the agent (person side,
    /// ADR 0046).
    #[command(subcommand, name = "secret-request")]
    SecretRequest(SecretRequestCommand),
    /// Permission requests from agents: more projects, permissions, sites or
    /// time than you gave them. Approving adds to what the agent has and
    /// never takes anything away (person side, ADR 0067).
    #[command(subcommand, name = "permission-request")]
    PermissionRequest(PermissionRequestCommand),
    /// The audit log: who used what, when and why; `log verify` checks it.
    Log(LogArgs),
    /// Browser extension: native messaging host manifests.
    #[command(subcommand)]
    Extension(ExtensionCommand),
    /// MCP server over stdio for an AI agent, with the agent's identity
    /// (`klav client connect` sets it up in a client).
    Mcp(McpArgs),
    /// Agent clients (Claude Code, Claude Desktop, Codex, Cursor, VS Code):
    /// connect Klav's MCP server and skill to them, or disconnect it.
    #[command(subcommand)]
    Client(ClientCommand),
    /// The Klav skill in the agent clients' skill folders: install it and
    /// keep it up to date without overwriting a copy someone edited.
    #[command(subcommand)]
    Skill(SkillCommand),
}

/// `klav client …` (ADR 0033 §1).
#[derive(Debug, Subcommand)]
pub(crate) enum ClientCommand {
    /// Which clients are here and how Klav is set up in each one. Changes
    /// nothing.
    #[command(alias = "ls")]
    List(JsonFlag),
    /// Connect a client: register its agent (or use the one it has), add
    /// the `klav` entry to its MCP settings (with a backup) and install the
    /// skill. Shows what it will change first.
    Connect(ClientConnectArgs),
    /// Remove Klav's entry (and skill) from a client. The agent keeps its
    /// access: pause or revoke it for that.
    Disconnect(ClientDisconnectArgs),
    /// Put back the client's settings file as it was before Klav's last
    /// change (from `$KLAV_HOME/client-backups`).
    Restore(ClientRestoreArgs),
    /// Add, update or remove Klav's marked agent-rules block in a
    /// repository's `AGENTS.md` or `CLAUDE.md`.
    Rules(ClientRulesArgs),
}

#[derive(Debug, Args)]
pub(crate) struct ClientRulesArgs {
    /// Repository root (default: the current directory).
    #[arg(value_name = "PATH", default_value = ".")]
    pub(crate) path: PathBuf,
    /// Instruction file to write: `AGENTS.md`, `CLAUDE.md`, or another path
    /// inside the repository (relative paths start at the repository root).
    #[arg(long, value_name = "FILE")]
    pub(crate) file: Option<String>,
    /// Show what would change and change nothing.
    #[arg(long)]
    pub(crate) dry_run: bool,
    /// Remove only Klav's marked block.
    #[arg(long)]
    pub(crate) remove: bool,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

/// A client Klav knows.
pub(crate) use crate::clients::ClientId as ClientArg;

#[derive(Debug, Args)]
pub(crate) struct ClientConnectArgs {
    /// The client.
    #[arg(value_enum)]
    pub(crate) client: ClientArg,
    /// Agent name (default: the client's name, e.g. `cursor`).
    #[arg(long)]
    pub(crate) agent: Option<String>,
    /// Do not install the skill.
    #[arg(long)]
    pub(crate) no_skill: bool,
    /// Show what would change and change nothing.
    #[arg(long)]
    pub(crate) dry_run: bool,
    /// Write without asking (needed without a terminal).
    #[arg(long, short = 'y')]
    pub(crate) yes: bool,
    /// Replace a `klav` entry Klav did not write, or one that changed since
    /// it did (a copy is kept).
    #[arg(long, conflicts_with = "adopt")]
    pub(crate) replace: bool,
    /// Keep a `klav` entry Klav did not write as Klav's, as it is, if it
    /// runs a `klav` program.
    #[arg(long)]
    pub(crate) adopt: bool,
    /// Only write if the settings file still has this SHA-256 (the
    /// `file_sha256` of `--dry-run --json`).
    #[arg(long, value_name = "HEX")]
    pub(crate) expect_sha256: Option<String>,
    /// Where a new agent keeps its private key.
    #[arg(long, value_enum, default_value = "auto")]
    pub(crate) key_store: KeyStoreArg,
    /// Instead of Klav's own MCP server: connect the client to these MCP
    /// profiles of your credential proxy on this Mac (ADR 0049 §3), one
    /// entry each (`http://127.0.0.1:8790/<profile>/…`), with a local
    /// client token signed into the proxy's grant. Comma-separated or
    /// repeated.
    #[arg(long = "mcp", value_name = "PROFILE", value_delimiter = ',', conflicts_with_all = ["agent", "no_skill", "adopt", "expect_sha256"])]
    pub(crate) mcp: Vec<String>,
    /// The port the credential proxy listens on, on this Mac.
    #[arg(long, value_name = "PORT", default_value_t = 8790, requires = "mcp")]
    pub(crate) proxy_port: u16,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

#[derive(Debug, Args)]
pub(crate) struct ClientDisconnectArgs {
    /// The client.
    #[arg(value_enum)]
    pub(crate) client: ClientArg,
    /// Leave the skill where it is.
    #[arg(long)]
    pub(crate) keep_skill: bool,
    /// Show what would change and change nothing.
    #[arg(long)]
    pub(crate) dry_run: bool,
    /// Do not ask (needed without a terminal).
    #[arg(long, short = 'y')]
    pub(crate) yes: bool,
    /// Also remove a Klav entry or skill that changed since Klav wrote it
    /// (a copy of the settings is kept).
    #[arg(long)]
    pub(crate) force: bool,
    /// Instead of Klav's own MCP server: remove the client's MCP gateway
    /// entries for these profiles (none named: every one) and take them
    /// from its local client token in the proxy's grant (ADR 0049 §3.1).
    #[arg(long = "mcp", value_name = "PROFILE", value_delimiter = ',', num_args = 0.., conflicts_with = "keep_skill")]
    pub(crate) mcp: Option<Vec<String>>,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

#[derive(Debug, Args)]
pub(crate) struct ClientRestoreArgs {
    /// The client.
    #[arg(value_enum)]
    pub(crate) client: ClientArg,
    /// Restore even if the file changed since Klav wrote it (its current
    /// content is kept as another backup).
    #[arg(long)]
    pub(crate) force: bool,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

/// `klav skill …` (ADR 0033 §6).
#[derive(Debug, Subcommand)]
pub(crate) enum SkillCommand {
    /// The skills this `klav` carries, and every copy found in the clients'
    /// folders: up to date, older, edited, removed or not Klav's.
    Status(JsonFlag),
    /// Install the Klav skills (default: in the folders of the clients
    /// installed here).
    Install(SkillInstallArgs),
    /// Replace Klav's unchanged copies that are older than this `klav`'s
    /// skills, and install newly bundled companion skills into active Klav
    /// skill folders. Edited and removed copies are never overwritten or
    /// restored.
    Update(SkillUpdateArgs),
    /// Remove Klav's copies of its skills.
    Uninstall(SkillUninstallArgs),
    /// Print a skill this `klav` carries (default: `klav`).
    Show(SkillShowArgs),
}

#[derive(Debug, Args)]
pub(crate) struct SkillShowArgs {
    /// Skill name (`klav`, `klav-migrate`, `klav-setup`; default: `klav`).
    pub(crate) name: Option<String>,
}

/// Where `klav skill install|uninstall` work.
#[derive(Debug, Args)]
pub(crate) struct SkillWhere {
    /// The folders of this client (repeatable).
    #[arg(long = "client", value_enum, conflicts_with = "dirs")]
    pub(crate) clients: Vec<ClientArg>,
    /// A skills folder: skills go in `<DIR>/<name>/SKILL.md`
    /// (repeatable).
    #[arg(long = "dir", value_name = "DIR")]
    pub(crate) dirs: Vec<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct SkillInstallArgs {
    #[command(flatten)]
    pub(crate) place: SkillWhere,
    /// Only this bundled skill (repeatable; default: all bundled skills).
    #[arg(long = "skill", value_name = "NAME")]
    pub(crate) skills: Vec<String>,
    /// Show what would change and change nothing.
    #[arg(long)]
    pub(crate) dry_run: bool,
    /// Replace a copy that is not Klav's, or that someone edited: a copy of
    /// it is kept in `$KLAV_HOME/client-backups/skills` (the newest 5 of
    /// each skill copy, without duplicates), not in the skill's folder.
    #[arg(long, conflicts_with = "adopt")]
    pub(crate) replace: bool,
    /// Keep a copy Klav did not write as Klav's, if it is identical to a
    /// skill Klav published.
    #[arg(long)]
    pub(crate) adopt: bool,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

#[derive(Debug, Args)]
pub(crate) struct SkillUpdateArgs {
    /// Keep the edited copies as they are, and stop pointing them out
    /// until there is a newer skill.
    #[arg(long)]
    pub(crate) keep_mine: bool,
    /// Only the copies in this skills folder (repeatable).
    #[arg(long = "dir", value_name = "DIR")]
    pub(crate) dirs: Vec<PathBuf>,
    /// Only this bundled skill (repeatable; default: all bundled skills).
    #[arg(long = "skill", value_name = "NAME")]
    pub(crate) skills: Vec<String>,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

#[derive(Debug, Args)]
pub(crate) struct SkillUninstallArgs {
    #[command(flatten)]
    pub(crate) place: SkillWhere,
    /// Only this bundled skill (repeatable; default: all bundled skills).
    #[arg(long = "skill", value_name = "NAME")]
    pub(crate) skills: Vec<String>,
    /// Also remove a copy someone edited.
    #[arg(long)]
    pub(crate) force: bool,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

#[derive(Debug, Args)]
pub(crate) struct McpArgs {
    /// Agent name (default: `$KLAV_AGENT` or the only one).
    #[arg(long, env = "KLAV_AGENT")]
    pub(crate) agent: Option<String>,
    /// How long a tool waits for the person when the policy says `ask`
    /// (each call can ask for another `wait_seconds`, up to 10 min).
    #[arg(long, value_name = "DURATION", default_value = "60s", value_parser = parse_duration)]
    pub(crate) wait: std::time::Duration,
}

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub(crate) struct LogArgs {
    #[command(subcommand)]
    pub(crate) command: Option<LogCommand>,
    /// Only events about this item (reference, ID or title).
    #[arg(long)]
    pub(crate) item: Option<String>,
    /// Only events of this agent (name or ID).
    #[arg(long)]
    pub(crate) agent: Option<String>,
    /// Only events in this vault.
    #[arg(long)]
    pub(crate) vault: Option<String>,
    /// From: a duration back from now (`24h`, `7d`), a date (`2026-11-02`)
    /// or a UTC time (`2026-11-02T14:30`).
    #[arg(long, value_name = "WHEN", value_parser = parse_when)]
    pub(crate) since: Option<i64>,
    /// Until (same formats as `--since`; a date means its end).
    #[arg(long, value_name = "WHEN", value_parser = parse_until)]
    pub(crate) until: Option<i64>,
    /// Only events with alerts (first use, bursts, denials).
    #[arg(long)]
    pub(crate) alerts: bool,
    /// Only events with this permission (`fill`, `inject`, `totp`,
    /// `reveal`, `list`, `create`, `update`, `delete`, `passkey`,
    /// `rotate`). Repeat it for several.
    #[arg(long = "permission", value_name = "PERMISSION", value_parser = parse_permission)]
    pub(crate) permissions: Vec<klav_core::policy::Permission>,
    /// Only events with this outcome: `allow`, `ask` or `deny` (the
    /// policy), `approve` (the person's decision). Repeat it for several.
    #[arg(long = "outcome", value_name = "OUTCOME", value_parser = ["allow", "ask", "deny", "approve"])]
    pub(crate) outcomes: Vec<String>,
    /// Only events whose item, agent, reason or site contain this text.
    #[arg(long, value_name = "TEXT")]
    pub(crate) text: Option<String>,
    /// The summary of one task: who approved it, every use, what was
    /// approved outside it and how it ended (ID or its first characters).
    #[arg(long, value_name = "ID", conflicts_with_all = ["item", "agent", "vault", "since", "until", "alerts", "csv", "permissions", "outcomes", "text"])]
    pub(crate) task: Option<String>,
    /// At most this many events (newest first).
    #[arg(long, short = 'n', default_value_t = 50)]
    pub(crate) limit: usize,
    /// JSON output (every matching event, ignores `--limit`).
    #[arg(long, conflicts_with = "csv")]
    pub(crate) json: bool,
    /// CSV output (every matching event, ignores `--limit`).
    #[arg(long)]
    pub(crate) csv: bool,
}

#[derive(Debug, Subcommand)]
pub(crate) enum LogCommand {
    /// Check the hash chain, the signatures in it and the signed heads; then
    /// sign the current head with this device. Exit code 3 if it was altered.
    Verify(JsonFlag),
    /// Forget this device's copy of the log and the head it verified, after
    /// the server was restored from a backup you trust: from then on this
    /// device takes the server's chain as it is now as the good one. Asks
    /// first. No network.
    Reset(LogResetArgs),
}

#[derive(Debug, Args)]
pub(crate) struct LogResetArgs {
    /// Do not ask: you accept the chain the server has now.
    #[arg(long)]
    pub(crate) yes: bool,
}

/// `--permission`: one of the permissions of a policy (design §5.2).
pub(crate) fn parse_permission(text: &str) -> Result<klav_core::policy::Permission, String> {
    serde_json::from_value(serde_json::Value::String(text.trim().to_lowercase())).map_err(|_| {
        format!(
            "unknown permission {text:?} (one of: list, fill, inject, totp, reveal, create, update, delete, passkey, rotate)"
        )
    })
}

/// `--since`: a duration back from now, a date or a UTC date and time.
pub(crate) fn parse_when(text: &str) -> Result<i64, String> {
    crate::time::parse_when(text, false)
}

/// `--until`: like `--since`, but a bare date means the end of that day.
pub(crate) fn parse_until(text: &str) -> Result<i64, String> {
    crate::time::parse_when(text, true)
}

#[derive(Debug, Subcommand)]
pub(crate) enum ApprovalCommand {
    /// Pending requests (`--all`: also the recent decided ones).
    #[command(alias = "ls")]
    List {
        /// Include decided and expired requests.
        #[arg(long)]
        all: bool,
        #[command(flatten)]
        json: JsonFlag,
    },
    /// Approve a request (Touch ID or the master password).
    Approve {
        /// Request ID (or its first characters).
        id: String,
        /// Approve the same action on the same item for this long (e.g.
        /// `15m`, at most `24h`) instead of once.
        #[arg(long = "for", value_name = "DURATION", value_parser = parse_duration, conflicts_with = "add_to_task")]
        lease: Option<std::time::Duration>,
        /// «Add to the task»: add it to the agent's running task (same
        /// end time) and approve this request once.
        #[arg(long)]
        add_to_task: bool,
        /// Do not ask for confirmation after showing the request.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Show a pending request's card, deciding nothing: for an MCP tool
    /// call, the caller, profile and tool (ADR 0049 §5.4).
    Show {
        /// Request ID (or its first characters).
        id: String,
        #[command(flatten)]
        json: JsonFlag,
    },
    /// Deny a request.
    Deny {
        /// Request ID (or its first characters).
        id: String,
    },
    /// Wait, as the agent, until the person decides on its request (agent
    /// side). Exit code: 0 approved, 4 still pending at `--timeout`, 5
    /// denied, 6 expired.
    Wait {
        /// Request ID (the full `pending_approval_id`).
        id: String,
        /// Give up after this long (the request itself expires 10 minutes
        /// after it was made).
        #[arg(long, value_name = "DURATION", default_value = "10m", value_parser = parse_duration)]
        timeout: std::time::Duration,
        /// Agent name (default: `$KLAV_AGENT` or the only one).
        #[arg(long, env = "KLAV_AGENT")]
        agent: Option<String>,
        #[command(flatten)]
        json: JsonFlag,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum TaskCommand {
    /// Pending and running tasks (`--all`: also the recent ended ones).
    #[command(alias = "ls")]
    List {
        /// Include denied, expired and ended tasks.
        #[arg(long)]
        all: bool,
        #[command(flatten)]
        json: JsonFlag,
    },
    /// The card of a task: what Klav proposes (pending) or what was
    /// approved.
    Show {
        /// Task ID (or its first characters).
        id: String,
        #[command(flatten)]
        json: JsonFlag,
    },
    /// Approve a task as the card proposes it, minus what you leave out
    /// (Touch ID or the master password).
    Approve {
        /// Task ID (or its first characters).
        id: String,
        /// Leave out an item, or one of its permissions: `REF` or
        /// `REF:permission` (REF: `klav://…`, the title or the item ID).
        /// Repeatable.
        #[arg(long, value_name = "REF[:PERMISSION]")]
        without: Vec<String>,
        /// End it sooner than the agent asked (e.g. `1h`; at least `5m`).
        #[arg(long = "for", value_name = "DURATION", value_parser = parse_duration)]
        duration: Option<std::time::Duration>,
        /// Do not ask for confirmation after showing the card.
        #[arg(long, short = 'y')]
        yes: bool,
        #[command(flatten)]
        json: JsonFlag,
    },
    /// Deny a task.
    Deny {
        /// Task ID (or its first characters).
        id: String,
        #[command(flatten)]
        json: JsonFlag,
    },
    /// End a running task now («End task»).
    End {
        /// Task ID (or its first characters).
        id: String,
        #[command(flatten)]
        json: JsonFlag,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum AgentTaskCommand {
    /// Ask the person for a task described in a file (`tarea.toml` or
    /// `.json`; `-` reads JSON from stdin). Exit code: 0 approved, 4
    /// pending, 5 denied, 6 expired.
    Request {
        /// The task file.
        file: PathBuf,
        /// Wait for the person (default `10m` when given without a value).
        #[arg(long, value_name = "DURATION", num_args = 0..=1, default_missing_value = "10m", value_parser = parse_duration)]
        wait: Option<std::time::Duration>,
        /// Agent name (default: `$KLAV_AGENT` or the only one).
        #[arg(long, env = "KLAV_AGENT")]
        agent: Option<String>,
        #[command(flatten)]
        json: JsonFlag,
    },
    /// Wait until the person decides on a task. Exit code: 0 approved, 4
    /// still pending at `--timeout`, 5 denied (or ended by the person), 6
    /// expired.
    Wait {
        /// Task ID (the full `pending_task_id`).
        id: String,
        /// Give up after this long (a task request expires 10 minutes
        /// after it was made).
        #[arg(long, value_name = "DURATION", default_value = "10m", value_parser = parse_duration)]
        timeout: std::time::Duration,
        /// Agent name (default: `$KLAV_AGENT` or the only one).
        #[arg(long, env = "KLAV_AGENT")]
        agent: Option<String>,
        #[command(flatten)]
        json: JsonFlag,
    },
    /// A task of this agent: its state and what the person approved.
    Show {
        /// Task ID.
        id: String,
        /// Agent name (default: `$KLAV_AGENT` or the only one).
        #[arg(long, env = "KLAV_AGENT")]
        agent: Option<String>,
        #[command(flatten)]
        json: JsonFlag,
    },
    /// End a task of this agent when the job is done.
    #[command(alias = "finish")]
    End {
        /// Task ID.
        id: String,
        /// Why (logged).
        #[arg(long, default_value = "The job is done")]
        reason: String,
        /// Agent name (default: `$KLAV_AGENT` or the only one).
        #[arg(long, env = "KLAV_AGENT")]
        agent: Option<String>,
        #[command(flatten)]
        json: JsonFlag,
    },
}

/// `klav secret-request …` (person side, ADR 0046).
#[derive(Debug, Subcommand)]
pub(crate) enum SecretRequestCommand {
    /// List pending secret requests (or `--all` for recent decided/expired).
    #[command(alias = "ls")]
    List {
        /// Include fulfilled, denied and expired requests.
        #[arg(long)]
        all: bool,
        #[command(flatten)]
        json: JsonFlag,
    },
    /// Show the decrypted proposal, setup link warnings and proxy preview of
    /// one secret request.
    Show {
        /// Secret request ID (or unique prefix).
        id: String,
        #[command(flatten)]
        json: JsonFlag,
    },
    /// Save the requested secret into your vault (hidden prompt on TTY or
    /// `--secret-stdin`) and sign the fulfillment decision.
    Fulfill(Box<SecretRequestFulfillArgs>),
    /// Deny a pending secret request with a signed decision.
    Deny {
        /// Secret request ID (or unique prefix).
        id: String,
        #[command(flatten)]
        json: JsonFlag,
    },
    /// "Stop this sandbox": revoke the sandbox that raised a secret
    /// request (ADR 0053 §3.3), as `klav sandbox revoke` does.
    #[command(name = "stop-sandbox")]
    StopSandbox {
        /// Secret request ID (or unique prefix).
        id: String,
        #[command(flatten)]
        json: JsonFlag,
    },
    /// "Don't let ISSUER's sandboxes ask again": turn off the secret
    /// requests of the issuer whose sandbox raised this request (ADR 0053
    /// §3.3). Asks for Touch ID.
    #[command(name = "stop-issuer")]
    StopIssuer {
        /// Secret request ID (or unique prefix).
        id: String,
        #[command(flatten)]
        json: JsonFlag,
    },
}

#[derive(Debug, Args)]
pub(crate) struct SecretRequestFulfillArgs {
    /// Secret request ID (or unique prefix).
    pub(crate) id: String,
    /// Destination vault name or ID (create mode; overrides the proposal).
    #[arg(long)]
    pub(crate) vault: Option<String>,
    /// Destination project name or ID (create mode; overrides the proposal).
    #[arg(long)]
    pub(crate) project: Option<String>,
    /// Item title override (create mode).
    #[arg(long)]
    pub(crate) title: Option<String>,
    /// Secret field name override (defaults to the proposal's field). With
    /// --existing-item, the item's field that holds the value (default: its
    /// main secret).
    #[arg(long)]
    pub(crate) field: Option<String>,
    /// Confirmed login URL to save (create mode; repeatable). Agent-suggested
    /// login URLs are never saved unless confirmed explicitly (T234).
    #[arg(long = "url", value_name = "URL")]
    pub(crate) urls: Vec<String>,
    /// Explicitly confirm and save all agent-suggested URLs on a `login` item
    /// (T234).
    #[arg(long)]
    pub(crate) confirm_suggested_urls: bool,
    /// Notes override (create mode).
    #[arg(long)]
    pub(crate) notes: Option<String>,
    /// Apply the proposal's environment link, including a protected one
    /// (unchecked by default when the target is protected, T314).
    #[arg(long, conflicts_with = "no_env_link")]
    pub(crate) env_link: bool,
    /// Do not link the environment variable the proposal suggests.
    #[arg(long)]
    pub(crate) no_env_link: bool,
    /// Environment item whose variable receives the reference (overrides the
    /// proposal and enables the link).
    #[arg(long, value_name = "NAME")]
    pub(crate) env_environment: Option<String>,
    /// Environment variable that receives the reference (overrides the
    /// proposal and enables the link).
    #[arg(long, value_name = "VARIABLE")]
    pub(crate) env_variable: Option<String>,
    /// Allow creating an item whose title matches an existing live item in the
    /// same project.
    #[arg(long)]
    pub(crate) allow_duplicate: bool,
    /// Also grant the proposed `klav-proxy` profile (unchecked by default;
    /// requires Touch ID or the master password, T239).
    #[arg(long)]
    pub(crate) grant_proxy: bool,
    /// The proxy's 6 pairing words (only for the proxy's first credential).
    #[arg(long, value_name = "WORDS")]
    pub(crate) words: Option<String>,
    /// The profile name to grant under, in place of the proposal's. A
    /// sandbox's request never takes a name the proxy already has: its
    /// default is the free `NAME-2` the card shows.
    #[arg(long = "proxy-profile", value_name = "NAME", requires = "grant_proxy")]
    pub(crate) proxy_profile: Option<String>,
    /// Also let the sandbox that asked use the new profile now, until it
    /// ends (ADR 0053 §5; off by default). Only with --grant-proxy, only for
    /// a live sandbox and a base-URL profile.
    #[arg(long = "attach-sandbox", requires = "grant_proxy")]
    pub(crate) attach_sandbox: bool,
    /// Also let the sandboxes that issuer starts from now on use the new
    /// profile (ADR 0068 §4; off by default). Only with --attach-sandbox, or
    /// with --existing-profile.
    #[arg(long = "future-sandboxes", requires = "grant_proxy")]
    pub(crate) future_sandboxes: bool,
    /// Answer with an item you already have instead of typing a value (ADR
    /// 0068 §8): your credential proxy gets it under the proposed profile.
    /// The item isn't copied or changed. Title, klav:// reference or ID.
    #[arg(
        long = "existing-item",
        value_name = "ITEM",
        requires = "grant_proxy",
        conflicts_with_all = ["existing_profile", "secret_stdin", "vault", "project", "title", "urls", "confirm_suggested_urls", "notes", "allow_duplicate", "env_link", "env_environment", "env_variable"]
    )]
    pub(crate) existing_item: Option<String>,
    /// Answer with a profile your credential proxy already has (ADR 0068
    /// §8), which doesn't change. Say who gets it: --attach-sandbox,
    /// --future-sandboxes or both, or --issuer on a local agent's request.
    #[arg(
        long = "existing-profile",
        value_name = "NAME",
        requires = "grant_proxy",
        conflicts_with_all = ["proxy_profile", "field", "secret_stdin", "vault", "project", "title", "urls", "confirm_suggested_urls", "notes", "allow_duplicate", "env_link", "env_environment", "env_variable"]
    )]
    pub(crate) existing_profile: Option<String>,
    /// The item, or the profile, is for another host than the one asked for,
    /// and you want it anyway.
    #[arg(long = "accept-other-site")]
    pub(crate) accept_other_site: bool,
    /// On a local agent's request: give the profile to this sandbox issuer
    /// (name or ID; repeatable). Only with --grant-proxy.
    #[arg(long = "issuer", value_name = "AGENT", requires = "grant_proxy")]
    pub(crate) issuers: Vec<String>,
    /// Confirm every device runs a Klav with per-item grants (only for the
    /// account's first per-item grant).
    #[arg(long = "every-device-is-updated")]
    pub(crate) every_device_updated: bool,
    /// Read the secret value from stdin (after the master password line if
    /// `--password-stdin` is set) instead of prompting on the TTY.
    #[arg(long)]
    pub(crate) secret_stdin: bool,
    /// Do not ask for `[y/N]` confirmation before prompting for the value.
    #[arg(long, short = 'y')]
    pub(crate) yes: bool,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

/// `klav permission-request …` (person side, ADR 0067).
#[derive(Debug, Subcommand)]
pub(crate) enum PermissionRequestCommand {
    /// List pending permission requests (or `--all` for recent ones).
    #[command(alias = "ls")]
    List {
        /// Include approved, denied and expired requests.
        #[arg(long)]
        all: bool,
        #[command(flatten)]
        json: JsonFlag,
    },
    /// Show what the agent asks for next to what it has now.
    Show {
        /// Request ID (or unique prefix).
        id: String,
        #[command(flatten)]
        json: JsonFlag,
    },
    /// Give the agent what it asked for, or part of it, with Touch ID or
    /// the master password. It keeps everything it had.
    Approve(Box<PermissionRequestApproveArgs>),
    /// Deny the whole request.
    Deny {
        /// Request ID (or unique prefix).
        id: String,
        #[command(flatten)]
        json: JsonFlag,
    },
}

#[derive(Debug, Args)]
pub(crate) struct PermissionRequestApproveArgs {
    /// Request ID (or unique prefix).
    pub(crate) id: String,
    /// Leave something out (repeatable): a project as the agent wrote it, a
    /// permission, `sites`, `hours` or `end`.
    #[arg(long, value_name = "WHAT")]
    pub(crate) without: Vec<String>,
    /// Share another of your projects for one the agent asked for:
    /// "Personal/Atlas=Personal/General" (repeatable).
    #[arg(long = "project", value_name = "ASKED=YOURS")]
    pub(crate) projects: Vec<String>,
    /// Also give a permission that is off by default, such as `reveal` or
    /// `delete` (repeatable).
    #[arg(long, value_name = "PERMISSION", value_parser = parse_permission)]
    pub(crate) also: Vec<klav_core::policy::Permission>,
    /// Give a permission as `ask` even if the agent asked for `allow`
    /// (repeatable).
    #[arg(long, value_name = "PERMISSION", value_parser = parse_permission)]
    pub(crate) ask: Vec<klav_core::policy::Permission>,
    /// Do not ask for `[y/N]` confirmation.
    #[arg(long, short = 'y')]
    pub(crate) yes: bool,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

/// `klav agent permission-request …` (agent side, ADR 0067).
#[derive(Debug, Subcommand)]
pub(crate) enum AgentPermissionRequestCommand {
    /// Ask the person. What this agent has already is left out. Exit codes:
    /// 0 approved or already granted, 4 pending, 5 denied, 6 expired.
    Create(Box<AgentPermissionRequestCreateArgs>),
    /// Wait for the person's decision. Exit codes: 0 approved, 4 pending,
    /// 5 denied, 6 expired, 7 paused, 8 account deleting.
    Wait {
        /// Request ID.
        id: String,
        /// How long to wait (`10m` default).
        #[arg(long, value_name = "DURATION", default_value = "10m", value_parser = parse_duration)]
        timeout: std::time::Duration,
        /// Agent name (default: `$KLAV_AGENT` or the only one).
        #[arg(long, env = "KLAV_AGENT")]
        agent: Option<String>,
        #[command(flatten)]
        json: JsonFlag,
    },
}

#[derive(Debug, Args)]
pub(crate) struct AgentPermissionRequestCreateArgs {
    /// Why you need it, for the person (1 to 500 characters).
    #[arg(long)]
    pub(crate) reason: String,
    /// A project, as `Vault/Project` (repeatable).
    #[arg(long = "project", value_name = "VAULT/PROJECT")]
    pub(crate) projects: Vec<String>,
    /// A permission to use without asking each time (repeatable).
    #[arg(long, value_name = "PERMISSION", value_parser = parse_permission)]
    pub(crate) allow: Vec<klav_core::policy::Permission>,
    /// A permission to use with the person's approval each time
    /// (repeatable). Prefer it to `--allow`.
    #[arg(long, value_name = "PERMISSION", value_parser = parse_permission)]
    pub(crate) ask: Vec<klav_core::policy::Permission>,
    /// A site to fill logins on, such as `github.com` or `*.github.com`
    /// (repeatable), when your grant limits them.
    #[arg(long = "fill-site", value_name = "SITE")]
    pub(crate) fill_sites: Vec<klav_core::policy::DomainPattern>,
    /// Work at any hour, when your grant has a schedule.
    #[arg(long)]
    pub(crate) any_hour: bool,
    /// Keep the access this many days from now, when your grant ends sooner.
    #[arg(long, value_name = "DAYS")]
    pub(crate) extend_days: Option<u32>,
    /// Wait this long for the decision (default: do not wait).
    #[arg(long, value_name = "DURATION", value_parser = parse_duration)]
    pub(crate) wait: Option<std::time::Duration>,
    /// Agent name (default: `$KLAV_AGENT` or the only one).
    #[arg(long, env = "KLAV_AGENT")]
    pub(crate) agent: Option<String>,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

/// `klav agent secret-request …` (agent side, ADR 0046).
#[derive(Debug, Subcommand)]
pub(crate) enum AgentSecretRequestCommand {
    /// Propose a secret for the person to enter on their device without the
    /// value ever touching this agent.
    Create(Box<AgentSecretRequestCreateArgs>),
    /// Wait for the person to fulfill or deny a secret request. Exit codes:
    /// 0 fulfilled, 4 pending, 5 denied, 6 expired, 7 paused, 8 account deleting.
    Wait {
        /// Secret request ID.
        id: String,
        /// How long to wait (`10m` default).
        #[arg(long, value_name = "DURATION", default_value = "10m", value_parser = parse_duration)]
        timeout: std::time::Duration,
        /// Agent name (default: `$KLAV_AGENT` or the only one).
        #[arg(long, env = "KLAV_AGENT")]
        agent: Option<String>,
        #[command(flatten)]
        json: JsonFlag,
    },
    /// Check the current state of one of this agent's secret requests.
    Show {
        /// Secret request ID.
        id: String,
        /// Agent name (default: `$KLAV_AGENT` or the only one).
        #[arg(long, env = "KLAV_AGENT")]
        agent: Option<String>,
        #[command(flatten)]
        json: JsonFlag,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum SecretRequestModeArg {
    Create,
    Update,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum SecretRequestKindArg {
    #[value(name = "api-key", alias = "api_key")]
    ApiKey,
    Database,
    Login,
    Note,
    #[value(name = "ssh-key", alias = "ssh_key")]
    SshKey,
    Totp,
}

#[derive(Debug, Args)]
pub(crate) struct AgentSecretRequestCreateArgs {
    /// Why this secret is needed (mandatory; shown to the person and logged).
    #[arg(long)]
    pub(crate) reason: String,
    /// `create` a new item (default) or `update` a secret field of an existing one.
    #[arg(long, value_enum, default_value = "create")]
    pub(crate) mode: SecretRequestModeArg,
    /// Item kind in `create` mode (default: `api-key`).
    #[arg(long = "type", value_enum)]
    pub(crate) kind: Option<SecretRequestKindArg>,
    /// Suggested item title (`create` mode).
    #[arg(long)]
    pub(crate) title: Option<String>,
    /// Target item reference or ID (`update` mode).
    #[arg(long = "ref", value_name = "REF")]
    pub(crate) reference: Option<String>,
    /// Target secret field name (default depends on kind, e.g. `api_key`).
    #[arg(long)]
    pub(crate) field: Option<String>,
    /// Suggested granted project (`Vault/Project` or project ID, `create` mode).
    #[arg(long)]
    pub(crate) project: Option<String>,
    /// Short hint for the hidden input (e.g. `sk_live_…`).
    #[arg(long)]
    pub(crate) placeholder: Option<String>,
    /// Provider dashboard URL (`https://…`) where the person can create or copy
    /// the key (never auto-opened, T235).
    #[arg(long)]
    pub(crate) setup_url: Option<String>,
    /// Non-secret API base URL for `api-key` items.
    #[arg(long)]
    pub(crate) base_url: Option<String>,
    /// Suggested login URL (repeatable; unchecked by default on the card, T234).
    #[arg(long = "url", value_name = "URL")]
    pub(crate) urls: Vec<String>,
    /// Suggested non-secret notes (`create` mode).
    #[arg(long)]
    pub(crate) notes: Option<String>,
    /// Environment item to propose linking the saved field into (for example
    /// `development`; requires --env-variable).
    #[arg(long, value_name = "NAME")]
    pub(crate) env_environment: Option<String>,
    /// Environment variable to propose linking the saved field as (for
    /// example `DATABASE_URL`; requires --env-environment).
    #[arg(long, value_name = "VARIABLE")]
    pub(crate) env_variable: Option<String>,
    /// Optional proposed `klav-proxy` profile name (unchecked by default, T239).
    #[arg(long)]
    pub(crate) proxy_profile: Option<String>,
    /// Upstream `https://…` URL for the proposed proxy profile.
    #[arg(long)]
    pub(crate) proxy_upstream: Option<String>,
    /// Header name for the proposed proxy profile (default: `authorization`).
    #[arg(long)]
    pub(crate) proxy_header: Option<String>,
    /// Prefix before the secret in the proxy header (default: `Bearer `).
    #[arg(long)]
    pub(crate) proxy_prefix: Option<String>,
    /// Allowed HTTP methods for the proposed proxy profile (comma-separated).
    #[arg(long = "proxy-method", value_name = "METHOD", value_delimiter = ',')]
    pub(crate) proxy_methods: Vec<String>,
    /// Ask-per-call HTTP methods for the proposed proxy profile (comma-separated).
    #[arg(
        long = "proxy-ask-method",
        value_name = "METHOD",
        value_delimiter = ','
    )]
    pub(crate) proxy_ask_methods: Vec<String>,
    /// Allowed path prefixes for the proposed proxy profile (repeatable, e.g. `/v1`).
    #[arg(long = "proxy-path-prefix", value_name = "PATH")]
    pub(crate) proxy_path_prefixes: Vec<String>,
    /// Optional per-minute rate limit (`1..=600`) for the proposed proxy profile.
    #[arg(long)]
    pub(crate) proxy_rate: Option<u32>,
    /// Wait this long for the person to decide (e.g. `2m`).
    #[arg(long, value_name = "DURATION", value_parser = parse_duration)]
    pub(crate) wait: Option<std::time::Duration>,
    /// Agent name (default: `$KLAV_AGENT` or the only one).
    #[arg(long, env = "KLAV_AGENT")]
    pub(crate) agent: Option<String>,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

#[derive(Debug, Subcommand)]
pub(crate) enum AgentCommand {
    /// Register this machine as an agent of an account (agent side). Prints
    /// the six pairing words the person must see when approving it.
    Register(AgentRegisterArgs),
    /// State of a registered agent (agent side).
    Status(AgentStatusArgs),
    /// The account's agents (person side).
    #[command(alias = "ls")]
    List(JsonFlag),
    /// Find the items this agent may list, by title, user name, URL or tag
    /// (agent side, like `search_items` in `klav mcp`): exact `klav://`
    /// references and field names, never values.
    Search(AgentSearchArgs),
    /// Current one-time password of an item, as the agent (agent side;
    /// `totp` is `ask` by default).
    Totp(AgentTotpArgs),
    /// Run a command with secrets in its environment, as the agent (agent
    /// side): `klav.toml`, an environment (`--env`) and `-e`; the output
    /// comes back with the values redacted.
    Run(AgentRunArgs),
    /// Write secrets into a new 0600 file, as the agent (agent side; never
    /// to stdout). Prefer `klav agent run` (env or `klav.toml`'s `[files]`)
    /// when the command does not need a standalone file on disk.
    Inject(AgentInjectArgs),
    /// Type a login or card into a browser page, over CDP or through Klav's
    /// extension, as the agent (agent side): the values never come back.
    Fill(AgentFillArgs),
    /// Name a browser so `klav mcp` can fill into it (`sdk:<name>`).
    #[command(subcommand)]
    Browser(BrowserCommand),
    /// Task requests: several items and permissions for one job, approved
    /// with one card (agent side, ADR 0021).
    #[command(subcommand)]
    Task(AgentTaskCommand),
    /// Ask the person to save or update a secret in Klav without the value
    /// ever reaching this agent (agent side, ADR 0046).
    #[command(subcommand, name = "secret-request")]
    SecretRequest(AgentSecretRequestCommand),
    /// Ask the person for more than this agent's grant gives it: a project,
    /// a permission, a site to fill, any hour, more time (agent side, ADR
    /// 0067).
    #[command(subcommand, name = "permission-request")]
    PermissionRequest(AgentPermissionRequestCommand),
    /// Approve an agent, or change its grant (person side; Touch ID or the
    /// master password). `grant` is the same command.
    #[command(alias = "grant")]
    Approve(AgentApproveArgs),
    /// Deny a pending registration (person side).
    Deny {
        /// Agent name or ID.
        agent: String,
    },
    /// An agent, its grant and what it saw according to the audit log
    /// (person side).
    Show {
        /// Agent name or ID.
        agent: String,
        #[command(flatten)]
        json: JsonFlag,
    },
    /// Set or clear your own E2E-encrypted label or machine/host note for an
    /// agent (person side, ADR 0047).
    Label(AgentLabelArgs),
    /// Pause every agent, or one, now (person side, ADR 0033 §7): the
    /// server refuses all they ask until you resume. No Touch ID: pausing
    /// must cost nothing. With `klavd` running, `--all` works locked.
    Pause(AgentPauseArgs),
    /// Resume every agent, or one, after a pause (person side; Touch ID or
    /// the master password). Resuming every agent leaves the agents you
    /// paused one by one paused.
    Resume(AgentResumeArgs),
    /// Revoke an agent now and print what it saw (person side).
    Revoke {
        /// Agent name or ID.
        agent: String,
        /// Also rotate the keys of its projects and re-issue the grants of
        /// the other agents that share them.
        #[arg(long)]
        rotate: bool,
        /// Do not ask for confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
        #[command(flatten)]
        json: JsonFlag,
    },
}

#[derive(Debug, Args)]
pub(crate) struct AgentLabelArgs {
    /// Agent name or ID.
    pub(crate) agent: String,
    /// Friendly alias in your own words (e.g. "Proxmox proxy").
    #[arg(long)]
    pub(crate) label: Option<String>,
    /// Machine, server or sandbox host (e.g. "pve-home").
    #[arg(long)]
    pub(crate) host: Option<String>,
    /// Remove the label and host for this agent.
    #[arg(long, conflicts_with_all = ["label", "host"])]
    pub(crate) clear: bool,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum KeyStoreArg {
    /// The macOS keychain when available, else a file.
    Auto,
    /// The macOS login keychain.
    Keychain,
    /// A file with mode 0600.
    File,
}

#[derive(Debug, Args)]
pub(crate) struct AgentRegisterArgs {
    /// Name of the agent (shown to the person; also its local name).
    #[arg(long)]
    pub(crate) name: String,
    /// Server URL (default: the server of the account on this device,
    /// else https://api.klav.dev).
    #[arg(long, env = "KLAV_SERVER")]
    pub(crate) server: Option<String>,
    /// E-mail of the account to join (default: the account on this device).
    #[arg(long)]
    pub(crate) email: Option<String>,
    /// A note for the person (e.g. what the agent is for).
    #[arg(long)]
    pub(crate) note: Option<String>,
    /// Where to keep the agent's private key.
    #[arg(long, value_enum, default_value = "auto")]
    pub(crate) key_store: KeyStoreArg,
    /// Key file for `--key-store file` (default: `$KLAV_HOME/agents/<name>.key`).
    #[arg(long, value_name = "PATH")]
    pub(crate) key_file: Option<PathBuf>,
    /// Print the result as JSON on stdout: the agent ID, its public
    /// identity, the six words and when the request lapses.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct AgentPauseArgs {
    /// Agent name or ID.
    #[arg(required_unless_present = "all", conflicts_with = "all")]
    pub(crate) agent: Option<String>,
    /// Every agent of the account.
    #[arg(long)]
    pub(crate) all: bool,
    /// End the pause by itself after this long (e.g. `1h`); by default it
    /// lasts until you resume.
    #[arg(long = "for", value_name = "DURATION", value_parser = parse_duration)]
    pub(crate) duration: Option<std::time::Duration>,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

#[derive(Debug, Args)]
pub(crate) struct AgentResumeArgs {
    /// Agent name or ID.
    #[arg(required_unless_present = "all", conflicts_with = "all")]
    pub(crate) agent: Option<String>,
    /// Every agent of the account.
    #[arg(long)]
    pub(crate) all: bool,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

#[derive(Debug, Args)]
pub(crate) struct AgentStatusArgs {
    /// Agent name (default: `$KLAV_AGENT` or the only one).
    #[arg(long)]
    pub(crate) agent: Option<String>,
    /// Wait until the person approves or denies it.
    #[arg(long)]
    pub(crate) wait: bool,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

#[derive(Debug, Args)]
pub(crate) struct AgentSearchArgs {
    /// Text in the title, user name or URL, or a tag (default: every item,
    /// up to `--limit`).
    pub(crate) query: Option<String>,
    /// Only this vault.
    #[arg(long)]
    pub(crate) vault: Option<String>,
    /// Only this project.
    #[arg(long)]
    pub(crate) project: Option<String>,
    /// Only this type (`search_items` calls it `type`).
    #[arg(long, value_name = "TYPE", alias = "type")]
    pub(crate) kind: Option<ListKindArg>,
    /// Only items of granted projects linked to this Git repository.
    #[arg(long)]
    pub(crate) repo_only: bool,
    /// At most this many items (max 200).
    #[arg(long, value_name = "N", default_value_t = crate::search::SEARCH_LIMIT)]
    pub(crate) limit: usize,
    /// Accepted because every other agent command takes one; a search
    /// reads only this device's copy and is not logged.
    #[arg(long, hide = true)]
    pub(crate) reason: Option<String>,
    /// Agent name (default: `$KLAV_AGENT` or the only one).
    #[arg(long)]
    pub(crate) agent: Option<String>,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

#[derive(Debug, Args)]
pub(crate) struct AgentTotpArgs {
    /// `klav://Vault/Project/Item` (or `Item` with `project` in klav.toml).
    pub(crate) reference: String,
    /// Why the agent needs it (mandatory; the person sees it).
    #[arg(long)]
    pub(crate) reason: String,
    /// Field (default: the first one-time password field).
    #[arg(long)]
    pub(crate) field: Option<String>,
    /// Wait this long for the person when it needs approval (e.g. `2m`).
    #[arg(long, value_name = "DURATION", value_parser = parse_duration)]
    pub(crate) wait: Option<std::time::Duration>,
    /// Use this approval (the ID of a request the person approved, after
    /// `klav approval wait`); refused if it is for another action.
    #[arg(long, value_name = "ID")]
    pub(crate) approval: Option<String>,
    /// Agent name (default: `$KLAV_AGENT` or the only one).
    #[arg(long)]
    pub(crate) agent: Option<String>,
}

/// What every agent action takes.
#[derive(Debug, Args)]
pub(crate) struct AgentActionArgs {
    /// Why the agent needs it (mandatory; logged and shown to the person).
    #[arg(long)]
    pub(crate) reason: String,
    /// Wait this long for the person when it needs approval (e.g. `2m`).
    #[arg(long, value_name = "DURATION", value_parser = parse_duration)]
    pub(crate) wait: Option<std::time::Duration>,
    /// Use this approval (the ID of a request the person approved, after
    /// `klav approval wait`); refused if it is for another action.
    #[arg(long, value_name = "ID")]
    pub(crate) approval: Option<String>,
    /// Agent name (default: `$KLAV_AGENT` or the only one).
    #[arg(long)]
    pub(crate) agent: Option<String>,
}

#[derive(Debug, Args)]
pub(crate) struct AgentRunArgs {
    #[command(flatten)]
    pub(crate) action: AgentActionArgs,
    /// Project file (default: the nearest `klav.toml`).
    #[arg(long, value_name = "PATH")]
    pub(crate) config: Option<PathBuf>,
    /// Extra variable `NAME=REF` (repeatable).
    #[arg(short = 'e', long = "var", value_name = "NAME=REF")]
    pub(crate) vars: Vec<String>,
    /// The environment to inject (ADR 0032 §4.5): the project's
    /// environment of that name in the vault, plus `[env.NAME]` of
    /// `klav.toml`. Without it: `default_env`, the flat `[env]`, or the
    /// only environment. A protected one asks the person once for it and
    /// the protected items it uses. A `NAME=REF` here is read as `-e`.
    #[arg(long = "env", value_name = "NAME")]
    pub(crate) environment: Vec<String>,
    /// Do not write the `[files]` of `klav.toml`.
    #[arg(long)]
    pub(crate) no_files: bool,
    /// Kill the command after this long.
    #[arg(long, value_name = "DURATION", default_value = "10m", value_parser = parse_duration)]
    pub(crate) timeout: std::time::Duration,
    /// The command and its arguments (after `--`).
    #[arg(trailing_var_arg = true, required = true, value_name = "COMMAND")]
    pub(crate) command: Vec<std::ffi::OsString>,
}

#[derive(Debug, Args)]
pub(crate) struct AgentInjectArgs {
    #[command(flatten)]
    pub(crate) action: AgentActionArgs,
    /// Template with `{{ klav://… }}` references.
    #[arg(
        short = 'i',
        long = "in-file",
        value_name = "PATH",
        conflicts_with = "reference",
        required_unless_present = "reference"
    )]
    pub(crate) template: Option<PathBuf>,
    /// One reference whose value is written as is.
    #[arg(short = 'r', long = "reference", value_name = "REF")]
    pub(crate) reference: Option<String>,
    /// Output file, created with mode 0600.
    #[arg(short = 'o', long = "out-file", value_name = "PATH")]
    pub(crate) out: PathBuf,
    /// Replace the output file if it exists.
    #[arg(long)]
    pub(crate) force: bool,
    /// Remove the file after this long (waits in the foreground).
    #[arg(long, value_name = "DURATION", value_parser = parse_duration)]
    pub(crate) ttl: Option<std::time::Duration>,
    /// Project file for short references (default: nearest `klav.toml`).
    #[arg(long, value_name = "PATH")]
    pub(crate) config: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct AgentFillArgs {
    #[command(flatten)]
    pub(crate) action: AgentActionArgs,
    /// `klav://Vault/Project/Item` (username and password, or the card)
    /// or `…/Item/field`.
    pub(crate) reference: String,
    /// The browser's CDP address (`http://127.0.0.1:9222`).
    #[arg(
        long,
        value_name = "URL",
        conflicts_with_all = ["session", "extension"],
        required_unless_present_any = ["session", "extension"]
    )]
    pub(crate) cdp: Option<String>,
    /// Tab (CDP target ID); default: the first tab.
    #[arg(long, value_name = "ID")]
    pub(crate) target: Option<String>,
    /// A browser registered with `klav agent browser register`.
    #[arg(long, value_name = "NAME", conflicts_with = "extension")]
    pub(crate) session: Option<String>,
    /// The active tab of the person's browser, through Klav's extension.
    #[arg(long)]
    pub(crate) extension: bool,
    /// CSS selector for a field: `password=#pass` (repeatable).
    #[arg(long = "selector", value_name = "FIELD=CSS")]
    pub(crate) selectors: Vec<String>,
    /// Submit the form after filling.
    #[arg(long)]
    pub(crate) submit: bool,
    /// Print the report as JSON (field names and addresses, never values).
    #[arg(long)]
    pub(crate) json: bool,
    /// Project file (default: nearest `klav.toml`).
    #[arg(long, value_name = "PATH")]
    pub(crate) config: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum BrowserCommand {
    /// Register a browser (CDP address and tab) as `sdk:<name>`.
    Register {
        /// Session name.
        name: String,
        /// The browser's CDP address (`http://127.0.0.1:9222`).
        #[arg(long, value_name = "URL")]
        cdp: String,
        /// Tab (CDP target ID); default: the first tab.
        #[arg(long, value_name = "ID")]
        target: Option<String>,
    },
    /// Forget a registered browser.
    Forget {
        /// Session name.
        name: String,
    },
}

/// `klav proxy …` (ADR 0036 §14): the person's commands. An agent never
/// runs them: `use`, `grant` and `revoke` ask for Touch ID or the master
/// password.
#[derive(Debug, Subcommand)]
pub(crate) enum ProxyCommand {
    /// The account's credential proxy, its 6 words, the credentials and
    /// profiles it holds, and what is lost without one. Never a value.
    Status(JsonFlag),
    /// Set which agent is the account's credential proxy: `use own AGENT`,
    /// `use klav` (Klav Cloud's attested proxy, for invited accounts), or
    /// `use none`. Pair your own proxy first with `klav-proxy init`.
    Use(ProxyUseArgs),
    /// Grant one credential to the proxy with a profile: where its value
    /// may go and how. Shows the profile, then asks for Touch ID.
    Grant(Box<ProxyGrantArgs>),
    /// Take one credential away from the proxy and change the item's key.
    Revoke(ProxyRevokeArgs),
    /// Let an agent start sandboxes through the proxy, or stop it. Run it
    /// yourself: it asks for Touch ID, and an agent must never run it.
    #[command(subcommand)]
    Issuer(ProxyIssuerCommand),
    /// The sandboxes of the account's proxy, from the verified log and the
    /// proxy's heartbeat; `revoke` takes one or all of them away.
    Sandboxes(ProxySandboxesArgs),
    /// The credential proxy running on this machine, through its local
    /// socket: its live sandboxes, and revoking them without unlocking.
    #[command(subcommand)]
    Local(ProxyLocalCommand),
    /// Klav Cloud's attested proxy (`klav proxy use klav` sets it up):
    /// check it, stop using it, or set it up again.
    #[command(subcommand)]
    Cloud(ProxyCloudCommand),
    /// The account's WebSocket tunnels switch (ADR 0052 §10): whether the
    /// server takes tunnel profiles and their approvals, and turning it
    /// on. Nothing turns it off.
    #[command(subcommand)]
    Tunnels(ProxyTunnelsCommand),
    /// The account's Postgres guard (ADR 0052 §10): whether it is on, and
    /// turning it on.
    #[command(subcommand, name = "pg-guard")]
    PgGuard(ProxyPgGuardCommand),
    /// The account's secret requests from sandboxes (ADR 0053 §9): whether
    /// a credential proxy may ask you for a secret on behalf of a sandbox,
    /// and turning it on. Nothing turns it off. Each issuer still opts in
    /// with `klav proxy issuer add --secret-requests`.
    #[command(subcommand, name = "sandbox-secret-requests")]
    SandboxSecretRequests(ProxySandboxSecretRequestsCommand),
}

/// `klav release …`.
#[derive(Debug, Subcommand)]
pub(crate) enum ReleaseCommand {
    /// Verify a release tarball against the signed SHA256SUMS of its exact
    /// tag, and reject a rollback below --min-version.
    VerifyDownload(ReleaseVerifyDownloadArgs),
}

/// `klav release verify-download`.
#[derive(Debug, Args)]
pub(crate) struct ReleaseVerifyDownloadArgs {
    /// Exact release tag, such as v0.17.0.
    #[arg(long, value_name = "TAG")]
    pub(crate) tag: String,
    /// Oldest acceptable release, strict semver without the leading v.
    #[arg(long, value_name = "SEMVER")]
    pub(crate) min_version: String,
    /// Downloaded tarball to verify.
    #[arg(long, value_name = "TARBALL")]
    pub(crate) file: PathBuf,
    /// Downloaded SHA256SUMS.
    #[arg(long, value_name = "SHA256SUMS")]
    pub(crate) checksums: PathBuf,
    /// Downloaded raw 64-byte SHA256SUMS.sig.
    #[arg(long, value_name = "SHA256SUMS.sig")]
    pub(crate) sig: PathBuf,
    /// Debug-build-only test release authority public key override (32 bytes, lowercase hex).
    #[cfg(debug_assertions)]
    #[arg(long, hide = true, value_name = "HEX")]
    pub(crate) unsafe_test_release_key: Vec<String>,
}

/// `klav bridge …` (ADR 0058 §5.1): the person's side of private bridges.
/// Pairing and widening ask for Touch ID; pausing, unexposing and revoking
/// never do. Nothing printed is a secret: a `kbr1_` descriptor carries the
/// account, the proxy's ID, pin and address, and the bridge's ID.
#[derive(Debug, Subcommand)]
pub(crate) enum BridgeCommand {
    /// Whether the account's private bridges are on, the proxy they attach
    /// to, and how to pair the first one.
    Setup(BridgeSetupArgs),
    /// Turn the account's private bridges on. Nothing turns them off.
    Enable(ProxyTunnelsEnableArgs),
    /// Pair a bridge `klav-bridge init` made: compare its 6 words, approve
    /// it for the account's proxy, and print the `kbr1_` descriptor for
    /// `klav-bridge pair`. Asks for Touch ID.
    Pair(Box<BridgePairArgs>),
    /// The account's bridges: the proxy, the targets its grant lets each
    /// serve, the profiles through them, and active/paused/revoked.
    #[command(alias = "list")]
    Ls(JsonFlag),
    /// Let a bridge serve more targets through the proxy (adds it to the
    /// proxy's grant if needed). Asks for Touch ID.
    Expose(BridgeExposeArgs),
    /// Stop a bridge serving targets, with the profiles through them. No
    /// Touch ID: it only takes access away.
    Unexpose(BridgeTargetsArgs),
    /// Revoke a bridge now and take it out of the proxy's grant with every
    /// profile through it. No Touch ID. The proxy cuts it within 35 s.
    Revoke(BridgeArgs),
    /// Pause a bridge now (no Touch ID); the proxy cuts it within 35 s.
    Pause(BridgeArgs),
    /// Resume a paused bridge. Asks for Touch ID.
    Resume(BridgeArgs),
    /// Print a paired bridge's `kbr1_` descriptor again (its host moved or
    /// lost it). Changes nothing.
    Reconnect(BridgeReconnectArgs),
    /// On a Mac: sign a bridge's local targets.json for its LaunchAgent
    /// (writes `FILE.mac` next to it). Asks for Touch ID, naming each
    /// target and address.
    SignTargets(BridgeSignTargetsArgs),
}

#[derive(Debug, Args)]
pub(crate) struct BridgeSetupArgs {
    /// Turn private bridges on if they are off (needs it when the account
    /// has another device or a proxy).
    #[arg(long = "every-device-is-updated")]
    pub(crate) every_device_updated: bool,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

#[derive(Debug, Args)]
pub(crate) struct BridgePairArgs {
    /// What `klav-bridge init --json` printed, or its `bridge.json` (`-`
    /// reads standard input). Its words are never taken from it: compare
    /// them with the bridge's screen (`--words` or the question asked).
    #[arg(long, value_name = "FILE", conflicts_with_all = ["agent_id", "public_identity"])]
    pub(crate) from: Option<String>,
    /// The bridge agent's ID (`bridge_agent_id`), without `--from`.
    #[arg(long, value_name = "ID", requires_all = ["public_identity", "name"])]
    pub(crate) agent_id: Option<String>,
    /// The bridge's public identity (base64url), without `--from`.
    #[arg(long, value_name = "BASE64URL")]
    pub(crate) public_identity: Option<String>,
    /// The bridge's name, without `--from` (or to rename it).
    #[arg(long)]
    pub(crate) name: Option<String>,
    /// The 6 words `klav-bridge init` showed on the bridge's host (asked
    /// if missing).
    #[arg(long, value_name = "WORDS")]
    pub(crate) words: Option<String>,
    /// A target the proxy's grant lets it serve (repeatable); added now
    /// when the proxy already holds a profile.
    #[arg(long = "target", value_name = "NAME")]
    pub(crate) targets: Vec<String>,
    /// Its label in the proxy's grant (default: its name).
    #[arg(long)]
    pub(crate) label: Option<String>,
    /// The account's proxy, as a check: refused unless it is this one.
    #[arg(long, value_name = "PROXY")]
    pub(crate) proxy: Option<String>,
    /// Where the bridge reaches the proxy: `tls://HOST:PORT` (default: Klav
    /// Cloud's channel, or the address the proxy's issuers use).
    #[arg(long, value_name = "URL")]
    pub(crate) proxy_url: Option<String>,
    /// Turn private bridges on if they are off: every device and
    /// klav-proxy run a Klav with private bridges.
    #[arg(long = "every-device-is-updated")]
    pub(crate) every_device_updated: bool,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

#[derive(Debug, Args)]
pub(crate) struct BridgeArgs {
    /// The bridge: name, label or ID (`klav bridge ls`).
    pub(crate) bridge: String,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

#[derive(Debug, Args)]
pub(crate) struct BridgeExposeArgs {
    /// The bridge: name, label or ID.
    pub(crate) bridge: String,
    /// Target names (`a-z 0-9 -`), as its targets.json names them.
    #[arg(required = true)]
    pub(crate) targets: Vec<String>,
    /// Its label in the proxy's grant when it joins it (default: its name).
    #[arg(long)]
    pub(crate) label: Option<String>,
    /// Every device and klav-proxy run a Klav with private bridges: needed
    /// for the proxy's first grant with bridges.
    #[arg(long = "every-device-is-updated")]
    pub(crate) every_device_updated: bool,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

#[derive(Debug, Args)]
pub(crate) struct BridgeTargetsArgs {
    /// The bridge: name, label or ID.
    pub(crate) bridge: String,
    /// Target names to stop serving.
    #[arg(required = true)]
    pub(crate) targets: Vec<String>,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

#[derive(Debug, Args)]
pub(crate) struct BridgeReconnectArgs {
    /// The bridge: name, label or ID.
    pub(crate) bridge: String,
    /// Where it reaches the proxy, if it changed: `tls://HOST:PORT`.
    #[arg(long, value_name = "URL")]
    pub(crate) proxy_url: Option<String>,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

#[derive(Debug, Args)]
pub(crate) struct BridgeSignTargetsArgs {
    /// The bridge's targets.json (`~/Library/Application
    /// Support/Klav/bridge/targets.json`).
    pub(crate) file: std::path::PathBuf,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

/// `klav proxy sandbox-secret-requests …` (ADR 0053 §9).
#[derive(Debug, Subcommand)]
pub(crate) enum ProxySandboxSecretRequestsCommand {
    /// Whether the account's secret requests from sandboxes are on.
    Status(JsonFlag),
    /// Turn them on: devices and klav-proxy older than them then fail
    /// their log checks once a sandbox asks. Asks for Touch ID. `klav
    /// proxy issuer add --secret-requests` turns them on by itself.
    Enable(ProxyTunnelsEnableArgs),
}

/// `klav proxy pg-guard …` (ADR 0052 §10).
#[derive(Debug, Subcommand)]
pub(crate) enum ProxyPgGuardCommand {
    /// Whether the account's Postgres guard is on.
    Status(JsonFlag),
    /// Turn it on: devices and klav-proxy older than the Postgres proxy
    /// then fail their approvals list and log checks. Asks for Touch ID.
    /// `klav proxy grant --preset postgres` turns it on by itself.
    Enable(ProxyTunnelsEnableArgs),
}

/// `klav proxy tunnels …` (ADR 0052 §10).
#[derive(Debug, Subcommand)]
pub(crate) enum ProxyTunnelsCommand {
    /// Whether the account's WebSocket tunnels are on.
    Status(JsonFlag),
    /// Turn them on: devices and klav-proxy older than tunnels then fail
    /// their approvals list and log checks. Asks for Touch ID. `klav proxy
    /// grant --tunnels` turns them on by itself.
    Enable(ProxyTunnelsEnableArgs),
}

#[derive(Debug, Args)]
pub(crate) struct ProxyTunnelsEnableArgs {
    /// Every device and klav-proxy runs a Klav with WebSocket tunnels:
    /// needed when the account has another device or a proxy.
    #[arg(long = "every-device-is-updated")]
    pub(crate) every_device_updated: bool,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

/// `klav proxy cloud …` (ADR 0051 §6.3, §4.4): Klav Cloud's proxy, which
/// runs in an AWS Nitro Enclave your devices verify before they share a
/// credential with it.
#[derive(Debug, Subcommand)]
pub(crate) enum ProxyCloudCommand {
    /// Verify it now: the signed manifest, a fresh attestation of the
    /// enclave, the image it runs and whether the account is entitled.
    Status(JsonFlag),
    /// Stop using it: revoke its agent, change the keys of every credential
    /// it held, and use no proxy. Then rotate those provider tokens at each
    /// provider. Asks for Touch ID.
    Stop(JsonFlag),
    /// Set it up again (after it lost its keys, or to change its keys): a
    /// new agent, your credentials shared with it after verifying it, the
    /// old one revoked. Sandbox issuers are added again afterwards. Asks
    /// for Touch ID.
    Reset(JsonFlag),
}

/// `klav proxy local …` (ADR 0036 E3.5, layer 11): the proxy on this
/// machine, as the same user, through its local socket.
#[derive(Debug, Subcommand)]
pub(crate) enum ProxyLocalCommand {
    /// Whether the proxy on this machine answers, its port, its MCP
    /// profiles and its live sandboxes with their connection. Never a value.
    Status(JsonFlag),
    /// Revoke one live sandbox of the proxy on this machine, or all of them,
    /// at once: no Touch ID and no unlocking (the proxy logs it as revoked
    /// through its socket). Run it yourself: an agent must never run it.
    Revoke(ProxyLocalRevokeArgs),
    /// Register a credential proxy for this machine (`klav-proxy init`):
    /// shows its 6 words. The Klav app's LaunchAgent serves it.
    Init(ProxyLocalInitArgs),
}

#[derive(Debug, Args)]
pub(crate) struct ProxyLocalRevokeArgs {
    /// The sandbox's ID, whole or its first 8 characters as `status` shows
    /// them.
    #[arg(required_unless_present = "all", conflicts_with = "all")]
    pub(crate) id: Option<String>,
    /// Every live sandbox of the proxy on this machine.
    #[arg(long)]
    pub(crate) all: bool,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

#[derive(Debug, Args)]
pub(crate) struct ProxyLocalInitArgs {
    /// E-mail of the Klav account.
    #[arg(long)]
    pub(crate) email: String,
    /// Klav server (default: Klav's).
    #[arg(long)]
    pub(crate) server: Option<String>,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

/// `klav proxy sandboxes [--ended] [--json]` and its `revoke`.
#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub(crate) struct ProxySandboxesArgs {
    #[command(subcommand)]
    pub(crate) command: Option<ProxySandboxesCommand>,
    /// Also those that ended, and those whose proxy was revoked.
    #[arg(long)]
    pub(crate) ended: bool,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

#[derive(Debug, Subcommand)]
pub(crate) enum ProxySandboxesCommand {
    /// Revoke one sandbox of the account's proxy, or all it issued so far.
    /// Signed with the account, without Touch ID: it only takes access
    /// away. Run it yourself: an agent must never run it.
    Revoke(ProxySandboxRevokeArgs),
}

#[derive(Debug, Args)]
pub(crate) struct ProxySandboxRevokeArgs {
    /// The sandbox's ID, whole or its first 8 characters as the list shows
    /// them.
    #[arg(required_unless_present = "all", conflicts_with = "all")]
    pub(crate) id: Option<String>,
    /// Every sandbox of the account's proxy issued so far.
    #[arg(long)]
    pub(crate) all: bool,
    /// Wait until the proxy logs their end (at most 2 minutes).
    #[arg(long)]
    pub(crate) wait: bool,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

#[derive(Debug, Subcommand)]
pub(crate) enum SandboxCommand {
    /// Start a sandbox and hand its one-time package to the command after
    /// `--` (in `KLAV_SANDBOX`) or to a new file (`--package-file`). The
    /// package is never printed.
    Start(Box<SandboxStartArgs>),
    /// This agent's live sandboxes.
    #[command(alias = "list")]
    Ls(SandboxLsArgs),
    /// End one of this agent's sandboxes now, or all of them.
    Stop(SandboxStopArgs),
}

/// What every `klav sandbox` command takes.
#[derive(Debug, Args)]
pub(crate) struct SandboxAgentArgs {
    /// Agent name (default: `$KLAV_AGENT` or the only one).
    #[arg(long)]
    pub(crate) agent: Option<String>,
    /// Port of `klav-proxy serve` on this machine.
    #[arg(long = "proxy-port", value_name = "PORT", default_value_t = klav_sdk::sandbox::DEFAULT_PROXY_PORT)]
    pub(crate) proxy_port: u16,
}

#[derive(Debug, Args)]
pub(crate) struct SandboxStartArgs {
    /// What the sandbox is for, as the person will see it (`chat-123`).
    #[arg(long)]
    pub(crate) label: String,
    /// A profile of the proxy the sandbox may use (repeat for more).
    #[arg(long = "profile", value_name = "PROFILE", required = true)]
    pub(crate) profiles: Vec<String>,
    /// How long it may live (`8h`, `90m`; default 8h, or this agent's
    /// limit if the person set a shorter one; never past that limit).
    #[arg(long, value_name = "DURATION", value_parser = parse_duration)]
    pub(crate) ttl: Option<std::time::Duration>,
    /// Write the package to this new file (mode 0600) instead of running a
    /// command; for a program that passes it on and deletes the file.
    #[arg(long = "package-file", value_name = "PATH", conflicts_with = "command")]
    pub(crate) package_file: Option<PathBuf>,
    #[command(flatten)]
    pub(crate) target: SandboxAgentArgs,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
    /// The command that creates the sandbox, run with the package in
    /// `KLAV_SANDBOX` (after `--`).
    #[arg(trailing_var_arg = true, value_name = "COMMAND")]
    pub(crate) command: Vec<std::ffi::OsString>,
}

#[derive(Debug, Args)]
pub(crate) struct SandboxLsArgs {
    #[command(flatten)]
    pub(crate) target: SandboxAgentArgs,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

#[derive(Debug, Args)]
pub(crate) struct SandboxStopArgs {
    /// The sandbox's ID (from `klav sandbox start` or `ls`).
    #[arg(
        value_name = "ID",
        required_unless_present = "all",
        conflicts_with = "all"
    )]
    pub(crate) id: Option<String>,
    /// Every live sandbox of this agent.
    #[arg(long)]
    pub(crate) all: bool,
    #[command(flatten)]
    pub(crate) target: SandboxAgentArgs,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

#[derive(Debug, Subcommand)]
pub(crate) enum ProxyIssuerCommand {
    /// Let AGENT start sandboxes through the account's proxy, with some of
    /// its profiles. Shows what it signs, then asks for Touch ID.
    Add(Box<ProxyIssuerAddArgs>),
    /// Stop AGENT from starting sandboxes.
    Remove(ProxyIssuerRemoveArgs),
}

#[derive(Debug, Args)]
pub(crate) struct ProxyIssuerAddArgs {
    /// The agent: name or ID.
    pub(crate) agent: String,
    /// A profile of the proxy its sandboxes may use (repeat for more).
    #[arg(long = "profile", value_name = "PROFILE", required = true)]
    pub(crate) profiles: Vec<String>,
    /// Where a sandbox reaches the proxy: `tls://host:port`.
    #[arg(long, value_name = "URL")]
    pub(crate) url: String,
    /// Longest a sandbox it starts may live (`8h`, `90m`; at most 24h).
    #[arg(long = "max-ttl", value_name = "DURATION", value_parser = parse_duration)]
    pub(crate) max_ttl: Option<std::time::Duration>,
    /// Most of its sandboxes alive at once (default 3, at most 100).
    #[arg(long = "max-live", value_name = "N")]
    pub(crate) max_live: Option<u32>,
    /// Make each `inject` of this agent ask you first (recommended: an
    /// issuer could otherwise hand a provider's token to the command that
    /// creates the sandbox).
    #[arg(long = "inject-ask")]
    pub(crate) inject_ask: bool,
    /// Let its sandboxes ask you for a secret through the proxy (ADR 0053,
    /// off by default). The first time, this turns the account's sandbox
    /// secret requests on.
    #[arg(long = "secret-requests", conflicts_with = "no_secret_requests")]
    pub(crate) secret_requests: bool,
    /// Stop its sandboxes from asking you for secrets. Without either flag
    /// the issuer keeps what it had (off for a new one).
    #[arg(long = "no-secret-requests")]
    pub(crate) no_secret_requests: bool,
    /// The agent's 6 pairing words, when it is still pending (asked if
    /// missing).
    #[arg(long, value_name = "WORDS")]
    pub(crate) words: Option<String>,
    /// Every device and klav-proxy runs a Klav with sandbox issuers: needed
    /// for the account's first issuer, which older ones cannot read, and
    /// for the first one with more than 50 live sandboxes.
    #[arg(long = "every-device-is-updated")]
    pub(crate) every_device_updated: bool,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

#[derive(Debug, Args)]
pub(crate) struct ProxyIssuerRemoveArgs {
    /// The agent: name or ID.
    pub(crate) agent: String,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

/// `klav proxy use` mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum ProxyUseMode {
    /// Your own proxy, an agent of the account.
    Own,
    /// Klav Cloud's attested proxy (ADR 0051): enrolls the account,
    /// verifies the enclave, then asks for Touch ID.
    Klav,
    /// No proxy.
    None,
}

#[derive(Debug, Args)]
pub(crate) struct ProxyUseArgs {
    /// `own`, `klav` or `none`.
    #[arg(value_enum)]
    pub(crate) mode: ProxyUseMode,
    /// The proxy's agent name or ID (with `own`).
    pub(crate) agent: Option<String>,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

#[derive(Debug, Args)]
pub(crate) struct ProxyGrantArgs {
    /// The item: title, ID or `vault/project/item`. Not with `--auth-none`.
    #[arg(required_unless_present = "auth_none", conflicts_with = "auth_none")]
    pub(crate) item: Option<String>,
    /// Start from a provider's profile: `northflank` (GET, POST and PATCH
    /// on api.northflank.com; DELETE asks you; PUT is refused; nothing in
    /// it guards role or token changes by path, so a POST or PATCH that
    /// changes a role or a token goes through like any other call), or
    /// `maple` (the MCP gate: POST, GET and DELETE under /mcp of
    /// api.maple.dev, none asking; `--upstream https://api.eu.maple.dev`
    /// for the EU host; the key's own permissions are the limit, so use a
    /// read-only one). For GitHub, use `github` for the API on api.github.com
    /// or `github-git` for Git over HTTPS on github.com (GET and POST for
    /// clone, fetch and push). Each flag you also give replaces that part of it.
    /// `railway` has none: its API is one endpoint, which method and path
    /// rules can't split (the refusal says what to use). The MCP gateway's
    /// presets (`github`, `cloudflare`, `linear`, `stripe`, and
    /// `maple` with tool rules) are refused until each passes its hand
    /// test: use `--mcp-url` and `--tools-…` meanwhile. `postgres` (ADR
    /// 0052): a database through `--pg-direct` or `--pg-northflank-addon`,
    /// reads allowed, every other statement asks (`--read-only`: refused).
    #[arg(long, value_name = "NAME")]
    pub(crate) preset: Option<String>,
    /// Profile name: the first segment of the proxy's local URL
    /// (`http://127.0.0.1:8790/<profile>/…`).
    #[arg(long, required_unless_present_any = ["preset", "auth_none"])]
    pub(crate) profile: Option<String>,
    /// Where requests go: `https://host` or `https://host:port`.
    #[arg(long, required_unless_present_any = ["preset", "mcp_url", "auth_none"], conflicts_with = "mcp_url")]
    pub(crate) upstream: Option<String>,
    /// The header the value goes in (`authorization`; with `--mcp-url`,
    /// `authorization` unless given).
    #[arg(long, required_unless_present_any = ["preset", "mcp_url", "auth_none"])]
    pub(crate) header: Option<String>,
    /// An MCP profile (ADR 0049): the remote MCP server's URL,
    /// `https://host[:port]/path`. The proxy forwards only that path, reads
    /// the JSON-RPC in it, hides the tools no rule allows or asks for, and
    /// asks you per tool. Without `--prefix`, `Bearer `.
    #[arg(long, value_name = "URL", conflicts_with_all = ["path_prefixes", "ask", "ask_methods"])]
    pub(crate) mcp_url: Option<String>,
    /// A fixed, non-secret header the MCP server needs (`NAME:VALUE`,
    /// repeatable, at most 4), such as a read-only switch.
    #[arg(long = "mcp-header", value_name = "NAME:VALUE", requires = "mcp_url")]
    pub(crate) mcp_headers: Vec<String>,
    /// MCP tools that go through: exact names or prefixes ending in `*`
    /// (`get_*`), comma-separated or repeated. `*` alone is every tool.
    #[arg(
        long = "tools-allow",
        value_name = "PATTERN",
        value_delimiter = ',',
        requires = "mcp_url"
    )]
    pub(crate) tools_allow: Vec<String>,
    /// MCP tools each call of which asks you first.
    #[arg(
        long = "tools-ask",
        value_name = "PATTERN",
        value_delimiter = ',',
        requires = "mcp_url"
    )]
    pub(crate) tools_ask: Vec<String>,
    /// MCP tools refused (and hidden from the agent's list). Any tool no
    /// pattern names is refused too.
    #[arg(
        long = "tools-deny",
        value_name = "PATTERN",
        value_delimiter = ',',
        requires = "mcp_url"
    )]
    pub(crate) tools_deny: Vec<String>,
    /// Text before the value (`"Bearer "`; default: none).
    #[arg(long)]
    pub(crate) prefix: Option<String>,
    /// The field holding the value (default: the item's main secret).
    #[arg(long)]
    pub(crate) field: Option<String>,
    /// HTTP methods let through (comma-separated or repeated).
    #[arg(long = "method", value_name = "METHOD", value_delimiter = ',')]
    pub(crate) methods: Vec<String>,
    /// Path prefixes let through (`/v1`; `/` for every path).
    #[arg(long = "path-prefix", value_name = "PREFIX")]
    pub(crate) path_prefixes: Vec<String>,
    /// Every call asks you first instead of going through.
    #[arg(long)]
    pub(crate) ask: bool,
    /// More methods, each call of which asks you first.
    #[arg(long = "ask-method", value_name = "METHOD", value_delimiter = ',')]
    pub(crate) ask_methods: Vec<String>,
    /// Most calls per minute through this profile.
    #[arg(long = "rate", value_name = "PER_MINUTE")]
    pub(crate) rate: Option<u32>,
    /// WebSocket tunnels through the sandbox's HTTPS_PROXY (ADR 0052):
    /// each handshake to a `--tunnel-host` under `--tunnel-path` goes
    /// through with the real token. Needs at least one `--tunnel-host`.
    #[arg(long, conflicts_with_all = ["tunnels_ask", "mcp_url"], requires = "tunnel_hosts")]
    pub(crate) tunnels: bool,
    /// As `--tunnels`, but each handshake asks you first.
    #[arg(
        long = "tunnels-ask",
        conflicts_with = "mcp_url",
        requires = "tunnel_hosts"
    )]
    pub(crate) tunnels_ask: bool,
    /// A host the provider sends WebSocket tunnels to (repeatable, at most
    /// 4): exact (`tunnel.example.com`), or `*.example.com` for exactly
    /// one label under it, which gives the token to anyone who can get
    /// such a name. Use exact hosts.
    #[arg(long = "tunnel-host", value_name = "HOST")]
    pub(crate) tunnel_hosts: Vec<String>,
    /// The path a tunnel handshake must be under (default `/tunnel`).
    #[arg(long = "tunnel-path", value_name = "PREFIX", requires = "tunnel_hosts")]
    pub(crate) tunnel_path: Option<String>,
    /// With `--preset postgres` (ADR 0052): writes, schema changes, admin
    /// and unknown statements are refused instead of asking you.
    #[arg(long)]
    pub(crate) read_only: bool,
    /// With `--preset postgres`: the database's public host name and port
    /// (`db.example.com:5432`). The proxy connects with TLS and checks the
    /// name; the password never reaches the sandbox.
    #[arg(long, value_name = "HOST:PORT", conflicts_with = "pg_northflank_addon")]
    pub(crate) pg_direct: Option<String>,
    /// With `--preset postgres`: a Northflank addon (`PROJECT/ADDON`),
    /// reached through Northflank's tunnel with the token of the profile
    /// `--pg-via` (a `--tunnels` profile of the proxy, `northflank` by
    /// default).
    #[arg(long, value_name = "PROJECT/ADDON")]
    pub(crate) pg_northflank_addon: Option<String>,
    /// The Northflank profile whose token opens the addon's tunnel.
    #[arg(long, value_name = "PROFILE", requires = "pg_northflank_addon")]
    pub(crate) pg_via: Option<String>,
    /// The Northflank team, for a team project.
    #[arg(long, value_name = "TEAM", requires = "pg_northflank_addon")]
    pub(crate) pg_team: Option<String>,
    /// The addon's Postgres port (default 5432).
    #[arg(long, value_name = "PORT", requires = "pg_northflank_addon")]
    pub(crate) pg_addon_port: Option<u16>,
    /// With `--preset postgres`: a database the sandbox may open
    /// (repeatable, 1–4).
    #[arg(long = "pg-database", value_name = "NAME")]
    pub(crate) pg_databases: Vec<String>,
    /// With `--preset postgres`: the item's field that holds the role name
    /// (default `username`). The item's main secret is the password.
    #[arg(long, value_name = "FIELD")]
    pub(crate) pg_user: Option<String>,
    /// With `--preset postgres`: TLS toward the database, `verify-full`
    /// (default; on a Northflank addon, checked inside the tunnel for the
    /// addon instance's internal host name) or `none` (only on a Northflank
    /// addon with TLS turned off, whose tunnel is TLS already).
    #[arg(long, value_name = "verify-full|none")]
    pub(crate) pg_tls: Option<String>,
    /// With `--preset postgres`: a second item whose role may write, used
    /// only for writes you approve. The profile's item then holds a
    /// read-only role (recommended).
    #[arg(long, value_name = "ITEM")]
    pub(crate) pg_write_item: Option<String>,
    /// With `--preset postgres --pg-direct`: answer a cleartext password
    /// request, inside the verified TLS. Prefer moving the role to SCRAM.
    #[arg(long, requires = "pg_direct")]
    pub(crate) pg_cleartext: bool,
    /// A private bridge's target (ADR 0058): `BRIDGE/TARGET`, the bridge
    /// by name, label or ID as `klav bridge ls` shows it. The proxy's
    /// grant gets the bridge or the target if it lacks it. With an item,
    /// the proxy terminates TLS toward the target (`--bridge-tls`); with
    /// `--preset postgres`, the database is reached through it.
    #[arg(long, value_name = "BRIDGE/TARGET", conflicts_with_all = ["pg_direct", "pg_northflank_addon", "mcp_url"])]
    pub(crate) bridge: Option<String>,
    /// TLS the proxy runs toward the bridge's target: `verify[:SNI]` (web
    /// PKI roots, the upstream's host unless SNI), `pinned-spki:HEX[:SNI]`
    /// (only the leaf whose SubjectPublicKeyInfo hashes to HEX, a SHA-256
    /// of 64 hex digits), or `none` (only with `--auth-none`: no
    /// credential crosses the bridge, but the traffic is plaintext on its
    /// host). Default: `verify`, or `none` with `--auth-none`.
    #[arg(long, value_name = "MODE", requires = "bridge")]
    pub(crate) bridge_tls: Option<String>,
    /// A profile with no credential through `--bridge` (ADR 0058 §3.3): no
    /// item, header or prefix; `--method` and `--path-prefix` say what
    /// goes through, never asking. `--upstream` is the host the rules
    /// match and the `Host` the proxy writes (default `https://TARGET`);
    /// it is never dialed.
    #[arg(long, requires = "bridge")]
    pub(crate) auth_none: bool,
    /// Seconds the proxy waits for the response headers (1–600; default
    /// 120): `300` for a model that thinks before it answers.
    #[arg(long = "request-timeout", value_name = "SECS")]
    pub(crate) request_timeout: Option<u64>,
    /// With `--preset postgres --bridge`: the database's host name, what
    /// the SQL rules match and `--pg-tls verify-full` checks (default: the
    /// target's name). The bridge decides where the bytes go.
    #[arg(long, value_name = "HOST", requires = "bridge")]
    pub(crate) pg_bridge_host: Option<String>,
    /// The proxy's 6 pairing words, for its first credential (asked if
    /// missing).
    #[arg(long, value_name = "WORDS")]
    pub(crate) words: Option<String>,
    /// Every device of the account runs a Klav with per-item grants: needed
    /// for the account's first one, which older devices cannot read. With
    /// `--mcp-url`, also that every device and klav-proxy run a Klav with
    /// the MCP gateway: needed for the first MCP profile, which turns the
    /// account's MCP gateway on. With `--tunnels`, the same for WebSocket
    /// tunnels, and with `--preset postgres` for the Postgres guard.
    #[arg(long = "every-device-is-updated")]
    pub(crate) every_device_updated: bool,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

#[derive(Debug, Args)]
pub(crate) struct ProxyRevokeArgs {
    /// The item: title or ID.
    pub(crate) item: String,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

#[derive(Debug, Args)]
pub(crate) struct AgentApproveArgs {
    /// Agent name or ID.
    pub(crate) agent: String,
    /// Project to share: `vault/project` (repeatable).
    #[arg(long = "project", value_name = "VAULT/PROJECT")]
    pub(crate) projects: Vec<String>,
    /// Share every project of a vault (repeatable).
    #[arg(long = "vault", value_name = "VAULT")]
    pub(crate) vaults: Vec<String>,
    /// Allow permissions (comma-separated: list, fill, inject, totp, reveal,
    /// create, update, delete).
    #[arg(long, value_name = "PERMS", value_delimiter = ',')]
    pub(crate) allow: Vec<String>,
    /// Ask the person each time for these permissions.
    #[arg(long, value_name = "PERMS", value_delimiter = ',')]
    pub(crate) ask: Vec<String>,
    /// Deny these permissions.
    #[arg(long, value_name = "PERMS", value_delimiter = ',')]
    pub(crate) deny: Vec<String>,
    /// Allow `fill` only on these hosts (`example.com`, `*.example.com`).
    #[arg(long = "fill-domain", value_name = "PATTERN")]
    pub(crate) fill_domains: Vec<String>,
    /// `inject` on one environment of the shared projects (ADR 0032 §4.3),
    /// e.g. `development=allow`, `staging=ask` (repeatable; `VAULT/PROJECT/
    /// NAME=…` when two projects have it). A protected environment is never
    /// `allow`: it and the items it protects always ask, once per use.
    #[arg(long = "env", value_name = "NAME=allow|ask|deny")]
    pub(crate) environments: Vec<String>,
    /// Only work inside this weekly window, e.g. `mon-fri 09:00-18:00 -06:00`
    /// (repeatable).
    #[arg(long = "hours", value_name = "WINDOW")]
    pub(crate) hours: Vec<String>,
    /// The grant stops working after this long (e.g. `8h`, `30d`).
    #[arg(long, value_name = "DURATION", value_parser = parse_duration)]
    pub(crate) expires: Option<std::time::Duration>,
    /// A policy file (JSON, `docs/diseno.md` §5.2) used as the base.
    #[arg(long, value_name = "PATH")]
    pub(crate) policy_file: Option<PathBuf>,
    /// The six pairing words shown by the agent (asked if missing). Only
    /// for a pending agent: an active one's words are inside its grant.
    #[arg(long, value_name = "WORDS")]
    pub(crate) words: Option<String>,
    /// An active agent: also change the key of each project taken away,
    /// and give the other agents that hold it a new grant.
    #[arg(long)]
    pub(crate) rotate_removed: bool,
    /// An active agent: sign the differences without asking `[y/N]` (a
    /// change that widens still asks for Touch ID or the master password).
    #[arg(long, short = 'y')]
    pub(crate) yes: bool,
}

#[derive(Debug, Args)]
pub(crate) struct RunArgs {
    /// Project file (default: the nearest `klav.toml` from the current
    /// directory upwards).
    #[arg(long, value_name = "PATH")]
    pub(crate) config: Option<PathBuf>,
    /// Extra variable `NAME=klav://…` (repeatable).
    #[arg(short = 'e', long = "var", value_name = "NAME=REF")]
    pub(crate) vars: Vec<String>,
    /// The environment to inject (ADR 0032 §5): the project's environment
    /// of that name in the vault, plus `[env.NAME]` of `klav.toml`. Without
    /// it: `default_env`, the flat `[env]`, or the only environment. A
    /// `NAME=REF` here is read as `-e`, as before environments.
    #[arg(long = "env", value_name = "NAME")]
    pub(crate) environment: Vec<String>,
    /// Do not write the `[files]` of `klav.toml`.
    #[arg(long)]
    pub(crate) no_files: bool,
    /// Use a `klav.toml` that is new or changed since you approved it
    /// without asking (it is pinned as approved).
    #[arg(long)]
    pub(crate) trust: bool,
    /// The command and its arguments (after `--`).
    #[arg(trailing_var_arg = true, required = true, value_name = "COMMAND")]
    pub(crate) command: Vec<std::ffi::OsString>,
}

#[derive(Debug, Args)]
pub(crate) struct InjectArgs {
    /// Template with `{{ klav://… }}` references (default: stdin).
    #[arg(
        short = 'i',
        long = "in-file",
        value_name = "PATH",
        conflicts_with = "reference"
    )]
    pub(crate) template: Option<PathBuf>,
    /// One reference whose value (text or file) is written as is.
    #[arg(short = 'r', long = "reference", value_name = "REF")]
    pub(crate) reference: Option<String>,
    /// Output file, created with mode 0600 (default: stdout).
    #[arg(short = 'o', long = "out-file", value_name = "PATH")]
    pub(crate) out: Option<PathBuf>,
    /// Replace the output file if it exists.
    #[arg(long)]
    pub(crate) force: bool,
    /// Remove the file after this long (e.g. `30s`, `10m`, `1h`); `klav`
    /// waits in the foreground and also removes it on Ctrl-C/SIGTERM.
    #[arg(long, value_name = "DURATION", value_parser = parse_duration)]
    pub(crate) ttl: Option<std::time::Duration>,
    /// Serve the value through a named pipe at `--out-file` (Unix): it is
    /// read once and never touches the disk. Waits for the reader up to
    /// `--ttl` (default 10m).
    #[arg(long, requires = "out")]
    pub(crate) fifo: bool,
    /// Project file for short references (default: nearest `klav.toml`).
    #[arg(long, value_name = "PATH")]
    pub(crate) config: Option<PathBuf>,
    /// The environment to write (ADR 0032 §6), with `--dotenv`.
    #[arg(long = "env", value_name = "NAME", requires = "dotenv", conflicts_with_all = ["template", "reference"])]
    pub(crate) environment: Option<String>,
    /// Write the environment as a `.env` file (`NAME='value'` lines).
    #[arg(long, requires = "environment")]
    pub(crate) dotenv: bool,
    /// Use an environment not confirmed for this `klav.toml` yet without
    /// asking (it is pinned as confirmed). Presence is still asked for a
    /// protected one.
    #[arg(long)]
    pub(crate) trust: bool,
}

/// `klav env …` (ADR 0032 §6, ADR 0036 §16).
#[derive(Debug, Subcommand)]
pub(crate) enum EnvCommand {
    /// The environments of a project: variables, protected, last edit.
    #[command(alias = "list")]
    Ls {
        /// Project (`Vault/Project`, a name or an ID; default: `klav.toml`'s
        /// `project`, or every project).
        #[arg(long)]
        project: Option<String>,
        #[command(flatten)]
        json: JsonFlag,
    },
    /// One environment: variable names and where each comes from. Values
    /// are masked unless `--reveal` (presence every time for a protected
    /// one).
    Show {
        /// The environment's name.
        name: String,
        #[arg(long)]
        project: Option<String>,
        /// Print the values.
        #[arg(long)]
        reveal: bool,
        #[command(flatten)]
        json: JsonFlag,
    },
    /// Create an environment. `production` and `prod` are protected unless
    /// `--no-protected`.
    Create {
        /// The environment's name (`[a-z0-9][a-z0-9_-]{0,63}`).
        name: String,
        #[arg(long)]
        project: Option<String>,
        /// Protected: presence every time, and `ask once` for agents.
        #[arg(long, conflicts_with = "no_protected")]
        protected: bool,
        /// Not protected (turning protection off asks for presence).
        #[arg(long)]
        no_protected: bool,
    },
    /// Set variables: a value by hidden prompt (`-s VAR`) or stdin
    /// (`--secret-stdin VAR`), or a reference (`--ref VAR=klav://…`).
    Set {
        /// The environment's name.
        name: String,
        #[arg(long)]
        project: Option<String>,
        /// Ask for VAR's value without echo (repeatable).
        #[arg(short = 's', long = "secret", value_name = "VAR")]
        secret: Vec<String>,
        /// Read VAR's value from the next line of stdin (repeatable).
        #[arg(long = "secret-stdin", value_name = "VAR")]
        secret_stdin: Vec<String>,
        /// VAR points to a field of another item (repeatable).
        #[arg(long = "ref", value_name = "VAR=REF")]
        refs: Vec<String>,
        /// Turn `protected` on or off with the same change.
        #[arg(long)]
        protected: Option<bool>,
        /// Make the environment temporary (`30m`, `1h`, `8h`, `24h`, `7d`).
        /// Inline values expire with it; references can no longer resolve
        /// through it after the boundary.
        #[arg(long, value_name = "TTL")]
        ttl: Option<String>,
    },
    /// Remove variables, or with none the whole environment (to the trash,
    /// after a confirmation).
    Rm {
        /// The environment's name.
        name: String,
        /// Variables to remove.
        vars: Vec<String>,
        #[arg(long)]
        project: Option<String>,
        /// Do not ask (needed without a terminal).
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Import a `.env` file (or `klav.toml`'s flat `[env]`, as references,
    /// or an Infisical export on stdin) into an environment, without
    /// printing any value.
    Import {
        /// `.env` file, `klav.toml`, or `-` for stdin (the only input of
        /// `--from infisical`).
        file: String,
        /// The environment to import into (created if missing).
        #[arg(long = "env", value_name = "NAME")]
        env: String,
        /// Receiving project. Required for Infisical even inside a linked repository.
        #[arg(long)]
        project: Option<String>,
        /// Use a .env by default. For Infisical, pipe a single folder with
        /// `infisical export --format json --include-imports=false --secret-overriding=false --expand=false`.
        #[arg(long, value_enum, default_value_t = EnvImportFormat::Dotenv)]
        from: EnvImportFormat,
        /// Turn `protected` on with the same change (an import never turns
        /// it off).
        #[arg(long)]
        protected: bool,
        /// With `--from infisical`: replace variables the environment
        /// already holds with another value. Without it, such an import
        /// stops before it writes anything.
        #[arg(long)]
        overwrite: bool,
        /// Show the review and change nothing.
        #[arg(long)]
        dry_run: bool,
        /// Import without prompting. Infisical matches stay independent.
        #[arg(long, short = 'y')]
        yes: bool,
        #[command(flatten)]
        json: JsonFlag,
    },
    /// Link this Git repository to a project (it only suggests: never
    /// grants or skips a confirmation).
    Link {
        /// Project (`Vault/Project`; default: `klav.toml`'s `project`).
        project: Option<String>,
        /// The Git remote to read (default: `origin`, or the one chosen
        /// before for this repository).
        #[arg(long)]
        remote: Option<String>,
        /// Do not ask (the remote must be clear, `klav.toml` is not
        /// written).
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Remove this repository from a project's links.
    Unlink {
        /// Project (`Vault/Project`; default: `klav.toml`'s `project`).
        #[arg(long)]
        project: Option<String>,
        /// The Git remote to read.
        #[arg(long)]
        remote: Option<String>,
    },
    /// Find `.env` and `.env.*` files (not `.env.example`) under DIR, say
    /// whether git ignores or tracks each, and offer to import them. Never
    /// reads or prints their contents to list them.
    Scan {
        /// Where to look (default: the current directory).
        dir: Option<PathBuf>,
        #[command(flatten)]
        json: JsonFlag,
    },
}

/// What `klav env import` reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum EnvImportFormat {
    /// A `.env` file (or a `klav.toml`, by its name).
    Dotenv,
    /// The JSON of `infisical export --format json`, from stdin only.
    Infisical,
}

/// `90`, `30s`, `10m`, `1h`, `1d`.
pub(crate) fn parse_duration(text: &str) -> Result<std::time::Duration, String> {
    let text = text.trim();
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let n: u64 = number
        .parse()
        .map_err(|_| format!("invalid duration {text:?} (try 30s, 10m, 1h)"))?;
    let secs = match unit {
        "" | "s" => n,
        "m" => n.saturating_mul(60),
        "h" => n.saturating_mul(3600),
        "d" => n.saturating_mul(86_400),
        _ => return Err(format!("invalid duration unit {unit:?} (s, m, h or d)")),
    };
    if secs == 0 {
        return Err("the duration must be positive".into());
    }
    Ok(std::time::Duration::from_secs(secs))
}

#[derive(Debug, Args)]
pub(crate) struct JsonFlag {
    /// Machine-readable JSON output.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct SignupArgs {
    /// Your own server's URL (https://…; http:// only for localhost).
    /// Default: https://api.klav.dev (klav.dev).
    #[arg(long, env = "KLAV_SERVER")]
    pub(crate) server: Option<String>,
    /// Account e-mail.
    #[arg(long)]
    pub(crate) email: String,
    /// Name of this device (default: the host name).
    #[arg(long)]
    pub(crate) device_name: Option<String>,
    /// Write the emergency kit (with the Secret Key) to this new file
    /// (mode 0600) instead of showing it on the terminal.
    #[arg(long)]
    pub(crate) emergency_kit: Option<PathBuf>,
    /// Invite code, for a server that takes new accounts by invite. Else
    /// it is asked after the e-mail. It stays in the shell history and in
    /// `ps` until used: prefer the prompt, or KLAV_INVITE.
    #[arg(long, env = "KLAV_INVITE", hide_env_values = true, value_name = "CODE")]
    pub(crate) invite: Option<InviteCode>,
}

#[derive(Debug, Args)]
pub(crate) struct LoginArgs {
    /// Your own server's URL (the one in your emergency kit). Default:
    /// https://api.klav.dev (klav.dev).
    #[arg(long, env = "KLAV_SERVER")]
    pub(crate) server: Option<String>,
    /// Account e-mail (not needed with `--qr` or `--code`).
    #[arg(long)]
    pub(crate) email: Option<String>,
    /// Add this device by showing a QR code to a signed-in device (mode A).
    #[arg(long, conflicts_with_all = ["code", "email", "emergency_kit"])]
    pub(crate) qr: bool,
    /// Add this device with the `KD2-…` code a signed-in device shows (mode
    /// B), or an older device's `KD1-…`.
    #[arg(long, value_name = "KD2-CODE", conflicts_with_all = ["qr", "email", "emergency_kit"])]
    pub(crate) code: Option<String>,
    /// Name of this device (default: the host name).
    #[arg(long)]
    pub(crate) device_name: Option<String>,
    /// Read the Secret Key from an emergency kit file (else it is asked).
    #[arg(long)]
    pub(crate) emergency_kit: Option<PathBuf>,
}

/// `klav device …` (ADR 0029).
#[derive(Debug, Subcommand)]
pub(crate) enum DeviceCommand {
    /// List the account's devices, including how each one was added.
    #[command(alias = "ls")]
    List(JsonFlag),
    /// Approve a new device: paste its `KD2-…` code (mode A), or `--show`
    /// to show a code for the new device to scan (mode B).
    Add(DeviceAddArgs),
}

#[derive(Debug, Args)]
pub(crate) struct DeviceAddArgs {
    /// The `KD2-…` code the new device shows (mode A), or an older
    /// device's `KD1-…`.
    pub(crate) code: Option<String>,
    /// Show a QR/code on this device instead (mode B).
    #[arg(long, conflicts_with = "code")]
    pub(crate) show: bool,
}

/// `klav pqc …` (ADR 0057 stage B).
#[derive(Debug, Subcommand)]
pub(crate) enum PqcCommand {
    /// Where the account stands: devices and agents still to update,
    /// vaults and projects still to rotate, and whether the cutover can
    /// start. Changes nothing.
    Status(JsonFlag),
    /// Start (or finish) the post-quantum cutover: new vault keys without
    /// the classical HPKE copy, new project keys, your agents granted again
    /// in version 2, and the account's floor raised so older Klav apps stop
    /// opening it. Asks for Touch ID or the master password. Run it again
    /// to finish one that was interrupted.
    Cutover(PqcCutoverArgs),
    /// The secrets written before the cutover, grouped by what to rotate at
    /// each provider. Titles and sites only, never a value.
    Inventory(JsonFlag),
}

#[derive(Debug, Args)]
pub(crate) struct PqcCutoverArgs {
    /// Do not ask to type the confirmation (Touch ID or the master password
    /// is still asked).
    #[arg(long)]
    pub(crate) yes: bool,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

#[derive(Debug, Subcommand)]
pub(crate) enum AccountCommand {
    /// Move the account on this device to another server URL: a full log-in
    /// there with the master password, kept only if the server has this
    /// same account (ADR 0028 §4). Also the way out if a domain is down.
    SetServer {
        /// The new server URL (taken as typed).
        url: String,
    },
    /// Show the emergency kit again, with the server this device uses today
    /// (asks for the master password: the kit shows the Secret Key).
    Kit {
        /// Write it to this new file (mode 0600) instead of the terminal.
        #[arg(long)]
        emergency_kit: Option<PathBuf>,
    },
    /// Delete the account: everything it has on the server, 7 days after
    /// you ask (ADR 0037). Only at a terminal: you type the account email,
    /// then Touch ID if `klavd` uses it, then the master password. Not with
    /// `--no-daemon` where Touch ID is set up.
    Delete {
        /// Cancel the deletion asked for, from any device. Asks for Touch
        /// ID through `klavd`, or the master password, like resuming
        /// agents.
        #[arg(long)]
        cancel: bool,
    },
}

#[derive(Debug, Args)]
pub(crate) struct LogoutArgs {
    /// Do not ask (needed without a terminal).
    #[arg(long, short = 'y')]
    pub(crate) yes: bool,
    /// Sign out even with generated passwords or passkeys not uploaded
    /// yet: they are lost with this device's copy.
    #[arg(long)]
    pub(crate) discard_unsent: bool,
}

#[derive(Debug, Args)]
pub(crate) struct UnlockArgs {
    /// Use the master password even if Touch ID is enrolled.
    #[arg(long)]
    pub(crate) password: bool,
    /// When `klavd` has to be started: lock after this long without use.
    #[arg(long, value_name = "DURATION", default_value = "15m", value_parser = parse_duration)]
    pub(crate) idle_lock: std::time::Duration,
}

#[derive(Debug, Args)]
pub(crate) struct LockArgs {
    /// Also stop `klavd`.
    #[arg(long)]
    pub(crate) stop: bool,
}

#[derive(Debug, Subcommand)]
pub(crate) enum VaultCommand {
    /// List vaults.
    #[command(alias = "list")]
    Ls(JsonFlag),
    /// Create a vault (with a "General" project).
    Create {
        /// Name.
        name: String,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum ProjectCommand {
    /// List projects.
    #[command(alias = "list")]
    Ls {
        /// Only this vault.
        #[arg(long)]
        vault: Option<String>,
        #[command(flatten)]
        json: JsonFlag,
    },
    /// Create a project.
    Create {
        /// Vault name or ID.
        #[arg(long)]
        vault: Option<String>,
        /// Name.
        name: String,
    },
    /// Link a Git repository to a project so Klav suggests its items in this
    /// repo (ADR 0032 §2). Reads `git remote get-url origin` unless `--repo`
    /// is given.
    Link {
        /// Project (`Project` or `Vault/Project`).
        project: String,
        /// Vault name or ID (overrides `Vault/` if omitted from `project`).
        #[arg(long)]
        vault: Option<String>,
        /// Explicit repository URL or `host/owner/repo` instead of detecting from Git.
        #[arg(long)]
        repo: Option<String>,
        /// Git remote to read when `--repo` is omitted.
        #[arg(long, default_value = "origin")]
        remote: String,
        #[command(flatten)]
        json: JsonFlag,
    },
    /// Unlink a Git repository from a project (ADR 0032 §2).
    Unlink {
        /// Project (`Project` or `Vault/Project`).
        project: String,
        /// Vault name or ID (overrides `Vault/` if omitted from `project`).
        #[arg(long)]
        vault: Option<String>,
        /// Explicit repository URL or `host/owner/repo` instead of detecting from Git.
        #[arg(long)]
        repo: Option<String>,
        /// Git remote to read when `--repo` is omitted.
        #[arg(long, default_value = "origin")]
        remote: String,
        #[command(flatten)]
        json: JsonFlag,
    },
}

/// Item types accepted on the command line.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum KindArg {
    Login,
    Card,
    Identity,
    SshKey,
    Totp,
    Note,
    ApiKey,
    Database,
}

/// Item types `item ls --kind` filters by (every listed type, plurals too).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum ListKindArg {
    #[value(alias = "logins")]
    Login,
    #[value(alias = "cards")]
    Card,
    #[value(alias = "identities")]
    Identity,
    #[value(alias = "ssh", alias = "ssh-keys")]
    SshKey,
    #[value(alias = "files")]
    File,
    Totp,
    #[value(alias = "notes")]
    Note,
    #[value(alias = "api-keys")]
    ApiKey,
    #[value(alias = "databases")]
    Database,
}

/// How to set field values (shared by `add` and `edit`).
#[derive(Debug, Args, Default)]
pub(crate) struct FieldArgs {
    /// Set a non-secret field: `NAME=VALUE` (repeatable).
    #[arg(short = 'f', long = "field", value_name = "NAME=VALUE")]
    pub(crate) fields: Vec<String>,
    /// Ask for a secret field on the TTY, without echo (repeatable).
    #[arg(short = 's', long = "secret", value_name = "NAME")]
    pub(crate) secrets: Vec<String>,
    /// Read a secret field from the next line of stdin (repeatable).
    #[arg(long = "secret-stdin", value_name = "NAME")]
    pub(crate) secrets_stdin: Vec<String>,
    /// Fill a secret field with a generated password (repeatable).
    #[arg(short = 'g', long = "generate", value_name = "NAME")]
    pub(crate) generate: Vec<String>,
    /// Add a URL (repeatable).
    #[arg(long = "url")]
    pub(crate) urls: Vec<String>,
    /// Add a tag (repeatable).
    #[arg(long = "tag")]
    pub(crate) tags: Vec<String>,
    /// Read the notes from the rest of stdin.
    #[arg(long)]
    pub(crate) notes_stdin: bool,
}

#[derive(Debug, Subcommand)]
pub(crate) enum ItemCommand {
    /// Add an item.
    Add {
        /// Type.
        kind: KindArg,
        /// Title (the item name in `klav://` references).
        #[arg(long)]
        title: String,
        /// Vault (default: Personal).
        #[arg(long)]
        vault: Option<String>,
        /// Project (default: General).
        #[arg(long)]
        project: Option<String>,
        /// Username (same as `--field username=…`).
        #[arg(long)]
        username: Option<String>,
        /// Ask for the database connection URL on the terminal, without echo
        /// (`database` only). Parsing it fills empty structured fields.
        #[arg(long, conflicts_with = "from_url_stdin")]
        from_url: bool,
        /// Read the database connection URL from the next line of stdin
        /// (`database` only). Parsing it fills empty structured fields.
        #[arg(long)]
        from_url_stdin: bool,
        /// Compose the connection URL from the structured fields when `url`
        /// is empty (`database` only).
        #[arg(long)]
        build_url: bool,
        /// Add it even if the project already has an item with this title
        /// (references by title become ambiguous).
        #[arg(long)]
        allow_duplicate: bool,
        /// Make the item temporary: a TTL (`1h`, `8h`, `24h`, `7d`) or a
        /// UTC date-time (`2027-01-02T03:04:05Z`).
        #[arg(long, value_name = "TTL|DATE")]
        expires: Option<String>,
        #[command(flatten)]
        fields: FieldArgs,
        #[command(flatten)]
        json: JsonFlag,
    },
    /// Store a file in a `file` field of an item (encrypted attachment).
    Attach {
        /// Item reference, ID or title.
        item: String,
        /// Field name (created if missing).
        field: String,
        /// File to read.
        path: PathBuf,
        /// File name to record (default: the name of `path`).
        #[arg(long)]
        name: Option<String>,
        #[command(flatten)]
        json: JsonFlag,
    },
    /// Show an item. Secret values stay hidden unless `--reveal`.
    Get {
        /// `klav://vault/project/item[/field]`, `vault/project/item`, ID or title.
        item: String,
        /// Show secret values.
        #[arg(long)]
        reveal: bool,
        /// Print only this field's value.
        #[arg(long)]
        field: Option<String>,
        #[command(flatten)]
        json: JsonFlag,
    },
    /// Edit an item.
    Edit {
        /// Item reference, ID or title.
        item: String,
        /// New title.
        #[arg(long)]
        title: Option<String>,
        /// Rename even if the project already has an item with the new
        /// title (references by title become ambiguous).
        #[arg(long, requires = "title")]
        allow_duplicate: bool,
        /// Set or change the item expiry: a TTL (`1h`, `8h`, `24h`, `7d`)
        /// or a UTC date-time (`2027-01-02T03:04:05Z`).
        #[arg(long, value_name = "TTL|DATE", conflicts_with = "permanent")]
        expires: Option<String>,
        /// Remove the item expiry and make it permanent.
        #[arg(long)]
        permanent: bool,
        /// Remove a field (repeatable).
        #[arg(long = "rm-field", value_name = "NAME")]
        remove: Vec<String>,
        #[command(flatten)]
        fields: FieldArgs,
        #[command(flatten)]
        json: JsonFlag,
    },
    /// The sites of an item: those the person confirmed, and those an agent
    /// added that wait for her (ADR 0030 §7). Only confirmed sites are
    /// autofilled, suggested or filled by agents.
    Sites {
        /// Item reference, ID or title.
        item: String,
        /// Confirm every site an agent added (writes a new version as you).
        #[arg(long, conflicts_with = "remove")]
        confirm: bool,
        /// Remove this URL (repeatable).
        #[arg(long, value_name = "URL")]
        remove: Vec<String>,
        #[command(flatten)]
        json: JsonFlag,
    },
    /// Move an item to another project, perhaps of another vault.
    Move {
        /// Item reference, ID or title.
        item: String,
        /// Destination vault (default: the vault of the project).
        #[arg(long)]
        vault: Option<String>,
        /// Destination project (default: General).
        #[arg(long)]
        project: Option<String>,
        /// Move it even if the project already has an item with this title
        /// (references by title become ambiguous).
        #[arg(long)]
        allow_duplicate: bool,
        #[command(flatten)]
        json: JsonFlag,
    },
    /// Move an item to the trash.
    Rm {
        /// Item reference, ID or title.
        item: String,
    },
    /// Restore an item from the trash.
    Restore {
        /// Item reference, ID or title.
        item: String,
    },
    /// Permanently delete an item that is in the trash.
    Purge {
        /// Item reference, ID or title.
        item: String,
        /// Confirm the permanent deletion.
        #[arg(long)]
        yes: bool,
    },
    /// List items (metadata only).
    #[command(alias = "list")]
    Ls {
        /// Only this vault.
        #[arg(long)]
        vault: Option<String>,
        /// Only this project.
        #[arg(long)]
        project: Option<String>,
        /// Only these types: `--kind login,card` or `--kind login --kind card`.
        #[arg(long, value_name = "TYPE", value_delimiter = ',')]
        kind: Vec<ListKindArg>,
        /// Only items with a one-time code, of any type (`klav totp` shows it).
        #[arg(long)]
        codes: bool,
        /// Only items with this tag.
        #[arg(long)]
        tag: Option<String>,
        /// List the trash.
        #[arg(long)]
        trash: bool,
        #[command(flatten)]
        json: JsonFlag,
    },
    /// Search titles, usernames, URLs and tags.
    Search {
        /// Text to look for.
        query: String,
        #[command(flatten)]
        json: JsonFlag,
    },
    /// Previous passwords of an item, newest first (values hidden).
    History {
        /// Item title or ID.
        item: String,
        /// Print previous password `N` (from the list) instead.
        #[arg(long, value_name = "N")]
        reveal: Option<usize>,
        #[command(flatten)]
        json: JsonFlag,
    },
}

#[derive(Debug, Args)]
pub(crate) struct TotpArgs {
    /// Item reference, ID or title.
    pub(crate) item: String,
    /// TOTP field (default: the first one).
    #[arg(long)]
    pub(crate) field: Option<String>,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

#[derive(Debug, Args)]
pub(crate) struct GenerateArgs {
    /// What to generate (default: smart, which follows the site's rules
    /// with --site or --rules, and is a 20-character random password
    /// otherwise).
    #[arg(short = 't', long = "type", value_enum)]
    pub(crate) kind: Option<GeneratorTypeArg>,
    /// Site the password is for: its bundled rules (smart).
    #[arg(long, value_name = "HOST")]
    pub(crate) site: Option<String>,
    /// The site's `passwordrules` text (smart), e.g. "minlength: 8; required: digit;".
    #[arg(long, value_name = "RULES")]
    pub(crate) rules: Option<String>,
    /// Password length (random; preferred length for smart).
    #[arg(short, long, default_value_t = klav_core::generator::DEFAULT_LENGTH)]
    pub(crate) length: usize,
    /// Words of a memorable passphrase (implies --type memorable).
    #[arg(short, long)]
    pub(crate) words: Option<usize>,
    /// Passphrase separator: 1 to 8 bytes, no ASCII letter or digit, no
    /// control or invisible character.
    #[arg(long, default_value = "-")]
    pub(crate) separator: String,
    /// Passphrase words in lowercase.
    #[arg(long)]
    pub(crate) no_capitalize: bool,
    /// Passphrase without a digit.
    #[arg(long)]
    pub(crate) no_number: bool,
    /// Digits of a PIN.
    #[arg(long, default_value_t = 6)]
    pub(crate) pin_length: usize,
    /// No symbols.
    #[arg(long)]
    pub(crate) no_symbols: bool,
    /// No digits.
    #[arg(long)]
    pub(crate) no_digits: bool,
    /// No uppercase letters.
    #[arg(long)]
    pub(crate) no_uppercase: bool,
    /// Avoid look-alike characters (0/O, 1/l/I…).
    #[arg(long)]
    pub(crate) avoid_ambiguous: bool,
    /// Do not keep the password in the generator history.
    #[arg(long)]
    pub(crate) no_history: bool,
}

/// `klav presence` (ADR 0041 §2.4).
#[derive(Debug, Subcommand)]
pub(crate) enum PresenceCommand {
    /// Show how often `klavd` asks for your presence before it hands out a
    /// value, or set it. Loosening asks for Touch ID or the master
    /// password; tightening asks for nothing. Needs an unlocked `klavd`.
    Window {
        /// `always` (every value), `5m` (once per 5 minutes per terminal
        /// session), or `unlocked` (once until Klav locks).
        window: Option<PresenceWindowArg>,
        #[command(flatten)]
        json: JsonFlag,
    },
}

/// The presence settings (`klav presence window`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum PresenceWindowArg {
    /// Every value asks.
    Always,
    /// Once every 5 minutes, per terminal session.
    #[value(name = "5m")]
    FiveMinutes,
    /// Once, until Klav locks.
    Unlocked,
}

/// `klav generated`: the generator history (ADR 0022 §2).
#[derive(Debug, Subcommand)]
pub(crate) enum GeneratedCommand {
    /// List the passwords Klav generated, newest first (values hidden).
    #[command(alias = "list")]
    Ls {
        #[command(flatten)]
        json: JsonFlag,
    },
    /// Print one generated password (`N` from `klav generated ls`).
    Show {
        /// Position in the list.
        index: usize,
    },
    /// Delete entries of the generator history.
    Rm {
        /// Positions in the list.
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        index: Vec<usize>,
        /// Delete the whole history.
        #[arg(long)]
        all: bool,
    },
}

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub(crate) struct HealthArgs {
    #[command(subcommand)]
    pub(crate) command: Option<HealthCommand>,
    /// «Fix my reused passwords» (ADR 0022 §6): offer this agent a task to
    /// change the passwords you reuse, one site after another. The agent
    /// gets the sites, never the list of reused passwords. Asks for Touch
    /// ID or the master password once.
    #[arg(long, value_name = "AGENT")]
    pub(crate) fix_with: Option<String>,
    /// With --fix-with: only these logins (reference, title or ID;
    /// repeatable).
    #[arg(
        long,
        value_name = "REF",
        requires = "fix_with",
        conflicts_with = "skip"
    )]
    pub(crate) only: Vec<String>,
    /// With --fix-with: leave these logins out (reference, title or ID;
    /// repeatable).
    #[arg(long, value_name = "REF", requires = "fix_with")]
    pub(crate) skip: Vec<String>,
    /// With --fix-with: how long the agent has (5m to 24h; default 2h).
    #[arg(long = "for", value_name = "DURATION", value_parser = parse_duration, requires = "fix_with")]
    pub(crate) duration: Option<std::time::Duration>,
    /// With --fix-with: the task's title, as the agent will read it.
    #[arg(long, value_name = "TEXT", requires = "fix_with")]
    pub(crate) task: Option<String>,
    /// With --fix-with: the reason, as the agent will read it.
    #[arg(long, value_name = "TEXT", requires = "fix_with")]
    pub(crate) reason: Option<String>,
    /// With --fix-with: do not ask before offering (needed without a
    /// terminal).
    #[arg(long, short = 'y', requires = "fix_with")]
    pub(crate) yes: bool,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

#[derive(Debug, Subcommand)]
pub(crate) enum HealthCommand {
    /// Show, turn on or turn off the breach check (Have I Been Pwned, off
    /// by default; a setting of this device only).
    BreachCheck {
        /// `on` or `off`; without it, show the setting.
        state: Option<OnOff>,
    },
}

/// A switch.
#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub(crate) enum OnOff {
    On,
    Off,
}

/// Generator types (ADR 0022 §1.1).
#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub(crate) enum GeneratorTypeArg {
    Smart,
    Random,
    Memorable,
    Pin,
}

/// `klav import`.
#[derive(Debug, Args)]
pub(crate) struct ImportArgs {
    /// Export files, detected by their content: Bitwarden (`.json`,
    /// `.csv`), 1Password (`.1pux`, `.csv`), Google Authenticator (photos
    /// of its QR codes as `.png`, or `-` to paste its
    /// `otpauth-migration://` links on stdin) and browser CSVs (Chrome,
    /// Edge, Brave, Firefox, Safari). Several files are imported together.
    #[arg(required = true, value_name = "FILE")]
    pub(crate) files: Vec<PathBuf>,
    /// Where the files come from, when detection is not enough:
    /// bitwarden, 1password, google, chrome (edge, brave), firefox, safari
    /// or csv.
    #[arg(long, value_name = "SOURCE")]
    pub(crate) from: Option<String>,
    /// Destination vault (default: Personal).
    #[arg(long)]
    pub(crate) vault: Option<String>,
    /// Destination project (default: General).
    #[arg(long)]
    pub(crate) project: Option<String>,
    /// Show what would happen, change nothing.
    #[arg(long)]
    pub(crate) dry_run: bool,
    /// Machine-readable JSON output (the preview, and the result).
    #[arg(long)]
    pub(crate) json: bool,
}

/// `klav extension …`.
#[derive(Debug, Subcommand)]
pub(crate) enum ExtensionCommand {
    /// Let the browser extension talk to `klavd`: write the native
    /// messaging host manifests (Chrome, Chromium, Brave, Arc, Edge, Dia,
    /// Ardia, Firefox) for this `KLAV_HOME`.
    InstallHost(HostArgs),
    /// Remove the native messaging host manifests.
    UninstallHost(HostArgs),
    /// Where each installed browser's manifest points, and whether it runs
    /// this `KLAV_HOME`'s host (`--host`): finds an install from another
    /// path before replacing it. Changes nothing.
    HostStatus(HostArgs),
}

/// Browsers with a native messaging host directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Browser {
    Chrome,
    Chromium,
    Brave,
    Arc,
    Edge,
    Dia,
    Ardia,
    Firefox,
}

#[derive(Debug, Args)]
pub(crate) struct HostArgs {
    /// Only this browser (repeatable; default: every installed one).
    #[arg(long, value_enum)]
    pub(crate) browser: Vec<Browser>,
    /// A Chromium profile directory (`--user-data-dir` of the browser)
    /// instead of the browser's default one.
    #[arg(long, value_name = "DIR")]
    pub(crate) user_data_dir: Option<PathBuf>,
    /// Also allow this extension: a Chromium ID (store build) or a Firefox
    /// add-on ID (repeatable).
    #[arg(long = "extension-id", value_name = "ID")]
    pub(crate) extension_id: Vec<String>,
    /// Also allow the development build for Chromium browsers (the
    /// unpacked `apps/extension/dist/chromium`). Its ID comes from a public
    /// key in the repository, so any unpacked extension can claim it: only
    /// on a machine where you load the extension yourself.
    #[arg(long)]
    pub(crate) dev: bool,
    /// Path of `klav-native-host` (default: next to `klav`, or in PATH).
    #[arg(long, value_name = "PATH")]
    pub(crate) host: Option<PathBuf>,
    #[command(flatten)]
    pub(crate) json: JsonFlag,
}

#[derive(Debug, Args)]
pub(crate) struct SyncArgs {
    /// Forget this device's copy of the vaults and its rollback marks, and
    /// download everything again. For when the server was restored from a
    /// backup you trust (every sync is refused as a rollback), or to drop
    /// vaults the server no longer lists. Revoked agents and signed vault
    /// keys are kept.
    #[arg(long)]
    pub(crate) reset_cache: bool,
    /// Do not ask for confirmation.
    #[arg(long, requires = "reset_cache")]
    pub(crate) yes: bool,
}

#[cfg(test)]
mod tests {
    /// clap's own checks of every command (names in `conflicts_with`,
    /// `requires`, …), which otherwise only fail when that command runs.
    #[test]
    fn the_command_line_is_consistent() {
        use clap::CommandFactory;
        super::Cli::command().debug_assert();
    }
}
