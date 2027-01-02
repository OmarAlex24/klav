//! The person's side of the credential proxy (ADR 0036 §3, §13, §14):
//! which agent is the account's proxy (`klav proxy use`), what it holds
//! (`klav proxy status`), and granting or taking away one credential at a
//! time (`klav proxy grant|revoke`).
//!
//! Nothing here returns a value, a key or a piece of one: names, hosts,
//! the proxy's 6 words and the profiles' recipes.
//!
//! Granting and revoking are prepared first and committed after the
//! person's presence: [`Unlocked::prepare_proxy_grant`] builds the whole
//! new grant from the proxy's current one and checks it, and
//! [`Unlocked::commit_proxy_grant`] signs it only if the proxy's grant is
//! still the version it was built from. Another device's change in
//! between is never dropped.

use klav_core::ids::{AgentId, ItemId};
use klav_core::model::preferences::{ProxyMode, ProxySetting};
use klav_core::policy::{
    DomainPattern, Effect, HttpMethod, MAX_TOOL_PATTERN_LEN, MAX_TOOL_PATTERNS_PER_PROFILE,
    MAX_TOOL_PATTERNS_PER_RULE, MAX_TOOL_RULES_PER_PROFILE, PathPrefix, Permission, Policy, Rule,
    Scope, SqlClass, ToolPattern, TunnelHost, Upgrade,
};
use klav_proto::Blob;
use klav_proto::agent::{
    AgentStatus, BridgeProfileTarget, GRANT_PAYLOAD_VERSION_ITEMS, GRANT_PAYLOAD_VERSION_MCP,
    GRANT_PAYLOAD_VERSION_TUNNELS, GrantPayload, GrantedItem, LocalClient, MAX_ISSUER_PROFILES,
    MAX_TUNNEL_HOSTS, MAX_TUNNEL_PATH_PREFIX, McpHeader, McpProfile, PgProfile, PgTls, PgTransport,
    ProxyProfile, TunnelProfile,
};
use serde::{Deserialize, Serialize};

use crate::error::{ClientError, ClientResult};
use crate::item_grants::{ItemGrantReport, ItemGrantRequest};
use crate::preferences::PreferencesRead;
use crate::session::{ItemLocation, Unlocked};

/// What the account loses without a proxy (ADR 0036 §13), for `status`
/// and the apps.
pub const LOST_WITHOUT_PROXY: [&str; 5] = [
    "klav sandbox: per-sandbox credentials that are not Klav keys, end when the sandbox stops and can be revoked at once",
    "using Northflank, Railway, Maple and the other presets from a sandbox without the token entering it",
    "approvals per call, and an audit entry for each call with its method, host and path",
    "the MCP gate for remote MCP servers without putting the bearer token in the client",
    "the theft signal when a sandbox is claimed twice",
];

/// What breaks on a device with a Klav older than per-item grants once the
/// account has its first one (ADR 0036 §2): `klavd` refuses that grant
/// unless the person says every device is updated.
pub const OLDER_CLIENTS: &str = "Once a credential proxy holds its first credential, devices with a Klav older than per-item grants break: their CLI and klavd can no longer list agents; the iPhone app stops loading requests, and the Mac app stops loading requests and tasks (even behind a new klavd); and revoking another agent with --rotate on them stops at the proxy's grant after the rotation, so the agents listed after it lose access. This lasts: revoking the proxy later does not end it, since the server keeps a revoked agent's grant and those devices open every agent's grant. Devices do not report their Klav version, so nothing can check this for you: update Klav on every device (apps, CLI and klavd) first";

/// What a device older than the account's preferences does once the
/// preferences item exists (ADR 0036 §3), shown before the first `use`.
pub const OLDER_CLIENTS_PREFERENCES: &str = "Devices with a Klav older than the account's preferences print that an item does not decrypt on every command, and do not know which agent is the proxy, so they would still let you give it whole projects. Update Klav on every device first";

/// What `klav proxy use` does to preferences an agent wrote, and what it
/// cannot check. Said before presence on every path: the CLI prints it
/// with the security error it gets before asking, and filters it out of
/// what comes back after; [`PreparedProxyUse::warnings`] and `klavd`'s
/// reply still carry it, for a caller that did not print it.
pub const REPLACES_AGENT_PREFERENCES: &str = "`klav proxy use` replaces them whole with the setting you choose, and uses nothing in them: the developer switch goes back to its default. Their proxy is not trusted, so this cannot check whether a former proxy still holds credentials: `klav agent list` shows your agents, and `klav agent revoke` revokes one";

/// Before presence, when an agent wrote the account's preferences.
pub(crate) fn replace_warning(agent: AgentId) -> String {
    format!(
        "An agent ({agent}) wrote the account's preferences, which no agent may write. {REPLACES_AGENT_PREFERENCES}"
    )
}

/// Most HTTP methods one credential may carry: the confirmation shows
/// each one, so what is granted is never cut.
pub const MAX_GRANT_METHODS: usize = 4;
/// Most path prefixes one credential may carry.
pub const MAX_GRANT_PATHS: usize = 3;
/// Longest path prefix, in bytes.
pub const MAX_GRANT_PATH_LEN: usize = 32;
/// Longest upstream host name, in bytes.
pub const MAX_GRANT_HOST_LEN: usize = 64;
/// Longest header name and field name, in characters: the confirmation
/// shows a header other than `authorization` and a field other than the
/// main secret in full.
pub const MAX_GRANT_HEADER_LEN: usize = 32;
/// Most sandbox issuers one grant gives its profile to
/// (`grant_to_issuers`): `klavd`'s confirmation names each one, so who
/// gains it is never cut. The rest get it from `klav proxy issuer add`.
pub const MAX_GRANT_TO_ISSUERS: usize = 4;

/// Hosts that belong to providers that also host apps, with the
/// provider's name: a token for one of them could reach the proxy itself
/// if the proxy runs there (ADR 0036 §11, T151).
const HOSTING_PROVIDERS: [(&str, &str); 10] = [
    ("railway.app", "Railway"),
    ("railway.com", "Railway"),
    ("northflank.com", "Northflank"),
    ("fly.io", "Fly.io"),
    ("fly.dev", "Fly.io"),
    ("render.com", "Render"),
    ("heroku.com", "Heroku"),
    ("vercel.com", "Vercel"),
    ("digitalocean.com", "DigitalOcean"),
    ("koyeb.com", "Koyeb"),
];

/// The hosting provider `host` belongs to, if it is a known one.
pub fn hosting_provider(host: &str) -> Option<&'static str> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    HOSTING_PROVIDERS.iter().find_map(|(domain, name)| {
        (host == *domain || host.ends_with(&format!(".{domain}"))).then_some(*name)
    })
}

/// How a credential may be used through the proxy: its profile and the
/// rules for it. A caller with a preset (ADR 0036 §7, `klav proxy grant
/// --preset`) fills it in before it gets here: every part is explicit, and
/// the same spec makes the same profile and rules ([`credential_profile`]).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyCredentialSpec {
    /// Profile name: the first segment of the proxy's local URL.
    pub profile: String,
    /// Where requests go: `https://host[:port]`.
    pub upstream: String,
    /// The header the value goes in.
    pub header: String,
    /// Text before the value (`Bearer `).
    #[serde(default)]
    pub prefix: String,
    /// The field holding the value; none: the item's main secret.
    #[serde(default)]
    pub field: Option<String>,
    /// HTTP methods let through (at least one).
    pub methods: Vec<String>,
    /// Path prefixes let through (at least one; `/` for every path).
    pub path_prefixes: Vec<String>,
    /// Every call asks the person first, instead of going through.
    #[serde(default)]
    pub ask: bool,
    /// More methods, each call of which asks the person first.
    #[serde(default)]
    pub ask_methods: Vec<String>,
    /// Most calls per minute.
    #[serde(default)]
    pub rate_per_minute: Option<u32>,
    /// An MCP profile (ADR 0049 §2): its endpoint, fixed headers and tool
    /// rules. Absent for every other profile, so a spec without it is the
    /// bytes an older `klavd` takes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<McpSpec>,
    /// WebSocket tunnels (ADR 0052 §2, §5): the hosts a handshake may
    /// reach and whether each one asks. Absent for every other profile,
    /// so a spec without it is the bytes an older `klavd` takes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<TunnelSpec>,
    /// A Postgres profile (ADR 0052 §7): `--preset postgres`. Absent for
    /// every other profile, so a spec without it is the bytes an older
    /// `klavd` takes. With it, `upstream`, `header`, `prefix`, `field`,
    /// `methods`, `path_prefixes`, the asks and the rate stay empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pg: Option<PgSpec>,
    /// Sandbox issuers that get this profile in the same signed grant
    /// (ADR 0036 §4): each must already be an active issuer of the proxy's
    /// grant, which keeps its limits and only gains the profile's name; at
    /// most [`MAX_GRANT_TO_ISSUERS`], each named in `klavd`'s confirmation.
    /// Never makes an issuer. Empty for every other grant, so a spec
    /// without it is the bytes an older `klavd` takes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grant_to_issuers: Vec<AgentId>,
    /// A credentialed bridge profile (ADR 0058 §3.1, `--bridge`): the
    /// requests go to a target of one of the account's private bridges,
    /// over TLS the proxy terminates (`verify-full` or `pinned-spki`; never
    /// `none` with a credential). The proxy's grant gets the bridge, or the
    /// target, when it does not list it yet. Absent for every other
    /// profile, so a spec without it is the bytes an older `klavd` takes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge: Option<BridgeProfileTarget>,
    /// Seconds the proxy waits for the upstream's response headers (ADR
    /// 0058 §4, `--request-timeout`), 1–600; absent: 120. Absent for every
    /// other profile, so a spec without it is the bytes an older `klavd`
    /// takes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_timeout_secs: Option<u64>,
}

/// What `--preset postgres` makes (ADR 0052 §7, Q9 (a)): how the proxy
/// reaches the database, which databases, the item field with the role,
/// and the SQL policy. The item's main secret is the password.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PgSpec {
    /// `direct` (`--pg-direct host:port`) or `northflank_addon`
    /// (`--pg-northflank-addon project/addon`).
    pub transport: PgTransport,
    /// 1–4 databases (`--pg-database`, repeatable), or empty to derive the
    /// one of a database item (ADR 0054 §4).
    pub databases: Vec<String>,
    /// The item field that holds the role name (`--pg-user`), or empty for
    /// the default (`username`, derived or not).
    pub user_field: String,
    /// TLS toward the database: `verify-full` (on a Northflank addon, inside
    /// the tunnel) unless `--pg-tls none` (on a Northflank addon only).
    pub tls: PgTls,
    /// A second item, a role allowed to write, used only for approved
    /// writes (`--pg-write-item`): its title, ID or reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_item: Option<String>,
    /// The proxy may answer a cleartext password request, over direct
    /// `verify-full` TLS only (`--pg-cleartext`, Q11).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_cleartext: bool,
    /// `--read-only`: writes, schema changes, admin and unknown statements
    /// are refused instead of asking.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub read_only: bool,
}

/// What a device or a proxy older than the Postgres proxy does once the
/// account turns `pg_guard` on or the proxy holds its first Postgres
/// profile (ADR 0052 §10), said before presence.
pub const OLDER_CLIENTS_PG: &str = "This is the account's first Postgres profile or turns the account's Postgres guard (pg_guard) on. Devices with a Klav older than the Postgres proxy then fail to load their approvals list and report tampering in `klav log verify` as soon as a SQL statement is approved or logged, and a klav-proxy older than it refuses the new grant and stops serving every profile until it is updated. Devices do not report their Klav version, so nothing can check this for you: update Klav on every device (apps, CLI and klavd) and klav-proxy first";

/// Said when a Postgres grant turns the account's switch on and nothing on
/// the account can be older than it.
pub const PG_GUARD_TURNS_ON: &str = "This also turns the account's Postgres guard (pg_guard) on, which can't be turned off. This device is the account's only one and nothing older than it can break; a device you add later needs a Klav that knows it";

/// What older devices and proxies lose once an issuer's sandboxes may first
/// ask for secrets, which turns the account's `sandbox_secret_requests`
/// switch on (ADR 0053 §9, Q3 (a)): shown before it, and in the refusal
/// without `--every-device-is-updated`.
pub const OLDER_CLIENTS_SANDBOX_REQUESTS: &str = "This lets sandboxes ask you for secrets: it turns the account's sandbox secret requests on, which can't be turned off, and gives the credential proxy's grant a format older versions cannot read. Devices with a Klav older than sandbox secret requests then report tampering in `klav log verify`, and stop loading their sandbox list, as soon as a sandbox asks for a secret, and a klav-proxy older than them refuses the new grant and stops serving every profile until it is updated. Devices do not report their Klav version, so nothing can check this for you: update Klav on every device (apps, CLI and klavd) and klav-proxy first";

/// What the person is told when turning the switch on can break nothing
/// older (ADR 0053 §9).
pub const SANDBOX_SECRET_REQUESTS_TURNS_ON: &str = "This also turns the account's sandbox secret requests on, which can't be turned off. Nothing older than them can break on this account; a device you add later needs a Klav that knows them";

/// Risk 114 (ADR 0052 §12), said on every Postgres grant.
pub const PG_READS_SEE_WHAT_THE_ROLE_SEES: &str = "Reads go through without asking: the sandbox reads every row the item's database role can read. Table, column and row limits belong to PostgreSQL (a role, row-level security or views)";

/// Q9 (a) and risks 116–117 (ADR 0052 §9.3, §12), said when the profile
/// has no write item.
pub const PG_ROLE_ADVICE: &str = "Use a read-only role for this item (no CREATE, no superuser, no pg_signal_backend), and give approved writes a second role with --pg-write-item: then a write that slips past the SQL guard still fails on the role's privileges";

/// The path a tunnel handshake must be under when the spec names none:
/// Northflank's `/tunnel/projects/…` (ADR 0052 §2).
pub const DEFAULT_TUNNEL_PATH_PREFIX: &str = "/tunnel";

/// What `--tunnels`, `--tunnels-ask` and `--tunnel-host` add to a profile
/// (ADR 0052 §2, §5, Q4 (a)): exact hosts by default, each signed and shown
/// in full; a `*.base` host matches exactly one label and is shown as a
/// warning (T287).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelSpec {
    /// 1–4 tunnel hosts, each exact or `*.base`.
    pub hosts: Vec<String>,
    /// The path a handshake must be under ([`DEFAULT_TUNNEL_PATH_PREFIX`]
    /// when empty).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path_prefix: String,
    /// Each handshake asks the person first (`--tunnels-ask`), instead of
    /// going through (`--tunnels`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ask: bool,
}

/// What a device or a proxy older than WebSocket tunnels does once the
/// account turns them on or the proxy holds its first tunnel profile (ADR
/// 0052 §10), said before presence.
pub const OLDER_CLIENTS_TUNNELS: &str = "This is the account's first tunnel profile or turns the account's WebSocket tunnels on. Devices with a Klav older than tunnels then fail to load their approvals list and report tampering in `klav log verify` as soon as a tunnel is approved or logged, and a klav-proxy older than them refuses the new grant and stops serving every profile until it is updated. Devices do not report their Klav version, so nothing can check this for you: update Klav on every device (apps, CLI and klavd) and klav-proxy first";

/// Said when a tunnel grant turns the account's switch on and nothing on
/// the account can be older than it: the switch still can't be turned off.
pub const PROXY_TUNNELS_TURNS_ON: &str = "This also turns the account's WebSocket tunnels on, which can't be turned off. This device is the account's only one and nothing older than tunnels can break; a device you add later needs a Klav that knows them";

/// The warning for a wildcard tunnel host (ADR 0052 §2, T287).
#[must_use]
pub fn wildcard_tunnel_warning(host: &str) -> String {
    format!(
        "tunnel host {host} is a wildcard: it matches any name one label under it, and if anyone else can get such a name (a customer app on a shared domain), the real token goes to them. Use exact hosts unless you know only the provider's own infrastructure serves there"
    )
}

/// What makes a credential an MCP profile (ADR 0049 §2.1, §5.3): the
/// upstream's MCP endpoint, its fixed headers, and which tools are
/// allowed, asked for or denied. A tool none of them names is denied and
/// hidden from `tools/list` (Q3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpSpec {
    /// The endpoint's path on the upstream (`/mcp`).
    pub endpoint: String,
    /// Fixed, non-secret headers sent on every request.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<McpHeader>,
    /// Tool patterns that go through.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools_allow: Vec<String>,
    /// Tool patterns each call of which asks the person first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools_ask: Vec<String>,
    /// Tool patterns refused (and hidden from the list).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools_deny: Vec<String>,
}

/// The providers' presets, in the order the apps offer them.
pub use klav_core::proxy_preset::{
    ANTHROPIC_PRESET, GITHUB_GIT_PRESET, GITHUB_PRESET, MAPLE_PRESET, NORTHFLANK_PRESET,
    OPENAI_PRESET, PROXY_PRESETS, ProxyPreset,
};

impl ProxyCredentialSpec {
    /// The spec `preset` makes on its own: the item's main secret, no rate.
    #[must_use]
    pub fn from_preset(preset: &ProxyPreset) -> Self {
        let list = |l: &[&str]| l.iter().map(|m| (*m).to_owned()).collect();
        Self {
            profile: preset.profile.to_owned(),
            upstream: preset.upstream.to_owned(),
            header: preset.header.to_owned(),
            prefix: preset.prefix.to_owned(),
            methods: list(preset.methods),
            path_prefixes: list(preset.path_prefixes),
            ask_methods: list(preset.ask_methods),
            ..Self::default()
        }
    }
}

/// What a device or a proxy older than the MCP gateway does once the
/// account turns it on or the proxy holds its first MCP profile (ADR 0049
/// §9), said before presence.
pub const OLDER_CLIENTS_MCP: &str = "This is the account's first MCP profile or turns the account's MCP gateway on. Devices with a Klav older than the MCP gateway then fail to load their approvals list and report tampering in `klav log verify` as soon as an MCP tool call is approved or logged, and a klav-proxy older than it refuses the new grant and stops serving every profile until it is updated. Devices do not report their Klav version, so nothing can check this for you: update Klav on every device (apps, CLI and klavd) and klav-proxy first";

/// Said when an MCP grant turns the account's gateway on and nothing on
/// the account can be older than it (ADR 0049, amendment of 2026-11-27):
/// the switch still can't be turned off.
pub const MCP_GATEWAY_TURNS_ON: &str = "This also turns the account's MCP gateway on, which can't be turned off. This device is the account's only one and its proxy is Klav Cloud's, so nothing older than the gateway can break; a device you add later needs a Klav that knows it";

/// A rule of the proxy's grant, as the person reads it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyRuleView {
    /// `allow`, `ask` or `deny`.
    pub effect: Effect,
    /// Methods (empty: any).
    pub methods: Vec<String>,
    /// Hosts.
    pub hosts: Vec<String>,
    /// Path prefixes (empty: any).
    pub path_prefixes: Vec<String>,
    /// The MCP tool patterns it names (ADR 0049 §5.3; empty: none).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mcp_tools: Vec<String>,
    /// The protocol upgrades it names (ADR 0052 §3; empty: none): a rule
    /// with `websocket` lets tunnel handshakes through, and nothing else.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upgrades: Vec<String>,
    /// The SQL classes it names (ADR 0052 §7; empty: none): a rule with
    /// them governs a Postgres profile's statements, and nothing else.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sql_classes: Vec<SqlClass>,
}

/// A local MCP client the proxy's grant names (ADR 0049 §3.2): never its
/// token, nor its token's digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalClientView {
    /// Its name (`claude-code`).
    pub name: String,
    /// The MCP profiles it may use.
    pub profiles: Vec<String>,
}
/// The MCP profiles of the account's proxy, by item, from its verified
/// grant (ADR 0049 §5.4, §6): what names a tool call's profile on the
/// approval card, in Activity and in the Touch ID prompt. Only for
/// `agent`, the agent that asked or logged: the proxy's profiles name
/// nothing another agent did.
pub fn mcp_profile_names(
    status: &ProxyStatus,
    agent: Option<AgentId>,
) -> std::collections::HashMap<ItemId, String> {
    if agent.is_none() || status.agent_id != agent {
        return std::collections::HashMap::new();
    }
    status
        .credentials
        .iter()
        .filter_map(|c| {
            c.profile
                .as_ref()
                .filter(|p| p.mcp.is_some())
                .map(|p| (c.item_id, p.name.clone()))
        })
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyCredentialView {
    /// Item.
    pub item_id: ItemId,
    /// Its title (empty if this device no longer sees it).
    pub title: String,
    /// Its profile (none in a grant someone wrote by hand).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<ProxyProfile>,
    /// The `proxy` rules that name it.
    pub rules: Vec<ProxyRuleView>,
}

/// The proxy's agent, as the server reports it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyAgentView {
    /// Agent ID.
    pub id: AgentId,
    /// Its name.
    pub name: String,
    /// Its state.
    pub status: AgentStatus,
    /// Its 6 pairing words.
    pub pairing_code: String,
    /// Paused by the person.
    pub paused: bool,
    /// Last signed request (Unix ms, minute precision).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_at: Option<i64>,
}

/// `klav proxy status`: never a value.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyStatus {
    /// The account's setting.
    pub mode: ProxyMode,
    /// The proxy's agent ID, with `own`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<AgentId>,
    /// The proxy's agent, if the server still has it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<ProxyAgentView>,
    /// The credentials it holds.
    pub credentials: Vec<ProxyCredentialView>,
    /// What is wrong with the setting, if anything.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub problems: Vec<String>,
    /// What the account loses without a proxy (empty with one that works).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lost: Vec<String>,
    /// The agents the proxy's grant lets start sandboxes (ADR 0036 §4),
    /// from that grant as verified against the account identity: empty
    /// when it lets none. Absent when it is not known: without a proxy of
    /// the account, when this device cannot read the proxy's grant, and
    /// from a `klavd` older than this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuers: Option<Vec<ProxyIssuerView>>,
    /// The local MCP clients the proxy's verified grant names (ADR 0049
    /// §3.2). Empty when it names none or is not known.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_clients: Vec<LocalClientView>,
    /// Klav Cloud's proxy, as this device checked it just now (ADR 0051
    /// §6.3): with `mode: "klav"` only. Absent from an older `klavd`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosted: Option<crate::hosted_proxy::HostedProxyView>,
    /// The proxy's profiles without a credential (`auth_none`, ADR 0058
    /// §3.3), with the rules that reach them. Absent from an older client:
    /// none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auth_none: Vec<AuthNoneView>,
}

/// A profile without a credential (`auth_none`, ADR 0058 §3.3) and the
/// `proxy` rules that name its bridge target.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthNoneView {
    /// The profile as signed.
    pub profile: ProxyProfile,
    /// The rules with its target in `bridge_targets`.
    pub rules: Vec<ProxyRuleView>,
}

/// One agent the proxy's verified grant lets start sandboxes. Its ID,
/// profiles and limits are what the account signed; its name and state
/// are the server's word, as in `klav agent ls`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyIssuerView {
    /// The issuer.
    pub agent_id: AgentId,
    /// Its name, as the server lists it (absent when it no longer does).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Its state, as the server lists it (absent when it no longer does):
    /// `pending` until its own grant approves it (`klav proxy issuer add`
    /// again, with its words, finishes a change that stopped halfway).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<AgentStatus>,
    /// The server says a pause is in effect on it, its own or the
    /// account-wide one (ADR 0033 §7): it starts no sandbox until resumed.
    /// Absent from an older `klavd`: `false`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub paused: bool,
    /// The proxy's profiles its sandboxes may use.
    pub profiles: Vec<String>,
    /// Longest TTL it may give a sandbox, in seconds.
    pub max_ttl_secs: u64,
    /// Most of its sandboxes alive at once.
    pub max_live: u32,
    /// Where its own signed grant tells it a sandbox reaches this proxy
    /// (`tls://host:port`): absent when this device cannot read that grant,
    /// when the grant names no proxy, and from a `klavd` older than this
    /// field. The proxy's grant does not carry it; the issuer's does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Its sandboxes may ask the person for credentials (ADR 0053 Q3).
    /// Absent from an older `klavd`: `false`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub secret_requests: bool,
}

/// What `klav proxy grant` or `revoke` will sign, shown before presence.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyChangeView {
    /// The proxy's agent.
    pub agent_id: AgentId,
    /// Its name.
    pub agent: String,
    /// It has no grant yet: the person compares its 6 words now.
    pub first: bool,
    /// Its 6 words.
    pub pairing_code: String,
    /// The grant version this change starts from (0: none).
    pub base_version: u64,
    /// The item granted or taken away.
    pub item_id: ItemId,
    /// Its title.
    pub title: String,
    /// Its vault and project, `Vault/Project` (empty if this device no
    /// longer sees it). The dialog shows it next to the title, which any
    /// caller of `klavd` can change without presence.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub place: String,
    /// The host of its first website, if it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    /// With `reissue_only`: the other agents whose grants it re-issues.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub holders: Vec<String>,
    /// Granted: the profile and rules it gets (none when taken away).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<ProxyCredentialView>,
    /// The item already had a profile, which this replaces.
    #[serde(default)]
    pub replaces: bool,
    /// Items the grant held that this device no longer sees where the
    /// grant names them (purged, or moved to another project): they drop
    /// out with their profile and rules, and get a new key if still here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dropped: Vec<ItemId>,
    /// What the person should know before confirming.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// No agent of the account holds a per-item grant yet: this one breaks
    /// devices older than them ([`OLDER_CLIENTS`]), so it needs the
    /// person's word that every device is updated.
    #[serde(default)]
    pub first_on_account: bool,
    /// The item is no longer the proxy's: this only re-issues the grants
    /// of other agents that still hold it, after an earlier key change
    /// could not re-issue them.
    #[serde(default)]
    pub reissue_only: bool,
    /// Issuers that lose a profile with this change (and, with none left,
    /// stop being issuers): their names, for the dialog. The warnings say
    /// which profile each loses. Absent from an older client: none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issuers_losing: Vec<String>,
    /// Issuers that keep the profile this grant writes, under the rules it
    /// signs: their names. A re-grant under the same name keeps the
    /// issuers on it whatever its rules become, so the person is told
    /// whenever one keeps it, changed rules or not. Absent from an older
    /// client: none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issuers_keeping: Vec<String>,
    /// Issuers that gain the profile this grant writes, as the spec's
    /// `grant_to_issuers` asked, in the same signed grant: their names.
    /// Not in `issuers_keeping`. Absent from an older client: none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issuers_adding: Vec<String>,
    /// Local MCP clients that lose a profile with this change (ADR 0049
    /// §3.2): their names. Absent from an older client: none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_clients_losing: Vec<String>,
    /// The account's MCP gateway switch is off and this grant turns it on
    /// before it signs (ADR 0049 §9). Absent from an older client: no.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub turns_mcp_gateway_on: bool,
    /// This writes an MCP profile while the switch is off or the proxy's
    /// grant is older than `v: 4`: older devices and proxies break
    /// ([`OLDER_CLIENTS_MCP`]), so it needs the person's word that every
    /// device is updated. Absent from an older client: no.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mcp_first: bool,
    /// The account's `proxy_tunnels` switch is off and this grant turns it
    /// on before it signs (ADR 0052 §10). Absent from an older client: no.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub turns_proxy_tunnels_on: bool,
    /// This writes a tunnel profile while the switch is off or the proxy's
    /// grant is older than `v: 5`: older devices and proxies break
    /// ([`OLDER_CLIENTS_TUNNELS`]), so it needs the person's word that
    /// every device is updated. Absent from an older client: no.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tunnels_first: bool,
    /// The account's `pg_guard` switch is off and this grant turns it on
    /// before it signs (ADR 0052 §10). Absent from an older client: no.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub turns_pg_guard_on: bool,
    /// This writes a Postgres profile while the switch is off or the
    /// proxy's grant holds none yet: older devices and proxies break
    /// ([`OLDER_CLIENTS_PG`]), so it needs the person's word that every
    /// device is updated. Absent from an older client: no.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pg_first: bool,
    /// The account's `private_bridges` switch is off and this grant turns
    /// it on before it signs (ADR 0058 §7). Absent from an older client: no.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub turns_private_bridges_on: bool,
    /// This writes the proxy's first grant `v: 7` (a bridge profile or a
    /// request timeout) while the switch is off or the proxy's grant is
    /// older: older devices and proxies break
    /// ([`crate::bridges::OLDER_CLIENTS_BRIDGES`]), so it needs the
    /// person's word that every device is updated. Absent from an older
    /// client: no.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bridges_first: bool,
}

/// How the proxy's six words are checked on its first credential.
#[derive(Debug, Clone, Copy)]
pub enum PairingCheck<'a> {
    /// The words the person typed or confirmed (`--words`, or y/N in the
    /// CLI without `klavd`).
    Typed(Option<&'a str>),
    /// The caller shows [`ProxyChangeView::pairing_code`] in the presence
    /// prompt before committing (`klavd`): the person reads them there.
    InPrompt,
}

/// A grant change checked by [`Unlocked::prepare_proxy_grant`] or
/// [`Unlocked::prepare_proxy_revoke`], ready to sign. No secrets.
#[derive(Debug, Clone)]
pub struct PreparedProxyChange {
    view: ProxyChangeView,
    request: ItemGrantRequest,
    /// The profile a grant writes (none for a revoke).
    profile: Option<String>,
    /// The issuers that gain it with this grant (`grant_to_issuers`).
    adding: Vec<AgentId>,
}

impl PreparedProxyChange {
    /// What it will sign.
    #[must_use]
    pub fn view(&self) -> &ProxyChangeView {
        &self.view
    }

    /// How many issuers keep the profile this grant writes, counted in
    /// the request it signs (not the view): what `klavd`'s dialog says.
    /// Those that gain it with this grant are not counted.
    #[must_use]
    pub fn issuers_keeping(&self) -> usize {
        self.profile.as_ref().map_or(0, |name| {
            self.request
                .issuers
                .iter()
                .filter(|i| i.profiles.contains(name) && !self.adding.contains(&i.agent_id))
                .count()
        })
    }

    /// Refuses a grant that is no longer the one the person was shown,
    /// before presence: the proxy's grant changed (`base_version`), the item
    /// was found again and is another one (`item`, its title can change), a
    /// pending proxy's key is not the one whose words they read (`words`:
    /// Touch ID shows them again, the master password does not), or older
    /// devices would break and nobody said they are updated.
    pub fn check_shown(
        &self,
        base_version: u64,
        item: Option<ItemId>,
        words: Option<&str>,
        every_device_updated: bool,
    ) -> ClientResult<()> {
        let view = &self.view;
        if view.base_version != base_version {
            return Err(ClientError::Invalid(format!(
                "the grant of the proxy {:?} changed since it was shown (version {}); run it again",
                view.agent, view.base_version
            )));
        }
        if item.is_some_and(|shown| shown != view.item_id) {
            return Err(ClientError::Invalid(format!(
                "it now names another item than the one shown ({:?}); nothing granted. Run it again",
                view.title
            )));
        }
        if view.first && words != Some(view.pairing_code.as_str()) {
            return Err(ClientError::Security(format!(
                "the key of the proxy {:?} is not the one whose words were shown; nothing granted. Run it again and compare the words",
                view.agent
            )));
        }
        self.require_updated_devices(every_device_updated)
    }

    /// Refuses the account's first per-item grant unless the person said
    /// every device runs a Klav that knows them.
    pub fn require_updated_devices(&self, every_device_updated: bool) -> ClientResult<()> {
        if self.view.first_on_account && !every_device_updated {
            return Err(ClientError::Invalid(format!(
                "this is the account's first per-item grant. {OLDER_CLIENTS}, then run it again with --every-device-is-updated"
            )));
        }
        if self.view.mcp_first && !every_device_updated {
            return Err(ClientError::Invalid(format!(
                "{OLDER_CLIENTS_MCP}, then run it again with --every-device-is-updated"
            )));
        }
        if self.view.tunnels_first && !every_device_updated {
            return Err(ClientError::Invalid(format!(
                "{OLDER_CLIENTS_TUNNELS}, then run it again with --every-device-is-updated"
            )));
        }
        if self.view.pg_first && !every_device_updated {
            return Err(ClientError::Invalid(format!(
                "{OLDER_CLIENTS_PG}, then run it again with --every-device-is-updated"
            )));
        }
        if self.view.bridges_first && !every_device_updated {
            return Err(ClientError::Invalid(format!(
                "{}, then run it again with --every-device-is-updated",
                crate::bridges::OLDER_CLIENTS_BRIDGES
            )));
        }
        Ok(())
    }
}

/// A profile the proxy already has, given to more of its issuers
/// ([`Unlocked::prepare_profile_issuers`]), ready to sign.
#[derive(Debug, Clone)]
pub(crate) struct PreparedProfileIssuers {
    proxy: AgentId,
    public: klav_core::crypto::identity::PublicIdentity,
    /// The proxy's grant to sign; none when they all had it.
    next: Option<GrantPayload>,
    /// The issuers asked for, by name.
    pub(crate) names: Vec<String>,
    /// What the person should know first (a paused or unaddressed issuer).
    pub(crate) warnings: Vec<String>,
}

/// `klav proxy use`, checked: the setting to write and the proxy's name.
#[derive(Debug, Clone)]
pub struct PreparedProxyUse {
    setting: ProxySetting,
    /// The preferences items an agent wrote, which the commit replaces
    /// whole, using nothing in them; empty when the person wrote them all.
    replaces: Vec<ItemLocation>,
    /// The proxy's name, with `own`.
    pub agent: Option<String>,
    /// The agent that wrote the preferences this replaces, if one did:
    /// the confirmation says so.
    pub replaces_agent: Option<AgentId>,
    /// Warnings to show before presence.
    pub warnings: Vec<String>,
}

impl PreparedProxyUse {
    /// Whether `other` would write the same setting over the same items.
    #[must_use]
    pub fn same_setting(&self, other: &Self) -> bool {
        self.setting == other.setting && self.replaces == other.replaces
    }
}

/// The proxy's current grant, opened.
pub(crate) struct ProxyGrant {
    pub(crate) id: AgentId,
    pub(crate) name: String,
    pub(crate) public: klav_core::crypto::identity::PublicIdentity,
    pub(crate) pairing_code: String,
    pub(crate) payload: Option<GrantPayload>,
    /// Klav Cloud's proxy (`mode: "klav"`): no words, an attestation.
    pub(crate) hosted: bool,
}

impl Unlocked {
    /// Turns the account's MCP gateway switch on (ADR 0049 §9): the server
    /// then takes the gateway's claims and `local_client`, and
    /// `GET /v1/agent/me` advertises it to the proxy. Nothing turns it off.
    /// Only the request: the sheet that first asks the person to update
    /// every device is the client's (ADR 0049, layer 5). An older server
    /// answers `404`.
    pub async fn turn_mcp_gateway_on(
        &mut self,
    ) -> ClientResult<klav_proto::agent::McpGatewaySwitch> {
        self.send_json(
            reqwest::Method::POST,
            "/v1/account/mcp-gateway",
            &serde_json::json!({}),
        )
        .await
    }

    /// Turns the account's `proxy_tunnels` switch on (ADR 0052 §10): the
    /// server then takes `claims.upgrade` and `v: 5` grants, and
    /// `GET /v1/agent/me` advertises it to the proxy. Nothing turns it off.
    /// Only the request: the sheet that first asks the person to update
    /// every device is the client's (ADR 0052, layer 7). An older server
    /// answers `404`.
    pub async fn turn_proxy_tunnels_on(
        &mut self,
    ) -> ClientResult<klav_proto::agent::ProxyTunnelsSwitch> {
        self.send_json(
            reqwest::Method::POST,
            "/v1/account/proxy-tunnels",
            &serde_json::json!({}),
        )
        .await
    }

    /// Turns a new account's MCP gateway switch on, right after signing up
    /// (ADR 0049, amendment of 2026-11-27): the account has no other
    /// device and no proxy yet, so nothing older than the gateway can
    /// break. Best effort and silent: a server older than the gateway
    /// answers `404`, and an account left off is one whose only device
    /// turns it on later without the older-devices warning. Only the
    /// person's apps and CLI call this, never [`crate::signup`] itself, so
    /// a client older than the gateway never gets an account with it on.
    pub async fn start_with_mcp_gateway(&mut self) {
        // Ignored: see above.
        let _ = self.turn_mcp_gateway_on().await;
    }

    /// Whether the account may hold a Klav or a klav-proxy older than the
    /// MCP gateway, which turning it on would break (ADR 0049 §9,
    /// amendment of 2026-11-27): another device that is not revoked, or a
    /// proxy of the person's own. Klav Cloud's proxy is never older than
    /// the gateway. Fails closed: whatever can't be read counts as `true`.
    pub async fn may_hold_older_than_mcp_gateway(&mut self) -> bool {
        if self.sync().await.is_err() {
            return true;
        }
        self.may_hold_older_than_mcp_gateway_after_sync().await
    }

    /// [`Self::may_hold_older_than_mcp_gateway`] when the caller just synced.
    pub async fn may_hold_older_than_mcp_gateway_after_sync(&self) -> bool {
        let own_proxy = match self.read_preferences() {
            Ok(PreferencesRead::Read(p)) => match p.proxy() {
                ProxySetting {
                    mode: ProxyMode::Own,
                    agent_id: Some(id),
                } => Some(id),
                ProxySetting {
                    mode: ProxyMode::Own,
                    agent_id: None,
                } => return true,
                _ => None,
            },
            Ok(PreferencesRead::ByAgent(_)) | Err(_) => return true,
        };
        // A proxy revoked from this device, or by the server's word, can't
        // fetch a grant any more.
        if let Some(id) = own_proxy.filter(|id| !self.cache.revocations.contains_key(id)) {
            match self.agent_info(id).await {
                Ok(info) if matches!(info.status, AgentStatus::Pending | AgentStatus::Active) => {
                    return true;
                }
                Ok(_) => {}
                Err(_) => return true,
            }
        }
        match self
            .get::<klav_proto::auth::DeviceList>("/v1/devices")
            .await
        {
            Ok(list) => list
                .devices
                .iter()
                .any(|d| !d.current && d.revoked_at.is_none()),
            Err(_) => true,
        }
    }

    /// Whether the account's MCP gateway switch is on (ADR 0049 §9). An
    /// older server, which answers `404`, has no gateway: refused with a
    /// message that says so.
    pub async fn mcp_gateway_switch(&mut self) -> ClientResult<bool> {
        self.mcp_gateway_state().await?.ok_or_else(|| {
            ClientError::Invalid(
                "this Klav server is older than the MCP gateway (ADR 0049): update the server before granting an MCP profile".into(),
            )
        })
    }

    /// The account's MCP gateway switch (ADR 0049 §9): `None` from a
    /// server older than the gateway (it answers `404`), which the apps say
    /// in their own words.
    pub async fn mcp_gateway_state(&self) -> ClientResult<Option<bool>> {
        let res = self
            .authed(
                reqwest::Method::GET,
                "/v1/account/mcp-gateway",
                &crate::api::Body::Empty,
            )
            .await;
        match res {
            Ok(res) => {
                let switch: klav_proto::agent::McpGatewaySwitch = crate::api::json(res).await?;
                Ok(Some(switch.mcp_gateway))
            }
            Err(ClientError::Api { status: 404, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// The account's `proxy_tunnels` switch (ADR 0052 §10): `None` from a
    /// server older than tunnels (it answers `404`).
    pub async fn proxy_tunnels_state(&self) -> ClientResult<Option<bool>> {
        let res = self
            .authed(
                reqwest::Method::GET,
                "/v1/account/proxy-tunnels",
                &crate::api::Body::Empty,
            )
            .await;
        match res {
            Ok(res) => {
                let switch: klav_proto::agent::ProxyTunnelsSwitch = crate::api::json(res).await?;
                Ok(Some(switch.proxy_tunnels))
            }
            Err(ClientError::Api { status: 404, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Whether the account's `proxy_tunnels` switch is on. An older server
    /// is refused with a message that says so.
    pub async fn proxy_tunnels_switch(&mut self) -> ClientResult<bool> {
        self.proxy_tunnels_state().await?.ok_or_else(|| {
            ClientError::Invalid(
                "this Klav server is older than WebSocket tunnels (ADR 0052): update the server before granting a tunnel profile".into(),
            )
        })
    }

    /// Whether the account may hold a Klav or a klav-proxy older than
    /// WebSocket tunnels, which turning them on would break (ADR 0052 §10):
    /// what [`Self::may_hold_older_than_mcp_gateway`] counts, and also Klav
    /// Cloud's proxy, whose deployed image may predate tunnels (nothing
    /// here can tell). Fails closed.
    pub async fn may_hold_older_than_proxy_tunnels(&mut self) -> bool {
        if self.sync().await.is_err() {
            return true;
        }
        self.may_hold_older_than_proxy_tunnels_after_sync().await
    }

    /// [`Self::may_hold_older_than_proxy_tunnels`] when the caller just synced.
    pub async fn may_hold_older_than_proxy_tunnels_after_sync(&self) -> bool {
        if self.may_hold_older_than_mcp_gateway_after_sync().await {
            return true;
        }
        !matches!(
            self.read_preferences(),
            Ok(PreferencesRead::Read(ref p)) if p.proxy().mode != ProxyMode::Klav
        )
    }

    /// Turns a new account's `proxy_tunnels` switch on right after signing
    /// up, as [`Self::start_with_mcp_gateway`] does for the gateway: the
    /// account has no other device and no proxy yet. Best effort and
    /// silent: an older server answers `404`.
    pub async fn start_with_proxy_tunnels(&mut self) {
        // Ignored: see above.
        let _ = self.turn_proxy_tunnels_on().await;
    }

    /// Turns the account's `pg_guard` switch on (ADR 0052 §10): the server
    /// then takes the `pg_*` claims, grants with a Postgres profile or SQL
    /// rules, and sealed statements, and `GET /v1/agent/me` advertises it
    /// to the proxy. Nothing turns it off. Only the request: the sheet that
    /// first asks the person to update every device is the client's
    /// ([`Self::may_hold_older_than_pg_guard`]). An older server answers
    /// `404`.
    pub async fn turn_pg_guard_on(&mut self) -> ClientResult<klav_proto::agent::PgGuardSwitch> {
        self.send_json(
            reqwest::Method::POST,
            "/v1/account/pg-guard",
            &serde_json::json!({}),
        )
        .await
    }

    /// Turns the account's `oauth_profiles` switch on (ADR 0059 §2): the
    /// server then takes `v: 8` grants with OAuth profiles and serves the
    /// OAuth state lease protocol. Nothing turns it off. Only the request:
    /// the sheet that first asks the person to update every device is the
    /// client's. An older server answers `404`.
    pub async fn turn_oauth_profiles_on(
        &mut self,
    ) -> ClientResult<klav_proto::agent::OAuthProfilesSwitch> {
        self.send_json(
            reqwest::Method::POST,
            "/v1/account/oauth-profiles",
            &serde_json::json!({}),
        )
        .await
    }

    /// Turns the account's `proxy_callers` switch on (ADR 0059 §5.1): the
    /// server then takes `v: 8` grants whose `callers` name orchestrator
    /// callers and checks their pause and standing on every caller access.
    /// Nothing turns it off. Only the request: the sheet that first asks
    /// the person to update every device is the client's. An older server
    /// answers `404`.
    pub async fn turn_proxy_callers_on(
        &mut self,
    ) -> ClientResult<klav_proto::agent::ProxyCallersSwitch> {
        self.send_json(
            reqwest::Method::POST,
            "/v1/account/proxy-callers",
            &serde_json::json!({}),
        )
        .await
    }

    /// Turns the account's `private_bridges` switch on (ADR 0058 §7): the
    /// server then takes grants `v: 7`, calls without an item and the
    /// bridge reports, and `GET /v1/agent/me` advertises it. Nothing turns
    /// it off. Only the request: the sheet that first asks the person to
    /// update every device is the client's. An older server answers `404`.
    pub async fn turn_private_bridges_on(
        &mut self,
    ) -> ClientResult<klav_proto::agent::PrivateBridgesSwitch> {
        self.send_json(
            reqwest::Method::POST,
            "/v1/account/private-bridges",
            &serde_json::json!({}),
        )
        .await
    }

    /// The account's `pg_guard` switch (ADR 0052 §10): `None` from a server
    /// older than the Postgres proxy (it answers `404`).
    pub async fn pg_guard_state(&self) -> ClientResult<Option<bool>> {
        let res = self
            .authed(
                reqwest::Method::GET,
                "/v1/account/pg-guard",
                &crate::api::Body::Empty,
            )
            .await;
        match res {
            Ok(res) => {
                let switch: klav_proto::agent::PgGuardSwitch = crate::api::json(res).await?;
                Ok(Some(switch.pg_guard))
            }
            Err(ClientError::Api { status: 404, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Turns the account's `sandbox_secret_requests` switch on (ADR 0053
    /// §9): the server then takes secret requests a credential proxy raises
    /// on behalf of a live sandbox, decisions with `attach_sandbox` and
    /// `v: 6` grants, and `GET /v1/agent/me` advertises it to the proxy.
    /// Nothing turns it off. Only the request: the sheet that first asks the
    /// person to update every device is the caller's
    /// ([`Self::may_hold_older_than_sandbox_secret_requests`]). An older
    /// server answers `404`.
    pub async fn turn_sandbox_secret_requests_on(
        &mut self,
    ) -> ClientResult<klav_proto::agent::SandboxSecretRequestsSwitch> {
        self.send_json(
            reqwest::Method::POST,
            "/v1/account/sandbox-secret-requests",
            &serde_json::json!({}),
        )
        .await
    }

    /// The account's `sandbox_secret_requests` switch (ADR 0053 §9): `None`
    /// from a server older than it (it answers `404`).
    pub async fn sandbox_secret_requests_state(&self) -> ClientResult<Option<bool>> {
        let res = self
            .authed(
                reqwest::Method::GET,
                "/v1/account/sandbox-secret-requests",
                &crate::api::Body::Empty,
            )
            .await;
        match res {
            Ok(res) => {
                let switch: klav_proto::agent::SandboxSecretRequestsSwitch =
                    crate::api::json(res).await?;
                Ok(Some(switch.sandbox_secret_requests))
            }
            Err(ClientError::Api { status: 404, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Whether the account may hold a Klav or a klav-proxy older than
    /// sandbox secret requests, which turning them on would break (ADR 0053
    /// §9): what [`Self::may_hold_older_than_pg_guard`] counts, Klav Cloud's
    /// proxy included. Fails closed.
    pub async fn may_hold_older_than_sandbox_secret_requests(&mut self) -> bool {
        if self.sync().await.is_err() {
            return true;
        }
        self.may_hold_older_than_sandbox_secret_requests_after_sync()
            .await
    }

    /// [`Self::may_hold_older_than_sandbox_secret_requests`] when the caller just synced.
    pub async fn may_hold_older_than_sandbox_secret_requests_after_sync(&self) -> bool {
        self.may_hold_older_than_pg_guard_after_sync().await
    }

    /// Whether the account's `pg_guard` switch is on. An older server is
    /// refused with a message that says so.
    pub async fn pg_guard_switch(&mut self) -> ClientResult<bool> {
        self.pg_guard_state().await?.ok_or_else(|| {
            ClientError::Invalid(
                "this Klav server is older than the Postgres proxy (ADR 0052): update the server before granting a Postgres profile".into(),
            )
        })
    }

    /// Whether the account may hold a Klav or a klav-proxy older than the
    /// Postgres proxy, which turning `pg_guard` on would break (ADR 0052
    /// §10): what [`Self::may_hold_older_than_proxy_tunnels`] counts, Klav
    /// Cloud's proxy included. Fails closed.
    pub async fn may_hold_older_than_pg_guard(&mut self) -> bool {
        if self.sync().await.is_err() {
            return true;
        }
        self.may_hold_older_than_pg_guard_after_sync().await
    }

    /// [`Self::may_hold_older_than_pg_guard`] when the caller just synced.
    pub async fn may_hold_older_than_pg_guard_after_sync(&self) -> bool {
        self.may_hold_older_than_proxy_tunnels_after_sync().await
    }

    /// The sealed blob of pending approval `id` (ADR 0052 §9.6: kind `0x29`,
    /// the exact SQL), as the server holds it, or `None` when it has none
    /// (an approval that needs none, or one already decided or expired,
    /// whose blob is deleted). The caller opens it with the account's
    /// identity and checks it against the approval's digest
    /// (`klav_core::crypto::pg::open_pg_statement`); nothing here trusts
    /// it.
    pub async fn approval_sealed_blob(
        &mut self,
        id: klav_core::ids::ApprovalId,
    ) -> ClientResult<Option<Vec<u8>>> {
        let res = self
            .authed(
                reqwest::Method::GET,
                &format!("/v1/approvals/{id}"),
                &crate::api::Body::Empty,
            )
            .await?;
        let info: klav_proto::agent::ApprovalInfo = crate::api::json(res).await?;
        if info.id != id {
            return Err(ClientError::Security(format!(
                "the server answered with another approval than {id}"
            )));
        }
        Ok(info.sealed_blob.map(klav_proto::Blob::into_bytes))
    }

    /// The exact SQL of pending approval `id` (ADR 0052 §9.6), opened from
    /// its sealed blob (kind `0x29`) with the account's identity and checked
    /// against the digest the person signs: `None` when the server holds no
    /// blob, [`SealedStatement::TooLarge`] for the marker of a statement over
    /// 64 KiB (the card offers only "Deny"). A blob that doesn't open, or
    /// whose statement isn't the approval's `pg_sql`, is a security error:
    /// the card shows the `security` card and nothing can be approved.
    pub async fn approval_sealed_statement(
        &mut self,
        id: klav_core::ids::ApprovalId,
    ) -> ClientResult<Option<SealedStatement>> {
        let res = self
            .authed(
                reqwest::Method::GET,
                &format!("/v1/approvals/{id}"),
                &crate::api::Body::Empty,
            )
            .await?;
        let info: klav_proto::agent::ApprovalInfo = crate::api::json(res).await?;
        if info.id != id {
            return Err(ClientError::Security(format!(
                "the server answered with another approval than {id}"
            )));
        }
        self.sealed_statement_of(&info)
    }

    /// [`Self::approval_sealed_statement`] for an approval already fetched:
    /// the one whose request the person signs, so the statement checked
    /// and the request signed come from the same answer.
    pub(crate) fn sealed_statement_of(
        &self,
        info: &klav_proto::agent::ApprovalInfo,
    ) -> ClientResult<Option<SealedStatement>> {
        let id = info.id;
        let request: klav_proto::agent::ApprovalRequest =
            serde_json::from_slice(info.request.as_bytes())
                .map_err(|e| ClientError::Corrupt(format!("approval {id}: {e}")))?;
        if request.approval_id != id || request.agent_id != info.agent_id {
            return Err(ClientError::Security(format!(
                "the server answered with another approval than {id}"
            )));
        }
        let Some(blob) = &info.sealed_blob else {
            return Ok(None);
        };
        use crate::pg_approval::SealedProblem;
        crate::pg_approval::open_checked(
            &self.identity,
            self.account.account_id,
            &request,
            blob.as_bytes(),
        )
        .map(Some)
        .map_err(|problem| {
            ClientError::Security(match problem {
                // Not a security card: this device must update to read it.
                SealedProblem::NewerFormat(version) => {
                    return ClientError::UnsupportedVersion(version);
                }
                SealedProblem::NoDigest => format!(
                    "approval {id} carries a sealed statement but no Postgres digest"
                ),
                SealedProblem::DoesNotOpen => {
                    format!("the sealed statement of approval {id} does not open")
                }
                SealedProblem::NotTheOne => format!(
                    "the sealed statement of approval {id} is not the one the approval names (pg_sql)"
                ),
            })
        })
    }

    /// What the card shows of approval `id`'s sealed statement (ADR 0052
    /// §9.6, T294): escaped for a terminal, or why it can only be denied.
    /// Never an error for a statement that is missing, too large or does
    /// not match: those are what the person must see.
    pub async fn approval_statement_view(
        &mut self,
        id: klav_core::ids::ApprovalId,
    ) -> ClientResult<SealedStatementView> {
        Ok(match self.approval_sealed_statement(id).await {
            Ok(Some(s)) => s.view(),
            Ok(None) => SealedStatementView::refused(SealedProblem::Missing),
            Err(ClientError::Security(_)) => SealedStatementView::refused(SealedProblem::Tampered),
            Err(e) => return Err(e),
        })
    }

    /// The account's proxy setting, its agent and what it holds.
    pub async fn proxy_status(&mut self) -> ClientResult<ProxyStatus> {
        self.sync().await?;
        self.proxy_status_after_sync().await
    }

    /// [`Self::proxy_status`] when the caller just synced. klavd uses this
    /// under a shared read hold after its refresh step, so the status's
    /// network round trips do not make local vault reads wait.
    pub async fn proxy_status_after_sync(&self) -> ClientResult<ProxyStatus> {
        let setting = self.preferences()?.proxy();
        let mut status = ProxyStatus {
            mode: setting.mode,
            agent_id: setting.agent_id,
            agent: None,
            credentials: Vec::new(),
            problems: Vec::new(),
            lost: Vec::new(),
            issuers: None,
            local_clients: Vec::new(),
            hosted: None,
            auth_none: Vec::new(),
        };
        let hosted_supported = cfg!(feature = "hosted-proxy");
        match (setting.mode, setting.agent_id) {
            (ProxyMode::Klav, _) if !hosted_supported => status
                .problems
                .push(crate::hosted_proxy::UNSUPPORTED.into()),
            (ProxyMode::Klav, None) => status.problems.push(
                "the account's setting names Klav Cloud's proxy without its agent: set it up again with `klav proxy use klav`".into(),
            ),
            (ProxyMode::Own | ProxyMode::Klav, Some(id)) => {
                let agents = self.agents().await?;
                match agents.iter().find(|a| a.id == id).cloned() {
                    Some(agent) => {
                        if agent.status != AgentStatus::Active
                            && agent.status != AgentStatus::Pending
                        {
                            status.problems.push(format!(
                                "the proxy's agent {:?} is {}: set another with `klav proxy use own`",
                                agent.name,
                                agent.status.as_str()
                            ));
                        }
                        if let Some(grant) = &agent.grant {
                            if !grant.projects.is_empty() {
                                status.problems.push(format!(
                                    "the proxy's agent {:?} holds whole projects: revoke it and pair a new proxy",
                                    agent.name
                                ));
                            }
                            status.credentials = grant
                                .items
                                .iter()
                                .map(|i| {
                                    credential_view(
                                        i.item_id,
                                        i.title.clone(),
                                        &grant.profiles,
                                        &grant.policy,
                                    )
                                })
                                .collect();
                            status.auth_none = auth_none_views(&grant.profiles, &grant.policy);
                        }
                        status.issuers = match (&agent.grant, &agent.grant_error) {
                            (Some(grant), _) => Some(issuer_views(id, &grant.issuers, &agents)),
                            // A grant this device cannot read: not known.
                            (None, Some(_)) => None,
                            (None, None) => Some(Vec::new()),
                        };
                        status.agent = Some(ProxyAgentView {
                            id: agent.id,
                            name: agent.name,
                            status: agent.status,
                            pairing_code: agent.pairing_code,
                            paused: agent.paused.is_some(),
                            last_seen_at: agent.last_seen_at,
                        });
                    }
                    None => status.problems.push(format!(
                        "the server no longer has the proxy's agent {id}: set another with `klav proxy use own`"
                    )),
                }
            }
            _ => {}
        }
        // Klav Cloud's proxy, checked now (ADR 0051 §6.3): never a reason
        // for the status to fail.
        #[cfg(feature = "hosted-proxy")]
        if status.mode == ProxyMode::Klav {
            status.hosted = Some(self.hosted_view(status.agent_id).await);
        }
        let usable = match status.mode {
            ProxyMode::Own => true,
            ProxyMode::Klav => hosted_supported,
            ProxyMode::None => false,
        };
        if !usable || !status.problems.is_empty() {
            status.lost = LOST_WITHOUT_PROXY.iter().map(|s| (*s).to_owned()).collect();
        }
        // The local MCP clients (ADR 0049 §3.2), from the grant as verified:
        // best effort, never a reason for the status to fail.
        if status.agent.is_some()
            && let Ok(ProxyGrant {
                payload: Some(payload),
                ..
            }) = self.current_proxy_after_sync().await
        {
            status.local_clients = local_client_views(&payload.local_clients);
        }
        Ok(status)
    }

    /// Checks `klav proxy use own <agent>` (`Some`) or `use none`.
    ///
    /// The new proxy must be pending or active, never revoked, and hold no
    /// whole project. A previous proxy that still holds credentials is
    /// revoked first (`klav agent revoke`): switching does not move them
    /// (ADR 0036 §3 asks for that; it comes with the apps' switch).
    ///
    /// Nothing in preferences an agent wrote is used: the commit replaces them
    /// whole with the setting chosen here, and the previous proxy is not
    /// known, so a warning says to check for one that still holds
    /// credentials.
    pub async fn prepare_proxy_use(
        &mut self,
        agent: Option<&str>,
    ) -> ClientResult<PreparedProxyUse> {
        self.sync().await?;
        let mut warnings = Vec::new();
        let (current, replaces) = match self.read_preferences()? {
            PreferencesRead::Read(p) => (Some(p.proxy()), Vec::new()),
            PreferencesRead::ByAgent(items) => (None, items),
        };
        let replaces_agent = replaces.first().map(|(_, agent)| *agent);
        if let Some(by) = replaces_agent {
            warnings.push(replace_warning(by));
        }
        if current.is_some_and(|c| c.mode == ProxyMode::None) {
            warnings.push(OLDER_CLIENTS_PREFERENCES.to_owned());
        }
        let (setting, name) = match agent {
            Some(wanted) => {
                let found = self.agent(wanted).await?;
                match found.status {
                    AgentStatus::Pending | AgentStatus::Active => {}
                    other => {
                        return Err(ClientError::Invalid(format!(
                            "agent {:?} is {}; it cannot be the credential proxy",
                            found.name,
                            other.as_str()
                        )));
                    }
                }
                if self.cache.revocations.contains_key(&found.id) {
                    return Err(ClientError::Security(format!(
                        "agent {:?} was revoked from this device; it is never the credential proxy",
                        found.name
                    )));
                }
                if found.grant.as_ref().is_some_and(|g| !g.projects.is_empty()) {
                    return Err(ClientError::Invalid(format!(
                        "agent {:?} holds the keys of whole projects; a credential proxy gets credentials one by one, so pair the proxy as a new agent (`klav-proxy init`)",
                        found.name
                    )));
                }
                (ProxySetting::own(found.id), Some(found.name))
            }
            None => (ProxySetting::NONE, None),
        };
        if let Some(old) = current
            .and_then(|c| c.agent_id)
            .filter(|old| Some(*old) != setting.agent_id)
        {
            let holding = self
                .agents()
                .await?
                .into_iter()
                .find(|a| a.id == old)
                .filter(|a| {
                    a.status == AgentStatus::Active
                        && a.grant.as_ref().is_some_and(|g| !g.items.is_empty())
                });
            if let Some(old) = holding {
                return Err(ClientError::Invalid(format!(
                    "the current proxy, {:?}, still holds credentials: revoke it first with `klav agent revoke {}` (that also changes the keys of what it held)",
                    old.name, old.id
                )));
            }
        }
        Ok(PreparedProxyUse {
            setting,
            replaces: replaces.into_iter().map(|(loc, _)| loc).collect(),
            agent: name,
            replaces_agent,
            warnings,
        })
    }

    /// Writes a setting checked by [`Self::prepare_proxy_use`].
    ///
    /// Then every issuer whose grant names another proxy is re-signed with
    /// no proxy (ADR 0036 §3): the person makes it an issuer of the new
    /// one. The setting stays written if a re-sign fails; running the same
    /// `use` again finishes them.
    pub async fn commit_proxy_use(
        &mut self,
        prepared: PreparedProxyUse,
    ) -> ClientResult<crate::issuers::IssuerResign> {
        let now = prepared.setting.agent_id;
        self.set_proxy_setting_replacing(prepared.setting, &prepared.replaces)
            .await?;
        self.resign_issuers(now).await
    }

    /// Checks `klav proxy grant <item>`: the account's proxy gets the item
    /// with `spec`'s profile and rules, added to what it holds (or
    /// replacing the item's profile and rules if it already holds it).
    ///
    /// `words` are the 6 words the person compared: needed when the proxy
    /// has no grant yet. With a grant this account signed, its key is the
    /// one the person already approved.
    pub async fn prepare_proxy_grant(
        &mut self,
        item: &str,
        spec: &ProxyCredentialSpec,
        check: PairingCheck<'_>,
    ) -> ClientResult<PreparedProxyChange> {
        let (grant, prepared) = self.build_proxy_grant(item, spec).await?;
        if let PairingCheck::Typed(words) = check {
            self.check_words(&grant, words)?;
        }
        Ok(prepared)
    }

    /// What [`Self::prepare_proxy_grant`] would sign, with every check but
    /// the words: the person compares the words this shows.
    pub async fn preview_proxy_grant(
        &mut self,
        item: &str,
        spec: &ProxyCredentialSpec,
    ) -> ClientResult<ProxyChangeView> {
        Ok(self.build_proxy_grant(item, spec).await?.1.view)
    }

    async fn build_proxy_grant(
        &mut self,
        item: &str,
        spec: &ProxyCredentialSpec,
    ) -> ClientResult<(ProxyGrant, PreparedProxyChange)> {
        let grant = self.current_proxy().await?;
        let loc = self.find_item(item)?;
        if klav_core::model::history::is_system_project(loc.vault, loc.project) {
            return Err(ClientError::Invalid(
                "items of Klav's own project cannot be granted".into(),
            ));
        }
        let summary = self.item_summary(loc)?;
        if summary.kind == klav_core::model::item::ItemKind::OAuth && spec.pg.is_none() {
            return Err(ClientError::Invalid(
                "an OAuth item cannot be granted as a plain credential profile: it is only usable through its OAuth profile, so its refresh token or client secret is never injected as a static Bearer token".into(),
            ));
        }
        // Granting is a future secret use: an expired credential is
        // expired/not found here even though its metadata remains available
        // for an owner edit that extends or clears the expiry (ADR 0056).
        self.open_item(loc)?;
        let (place, site) = place_and_site(&summary);
        let title = summary.title;
        // The proxy only knows a main secret for these two (spec §13.4):
        // anything else must name its field, or every call would fail.
        if spec.field.is_none()
            && spec.pg.is_none()
            && !matches!(
                summary.kind,
                klav_core::model::item::ItemKind::Login | klav_core::model::item::ItemKind::ApiKey
            )
        {
            return Err(ClientError::Invalid(format!(
                "{title:?} is neither a login nor an API key, so it has no main secret: name the field that holds the value with --field"
            )));
        }
        // Before any strip, `held_request`'s included: an item that dropped
        // out takes its profile from the issuers too, and that counts.
        let issuers_before = grant
            .payload
            .as_ref()
            .map(|p| p.issuers.clone())
            .unwrap_or_default();
        let (mut request, dropped) = self.held_request(&grant)?;
        // As for issuers: a local client keeps an MCP profile replaced
        // under the same name (ADR 0049 §3.2), so changing tool rules does
        // not cut the clients connected to it.
        let clients_before = request.local_clients.clone();
        let replaces = request.items.iter().any(|l| l.item == loc.item);
        strip_item(&mut request, loc.item);
        // A Postgres profile (ADR 0052 §7): its write item joins the grant
        // with it, and a Northflank addon reaches its database through
        // another, tunnel profile of the grant.
        let (profile, rules, write_loc) = match &spec.pg {
            None => {
                let (profile, rules) = credential_profile(loc.item, spec)?;
                (profile, rules, None)
            }
            Some(pg) => {
                let mut pg = pg.clone();
                if matches!(
                    self.item_summary(loc)?.kind,
                    klav_core::model::item::ItemKind::Database
                ) {
                    let item = self.open_item(loc)?;
                    derive_pg_from_database_item(&item, &mut pg);
                }
                if pg.user_field.is_empty() {
                    pg.user_field = "username".to_owned();
                }
                let pg = &pg;
                let write_loc = match pg.write_item.as_deref() {
                    None => None,
                    Some(w) => {
                        let w = self.find_item(w)?;
                        if w.item == loc.item {
                            return Err(ClientError::Invalid(
                                "--pg-write-item names the profile's own item: give it a second item, whose role may write".into(),
                            ));
                        }
                        if request.profiles.iter().any(|p| p.item_id == Some(w.item)) {
                            return Err(ClientError::Invalid(
                                "--pg-write-item names an item another profile of the proxy uses: give it an item of its own".into(),
                            ));
                        }
                        self.check_pg_item(w, &pg.user_field, "--pg-write-item")?;
                        strip_item(&mut request, w.item);
                        Some(w)
                    }
                };
                self.check_pg_item(loc, &pg.user_field, "the item")?;
                let via_hosts = match &pg.transport {
                    PgTransport::NorthflankAddon { profile: via, .. } => request
                        .profiles
                        .iter()
                        .find(|p| &p.name == via)
                        .and_then(|p| p.tunnel.as_ref())
                        .map(|t| t.hosts.clone())
                        .ok_or_else(|| {
                            ClientError::Invalid(format!(
                                "the Northflank addon transport opens its tunnel with the profile {via}, which the proxy does not hold as a tunnel profile: grant it first with `klav proxy grant ITEM --preset northflank --tunnels --tunnel-host HOST`"
                            ))
                        })?,
                    PgTransport::Direct { .. } | PgTransport::Bridge { .. } => Vec::new(),
                };
                let (profile, rules) =
                    pg_credential(loc.item, spec, pg, write_loc.map(|w| w.item), &via_hosts)?;
                (profile, rules, write_loc)
            }
        };
        request.items.push(loc);
        if let Some(w) = write_loc {
            request.items.push(w);
        }
        request.profiles.push(profile.clone());
        // A profile replaced under the same name stays the issuers'.
        let mut losses = keep_issuers(&mut request, issuers_before.clone());
        let agents = self.agents().await?;
        let mut warnings = Vec::new();
        // The issuers the person chose get it too, in this same grant.
        let revoked: Vec<AgentId> = spec
            .grant_to_issuers
            .iter()
            .copied()
            .filter(|id| self.cache.revocations.contains_key(id))
            .collect();
        let adding = add_profile_to_issuers(
            &mut request.issuers,
            &IssuersAsked {
                wanted: &spec.grant_to_issuers,
                proxy: grant.id,
                before: &issuers_before,
                agents: &agents,
                revoked: &revoked,
            },
            &profile.name,
            &mut losses,
            &mut warnings,
        )?;
        request.local_clients = clients_before.clone();
        keep_local_clients(&mut request);
        request.policy.rules.extend(rules);
        ensure_value_denies(&mut request.policy);
        // A bridge profile (ADR 0058 §3.1) names a target of one of the
        // grant's bridges: the bridge, or the target, joins the grant with
        // it when the grant does not list it yet (shown before presence).
        if let Some(target) = profile.bridge_target() {
            self.ensure_bridge_target(&grant, &mut request, &target, None, &mut warnings)
                .await?;
        }
        let issuers_losing = issuer_loss_warnings(&losses, &agents, &mut warnings);
        let local_clients_losing =
            local_client_loss_warnings(&clients_before, &request.local_clients, &mut warnings);
        // The MCP gateway (ADR 0049 §9): an MCP profile needs the server's
        // switch, which this turns on, and a `v: 4` grant, which an older
        // proxy refuses. Either needs the person's word that every device
        // and the proxy are updated, when the account may hold something
        // older: with this device alone and Klav Cloud's proxy, nothing can
        // break (amendment of 2026-11-27).
        let (turns_mcp_gateway_on, mcp_first) = if profile.mcp.is_some() {
            let on = self.mcp_gateway_switch().await?;
            let proxy_v4 = grant
                .payload
                .as_ref()
                .is_some_and(|p| p.v >= GRANT_PAYLOAD_VERSION_MCP);
            let mcp_first = (!on || !proxy_v4) && self.may_hold_older_than_mcp_gateway().await;
            (!on, mcp_first)
        } else {
            (false, false)
        };
        if mcp_first {
            warnings.push(OLDER_CLIENTS_MCP.to_owned());
        } else if turns_mcp_gateway_on {
            warnings.push(MCP_GATEWAY_TURNS_ON.to_owned());
        }
        // WebSocket tunnels (ADR 0052 §10): the same gate, with the
        // `proxy_tunnels` switch and a `v: 5` grant.
        let (turns_proxy_tunnels_on, tunnels_first) = if profile.tunnel.is_some() {
            let on = self.proxy_tunnels_switch().await?;
            let proxy_v5 = grant
                .payload
                .as_ref()
                .is_some_and(|p| p.v >= GRANT_PAYLOAD_VERSION_TUNNELS);
            let first = (!on || !proxy_v5) && self.may_hold_older_than_proxy_tunnels().await;
            (!on, first)
        } else {
            (false, false)
        };
        if tunnels_first {
            warnings.push(OLDER_CLIENTS_TUNNELS.to_owned());
        } else if turns_proxy_tunnels_on {
            warnings.push(PROXY_TUNNELS_TURNS_ON.to_owned());
        }
        if let Some(tunnel) = &profile.tunnel {
            for host in tunnel.hosts.iter().filter(|h| h.is_wildcard()) {
                warnings.push(wildcard_tunnel_warning(&host.to_string()));
            }
        }
        // The Postgres guard (ADR 0052 §10): the same gate, with the
        // `pg_guard` switch. A `v: 5` grant does not prove the proxy knows
        // Postgres profiles (tunnels make one too): only a grant that
        // already holds one does.
        let (turns_pg_guard_on, pg_first) = if let Some(pg) = &profile.pg {
            let on = self.pg_guard_switch().await?;
            let proxy_pg = grant
                .payload
                .as_ref()
                .is_some_and(|p| p.profiles.iter().any(|x| x.pg.is_some()));
            let first = (!on || !proxy_pg) && self.may_hold_older_than_pg_guard().await;
            warnings.push(PG_READS_SEE_WHAT_THE_ROLE_SEES.to_owned());
            if pg.write_item_id.is_none() {
                warnings.push(PG_ROLE_ADVICE.to_owned());
            }
            if pg.allow_cleartext_over_tls {
                warnings.push(
                    "--pg-cleartext: if the database asks for the password in cleartext, the proxy sends it, inside the TLS it verified. Move the role to SCRAM-SHA-256 instead when you can".into(),
                );
            }
            (!on, first)
        } else {
            (false, false)
        };
        if pg_first {
            warnings.push(OLDER_CLIENTS_PG.to_owned());
        } else if turns_pg_guard_on {
            warnings.push(PG_GUARD_TURNS_ON.to_owned());
        }
        // Private bridges (ADR 0058 §7): the same gate, with the
        // `private_bridges` switch and a `v: 7` grant.
        let (turns_private_bridges_on, bridges_first) = if profile.uses_bridges() {
            self.private_bridges_gate(grant.payload.as_ref()).await?
        } else {
            (false, false)
        };
        if bridges_first {
            warnings.push(crate::bridges::OLDER_CLIENTS_BRIDGES.to_owned());
        } else if turns_private_bridges_on {
            warnings.push(crate::bridges::PRIVATE_BRIDGES_TURNS_ON.to_owned());
        }
        if let Some(mcp) = &spec.mcp {
            warnings.extend(tool_warnings(mcp));
        }
        let issuers_keeping = issuers_keeping(&request, &profile.name, &agents, &adding);
        let issuers_adding = agent_names(&adding, &agents);
        if !issuers_keeping.is_empty() {
            warnings.push(format!(
                "{} keep{} the profile {}, with the rules above: {} sandboxes use it as this grant says",
                issuers_keeping.join(", "),
                if issuers_keeping.len() == 1 { "s" } else { "" },
                profile.name,
                if issuers_keeping.len() == 1 { "its" } else { "their" },
            ));
        }
        // The account's first per-item grant breaks older devices.
        let first_on_account = !agents.iter().any(|a| {
            a.grant
                .as_ref()
                .is_some_and(|g| !g.items.is_empty() || !g.profiles.is_empty())
        });
        if first_on_account {
            warnings.push(OLDER_CLIENTS.to_owned());
        }
        let hosts = proxy_hosts(&request.policy, loc.item);
        for host in &hosts {
            if let Some(provider) = hosting_provider(host) {
                warnings.push(format!(
                    "{host} belongs to {provider}, which also hosts apps: if klav-proxy runs on {provider}, this token could reach the proxy's own service and its key (ADR 0036 §11). Run the proxy elsewhere, or use a token that cannot reach the proxy's project"
                ));
            }
        }
        // Klav Cloud's proxy has no words to compare: its attestation,
        // checked again before the grant is uploaded, proves its keys
        // (ADR 0051 §6.1 step 4).
        let first = grant.payload.is_none() && !grant.hosted;
        let view = ProxyChangeView {
            agent_id: grant.id,
            agent: grant.name.clone(),
            first,
            pairing_code: grant.pairing_code.clone(),
            base_version: grant.payload.as_ref().map_or(0, |p| p.version),
            item_id: loc.item,
            title: title.clone(),
            place,
            site,
            holders: Vec::new(),
            credential: Some(credential_view(
                loc.item,
                title,
                std::slice::from_ref(&profile),
                &request.policy,
            )),
            replaces,
            dropped,
            warnings,
            first_on_account,
            reissue_only: false,
            issuers_losing,
            issuers_keeping,
            issuers_adding,
            local_clients_losing,
            turns_mcp_gateway_on,
            mcp_first,
            turns_proxy_tunnels_on,
            tunnels_first,
            turns_pg_guard_on,
            pg_first,
            turns_private_bridges_on,
            bridges_first,
        };
        check_candidate(&grant, &request)?;
        Ok((
            grant,
            PreparedProxyChange {
                view,
                request,
                profile: Some(profile.name),
                adding,
            },
        ))
    }

    /// Checks `klav proxy revoke <item>`: the proxy loses the item, its
    /// profile and its rules, and the item gets a new key when the change
    /// is committed (ADR 0036 §18). The last item is not taken away here:
    /// that is revoking the proxy (`klav agent revoke`).
    pub async fn prepare_proxy_revoke(&mut self, item: &str) -> ClientResult<PreparedProxyChange> {
        let grant = self.current_proxy().await?;
        let Some(payload) = &grant.payload else {
            return Err(ClientError::Invalid(format!(
                "the proxy {:?} holds no credentials",
                grant.name
            )));
        };
        // By the grant's own list first: a purged item is no longer found
        // by title, but its ID still names it.
        let wanted = item.trim();
        let id = match payload
            .items
            .iter()
            .find(|i| i.item_id.to_string() == wanted)
        {
            Some(i) => i.item_id,
            None => self.find_item(wanted)?.item,
        };
        if !payload.items.iter().any(|i| i.item_id == id) {
            // Taken away before, but a re-issue of the other agents that
            // hold it may have failed then: they cannot open it until they
            // get its new key. Running the revoke again finishes that.
            let holders = self.holders_of(&[id], Some(grant.id)).await?;
            if holders.is_empty() {
                return Err(ClientError::NotFound(format!(
                    "{wanted:?} among the credentials of the proxy {:?}, and no other agent holds it",
                    grant.name
                )));
            }
            let (title, place, site) = self.item_names(id);
            return Ok(PreparedProxyChange {
                view: ProxyChangeView {
                    agent_id: grant.id,
                    agent: grant.name.clone(),
                    first: false,
                    pairing_code: grant.pairing_code.clone(),
                    base_version: payload.version,
                    item_id: id,
                    title,
                    place,
                    site,
                    holders: holders.clone(),
                    credential: None,
                    replaces: false,
                    dropped: Vec::new(),
                    warnings: vec![format!(
                        "the proxy no longer holds it; this re-issues the grants of {}, which still name it",
                        holders
                            .iter()
                            .map(|h| format!("{h:?}"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )],
                    first_on_account: false,
                    reissue_only: true,
                    issuers_losing: Vec::new(),
                    issuers_keeping: Vec::new(),
                    issuers_adding: Vec::new(),
                    local_clients_losing: Vec::new(),
                    turns_mcp_gateway_on: false,
                    mcp_first: false,
                    turns_proxy_tunnels_on: false,
                    tunnels_first: false,
                    turns_pg_guard_on: false,
                    pg_first: false,
                    turns_private_bridges_on: false,
                    bridges_first: false,
                },
                request: ItemGrantRequest::default(),
                profile: None,
                adding: Vec::new(),
            });
        }
        let (title, place, site) = self.item_names(id);
        // Before any strip, as for a grant.
        let issuers_before = payload.issuers.clone();
        let (mut request, dropped) = self.held_request(&grant)?;
        let clients_before = request.local_clients.clone();
        strip_item(&mut request, id);
        let losses = keep_issuers(&mut request, issuers_before);
        let mut warnings = Vec::new();
        let local_clients_losing =
            local_client_loss_warnings(&clients_before, &request.local_clients, &mut warnings);
        let issuers_losing = if losses.is_empty() {
            Vec::new()
        } else {
            let agents = self.agents().await?;
            issuer_loss_warnings(&losses, &agents, &mut warnings)
        };
        if request.items.is_empty() {
            return Err(ClientError::Invalid(format!(
                "{:?} is the last credential of the proxy {:?}: revoke the proxy with `klav agent revoke {}`, which also changes the key of what it held",
                if title.is_empty() {
                    id.to_string()
                } else {
                    title
                },
                grant.name,
                grant.id
            )));
        }
        let view = ProxyChangeView {
            agent_id: grant.id,
            agent: grant.name.clone(),
            first: false,
            pairing_code: grant.pairing_code.clone(),
            base_version: payload.version,
            item_id: id,
            title,
            place,
            site,
            holders: Vec::new(),
            credential: None,
            replaces: false,
            dropped,
            warnings,
            first_on_account: false,
            reissue_only: false,
            issuers_losing,
            issuers_keeping: Vec::new(),
            issuers_adding: Vec::new(),
            local_clients_losing,
            turns_mcp_gateway_on: false,
            mcp_first: false,
            turns_proxy_tunnels_on: false,
            tunnels_first: false,
            turns_pg_guard_on: false,
            pg_first: false,
            turns_private_bridges_on: false,
            bridges_first: false,
        };
        check_candidate(&grant, &request)?;
        Ok(PreparedProxyChange {
            view,
            request,
            profile: None,
            adding: Vec::new(),
        })
    }

    /// Signs a change checked by [`Self::prepare_proxy_grant`] or
    /// [`Self::prepare_proxy_revoke`], if the proxy's grant is still the
    /// version it was built from. Items it no longer holds get a new key.
    pub async fn commit_proxy_change(
        &mut self,
        prepared: PreparedProxyChange,
    ) -> ClientResult<ItemGrantReport> {
        let PreparedProxyChange { view, request, .. } = prepared;
        if view.reissue_only {
            let agent = self.agent_view(view.agent_id).await?;
            let regrants = self
                .regrant_agents(&[], &[view.item_id], Some(view.agent_id))
                .await?;
            return Ok(ItemGrantReport {
                agent,
                granted: true,
                rekeyed: Vec::new(),
                failed: regrants.failure(),
                regranted: regrants.done,
                not_regranted: regrants.failed,
                pending: Vec::new(),
                unconfirmed: Vec::new(),
                to_reissue: Vec::new(),
                gone: Vec::new(),
                reissue_only: true,
            });
        }
        // After presence and before signing: the proxy reads the switch
        // to send tool claims, and a grant signed first would serve MCP
        // profiles with tool calls refused until it is on.
        if view.turns_mcp_gateway_on {
            self.turn_mcp_gateway_on().await?;
        }
        // The same for tunnels: the server takes no `v: 5` grant without
        // the switch (ADR 0052 §10).
        if view.turns_proxy_tunnels_on {
            self.turn_proxy_tunnels_on().await?;
        }
        // And for Postgres: the server takes no Postgres profile or SQL
        // rule without `pg_guard` (ADR 0052 §10).
        if view.turns_pg_guard_on {
            self.turn_pg_guard_on().await?;
        }
        // And for private bridges: the server takes no `v: 7` grant without
        // `private_bridges` (ADR 0058 §7).
        if view.turns_private_bridges_on {
            self.turn_private_bridges_on().await?;
        }
        self.grant_items_at(
            view.agent_id,
            request,
            &view.pairing_code,
            Some(view.base_version),
        )
        .await
    }

    /// Checks giving `profile`, which the proxy `grant` already has, to more
    /// of its issuers (ADR 0068 §8): their lists of profiles are the only
    /// thing that changes. The profile, its item, its rules and every limit
    /// stay as signed, so this can't re-point anything (T300).
    pub(crate) async fn prepare_profile_issuers(
        &mut self,
        grant: &ProxyGrant,
        profile: &str,
        wanted: &[AgentId],
    ) -> ClientResult<PreparedProfileIssuers> {
        let Some(payload) = grant.payload.clone() else {
            return Err(ClientError::Invalid(format!(
                "the proxy {:?} holds no credentials yet",
                grant.name
            )));
        };
        if !payload.profiles.iter().any(|p| p.name == profile) {
            return Err(ClientError::NotFound(format!(
                "profile {profile:?} on the proxy {:?}",
                grant.name
            )));
        }
        let agents = self.agents().await?;
        let revoked: Vec<AgentId> = wanted
            .iter()
            .copied()
            .filter(|id| self.cache.revocations.contains_key(id))
            .collect();
        let before = payload.issuers.clone();
        let mut next = payload;
        let mut warnings = Vec::new();
        let adding = add_profile_to_issuers(
            &mut next.issuers,
            &IssuersAsked {
                wanted,
                proxy: grant.id,
                before: &before,
                agents: &agents,
                revoked: &revoked,
            },
            profile,
            &mut [],
            &mut warnings,
        )?;
        Ok(PreparedProfileIssuers {
            proxy: grant.id,
            public: grant.public.clone(),
            next: (!adding.is_empty()).then_some(next),
            names: agent_names(wanted, &agents),
            warnings,
        })
    }

    /// Signs a change checked by [`Self::prepare_profile_issuers`]; nothing
    /// when every issuer had the profile already.
    pub(crate) async fn commit_profile_issuers(
        &mut self,
        prepared: PreparedProfileIssuers,
    ) -> ClientResult<()> {
        let Some(next) = prepared.next else {
            return Ok(());
        };
        let recipient = self
            .agent_recipient(prepared.proxy, &prepared.public)
            .await?;
        self.reissue_grant(prepared.proxy, &recipient, next).await?;
        Ok(())
    }

    /// The title, `Vault/Project` and site of `item`, empty if this device
    /// no longer sees it.
    fn item_names(&self, item: ItemId) -> (String, String, Option<String>) {
        match self
            .locate_item(item)
            .and_then(|loc| self.item_summary(loc).ok())
        {
            Some(summary) => {
                let (place, site) = place_and_site(&summary);
                (summary.title, place, site)
            }
            None => (String::new(), String::new(), None),
        }
    }

    /// One agent of the account, as the person sees it.
    async fn agent_view(&mut self, id: AgentId) -> ClientResult<crate::agents::AgentView> {
        self.agents()
            .await?
            .into_iter()
            .find(|a| a.id == id)
            .ok_or_else(|| ClientError::NotFound(format!("agent {id}")))
    }

    /// The account's proxy and its grant, opened (verified as this
    /// account's).
    pub(crate) async fn current_proxy(&mut self) -> ClientResult<ProxyGrant> {
        self.sync().await?;
        self.current_proxy_after_sync().await
    }

    /// [`Self::current_proxy`] when the caller just synced.
    pub(crate) async fn current_proxy_after_sync(&self) -> ClientResult<ProxyGrant> {
        let setting = self.preferences()?.proxy();
        let id = match (setting.mode, setting.agent_id) {
            (ProxyMode::Own, Some(id)) => id,
            (ProxyMode::Klav, Some(id)) if cfg!(feature = "hosted-proxy") => id,
            (ProxyMode::Klav, Some(_)) => {
                return Err(ClientError::Invalid(
                    crate::hosted_proxy::UNSUPPORTED.into(),
                ));
            }
            (ProxyMode::Klav, None) => {
                return Err(ClientError::Invalid(
                    "the account's setting names Klav Cloud's proxy without its agent: set it up again with `klav proxy use klav`".into(),
                ));
            }
            _ => {
                return Err(ClientError::Invalid(
                    "the account has no credential proxy: pair one with `klav-proxy init`, then run `klav proxy use own <agent>`".into(),
                ));
            }
        };
        if self.cache.revocations.contains_key(&id) {
            return Err(ClientError::Security(format!(
                "the proxy's agent {id} was revoked from this device; set another with `klav proxy use own`"
            )));
        }
        let info = self.agent_info(id).await?;
        match info.status {
            AgentStatus::Pending | AgentStatus::Active => {}
            other => {
                return Err(ClientError::Invalid(format!(
                    "the proxy's agent {:?} is {}; set another with `klav proxy use own`",
                    info.name,
                    other.as_str()
                )));
            }
        }
        let public =
            klav_core::crypto::identity::PublicIdentity::decode(info.public_identity.as_bytes())?;
        let payload = match &info.grant {
            Some(g) => Some(self.open_grant(id, &public, g)?),
            None => None,
        };
        if payload.as_ref().is_some_and(|p| !p.projects.is_empty()) {
            return Err(ClientError::Invalid(format!(
                "the proxy's agent {:?} holds the keys of whole projects; revoke it and pair the proxy as a new agent",
                info.name
            )));
        }
        Ok(ProxyGrant {
            id,
            name: info.name,
            pairing_code: klav_core::crypto::agent::pairing_code(&public),
            public,
            payload,
            hosted: setting.mode == ProxyMode::Klav,
        })
    }

    /// The proxy's current grant as a request (items it still has, their
    /// profiles and the policy as signed), and the items left out because
    /// this device no longer sees them (purged): their profiles and rule
    /// entries go too.
    pub(crate) fn held_request(
        &self,
        grant: &ProxyGrant,
    ) -> ClientResult<(ItemGrantRequest, Vec<ItemId>)> {
        let Some(payload) = &grant.payload else {
            return Ok((ItemGrantRequest::default(), Vec::new()));
        };
        let mut request = ItemGrantRequest {
            items: Vec::new(),
            profiles: payload.profiles.clone(),
            policy: payload.policy.clone(),
            issuers: payload.issuers.clone(),
            local_clients: payload.local_clients.clone(),
            bridges: payload.bridges.clone(),
            callers: payload.callers.clone(),
        };
        let mut gone = Vec::new();
        for GrantedItem {
            vault_id,
            project_id,
            item_id,
            ..
        } in &payload.items
        {
            match self.locate_item(*item_id) {
                Some(loc) if loc.vault == *vault_id && loc.project == *project_id => {
                    request.items.push(loc);
                }
                // Moved to another project: still granted where it was
                // signed, which `reshare_item` refuses; it drops out.
                _ => gone.push(*item_id),
            }
        }
        for id in &gone {
            strip_item(&mut request, *id);
        }
        Ok((request, gone))
    }

    /// An item a Postgres profile reads (ADR 0052 §7, amended by ADR 0054
    /// §4): a login, an API key or a database item, whose password field is
    /// the database password, with the field that holds the role name.
    fn check_pg_item(&self, loc: ItemLocation, user_field: &str, what: &str) -> ClientResult<()> {
        let item = self.open_item(loc)?;
        if !matches!(
            item.kind(),
            klav_core::model::item::ItemKind::Login
                | klav_core::model::item::ItemKind::ApiKey
                | klav_core::model::item::ItemKind::Database
        ) {
            return Err(ClientError::Invalid(format!(
                "{what} ({:?}) is neither a login, an API key nor a database item: a Postgres profile takes the password from the item's password field",
                item.title()
            )));
        }
        let has_role = item.field(user_field).is_some_and(
            |f| matches!(f.value(), klav_core::model::item::FieldValue::Plain(v) if !v.is_empty()),
        );
        if !has_role {
            return Err(ClientError::Invalid(format!(
                "{what} ({:?}) has no field {user_field:?} with the role name: --pg-user names the item's field (default username), not the role itself",
                item.title()
            )));
        }
        Ok(())
    }

    /// The words the person compared, when the proxy has no grant yet.
    pub(crate) fn check_words(&self, grant: &ProxyGrant, words: Option<&str>) -> ClientResult<()> {
        // Klav Cloud's proxy: its attestation stands for the words, and
        // `upload_grant` checks it again before anything leaves.
        if grant.payload.is_some() || grant.hosted {
            return Ok(());
        }
        match words {
            Some(w) if klav_core::crypto::agent::pairing_code_matches(&grant.public, w) => Ok(()),
            Some(_) => Err(ClientError::Security(format!(
                "the pairing words of the proxy {:?} do not match; do not grant it anything",
                grant.name
            ))),
            None => Err(ClientError::Invalid(format!(
                "the proxy {:?} has no credentials yet: compare its 6 pairing words first",
                grant.name
            ))),
        }
    }
}

/// A change to one local MCP client of the proxy's grant (ADR 0049 §3.2).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LocalClientChange {
    /// Add the client, or replace its profiles. `token_digest`: the
    /// digest of a new token, made with the proxy's ID by the caller, who
    /// keeps the token (none: keep the client's current one).
    Set {
        /// The MCP profiles it may use.
        profiles: Vec<String>,
        /// `SHA-256(tuple("klav/v1/proxy/local-client", proxy, token))`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token_digest: Option<Blob>,
    },
    /// Take the client out of the grant: its token stops working at the
    /// proxy's next grant refresh.
    Remove,
}

/// What a local client change will sign, shown before presence. Never a
/// token or a digest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalClientChangeView {
    /// The proxy's agent.
    pub agent_id: AgentId,
    /// Its name.
    pub agent: String,
    /// The grant version this change starts from.
    pub base_version: u64,
    /// The client's name (`claude-code`).
    pub name: String,
    /// Its profiles before (absent: a new client).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<Vec<String>>,
    /// Its profiles after (empty: removed).
    pub profiles: Vec<String>,
    /// Each of those profiles' MCP endpoint, as signed: the client's URL is
    /// `http://127.0.0.1:<port>/<profile><endpoint>`.
    pub endpoints: Vec<(String, String)>,
    /// A new token is signed: the old one, if any, stops working.
    pub new_token: bool,
    /// What the person should know before confirming.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// A local client change checked by [`Unlocked::prepare_local_client`],
/// ready to sign.
#[derive(Debug, Clone)]
pub struct PreparedLocalClientChange {
    view: LocalClientChangeView,
    request: ItemGrantRequest,
    pairing_code: String,
}

impl PreparedLocalClientChange {
    /// What it will sign.
    #[must_use]
    pub fn view(&self) -> &LocalClientChangeView {
        &self.view
    }
}

impl Unlocked {
    /// Checks a change to the local MCP client `name` of the account's
    /// proxy (ADR 0049 §3.2): every profile must be one of the grant's MCP
    /// profiles. With [`LocalClientChange::Set`] and no digest, the
    /// client's current token is kept; a new client needs one (a preview
    /// passes none and gets the same checks).
    pub async fn prepare_local_client(
        &mut self,
        name: &str,
        change: &LocalClientChange,
    ) -> ClientResult<PreparedLocalClientChange> {
        if !klav_core::policy::local_client_name_ok(name) {
            return Err(ClientError::Invalid(format!(
                "{name:?} is not a local client name: 1–32 of a-z, 0-9 and -"
            )));
        }
        let grant = self.current_proxy().await?;
        let Some(payload) = &grant.payload else {
            return Err(ClientError::Invalid(format!(
                "the proxy {:?} holds no credentials: grant it an MCP profile first (`klav proxy grant ITEM --profile NAME --mcp-url …`)",
                grant.name
            )));
        };
        let base_version = payload.version;
        let (mut request, _) = self.held_request(&grant)?;
        let before = request
            .local_clients
            .iter()
            .find(|c| c.name == name)
            .cloned();
        let mut warnings = Vec::new();
        let (profiles, new_token) = match change {
            LocalClientChange::Remove => {
                if before.is_none() {
                    return Err(ClientError::NotFound(format!(
                        "local client {name:?} in the grant of the proxy {:?}",
                        grant.name
                    )));
                }
                request.local_clients.retain(|c| c.name != name);
                (Vec::new(), false)
            }
            LocalClientChange::Set {
                profiles,
                token_digest,
            } => {
                let mut wanted: Vec<String> = Vec::new();
                for p in profiles {
                    let p = p.trim().to_owned();
                    if !wanted.contains(&p) {
                        wanted.push(p);
                    }
                }
                if wanted.is_empty() {
                    return Err(ClientError::Invalid(
                        "name the MCP profiles the client may use (--mcp maple)".into(),
                    ));
                }
                for p in &wanted {
                    if !request
                        .profiles
                        .iter()
                        .any(|q| q.name == *p && q.mcp.is_some())
                    {
                        let mcp: Vec<&str> = request
                            .profiles
                            .iter()
                            .filter(|q| q.mcp.is_some())
                            .map(|q| q.name.as_str())
                            .collect();
                        return Err(ClientError::Invalid(format!(
                            "{p:?} is not an MCP profile of the proxy {:?}{}",
                            grant.name,
                            if mcp.is_empty() {
                                ": it has none yet (`klav proxy grant ITEM --profile NAME --mcp-url …`)".to_owned()
                            } else {
                                format!(" (its MCP profiles: {})", mcp.join(", "))
                            }
                        )));
                    }
                }
                let digest = match (token_digest, &before) {
                    (Some(d), _) => d.clone(),
                    (None, Some(b)) => b.token_digest.clone(),
                    // A preview of a new client: a stand-in, for the checks.
                    (None, None) => Blob::new(vec![0u8; 32]),
                };
                let client = LocalClient {
                    name: name.to_owned(),
                    token_digest: digest,
                    profiles: wanted.clone(),
                };
                match request.local_clients.iter_mut().find(|c| c.name == name) {
                    Some(existing) => *existing = client,
                    None => request.local_clients.push(client),
                }
                let new_token = token_digest.is_some() || before.is_none();
                if new_token && before.is_some() {
                    warnings.push(format!(
                        "{name} gets a new token: the one in its configuration now stops working at the proxy's next grant refresh (30 s)"
                    ));
                }
                (wanted, new_token)
            }
        };
        let endpoints = profiles
            .iter()
            .filter_map(|p| {
                request
                    .profiles
                    .iter()
                    .find(|q| q.name == *p)
                    .and_then(|q| q.mcp.as_ref())
                    .map(|m| (p.clone(), m.endpoint.clone()))
            })
            .collect();
        check_candidate(&grant, &request)?;
        Ok(PreparedLocalClientChange {
            view: LocalClientChangeView {
                agent_id: grant.id,
                agent: grant.name.clone(),
                base_version,
                name: name.to_owned(),
                before: before.map(|b| b.profiles),
                profiles,
                endpoints,
                new_token,
                warnings,
            },
            request,
            pairing_code: grant.pairing_code,
        })
    }

    /// Signs a change checked by [`Self::prepare_local_client`], if the
    /// proxy's grant is still the version it was built from.
    pub async fn commit_local_client(
        &mut self,
        prepared: PreparedLocalClientChange,
    ) -> ClientResult<ItemGrantReport> {
        let PreparedLocalClientChange {
            view,
            request,
            pairing_code,
        } = prepared;
        self.grant_items_at(
            view.agent_id,
            request,
            &pairing_code,
            Some(view.base_version),
        )
        .await
    }
}

/// Checks the grant a change would sign, before any presence: the same
/// checks the signer makes, with a placeholder for each shared key.
pub(crate) fn check_candidate(grant: &ProxyGrant, request: &ItemGrantRequest) -> ClientResult<()> {
    let payload = GrantPayload {
        v: GRANT_PAYLOAD_VERSION_ITEMS,
        account_id: klav_core::ids::AccountId::generate(),
        agent_id: grant.id,
        version: grant.payload.as_ref().map_or(0, |p| p.version) + 1,
        issued_at: 0,
        policy: request.policy.clone(),
        projects: Vec::new(),
        items: request
            .items
            .iter()
            .map(|loc| GrantedItem {
                vault_id: loc.vault,
                owner_account_id: klav_core::ids::AccountId::generate(),
                project_id: loc.project,
                item_id: loc.item,
                shared_key: Blob::new(Vec::new()),
            })
            .collect(),
        profiles: request.profiles.clone(),
        issuers: request.issuers.clone(),
        sandbox: None,
        local_clients: request.local_clients.clone(),
        released: Vec::new(),
        bridges: request.bridges.clone(),
        callers: request.callers.clone(),
        bridge: None,
    };
    // The `v` the signer writes: 3 while issuers remain (a candidate
    // labelled 2 with issuers was refused before any re-grant of an item).
    let payload = GrantPayload {
        v: payload.version_after(GRANT_PAYLOAD_VERSION_ITEMS),
        ..payload
    };
    payload
        .policy
        .check_grantable()
        .map_err(|e| ClientError::Invalid(e.to_string()))?;
    payload.check_format().map_err(ClientError::Invalid)
}

/// The profile and the rules `spec` gives `item` in the proxy's grant,
/// exactly what [`Unlocked::prepare_proxy_grant`] signs for it. It checks
/// the upstream's form, the host (at most [`MAX_GRANT_HOST_LEN`] characters,
/// never `*` or an IP address), the header's and the field's lengths, that
/// there is at least one method and at most [`MAX_GRANT_METHODS`], and the
/// path prefixes' count and length. The payload's format, the profile's
/// name and the header's characters among it, is checked later, in
/// `check_candidate`, against the whole grant.
pub fn credential_profile(
    item: ItemId,
    spec: &ProxyCredentialSpec,
) -> ClientResult<(ProxyProfile, Vec<Rule>)> {
    let profile = ProxyProfile {
        name: spec.profile.clone(),
        item_id: Some(item),
        field: spec.field.clone(),
        header: spec.header.trim().to_ascii_lowercase(),
        prefix: spec.prefix.clone(),
        upstream: spec.upstream.clone(),
        rate_per_minute: spec.rate_per_minute,
        mcp: spec.mcp.as_ref().map(|m| McpProfile {
            endpoint: m.endpoint.clone(),
            headers: m.headers.clone(),
        }),
        tunnel: spec.tunnel.as_ref().map(tunnel_profile).transpose()?,
        // Postgres profiles come with `--preset postgres` (ADR 0052, layer 15).
        pg: None,
        oauth: None,
        caller_only: false,
        auth_none: false,
        bridge: spec.bridge.clone(),
        request_timeout_secs: spec.request_timeout_secs,
    };
    check_request_timeout(spec.request_timeout_secs)?;
    // ADR 0058 §3.1 (audit A5), before anything is signed: a credential
    // reaches a bridge target only over TLS the proxy terminates, so the
    // bridge host never sees it in clear. `klav-proto` and the server
    // refuse it again.
    if let Some(bridge) = &profile.bridge {
        if !bridge.tls.protects_credentials() {
            return Err(ClientError::Invalid(
                "a profile with a credential reaches its bridge target only over TLS the proxy terminates: --bridge-tls verify[:SNI] or pinned-spki:HEX[:SNI], never none (only --auth-none goes without TLS)".into(),
            ));
        }
        bridge
            .tls
            .check()
            .map_err(|e| ClientError::Invalid(e.to_string()))?;
        if !klav_core::bridge::bridge_target_name_ok(&bridge.target) {
            return Err(ClientError::Invalid(format!(
                "bridge target {:?}: 1–32 lower-case letters, digits or -, starting with a letter",
                bridge.target
            )));
        }
    }
    let (upstream_host, _) = profile.upstream_host().ok_or_else(|| {
        ClientError::Invalid(format!(
            "upstream {:?}: write it as https://host or https://host:port, without a path",
            spec.upstream
        ))
    })?;
    let mut rules = credential_rules(item, &upstream_host, spec)?;
    if let Some(mcp) = &spec.mcp {
        rules.extend(tool_rules(item, &rules, mcp)?);
    }
    if let (Some(tunnel), Some(spec_tunnel)) = (&profile.tunnel, &spec.tunnel) {
        if spec.mcp.is_some() {
            return Err(ClientError::Invalid(
                "an MCP profile forwards only its endpoint, never a tunnel: drop --tunnels".into(),
            ));
        }
        if let Some(host) = tunnel.hosts.iter().find(|h| h.matches(&upstream_host)) {
            return Err(ClientError::Invalid(format!(
                "tunnel host {host} names the upstream {upstream_host}: a tunnel host is never an API host"
            )));
        }
        rules.push(tunnel_rule(item, tunnel, spec_tunnel.ask)?);
    }
    Ok((profile, rules))
}

/// A signed request timeout (ADR 0058 §4): 1–600 seconds.
pub(crate) fn check_request_timeout(secs: Option<u64>) -> ClientResult<()> {
    if secs.is_some_and(|s| s == 0 || s > klav_proto::agent::MAX_REQUEST_TIMEOUT_SECS) {
        return Err(ClientError::Invalid(format!(
            "--request-timeout must be 1–{} seconds",
            klav_proto::agent::MAX_REQUEST_TIMEOUT_SECS
        )));
    }
    Ok(())
}

/// Fills the parts of a Postgres profile the caller left out from a
/// database item's structured fields (ADR 0054 §4). Explicit values win.
pub(crate) fn derive_pg_from_database_item(item: &klav_core::model::Item, pg: &mut PgSpec) {
    if item.kind() != klav_core::model::item::ItemKind::Database {
        return;
    }
    let text = |name: &str| {
        item.field(name).and_then(|field| match field.value() {
            klav_core::model::item::FieldValue::Plain(value) => {
                (!value.is_empty()).then(|| value.clone())
            }
            klav_core::model::item::FieldValue::Secret(value) => {
                (!value.expose().is_empty()).then(|| value.expose().to_owned())
            }
            klav_core::model::item::FieldValue::File(_) => None,
        })
    };
    if let PgTransport::Direct { host, port } = &mut pg.transport {
        if host.is_empty()
            && let Some(value) = text("host")
        {
            *host = value;
        }
        if *port == 0
            && let Some(value) = text("port").and_then(|v| v.parse::<u16>().ok())
        {
            *port = value;
        }
    }
    if pg.databases.is_empty()
        && let Some(database) = text("database")
    {
        pg.databases.push(database);
    }
    if pg.user_field.is_empty() {
        pg.user_field = "username".to_owned();
    }
}

/// A Postgres profile and its rules (ADR 0052 §7): the profile's `pg`
/// part, one session rule (allow `read`) and one rule for every other
/// class (ask, or deny with `--read-only`), on the database's host or, for
/// a Northflank addon, on `via_hosts`, the tunnel hosts of the profile
/// whose token opens the tunnel.
pub fn pg_credential(
    item: ItemId,
    spec: &ProxyCredentialSpec,
    pg: &PgSpec,
    write_item: Option<ItemId>,
    via_hosts: &[TunnelHost],
) -> ClientResult<(ProxyProfile, Vec<Rule>)> {
    if !spec.upstream.is_empty()
        || !spec.header.is_empty()
        || !spec.prefix.is_empty()
        || spec.field.is_some()
        || !spec.methods.is_empty()
        || !spec.path_prefixes.is_empty()
        || spec.ask
        || !spec.ask_methods.is_empty()
        || spec.rate_per_minute.is_some()
        || spec.mcp.is_some()
        || spec.tunnel.is_some()
        || spec.bridge.is_some()
        || spec.request_timeout_secs.is_some()
    {
        return Err(ClientError::Invalid(
            "a Postgres profile has no upstream, header, prefix, field, methods, paths, asks, rate, MCP, tunnel, bridge profile or request timeout (a database through a bridge names it in its transport): drop those flags".into(),
        ));
    }
    let transport = match &pg.transport {
        PgTransport::Direct { host, port } => {
            let host = klav_core::policy::normalize_host(host).ok_or_else(|| {
                ClientError::Invalid(format!("--pg-direct: {host:?} is not a host name"))
            })?;
            if klav_core::policy::is_ip_literal(&host) {
                return Err(ClientError::Invalid(
                    "--pg-direct: name the database's host, not an IP address (TLS checks the name)".into(),
                ));
            }
            if host.len() > MAX_GRANT_HOST_LEN {
                return Err(ClientError::Invalid(format!(
                    "--pg-direct: a host takes at most {MAX_GRANT_HOST_LEN} characters, so the confirmation can show it in full"
                )));
            }
            PgTransport::Direct { host, port: *port }
        }
        // ADR 0058 §2.4: the database's name is what the session rules
        // match and what `verify-full` checks; the bridge decides where the
        // bytes go. Never cleartext passwords over a bridge.
        PgTransport::Bridge {
            bridge_agent_id,
            target,
            host,
        } => {
            let host = klav_core::policy::normalize_host(host).ok_or_else(|| {
                ClientError::Invalid(format!("--pg-bridge-host: {host:?} is not a host name"))
            })?;
            if klav_core::policy::is_ip_literal(&host) || host.len() > MAX_GRANT_HOST_LEN {
                return Err(ClientError::Invalid(format!(
                    "--pg-bridge-host: name the database's host (not an IP address, at most {MAX_GRANT_HOST_LEN} characters): the rules match it and verify-full checks it"
                )));
            }
            if !klav_core::bridge::bridge_target_name_ok(target) {
                return Err(ClientError::Invalid(format!(
                    "bridge target {target:?}: 1–32 lower-case letters, digits or -, starting with a letter"
                )));
            }
            if pg.allow_cleartext {
                return Err(ClientError::Invalid(
                    "--pg-cleartext goes only with --pg-direct: never through a bridge".into(),
                ));
            }
            PgTransport::Bridge {
                bridge_agent_id: *bridge_agent_id,
                target: target.clone(),
                host,
            }
        }
        other => other.clone(),
    };
    if matches!(pg.tls, PgTls::PinnedSpki { .. })
        && !matches!(transport, PgTransport::Bridge { .. })
    {
        return Err(ClientError::Invalid(
            "--pg-tls pinned-spki goes only with a database through a private bridge (--bridge)"
                .into(),
        ));
    }
    let domains = match &transport {
        PgTransport::Direct { host, .. } => {
            vec![DomainPattern::parse(host).map_err(|e| ClientError::Invalid(e.to_string()))?]
        }
        PgTransport::NorthflankAddon { .. } => via_hosts
            .iter()
            .map(|h| {
                DomainPattern::parse(&h.to_string())
                    .map_err(|e| ClientError::Invalid(e.to_string()))
            })
            .collect::<ClientResult<Vec<_>>>()?,
        PgTransport::Bridge { host, .. } => {
            vec![DomainPattern::parse(host).map_err(|e| ClientError::Invalid(e.to_string()))?]
        }
    };
    let profile = ProxyProfile {
        name: spec.profile.clone(),
        item_id: Some(item),
        field: None,
        header: String::new(),
        prefix: String::new(),
        upstream: String::new(),
        rate_per_minute: None,
        mcp: None,
        tunnel: None,
        pg: Some(PgProfile {
            transport,
            databases: pg.databases.iter().map(|d| d.trim().to_owned()).collect(),
            user_field: pg.user_field.trim().to_owned(),
            tls: pg.tls,
            write_item_id: write_item,
            allow_cleartext_over_tls: pg.allow_cleartext,
        }),
        oauth: None,
        caller_only: false,
        auth_none: false,
        bridge: None,
        request_timeout_secs: None,
    };
    let rule = |effect, classes: Vec<SqlClass>| Rule {
        permission: Permission::Proxy,
        effect,
        scope: Scope {
            items: vec![item],
            domains: domains.clone(),
            sql_classes: classes,
            ..Scope::default()
        },
        expires_at: None,
        once: false,
        origin: None,
    };
    let others = vec![
        SqlClass::Write,
        SqlClass::Ddl,
        SqlClass::Admin,
        SqlClass::Unknown,
    ];
    let rules = vec![
        rule(Effect::Allow, vec![SqlClass::Read]),
        rule(
            if pg.read_only {
                Effect::Deny
            } else {
                Effect::Ask
            },
            others,
        ),
    ];
    Ok((profile, rules))
}

/// The tunnel part of a profile (ADR 0052 §2): 1–4 hosts, each once, and
/// the path prefix in full.
fn tunnel_profile(spec: &TunnelSpec) -> ClientResult<TunnelProfile> {
    let mut hosts: Vec<TunnelHost> = Vec::new();
    for text in &spec.hosts {
        let text = text.trim().trim_end_matches('.').to_ascii_lowercase();
        let host = TunnelHost::parse(&text)
            .map_err(|e| ClientError::Invalid(format!("--tunnel-host: {e}")))?;
        if host.to_string().len() > MAX_GRANT_HOST_LEN {
            return Err(ClientError::Invalid(format!(
                "--tunnel-host: a host takes at most {MAX_GRANT_HOST_LEN} characters, so the confirmation can show it in full"
            )));
        }
        if !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    if hosts.is_empty() {
        return Err(ClientError::Invalid(
            "a tunnel needs at least one --tunnel-host: the exact host the provider sends the WebSocket to".into(),
        ));
    }
    if hosts.len() > MAX_TUNNEL_HOSTS {
        return Err(ClientError::Invalid(format!(
            "a tunnel names at most {MAX_TUNNEL_HOSTS} hosts"
        )));
    }
    let path = if spec.path_prefix.trim().is_empty() {
        DEFAULT_TUNNEL_PATH_PREFIX
    } else {
        spec.path_prefix.trim()
    };
    let path_prefix = PathPrefix::parse(path)
        .map_err(|e| ClientError::Invalid(format!("tunnel path prefix {path:?}: {e}")))?;
    if path_prefix.as_str().len() > MAX_TUNNEL_PATH_PREFIX {
        return Err(ClientError::Invalid(format!(
            "the tunnel path prefix takes at most {MAX_TUNNEL_PATH_PREFIX} bytes"
        )));
    }
    Ok(TunnelProfile {
        hosts,
        path_prefix,
        idle_secs: None,
        max_secs: None,
    })
}

/// The one rule that lets a tunnel's handshakes through (ADR 0052 §3,
/// §5): `GET` on the tunnel hosts under the prefix, with `upgrades:
/// [websocket]`, allowed or asked.
fn tunnel_rule(item: ItemId, tunnel: &TunnelProfile, ask: bool) -> ClientResult<Rule> {
    let domains = tunnel
        .hosts
        .iter()
        .map(|h| {
            DomainPattern::parse(&h.to_string()).map_err(|e| ClientError::Invalid(e.to_string()))
        })
        .collect::<ClientResult<Vec<_>>>()?;
    Ok(Rule {
        permission: Permission::Proxy,
        effect: if ask { Effect::Ask } else { Effect::Allow },
        scope: Scope {
            items: vec![item],
            domains,
            methods: vec![
                HttpMethod::parse("GET").map_err(|e| ClientError::Invalid(e.to_string()))?,
            ],
            path_prefixes: vec![tunnel.path_prefix.clone()],
            upgrades: vec![Upgrade::Websocket],
            ..Scope::default()
        },
        expires_at: None,
        once: false,
        origin: None,
    })
}

/// The tool rules of an MCP profile (ADR 0049 §5.3): one rule per effect
/// that has patterns, on the profile's item, host and endpoint, for `POST`
/// (every `tools/call` is one). The display caps are applied here, so the
/// sheet shows every pattern it signs: at most
/// [`MAX_TOOL_PATTERNS_PER_RULE`] per rule, [`MAX_TOOL_PATTERNS_PER_PROFILE`]
/// in all, each of [`MAX_TOOL_PATTERN_LEN`] bytes at most.
fn tool_rules(item: ItemId, session: &[Rule], mcp: &McpSpec) -> ClientResult<Vec<Rule>> {
    let Some(first) = session.first() else {
        return Ok(Vec::new());
    };
    let mut rules = Vec::new();
    let mut total = 0;
    for (effect, list, flag) in [
        (Effect::Allow, &mcp.tools_allow, "--tools-allow"),
        (Effect::Ask, &mcp.tools_ask, "--tools-ask"),
        (Effect::Deny, &mcp.tools_deny, "--tools-deny"),
    ] {
        let mut patterns: Vec<ToolPattern> = Vec::new();
        for text in list {
            let text = text.trim();
            if text.len() > MAX_TOOL_PATTERN_LEN {
                return Err(ClientError::Invalid(format!(
                    "{flag}: a tool pattern takes at most {MAX_TOOL_PATTERN_LEN} bytes, so the confirmation can show it in full"
                )));
            }
            let pattern = ToolPattern::parse(text)
                .map_err(|e| ClientError::Invalid(format!("{flag}: {e}")))?;
            if !patterns.contains(&pattern) {
                patterns.push(pattern);
            }
        }
        if patterns.is_empty() {
            continue;
        }
        if patterns.len() > MAX_TOOL_PATTERNS_PER_RULE {
            return Err(ClientError::Invalid(format!(
                "{flag}: at most {MAX_TOOL_PATTERNS_PER_RULE} tool patterns per rule, so the confirmation can show them all: use broader prefixes (get_*)"
            )));
        }
        total += patterns.len();
        rules.push(Rule {
            permission: Permission::Proxy,
            effect,
            scope: Scope {
                items: vec![item],
                domains: first.scope.domains.clone(),
                methods: vec![
                    HttpMethod::parse("POST").map_err(|e| ClientError::Invalid(e.to_string()))?,
                ],
                path_prefixes: first.scope.path_prefixes.clone(),
                mcp_tools: patterns,
                ..Scope::default()
            },
            expires_at: None,
            once: false,
            origin: None,
        });
    }
    if total > MAX_TOOL_PATTERNS_PER_PROFILE {
        return Err(ClientError::Invalid(format!(
            "at most {MAX_TOOL_PATTERNS_PER_PROFILE} tool patterns per MCP profile, so the confirmation can show them all: use broader prefixes (get_*)"
        )));
    }
    if rules.len() > MAX_TOOL_RULES_PER_PROFILE {
        return Err(ClientError::Invalid(format!(
            "at most {MAX_TOOL_RULES_PER_PROFILE} tool rules per MCP profile"
        )));
    }
    Ok(rules)
}

/// Said when `--tools-allow` holds `*` (ADR 0049 §5.3).
pub const TOOLS_ALLOW_EVERY: &str = "--tools-allow * lets every tool through, also the ones the MCP server adds later; only --tools-deny and --tools-ask narrow it";

/// Said when an MCP profile neither allows nor asks for any tool.
pub const TOOLS_NONE: &str = "no tool is allowed or asked for (--tools-allow, --tools-ask): agents can connect and list nothing, and every tool call is refused";

/// Every warning [`tool_warnings`] gives. They name the CLI's `--tools-…`
/// options, so an app that shows the tool lanes leaves them out of its
/// review and says the same in its own words.
pub const TOOL_WARNINGS: [&str; 2] = [TOOLS_ALLOW_EVERY, TOOLS_NONE];

/// What the person should know about an MCP profile's tool rules before
/// signing (ADR 0049 §5.3).
pub fn tool_warnings(mcp: &McpSpec) -> Vec<String> {
    let mut warnings = Vec::new();
    if mcp.tools_allow.iter().any(|p| p.trim() == "*") {
        warnings.push(TOOLS_ALLOW_EVERY.to_owned());
    }
    if mcp.tools_allow.is_empty() && mcp.tools_ask.is_empty() {
        warnings.push(TOOLS_NONE.to_owned());
    }
    warnings
}

/// The local clients of a grant, as the person reads them.
fn local_client_views(clients: &[LocalClient]) -> Vec<LocalClientView> {
    clients
        .iter()
        .map(|c| LocalClientView {
            name: c.name.clone(),
            profiles: c.profiles.clone(),
        })
        .collect()
}

/// A warning per local client that loses a profile between `before` and
/// `after`; returns their names.
fn local_client_loss_warnings(
    before: &[LocalClient],
    after: &[LocalClient],
    warnings: &mut Vec<String>,
) -> Vec<String> {
    let mut names = Vec::new();
    for client in before {
        let kept = after.iter().find(|c| c.name == client.name);
        let gone: Vec<&str> = client
            .profiles
            .iter()
            .filter(|p| !kept.is_some_and(|k| k.profiles.contains(p)))
            .map(String::as_str)
            .collect();
        if gone.is_empty() {
            continue;
        }
        warnings.push(if kept.is_none() {
            format!(
                "the local client {} loses its only MCP profiles ({}) and its token stops working; `klav client disconnect {} --mcp` removes its entries",
                client.name,
                gone.join(", "),
                client.name
            )
        } else {
            format!(
                "the local client {} loses the MCP profile {}",
                client.name,
                gone.join(", ")
            )
        });
        names.push(client.name.clone());
    }
    names
}

/// The rules for one credential: `allow` (or `ask`) for its methods, hosts
/// and path prefixes, and `ask` for `ask_methods`. The most restrictive
/// rule that matches wins, so a method in both asks.
/// `Vault/Project` and the host of the first website of an item.
fn place_and_site(summary: &crate::session::ItemSummary) -> (String, Option<String>) {
    (
        format!("{}/{}", summary.vault, summary.project),
        summary
            .urls
            .iter()
            .find_map(|u| klav_core::site::item_host(u)),
    )
}

fn credential_rules(
    item: ItemId,
    upstream_host: &str,
    spec: &ProxyCredentialSpec,
) -> ClientResult<Vec<Rule>> {
    http_rules(vec![item], Vec::new(), upstream_host, spec)
}

/// The `proxy` rules of an HTTP profile: for its item (`items`), or, for a
/// profile without a credential (ADR 0058 §3.3), for its bridge target
/// (`bridge_targets`), never both.
pub(crate) fn http_rules(
    items: Vec<ItemId>,
    bridge_targets: Vec<klav_core::bridge::BridgeTargetRef>,
    upstream_host: &str,
    spec: &ProxyCredentialSpec,
) -> ClientResult<Vec<Rule>> {
    let invalid = |e: &dyn std::fmt::Display| ClientError::Invalid(e.to_string());
    // Mode (a) only connects to the upstream, so its host is the only one
    // a rule names. More hosts come with mode (b) (ADR 0036 §7).
    if upstream_host.len() > MAX_GRANT_HOST_LEN {
        return Err(ClientError::Invalid(format!(
            "the upstream's host is longer than {MAX_GRANT_HOST_LEN} characters, which the confirmation could not show in full"
        )));
    }
    if spec.header.trim().chars().count() > MAX_GRANT_HEADER_LEN
        || spec
            .field
            .as_ref()
            .is_some_and(|f| f.chars().count() > MAX_GRANT_HEADER_LEN)
    {
        return Err(ClientError::Invalid(format!(
            "the header and the field each take at most {MAX_GRANT_HEADER_LEN} characters, so the confirmation can show them in full"
        )));
    }
    let hosts = vec![DomainPattern::parse(upstream_host).map_err(|e| invalid(&e))?];
    if hosts.iter().any(|h| h.is_any() || h.is_ip_literal()) {
        return Err(ClientError::Invalid(
            "the credential's hosts are host names: never `*` or an IP address".into(),
        ));
    }
    let methods = |list: &[String]| -> ClientResult<Vec<HttpMethod>> {
        list.iter()
            .map(|m| HttpMethod::parse(&m.trim().to_ascii_uppercase()).map_err(|e| invalid(&e)))
            .collect()
    };
    let mut allowed = methods(&spec.methods)?;
    let mut asked = methods(&spec.ask_methods)?;
    allowed.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    allowed.dedup();
    asked.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    asked.dedup();
    let mut every: Vec<&str> = allowed
        .iter()
        .chain(&asked)
        .map(HttpMethod::as_str)
        .collect();
    every.sort_unstable();
    every.dedup();
    if every.len() > MAX_GRANT_METHODS {
        return Err(ClientError::Invalid(format!(
            "one credential carries at most {MAX_GRANT_METHODS} HTTP methods, so the confirmation can show them all: grant fewer"
        )));
    }
    if allowed.is_empty() && asked.is_empty() {
        return Err(ClientError::Invalid(
            "name the HTTP methods the credential may be used with (--method GET, --method POST…)"
                .into(),
        ));
    }
    if spec.path_prefixes.is_empty() {
        return Err(ClientError::Invalid(
            "name the paths the credential may be used on (--path-prefix /v1, or --path-prefix / for every path)".into(),
        ));
    }
    // An MCP profile reaches its endpoint and nothing else (ADR 0049
    // §2.1): the endpoint is its one path prefix, shown in full up to
    // the endpoint's own cap, and nothing asks by method (tools ask).
    if let Some(mcp) = &spec.mcp {
        if spec.ask || !asked.is_empty() {
            return Err(ClientError::Invalid(
                "an MCP profile asks per tool (--tools-ask), not per method: drop --ask and --ask-method".into(),
            ));
        }
        if spec.path_prefixes.len() != 1 || spec.path_prefixes[0].trim() != mcp.endpoint {
            return Err(ClientError::Invalid(
                "an MCP profile's only path is its endpoint (--mcp-url): drop --path-prefix".into(),
            ));
        }
        if mcp.endpoint.len() > klav_proto::agent::MAX_MCP_ENDPOINT
            || !klav_core::policy::is_canonical_path(&mcp.endpoint)
            || !shell_safe_path(&mcp.endpoint)
        {
            return Err(ClientError::Invalid(format!(
                "the MCP endpoint must be a canonical path of at most {} bytes, of letters, digits and / . _ - ~ only",
                klav_proto::agent::MAX_MCP_ENDPOINT
            )));
        }
    }
    let mut paths: Vec<PathPrefix> = spec
        .path_prefixes
        .iter()
        .map(|p| PathPrefix::parse(p.trim()).map_err(|e| invalid(&e)))
        .collect::<ClientResult<_>>()?;
    paths.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    paths.dedup_by(|a, b| a.as_str() == b.as_str());
    let path_len = if spec.mcp.is_some() {
        klav_proto::agent::MAX_MCP_ENDPOINT
    } else {
        MAX_GRANT_PATH_LEN
    };
    if paths.len() > MAX_GRANT_PATHS || paths.iter().any(|p| p.as_str().len() > path_len) {
        return Err(ClientError::Invalid(format!(
            "one credential carries at most {MAX_GRANT_PATHS} path prefixes of {MAX_GRANT_PATH_LEN} characters each, so the confirmation can show them in full: use fewer, broader prefixes"
        )));
    }
    let rule = |effect, methods: Vec<HttpMethod>| Rule {
        permission: Permission::Proxy,
        effect,
        scope: Scope {
            items: items.clone(),
            bridge_targets: bridge_targets.clone(),
            domains: hosts.clone(),
            methods,
            path_prefixes: paths.clone(),
            ..Scope::default()
        },
        expires_at: None,
        once: false,
        origin: None,
    };
    let mut rules = Vec::new();
    if !allowed.is_empty() {
        rules.push(rule(
            if spec.ask { Effect::Ask } else { Effect::Allow },
            allowed,
        ));
    }
    if !asked.is_empty() {
        rules.push(rule(Effect::Ask, asked));
    }
    Ok(rules)
}

/// Whether an MCP endpoint is written only with characters that need no
/// quoting in a shell line or a URL: `klav sandbox start` and `klav client
/// connect` put it in both.
pub fn shell_safe_path(path: &str) -> bool {
    path.starts_with('/')
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'~'))
}

/// Removes `item` from the request: the item, its profile, and its ID from
/// every rule; a rule left naming no item is dropped (an empty `items`
/// would apply to every item).
fn strip_item(request: &mut ItemGrantRequest, item: ItemId) {
    // A Postgres profile's write item (ADR 0052 §7) goes with the profile,
    // and a profile whose write item goes keeps only its read-only role.
    let writes: Vec<ItemId> = request
        .profiles
        .iter()
        .filter(|p| p.item_id == Some(item))
        .filter_map(|p| p.pg.as_ref().and_then(|pg| pg.write_item_id))
        .collect();
    for p in &mut request.profiles {
        if let Some(pg) = p.pg.as_mut().filter(|pg| pg.write_item_id == Some(item)) {
            pg.write_item_id = None;
        }
    }
    request
        .items
        .retain(|l| l.item != item && !writes.contains(&l.item));
    let gone: Vec<String> = request
        .profiles
        .iter()
        .filter(|p| p.item_id == Some(item))
        .map(|p| p.name.clone())
        .collect();
    request.profiles.retain(|p| p.item_id != Some(item));
    // An issuer loses the profiles that went with the item, and an issuer
    // left with none goes too: nothing it could start would work.
    for issuer in &mut request.issuers {
        issuer.profiles.retain(|p| !gone.contains(p));
    }
    request.issuers.retain(|i| !i.profiles.is_empty());
    request.policy.rules.retain_mut(|rule| {
        if !rule.scope.items.contains(&item) {
            return true;
        }
        rule.scope.items.retain(|i| *i != item);
        !rule.scope.items.is_empty()
    });
    keep_local_clients(request);
}

/// A local client keeps the profiles of the request that are still MCP
/// profiles (ADR 0049 §3.2), and a client left with none goes: the grant
/// would refuse it, and nothing it called would work.
pub(crate) fn keep_local_clients(request: &mut ItemGrantRequest) {
    let mcp: std::collections::HashSet<&str> = request
        .profiles
        .iter()
        .filter(|p| p.mcp.is_some())
        .map(|p| p.name.as_str())
        .collect();
    for client in &mut request.local_clients {
        client.profiles.retain(|p| mcp.contains(p.as_str()));
    }
    request.local_clients.retain(|c| !c.profiles.is_empty());
}

/// One issuer's loss in a change: its ID, the profiles it loses, and
/// whether it is left with none (and stops being an issuer).
type IssuerLoss = (AgentId, Vec<String>, bool);

/// Rebuilds the issuers from what they had `before`, keeping each profile
/// whose name the request still has: a profile replaced under the same
/// name stays theirs. An issuer left with none goes, since nothing it
/// could start would work. Returns what each issuer lost.
fn keep_issuers(
    request: &mut ItemGrantRequest,
    before: Vec<klav_proto::agent::SandboxIssuer>,
) -> Vec<IssuerLoss> {
    let names: std::collections::HashSet<String> =
        request.profiles.iter().map(|p| p.name.clone()).collect();
    let mut losses = Vec::new();
    request.issuers = before
        .into_iter()
        .filter_map(|mut issuer| {
            let gone: Vec<String> = issuer
                .profiles
                .iter()
                .filter(|p| !names.contains(*p))
                .cloned()
                .collect();
            issuer.profiles.retain(|p| names.contains(p));
            if !gone.is_empty() {
                losses.push((issuer.agent_id, gone, issuer.profiles.is_empty()));
            }
            (!issuer.profiles.is_empty()).then_some(issuer)
        })
        .collect();
    losses
}

/// The names of the issuers `request` leaves on `profile`, but those in
/// `adding`, which gain it with this grant.
fn issuers_keeping(
    request: &ItemGrantRequest,
    profile: &str,
    agents: &[crate::agents::AgentView],
    adding: &[AgentId],
) -> Vec<String> {
    let keeping: Vec<AgentId> = request
        .issuers
        .iter()
        .filter(|i| i.profiles.iter().any(|p| p == profile) && !adding.contains(&i.agent_id))
        .map(|i| i.agent_id)
        .collect();
    agent_names(&keeping, agents)
}

/// Each agent's name as the server lists it, or its ID when it no longer
/// does.
fn agent_names(ids: &[AgentId], agents: &[crate::agents::AgentView]) -> Vec<String> {
    ids.iter()
        .map(|id| {
            agents
                .iter()
                .find(|a| a.id == *id)
                .map_or_else(|| id.to_string(), |a| a.name.clone())
        })
        .collect()
}

/// The issuers a grant's `grant_to_issuers` asks for, and what each is
/// checked against.
struct IssuersAsked<'a> {
    /// The agent IDs asked for, in order (a repeat counts once).
    wanted: &'a [AgentId],
    /// The proxy whose grant this is.
    proxy: AgentId,
    /// Its issuers, as its signed grant lists them before this change.
    before: &'a [klav_proto::agent::SandboxIssuer],
    /// The account's agents, as the server lists them.
    agents: &'a [crate::agents::AgentView],
    /// Those asked for that were revoked from this device
    /// (`revocations.bin`): never again, whatever the server still says.
    revoked: &'a [AgentId],
}

/// Gives `profile` to the issuers `asked` wants, among the `issuers` a
/// grant signs (ADR 0036 §4): `klav proxy grant` with `grant_to_issuers`,
/// and a request answered with a profile the proxy has (ADR 0068 §8). At
/// most [`MAX_GRANT_TO_ISSUERS`], so `klavd`'s confirmation names each.
/// Each must be an issuer of the proxy's signed grant that the server
/// lists as active and this device never revoked; nothing here makes an
/// issuer or changes its identity, limits or opt-ins, and an issuer's own
/// grant (where its sandboxes reach the proxy) does not change. One that
/// gains it while paused, or whose own grant names no address for this
/// proxy, gets a warning: its sandboxes can't use it yet. One the request
/// already gives the profile to keeps it once; one left with no profile
/// by this grant (its only one replaced under another name) comes back
/// with this one, and no longer stops being an issuer. Returns the issuers
/// that gain it, in the order asked.
fn add_profile_to_issuers(
    issuers: &mut Vec<klav_proto::agent::SandboxIssuer>,
    asked: &IssuersAsked<'_>,
    profile: &str,
    losses: &mut [IssuerLoss],
    warnings: &mut Vec<String>,
) -> ClientResult<Vec<AgentId>> {
    let mut wanted: Vec<AgentId> = Vec::new();
    for id in asked.wanted {
        if !wanted.contains(id) {
            wanted.push(*id);
        }
    }
    if wanted.len() > MAX_GRANT_TO_ISSUERS {
        return Err(ClientError::Invalid(format!(
            "one grant gives its profile to at most {MAX_GRANT_TO_ISSUERS} sandbox issuers, so the confirmation can name each: give {profile} to the rest with `klav proxy issuer add`"
        )));
    }
    let mut adding = Vec::new();
    for id in wanted {
        let listed = asked.agents.iter().find(|a| a.id == id);
        let name = listed.map_or_else(|| id.to_string(), |a| format!("{:?}", a.name));
        if asked.revoked.contains(&id) {
            return Err(ClientError::Security(format!(
                "agent {name} was revoked from this device, so it can't get the profile {profile}"
            )));
        }
        let Some(signed) = asked.before.iter().find(|i| i.agent_id == id) else {
            return Err(ClientError::Invalid(format!(
                "agent {name} is not a sandbox issuer of the proxy, so it can't get the profile {profile} here: make it one with `klav proxy issuer add` first"
            )));
        };
        let issuer = match listed {
            Some(a) if a.status == AgentStatus::Active => a,
            Some(a) if a.status == AgentStatus::Pending => {
                return Err(ClientError::Invalid(format!(
                    "the sandbox issuer {name} is pending: finish making it an issuer with `klav proxy issuer add`, comparing its words, then give it the profile {profile}"
                )));
            }
            Some(a) => {
                return Err(ClientError::Invalid(format!(
                    "the sandbox issuer {name} is {}: only an active issuer can get the profile {profile}",
                    a.status.as_str()
                )));
            }
            None => {
                return Err(ClientError::Invalid(format!(
                    "the sandbox issuer {name} is no longer on the server: only an active issuer can get the profile {profile}"
                )));
            }
        };
        match issuers.iter_mut().find(|i| i.agent_id == id) {
            Some(held) if held.profiles.iter().any(|p| p == profile) => continue,
            Some(held) => {
                if held.profiles.len() >= MAX_ISSUER_PROFILES {
                    return Err(ClientError::Invalid(format!(
                        "the sandbox issuer {name} already has {MAX_ISSUER_PROFILES} profiles, the most one may have: take one away with `klav proxy issuer add` first"
                    )));
                }
                held.profiles.push(profile.to_owned());
            }
            None => {
                let mut back = signed.clone();
                back.profiles = vec![profile.to_owned()];
                issuers.push(back);
                for loss in losses.iter_mut().filter(|l| l.0 == id) {
                    loss.2 = false;
                }
            }
        }
        adding.push(id);
        if issuer.paused.is_some() {
            warnings.push(format!(
                "the sandbox issuer {name} is paused: it gets the profile {profile} with this grant, and its sandboxes can use it once you resume it"
            ));
        }
        if issuer_url(issuer, asked.proxy).is_none() {
            warnings.push(format!(
                "the sandbox issuer {name} has no address for this proxy in its own grant (`klav proxy use` clears it, or this device can't read that grant): it gets the profile {profile}, but its sandboxes can't reach the proxy until `klav proxy issuer add --url` gives it one"
            ));
        }
    }
    // In the signed grant's order: one that came back takes its place.
    issuers.sort_by_key(|i| {
        asked
            .before
            .iter()
            .position(|b| b.agent_id == i.agent_id)
            .unwrap_or(usize::MAX)
    });
    Ok(adding)
}

/// A warning per issuer that loses a profile; returns their names.
fn issuer_loss_warnings(
    losses: &[IssuerLoss],
    agents: &[crate::agents::AgentView],
    warnings: &mut Vec<String>,
) -> Vec<String> {
    losses
        .iter()
        .map(|(id, gone, none_left)| {
            let name = agents
                .iter()
                .find(|a| a.id == *id)
                .map_or_else(|| id.to_string(), |a| a.name.clone());
            let profiles = gone.join(", ");
            warnings.push(if *none_left {
                format!(
                    "{name} stops being a sandbox issuer: its only profiles ({profiles}) go away, and its sandboxes can no longer use them"
                )
            } else {
                format!(
                    "{name} loses the profile {profiles}: its sandboxes can no longer use it"
                )
            });
            name
        })
        .collect()
}

/// `reveal`, `inject` and `fill` denied, as every proxy grant must
/// (ADR 0036 §2): a rule that lets one through is replaced by a deny.
pub(crate) fn ensure_value_denies(policy: &mut Policy) {
    for permission in [Permission::Reveal, Permission::Inject, Permission::Fill] {
        policy
            .rules
            .retain(|r| r.permission != permission || r.effect == Effect::Deny);
        if !policy.rules.iter().any(|r| r.permission == permission) {
            policy.rules.push(Rule::new(permission, Effect::Deny));
        }
    }
}

/// The hosts the `proxy` rules let `item` reach.
fn proxy_hosts(policy: &Policy, item: ItemId) -> Vec<String> {
    let mut hosts: Vec<String> = policy
        .rules
        .iter()
        .filter(|r| r.permission == Permission::Proxy && r.effect != Effect::Deny)
        .filter(|r| r.scope.items.contains(&item))
        .flat_map(|r| r.scope.domains.iter().map(ToString::to_string))
        .collect();
    hosts.sort();
    hosts.dedup();
    hosts
}

/// The issuers of the proxy's verified grant, with the server's name and
/// state of each ([`ProxyIssuerView`]).
fn issuer_views(
    proxy_id: klav_core::ids::AgentId,
    issuers: &[klav_proto::agent::SandboxIssuer],
    agents: &[crate::agents::AgentView],
) -> Vec<ProxyIssuerView> {
    issuers
        .iter()
        .map(|i| {
            let listed = agents.iter().find(|a| a.id == i.agent_id);
            ProxyIssuerView {
                agent_id: i.agent_id,
                name: listed.map(|a| a.name.clone()),
                status: listed.map(|a| a.status),
                paused: listed.is_some_and(|a| a.paused.is_some()),
                profiles: i.profiles.clone(),
                max_ttl_secs: i.max_ttl_secs,
                max_live: i.max_live,
                url: listed.and_then(|a| issuer_url(a, proxy_id)),
                secret_requests: i.secret_requests,
            }
        })
        .collect()
}

/// Where the issuer's own verified grant tells it a sandbox reaches
/// `proxy_id`: none when this device cannot read that grant, or it names
/// no proxy (`klav proxy use` re-signs it so) or another one.
fn issuer_url(issuer: &crate::agents::AgentView, proxy_id: AgentId) -> Option<String> {
    issuer
        .grant
        .as_ref()
        .and_then(|g| g.sandbox.as_ref())
        .and_then(|s| s.proxy.as_ref())
        .filter(|p| p.agent_id == proxy_id)
        .map(|p| p.url.clone())
}

pub(crate) fn credential_view(
    item: ItemId,
    title: String,
    profiles: &[ProxyProfile],
    policy: &Policy,
) -> ProxyCredentialView {
    ProxyCredentialView {
        item_id: item,
        title,
        profile: profiles.iter().find(|p| p.item_id == Some(item)).cloned(),
        rules: policy
            .rules
            .iter()
            .filter(|r| r.permission == Permission::Proxy && r.scope.items.contains(&item))
            .map(rule_view)
            .collect(),
    }
}

/// The profiles without a credential (ADR 0058 §3.3), each with the rules
/// that name its bridge target.
pub(crate) fn auth_none_views(profiles: &[ProxyProfile], policy: &Policy) -> Vec<AuthNoneView> {
    profiles
        .iter()
        .filter(|p| p.auth_none)
        .map(|p| AuthNoneView {
            profile: p.clone(),
            rules: p
                .bridge_target()
                .map(|t| {
                    policy
                        .rules
                        .iter()
                        .filter(|r| {
                            r.permission == Permission::Proxy && r.scope.bridge_targets.contains(&t)
                        })
                        .map(rule_view)
                        .collect()
                })
                .unwrap_or_default(),
        })
        .collect()
}

/// A `proxy` rule as the person reads it.
pub(crate) fn rule_view(r: &Rule) -> ProxyRuleView {
    ProxyRuleView {
        effect: r.effect,
        methods: r
            .scope
            .methods
            .iter()
            .map(|m| m.as_str().to_owned())
            .collect(),
        hosts: r.scope.domains.iter().map(ToString::to_string).collect(),
        path_prefixes: r
            .scope
            .path_prefixes
            .iter()
            .map(|p| p.as_str().to_owned())
            .collect(),
        mcp_tools: r
            .scope
            .mcp_tools
            .iter()
            .map(|p| p.as_str().to_owned())
            .collect(),
        upgrades: r.scope.upgrades.iter().map(ToString::to_string).collect(),
        sql_classes: r.scope.sql_classes.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn database_text(item: &klav_core::model::Item, name: &str) -> String {
        match item.field(name).unwrap().value() {
            klav_core::model::item::FieldValue::Plain(value) => value.clone(),
            klav_core::model::item::FieldValue::Secret(value) => value.expose().to_owned(),
            klav_core::model::item::FieldValue::File(_) => String::new(),
        }
    }
    use klav_core::policy::{Request, Target, evaluate};

    fn spec() -> ProxyCredentialSpec {
        ProxyCredentialSpec {
            profile: "up".into(),
            upstream: "https://api.example.com".into(),
            header: "authorization".into(),
            prefix: "Bearer ".into(),
            methods: vec!["get".into(), "POST".into(), "DELETE".into()],
            path_prefixes: vec!["/v1".into()],
            ask_methods: vec!["DELETE".into(), "PATCH".into()],
            ..ProxyCredentialSpec::default()
        }
    }

    fn call(item: ItemId, method: &str, host: &str, path: &str) -> Request {
        Request {
            permission: Permission::Proxy,
            vault: Target {
                id: klav_core::ids::VaultId::generate(),
                name: String::new(),
            },
            project: Target {
                id: klav_core::ids::ProjectId::generate(),
                name: String::new(),
            },
            tags: Vec::new(),
            domain: Some(host.into()),
            item: Some(item),
            method: Some(method.into()),
            path: Some(path.into()),
            mcp_tool: None,
            upgrade: None,
            sql_class: None,
            now: 0,
            bridge_target: None,
        }
    }

    /// The proxy of the `grant_to_issuers` tests.
    const PROXY: AgentId = AgentId::from_bytes([9; 16]);

    /// An agent as the server lists it, its own grant telling its
    /// sandboxes where `PROXY` is.
    fn listed(id: AgentId, name: &str, status: AgentStatus) -> crate::agents::AgentView {
        let mut agent: crate::agents::AgentView = serde_json::from_value(serde_json::json!({
            "id": id,
            "name": name,
            "status": status,
            "pairing_code": "",
            "created_at": 0,
            "expires_at": 0,
        }))
        .expect("agent view");
        agent.grant = Some(crate::agents::GrantView {
            version: 1,
            issued_at: 0,
            projects: Vec::new(),
            items: Vec::new(),
            profiles: Vec::new(),
            policy: Policy::default(),
            v: 3,
            issuers: Vec::new(),
            bridges: Vec::new(),
            bridge: None,
            sandbox: Some(klav_proto::agent::IssuerGrant {
                proxy: Some(klav_proto::agent::SandboxProxy {
                    agent_id: PROXY,
                    public_identity: Blob::new(vec![6; 66]),
                    url: "tls://proxy.example:9443".into(),
                }),
            }),
        });
        agent
    }

    fn signed_issuer(id: AgentId, profiles: &[&str]) -> klav_proto::agent::SandboxIssuer {
        klav_proto::agent::SandboxIssuer {
            agent_id: id,
            public_identity: Blob::new(vec![5; 66]),
            profiles: profiles.iter().map(|p| (*p).to_owned()).collect(),
            max_ttl_secs: 4 * 3600,
            max_live: 7,
            secret_requests: true,
        }
    }

    /// `add_profile_to_issuers` for `PROXY`, with what it warns.
    fn give(
        request: &mut ItemGrantRequest,
        before: &[klav_proto::agent::SandboxIssuer],
        wanted: &[AgentId],
        agents: &[crate::agents::AgentView],
        revoked: &[AgentId],
        losses: &mut [IssuerLoss],
    ) -> (ClientResult<Vec<AgentId>>, Vec<String>) {
        let mut warnings = Vec::new();
        let asked = IssuersAsked {
            wanted,
            proxy: PROXY,
            before,
            agents,
            revoked,
        };
        let adding = add_profile_to_issuers(
            &mut request.issuers,
            &asked,
            "zenith",
            losses,
            &mut warnings,
        );
        (adding, warnings)
    }

    /// `grant_to_issuers` (ADR 0036 §4): each issuer gains the profile in
    /// the request the grant signs, keeping its identity, limits and
    /// opt-in; one that has it keeps it once; nobody else changes, and
    /// nothing is said about an active issuer its sandboxes can reach.
    #[test]
    fn grant_to_issuers_adds_the_profile_and_keeps_every_limit() {
        let t3 = AgentId::generate();
        let ci = AgentId::generate();
        let other = AgentId::generate();
        let before = vec![
            signed_issuer(t3, &["northflank"]),
            signed_issuer(ci, &["maple", "zenith"]),
            signed_issuer(other, &["northflank"]),
        ];
        let agents = [
            listed(t3, "t3-code", AgentStatus::Active),
            listed(ci, "ci", AgentStatus::Active),
            listed(other, "other", AgentStatus::Active),
        ];
        let mut request = ItemGrantRequest {
            issuers: before.clone(),
            ..ItemGrantRequest::default()
        };
        let mut losses = Vec::new();
        // Asked twice, and `ci` already has it: added once, to `t3` only.
        let (adding, warnings) = give(
            &mut request,
            &before,
            &[t3, ci, t3],
            &agents,
            &[],
            &mut losses,
        );
        assert_eq!(adding.expect("added"), [t3]);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(request.issuers[0].profiles, ["northflank", "zenith"]);
        assert_eq!(request.issuers[1].profiles, ["maple", "zenith"]);
        assert_eq!(request.issuers[2], before[2], "not asked: unchanged");
        for (now, was) in request.issuers.iter().zip(&before) {
            assert_eq!(now.agent_id, was.agent_id);
            assert_eq!(now.public_identity, was.public_identity);
            assert_eq!(now.max_ttl_secs, was.max_ttl_secs);
            assert_eq!(now.max_live, was.max_live);
            assert_eq!(now.secret_requests, was.secret_requests);
        }
        // Empty: the request is exactly what it was.
        let mut same = ItemGrantRequest {
            issuers: before.clone(),
            ..ItemGrantRequest::default()
        };
        let (none, warnings) = give(&mut same, &before, &[], &agents, &[], &mut losses);
        assert!(none.expect("nothing asked").is_empty());
        assert!(warnings.is_empty());
        assert_eq!(same.issuers, before);
    }

    /// Never a new issuer: an agent the proxy's grant doesn't list as one,
    /// an unknown ID, or one the server no longer lists as active is
    /// refused, and so is a seventh profile.
    #[test]
    fn grant_to_issuers_refuses_anyone_but_an_active_issuer() {
        let t3 = AgentId::generate();
        let coder = AgentId::generate();
        let pending = AgentId::generate();
        let revoked = AgentId::generate();
        let full = AgentId::generate();
        let before = vec![
            signed_issuer(t3, &["northflank"]),
            signed_issuer(pending, &["northflank"]),
            signed_issuer(revoked, &["northflank"]),
            signed_issuer(full, &["a", "b", "c", "d", "e", "f"]),
        ];
        let agents = [
            listed(t3, "t3-code", AgentStatus::Active),
            listed(coder, "claude-code", AgentStatus::Active),
            listed(pending, "half-done", AgentStatus::Pending),
            listed(revoked, "gone", AgentStatus::Revoked),
            listed(full, "full", AgentStatus::Active),
        ];
        let refused = |wanted: AgentId, needle: &str| {
            let mut request = ItemGrantRequest {
                issuers: before.clone(),
                ..ItemGrantRequest::default()
            };
            let (err, _) = give(
                &mut request,
                &before,
                &[t3, wanted],
                &agents,
                &[],
                &mut Vec::new(),
            );
            let err = err.expect_err("refused");
            let text = err.to_string();
            assert!(matches!(err, ClientError::Invalid(_)), "{text}");
            assert!(text.contains(needle), "{needle:?} in {text}");
        };
        refused(
            coder,
            "\"claude-code\" is not a sandbox issuer of the proxy",
        );
        refused(AgentId::generate(), "is not a sandbox issuer of the proxy");
        refused(pending, "\"half-done\" is pending");
        refused(revoked, "\"gone\" is revoked");
        refused(full, "already has 6 profiles");
    }

    /// An issuer revoked from this device (`revocations.bin`) never gets
    /// the profile, even while the server still lists it as active and the
    /// proxy's grant still names it; the request is left as it was.
    #[test]
    fn grant_to_issuers_refuses_an_issuer_revoked_from_this_device() {
        let t3 = AgentId::generate();
        let ci = AgentId::generate();
        let before = vec![
            signed_issuer(t3, &["northflank"]),
            signed_issuer(ci, &["maple"]),
        ];
        let agents = [
            listed(t3, "t3-code", AgentStatus::Active),
            listed(ci, "ci", AgentStatus::Active),
        ];
        let mut request = ItemGrantRequest {
            issuers: before.clone(),
            ..ItemGrantRequest::default()
        };
        let (err, _) = give(
            &mut request,
            &before,
            &[ci],
            &agents,
            &[ci],
            &mut Vec::new(),
        );
        let err = err.expect_err("revoked here");
        let text = err.to_string();
        assert!(matches!(err, ClientError::Security(_)), "{text}");
        assert!(
            text.contains("\"ci\" was revoked from this device"),
            "{text}"
        );
        assert_eq!(request.issuers, before, "nothing given");
    }

    /// At most `MAX_GRANT_TO_ISSUERS` issuers gain the profile in one
    /// grant, so `klavd`'s dialog names every one; repeats count once.
    #[test]
    fn grant_to_issuers_gives_the_profile_to_four_at_most() {
        let ids: Vec<AgentId> = (0..=MAX_GRANT_TO_ISSUERS)
            .map(|_| AgentId::generate())
            .collect();
        let before: Vec<_> = ids.iter().map(|id| signed_issuer(*id, &["nf"])).collect();
        let agents: Vec<_> = ids
            .iter()
            .enumerate()
            .map(|(n, id)| listed(*id, &format!("issuer-{n}"), AgentStatus::Active))
            .collect();
        let mut request = ItemGrantRequest {
            issuers: before.clone(),
            ..ItemGrantRequest::default()
        };
        let (err, _) = give(&mut request, &before, &ids, &agents, &[], &mut Vec::new());
        let err = err.expect_err("five");
        let text = err.to_string();
        assert!(matches!(err, ClientError::Invalid(_)), "{text}");
        assert!(text.contains("at most 4 sandbox issuers"), "{text}");
        assert_eq!(request.issuers, before, "nothing given");
        // Four, the first one asked twice: all four gain it.
        let mut four = ids[..MAX_GRANT_TO_ISSUERS].to_vec();
        four.push(ids[0]);
        let (adding, _) = give(&mut request, &before, &four, &agents, &[], &mut Vec::new());
        assert_eq!(adding.expect("four"), ids[..MAX_GRANT_TO_ISSUERS]);
    }

    /// An issuer that is paused, or whose own grant names no address for
    /// this proxy (`klav proxy use` re-signed it with `proxy: null`, or it
    /// names another proxy), still gains the profile, with a warning that
    /// its sandboxes can't use it yet.
    #[test]
    fn grant_to_issuers_warns_about_a_paused_or_unaddressed_issuer() {
        let paused = AgentId::generate();
        let cleared = AgentId::generate();
        let elsewhere = AgentId::generate();
        let before = vec![
            signed_issuer(paused, &["nf"]),
            signed_issuer(cleared, &["nf"]),
            signed_issuer(elsewhere, &["nf"]),
        ];
        let mut asleep = listed(paused, "asleep", AgentStatus::Active);
        asleep.paused = Some(klav_proto::agent::AgentPaused {
            scope: klav_proto::agent::PauseScope::Agent,
            since: 0,
            until: None,
        });
        let mut no_proxy = listed(cleared, "no-proxy", AgentStatus::Active);
        if let Some(sandbox) = no_proxy.grant.as_mut().and_then(|g| g.sandbox.as_mut()) {
            sandbox.proxy = None;
        }
        let mut other_proxy = listed(elsewhere, "other-proxy", AgentStatus::Active);
        if let Some(proxy) = other_proxy
            .grant
            .as_mut()
            .and_then(|g| g.sandbox.as_mut())
            .and_then(|s| s.proxy.as_mut())
        {
            proxy.agent_id = AgentId::generate();
        }
        let agents = [asleep, no_proxy, other_proxy];
        let mut request = ItemGrantRequest {
            issuers: before.clone(),
            ..ItemGrantRequest::default()
        };
        let (adding, warnings) = give(
            &mut request,
            &before,
            &[paused, cleared, elsewhere],
            &agents,
            &[],
            &mut Vec::new(),
        );
        assert_eq!(adding.expect("given"), [paused, cleared, elsewhere]);
        assert_eq!(warnings.len(), 3, "{warnings:?}");
        assert!(
            warnings[0].starts_with("the sandbox issuer \"asleep\" is paused"),
            "{warnings:?}"
        );
        for (warning, name) in warnings[1..].iter().zip(["no-proxy", "other-proxy"]) {
            assert!(
                warning.starts_with(&format!(
                    "the sandbox issuer {name:?} has no address for this proxy"
                )),
                "{warning}"
            );
        }
        // Asked again, with the profile now theirs: nothing changes or warns.
        let (again, warnings) = give(
            &mut request,
            &before,
            &[paused, cleared],
            &agents,
            &[],
            &mut Vec::new(),
        );
        assert!(again.expect("kept").is_empty());
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    /// `klav proxy status` and the apps: each issuer says whether a pause
    /// is in effect on it, and where its own grant reaches this proxy.
    #[test]
    fn issuer_views_say_paused_and_the_address() {
        let t3 = AgentId::generate();
        let ci = AgentId::generate();
        let mut asleep = listed(ci, "ci", AgentStatus::Active);
        asleep.paused = Some(klav_proto::agent::AgentPaused {
            scope: klav_proto::agent::PauseScope::All,
            since: 0,
            until: None,
        });
        let agents = [listed(t3, "t3-code", AgentStatus::Active), asleep];
        let views = issuer_views(
            PROXY,
            &[signed_issuer(t3, &["nf"]), signed_issuer(ci, &["nf"])],
            &agents,
        );
        assert!(!views[0].paused);
        assert!(views[1].paused);
        assert_eq!(views[0].url.as_deref(), Some("tls://proxy.example:9443"));
        // Another proxy's issuer has no address for this one.
        let other = issuer_views(AgentId::generate(), &[signed_issuer(t3, &["nf"])], &agents);
        assert_eq!(other[0].url, None);
        // Absent from an older `klavd`: not paused.
        let mut bytes = serde_json::to_value(&views[0]).unwrap();
        assert!(bytes.get("paused").is_none());
        bytes["paused"] = serde_json::json!(true);
        let back: ProxyIssuerView = serde_json::from_value(bytes).unwrap();
        assert!(back.paused);
    }

    /// An issuer whose only profile this grant renames would stop being
    /// one; asked for, it comes back in its place with the new name, and
    /// the loss no longer says it stops.
    #[test]
    fn grant_to_issuers_brings_back_an_issuer_a_rename_would_drop() {
        let t3 = AgentId::generate();
        let ci = AgentId::generate();
        let before = vec![signed_issuer(t3, &["nf"]), signed_issuer(ci, &["maple"])];
        let agents = [
            listed(t3, "t3-code", AgentStatus::Active),
            listed(ci, "ci", AgentStatus::Active),
        ];
        let mut request = ItemGrantRequest {
            profiles: vec![
                ProxyProfile {
                    name: "zenith".into(),
                    ..credential_profile(ItemId::generate(), &spec()).unwrap().0
                },
                ProxyProfile {
                    name: "maple".into(),
                    ..credential_profile(ItemId::generate(), &spec()).unwrap().0
                },
            ],
            ..ItemGrantRequest::default()
        };
        let mut losses = keep_issuers(&mut request, before.clone());
        assert_eq!(losses, [(t3, vec!["nf".to_owned()], true)]);
        assert_eq!(request.issuers.len(), 1, "t3 dropped");
        let (adding, _) = give(&mut request, &before, &[t3], &agents, &[], &mut losses);
        assert_eq!(adding.expect("added"), [t3]);
        assert_eq!(losses, [(t3, vec!["nf".to_owned()], false)]);
        assert_eq!(
            request
                .issuers
                .iter()
                .map(|i| i.agent_id)
                .collect::<Vec<_>>(),
            [t3, ci],
            "back in its place"
        );
        assert_eq!(request.issuers[0].profiles, ["zenith"]);
        assert_eq!(request.issuers[0].max_live, 7);
        assert!(request.issuers[0].secret_requests);
    }

    /// The spec's new field is absent from the bytes when empty, so an
    /// older `klavd` takes a spec without it; with it, the IDs travel.
    #[test]
    fn grant_to_issuers_is_absent_from_the_bytes_when_empty() {
        let plain = serde_json::to_value(spec()).unwrap();
        assert!(plain.get("grant_to_issuers").is_none());
        let back: ProxyCredentialSpec = serde_json::from_value(plain).unwrap();
        assert!(back.grant_to_issuers.is_empty());
        let t3 = AgentId::generate();
        let with = ProxyCredentialSpec {
            grant_to_issuers: vec![t3],
            ..spec()
        };
        let bytes = serde_json::to_value(&with).unwrap();
        assert_eq!(bytes["grant_to_issuers"], serde_json::json!([t3]));
        let back: ProxyCredentialSpec = serde_json::from_value(bytes).unwrap();
        assert_eq!(back.grant_to_issuers, [t3]);
    }

    /// Every preset the apps and the CLI offer is valid as written, before
    /// any flag changes it.
    #[test]
    fn the_proxy_presets_validate_with_their_written_shape() {
        assert_eq!(
            PROXY_PRESETS.iter().map(|p| p.name).collect::<Vec<_>>(),
            [
                "northflank",
                "maple",
                "anthropic",
                "openai",
                "github",
                "github-git"
            ]
        );
        for preset in PROXY_PRESETS {
            let item = ItemId::generate();
            let spec = ProxyCredentialSpec::from_preset(&preset);
            let (profile, rules) = credential_profile(item, &spec)
                .unwrap_or_else(|err| panic!("{}: {err}", preset.name));
            assert_eq!(profile.name, preset.profile);
            assert_eq!(profile.upstream, preset.upstream);
            assert_eq!(profile.header, preset.header);
            assert_eq!(profile.prefix, preset.prefix);
            assert!(!rules.is_empty(), "{}", preset.name);
        }
        let github = ProxyCredentialSpec::from_preset(&GITHUB_PRESET);
        assert_eq!(
            github.methods.len() + github.ask_methods.len(),
            MAX_GRANT_METHODS
        );
        let git = ProxyCredentialSpec::from_preset(&GITHUB_GIT_PRESET);
        assert_eq!(git.upstream, "https://github.com");
        assert_eq!(git.methods, ["GET", "POST"]);
        assert!(!git.ask && git.ask_methods.is_empty());
        assert_eq!(git.path_prefixes, ["/"]);
    }

    #[test]
    fn the_flags_give_the_effects_they_say() {
        let item = ItemId::generate();
        let other = ItemId::generate();
        let policy = Policy {
            rules: credential_rules(item, "api.example.com", &spec()).unwrap(),
            expires_at: None,
        };
        let effect = |r: &Request| evaluate(&policy, r).effect;
        assert_eq!(
            effect(&call(item, "GET", "api.example.com", "/v1/x")),
            Effect::Allow
        );
        assert_eq!(
            effect(&call(item, "POST", "api.example.com", "/v1")),
            Effect::Allow
        );
        // In both lists: the stricter one wins.
        assert_eq!(
            effect(&call(item, "DELETE", "api.example.com", "/v1/x")),
            Effect::Ask
        );
        // Only asked.
        assert_eq!(
            effect(&call(item, "PATCH", "api.example.com", "/v1/x")),
            Effect::Ask
        );
        // Outside: method, path, host, item.
        assert_eq!(
            effect(&call(item, "PUT", "api.example.com", "/v1/x")),
            Effect::Deny
        );
        assert_eq!(
            effect(&call(item, "GET", "api.example.com", "/v2")),
            Effect::Deny
        );
        assert_eq!(
            effect(&call(item, "GET", "evil.example.com", "/v1")),
            Effect::Deny
        );
        assert_eq!(
            effect(&call(other, "GET", "api.example.com", "/v1")),
            Effect::Deny
        );
        // `--ask`: everything asks.
        let all_ask = Policy {
            rules: credential_rules(
                item,
                "api.example.com",
                &ProxyCredentialSpec {
                    ask: true,
                    ask_methods: Vec::new(),
                    ..spec()
                },
            )
            .unwrap(),
            expires_at: None,
        };
        assert_eq!(
            evaluate(&all_ask, &call(item, "GET", "api.example.com", "/v1")).effect,
            Effect::Ask
        );
    }

    #[test]
    fn a_credential_needs_methods_paths_and_its_upstream_host() {
        let item = ItemId::generate();
        for bad in [
            ProxyCredentialSpec {
                methods: Vec::new(),
                ask_methods: Vec::new(),
                ..spec()
            },
            ProxyCredentialSpec {
                path_prefixes: Vec::new(),
                ..spec()
            },
        ] {
            assert!(credential_rules(item, "api.example.com", &bad).is_err());
        }
        // The upstream's host is the only host, and a name.
        for host in ["*", "10.0.0.1", &format!("{}.example.com", "a".repeat(60))] {
            assert!(credential_rules(item, host, &spec()).is_err(), "{host}");
        }
    }

    #[test]
    fn one_grant_carries_only_what_the_prompt_shows_in_full() {
        let item = ItemId::generate();
        let many = |n: usize| (0..n).map(|i| format!("/p{i}")).collect::<Vec<_>>();
        // At the caps: fine. Repeats count once.
        let at_caps = ProxyCredentialSpec {
            methods: vec!["GET".into(), "POST".into(), "GET".into()],
            ask_methods: vec!["DELETE".into(), "PATCH".into(), "POST".into()],
            path_prefixes: many(MAX_GRANT_PATHS),
            ..spec()
        };
        assert!(credential_rules(item, "api.example.com", &at_caps).is_ok());
        let long_names = ProxyCredentialSpec {
            header: "x".repeat(MAX_GRANT_HEADER_LEN),
            field: Some("é".repeat(MAX_GRANT_HEADER_LEN)),
            ..spec()
        };
        assert!(credential_rules(item, "api.example.com", &long_names).is_ok());
        for over in [
            ProxyCredentialSpec {
                methods: vec!["GET".into(), "POST".into(), "PUT".into()],
                ask_methods: vec!["DELETE".into(), "PATCH".into()],
                ..spec()
            },
            ProxyCredentialSpec {
                path_prefixes: many(MAX_GRANT_PATHS + 1),
                ..spec()
            },
            ProxyCredentialSpec {
                path_prefixes: vec![format!("/{}", "a".repeat(MAX_GRANT_PATH_LEN))],
                ..spec()
            },
            ProxyCredentialSpec {
                header: "x".repeat(MAX_GRANT_HEADER_LEN + 1),
                ..spec()
            },
            ProxyCredentialSpec {
                field: Some("é".repeat(MAX_GRANT_HEADER_LEN + 1)),
                ..spec()
            },
        ] {
            let err = credential_rules(item, "api.example.com", &over).unwrap_err();
            assert!(err.to_string().contains("at most"), "{err}");
        }
    }

    #[test]
    fn taking_an_item_away_never_leaves_a_rule_without_items() {
        let a = ItemId::generate();
        let b = ItemId::generate();
        let mut shared = credential_rules(a, "api.example.com", &spec()).unwrap();
        shared[0].scope.items.push(b);
        let mut request = ItemGrantRequest {
            items: Vec::new(),
            profiles: Vec::new(),
            issuers: Vec::new(),
            local_clients: Vec::new(),
            bridges: Vec::new(),
            policy: Policy {
                rules: shared
                    .into_iter()
                    .chain(credential_rules(b, "api.example.com", &spec()).unwrap())
                    .collect(),
                expires_at: None,
            },
            callers: Vec::new(),
        };
        ensure_value_denies(&mut request.policy);
        strip_item(&mut request, b);
        for rule in &request.policy.rules {
            if rule.permission == Permission::Proxy {
                assert_eq!(rule.scope.items, vec![a]);
            }
        }
        strip_item(&mut request, a);
        assert!(
            request
                .policy
                .rules
                .iter()
                .all(|r| r.permission != Permission::Proxy)
        );
        // The denies stay.
        assert_eq!(request.policy.rules.len(), 3);
    }

    #[test]
    fn a_rule_that_hands_out_values_is_replaced_by_a_deny() {
        let mut policy = Policy {
            rules: vec![Rule::new(Permission::Inject, Effect::Allow)],
            expires_at: None,
        };
        ensure_value_denies(&mut policy);
        for p in [Permission::Reveal, Permission::Inject, Permission::Fill] {
            let rules: Vec<_> = policy.rules.iter().filter(|r| r.permission == p).collect();
            assert_eq!(rules.len(), 1);
            assert_eq!(rules[0].effect, Effect::Deny);
        }
    }

    #[test]
    fn hosting_providers_are_named() {
        assert_eq!(hosting_provider("backboard.railway.com"), Some("Railway"));
        assert_eq!(hosting_provider("api.northflank.com"), Some("Northflank"));
        assert_eq!(hosting_provider("API.Fly.io."), Some("Fly.io"));
        assert_eq!(hosting_provider("notrailway.com"), None);
        assert_eq!(hosting_provider("api.github.com"), None);
    }

    fn mcp_spec(allow: &[&str], ask: &[&str], deny: &[&str]) -> ProxyCredentialSpec {
        let list = |l: &[&str]| l.iter().map(|p| (*p).to_owned()).collect();
        ProxyCredentialSpec {
            profile: "maple".into(),
            upstream: "https://api.maple.dev".into(),
            header: "authorization".into(),
            prefix: "Bearer ".into(),
            methods: vec!["POST".into(), "GET".into(), "DELETE".into()],
            path_prefixes: vec!["/mcp".into()],
            mcp: Some(McpSpec {
                endpoint: "/mcp".into(),
                headers: Vec::new(),
                tools_allow: list(allow),
                tools_ask: list(ask),
                tools_deny: list(deny),
            }),
            ..ProxyCredentialSpec::default()
        }
    }

    fn tool_call(item: ItemId, tool: &str) -> Request {
        Request {
            mcp_tool: Some(tool.into()),
            ..call(item, "POST", "api.maple.dev", "/mcp")
        }
    }

    /// ADR 0049 §5.3: the session rule never lets a tool call through,
    /// tool rules do what their effect says, the strictest wins, and a
    /// tool no rule names is denied.
    #[test]
    fn an_mcp_profile_signs_its_tool_rules_and_denies_the_rest() {
        let item = ItemId::generate();
        let spec = mcp_spec(
            &["get_*", "query_logs", "get_*"],
            &["delete_*"],
            &["get_api_key"],
        );
        let (profile, rules) = credential_profile(item, &spec).unwrap();
        assert_eq!(
            profile.mcp,
            Some(McpProfile {
                endpoint: "/mcp".into(),
                headers: Vec::new()
            })
        );
        // The session, then one rule per effect; repeats count once.
        assert_eq!(rules.len(), 4);
        assert!(rules[0].scope.mcp_tools.is_empty());
        assert_eq!(rules[1].scope.mcp_tools.len(), 2);
        let policy = Policy {
            rules,
            expires_at: None,
        };
        let effect = |r: &Request| evaluate(&policy, r).effect;
        assert_eq!(effect(&tool_call(item, "get_dashboard")), Effect::Allow);
        assert_eq!(effect(&tool_call(item, "query_logs")), Effect::Allow);
        assert_eq!(effect(&tool_call(item, "delete_dashboard")), Effect::Ask);
        assert_eq!(effect(&tool_call(item, "get_api_key")), Effect::Deny);
        assert_eq!(effect(&tool_call(item, "create_api_key")), Effect::Deny);
        // Case-sensitive: `Get_x` is not `get_*`.
        assert_eq!(effect(&tool_call(item, "Get_x")), Effect::Deny);
        // The session itself (initialize, tools/list) goes through.
        assert_eq!(
            effect(&call(item, "POST", "api.maple.dev", "/mcp")),
            Effect::Allow
        );
        // And the shape the grant checks: the endpoint only.
        assert_eq!(
            effect(&call(item, "GET", "api.maple.dev", "/.well-known/oauth")),
            Effect::Deny
        );
    }

    /// The display caps (ADR 0049 §5.3): every pattern the sheet shows, and
    /// never more; bad patterns and method asks are refused.
    #[test]
    fn tool_rules_keep_to_what_the_sheet_shows() {
        let item = ItemId::generate();
        let many = |n: usize, p: &str| (0..n).map(|i| format!("{p}{i}_*")).collect::<Vec<_>>();
        fn names(v: &[String]) -> Vec<&str> {
            v.iter().map(String::as_str).collect()
        }
        let at_cap = many(MAX_TOOL_PATTERNS_PER_RULE, "a");
        assert!(credential_profile(item, &mcp_spec(&names(&at_cap), &[], &[])).is_ok());
        let over = many(MAX_TOOL_PATTERNS_PER_RULE + 1, "a");
        let err = credential_profile(item, &mcp_spec(&names(&over), &[], &[])).unwrap_err();
        assert!(err.to_string().contains("per rule"), "{err}");
        let a = many(MAX_TOOL_PATTERNS_PER_RULE, "a");
        let b = many(MAX_TOOL_PATTERNS_PER_RULE, "b");
        let c = many(1, "c");
        let err =
            credential_profile(item, &mcp_spec(&names(&a), &names(&b), &names(&c))).unwrap_err();
        assert!(err.to_string().contains("per MCP profile"), "{err}");
        let long = format!("{}*", "a".repeat(MAX_TOOL_PATTERN_LEN));
        let err = credential_profile(item, &mcp_spec(&[&long], &[], &[])).unwrap_err();
        assert!(err.to_string().contains("at most"), "{err}");
        for bad in ["*_api_key", "get logs", "get_*_x", "q\u{202e}l", ""] {
            assert!(
                credential_profile(item, &mcp_spec(&[bad], &[], &[])).is_err(),
                "{bad:?}"
            );
        }
        let mut asks = mcp_spec(&["get_*"], &[], &[]);
        asks.ask_methods = vec!["DELETE".into()];
        assert!(credential_profile(item, &asks).is_err());
        let mut other_path = mcp_spec(&["get_*"], &[], &[]);
        other_path.path_prefixes = vec!["/".into()];
        assert!(credential_profile(item, &other_path).is_err());
        let mut shelly = mcp_spec(&["get_*"], &[], &[]);
        shelly.path_prefixes = vec!["/m$x".into()];
        shelly.mcp.as_mut().unwrap().endpoint = "/m$x".into();
        assert!(credential_profile(item, &shelly).is_err());
    }

    fn pg_spec(read_only: bool) -> ProxyCredentialSpec {
        ProxyCredentialSpec {
            profile: "app-db".into(),
            pg: Some(PgSpec {
                transport: PgTransport::Direct {
                    host: "DB.Example.com".into(),
                    port: 5432,
                },
                databases: vec!["app".into()],
                user_field: "username".into(),
                tls: PgTls::VerifyFull,
                write_item: None,
                allow_cleartext: false,
                read_only,
            }),
            ..ProxyCredentialSpec::default()
        }
    }

    /// ADR 0052 §7: `--preset postgres` allows reads and asks for every
    /// other class; `--read-only` denies them. Evaluated per class, as the
    /// proxy asks, never by the rules' shape.
    #[test]
    fn the_postgres_presets_give_the_effects_the_adr_says() {
        let item = ItemId::generate();
        for (read_only, others) in [(false, Effect::Ask), (true, Effect::Deny)] {
            let spec = pg_spec(read_only);
            let (profile, rules) =
                pg_credential(item, &spec, spec.pg.as_ref().unwrap(), None, &[]).unwrap();
            let pg = profile.pg.as_ref().expect("a Postgres profile");
            assert_eq!(
                pg.transport,
                PgTransport::Direct {
                    host: "db.example.com".into(),
                    port: 5432
                }
            );
            assert!(profile.header.is_empty() && profile.upstream.is_empty());
            let policy = Policy {
                rules,
                expires_at: None,
            };
            let effect = |class: SqlClass, host: &str| {
                let mut r = call(item, "GET", host, "/");
                r.method = None;
                r.path = None;
                r.sql_class = Some(class);
                evaluate(&policy, &r).effect
            };
            assert_eq!(effect(SqlClass::Read, "db.example.com"), Effect::Allow);
            for class in [
                SqlClass::Write,
                SqlClass::Ddl,
                SqlClass::Admin,
                SqlClass::Unknown,
            ] {
                assert_eq!(effect(class, "db.example.com"), others, "{class:?}");
            }
            assert_eq!(effect(SqlClass::Read, "other.example.com"), Effect::Deny);
            // An HTTP call on the same item is never let through.
            assert_eq!(
                evaluate(&policy, &call(item, "GET", "db.example.com", "/")).effect,
                Effect::Deny
            );
        }
    }

    #[test]
    fn a_postgres_profile_refuses_http_flags_and_ip_addresses() {
        let item = ItemId::generate();
        let mut spec = pg_spec(false);
        spec.header = "authorization".into();
        assert!(pg_credential(item, &spec, spec.pg.as_ref().unwrap(), None, &[]).is_err());
        let mut spec = pg_spec(false);
        spec.pg.as_mut().unwrap().transport = PgTransport::Direct {
            host: "10.0.0.5".into(),
            port: 5432,
        };
        assert!(pg_credential(item, &spec, spec.pg.as_ref().unwrap(), None, &[]).is_err());
        assert!(
            serde_json::to_value(ProxyCredentialSpec::default())
                .unwrap()
                .get("pg")
                .is_none()
        );
    }

    /// ADR 0054 §4: a database item fills only the parts of `klav proxy pg`
    /// the caller left out; an explicit host, port, database or user field
    /// wins, and the profile's secret stays the item's `password` field.
    #[test]
    fn a_database_item_derives_the_missing_postgres_profile_parts() {
        let mut item = klav_core::model::Item::from_template(
            klav_core::model::item::ItemKind::Database,
            "Production database",
        )
        .unwrap();
        for (name, value) in [
            ("host", "db.internal.example.com"),
            ("port", "5433"),
            ("database", "app"),
            ("username", "app_user"),
            ("password", "db-secret"),
        ] {
            item.field_mut(name).unwrap().set_value(value).unwrap();
        }
        let mut pg = PgSpec {
            transport: PgTransport::Direct {
                host: String::new(),
                port: 0,
            },
            databases: Vec::new(),
            user_field: String::new(),
            tls: PgTls::VerifyFull,
            write_item: None,
            allow_cleartext: false,
            read_only: true,
        };
        derive_pg_from_database_item(&item, &mut pg);
        assert_eq!(
            pg.transport,
            PgTransport::Direct {
                host: "db.internal.example.com".into(),
                port: 5433
            }
        );
        assert_eq!(pg.databases, ["app"]);
        assert_eq!(pg.user_field, "username");

        let mut explicit = PgSpec {
            transport: PgTransport::Direct {
                host: "explicit.example.com".into(),
                port: 15432,
            },
            databases: vec!["explicit_db".into()],
            user_field: "owner".into(),
            tls: PgTls::VerifyFull,
            write_item: None,
            allow_cleartext: false,
            read_only: true,
        };
        derive_pg_from_database_item(&item, &mut explicit);
        assert_eq!(
            explicit.transport,
            PgTransport::Direct {
                host: "explicit.example.com".into(),
                port: 15432
            }
        );
        assert_eq!(explicit.databases, ["explicit_db"]);
        assert_eq!(explicit.user_field, "owner");
        assert_eq!(database_text(&item, "password"), "db-secret");
    }

    /// Revoking a Postgres profile's item takes its write item with it, and
    /// revoking the write item leaves the profile its read-only role.
    #[test]
    fn a_write_item_goes_with_its_profile() {
        let (read, write) = (ItemId::generate(), ItemId::generate());
        let spec = pg_spec(false);
        let (profile, rules) =
            pg_credential(read, &spec, spec.pg.as_ref().unwrap(), Some(write), &[]).unwrap();
        let loc = |item| ItemLocation {
            vault: klav_core::ids::VaultId::generate(),
            project: klav_core::ids::ProjectId::generate(),
            item,
        };
        let request = ItemGrantRequest {
            items: vec![loc(read), loc(write)],
            profiles: vec![profile],
            policy: Policy {
                rules,
                expires_at: None,
            },
            ..ItemGrantRequest::default()
        };
        let mut both = request.clone();
        strip_item(&mut both, read);
        assert!(both.items.is_empty() && both.profiles.is_empty());
        let mut writes = request.clone();
        strip_item(&mut writes, write);
        assert_eq!(writes.items.len(), 1);
        assert_eq!(writes.profiles[0].pg.as_ref().unwrap().write_item_id, None);
    }

    /// T294: what the card shows of untrusted SQL.
    #[test]
    fn visible_sql_shows_every_character_a_terminal_could_hide() {
        assert_eq!(
            visible_sql(b"DELETE FROM t\nWHERE id = 1"),
            "DELETE FROM t\nWHERE id = 1"
        );
        assert_eq!(
            visible_sql("SELECT 1 /* \u{202E}evil */\t\r\u{200B}\u{2028}".as_bytes()),
            "SELECT 1 /* \\u{202E}evil */\\t\\r\\u{200B}\\u{2028}"
        );
        assert_eq!(visible_sql(b"a\\b"), "a\\\\b");
        assert_eq!(visible_sql(b"\x1b[2J"), "\\u{001B}[2J");
        assert_eq!(visible_sql(b"ok\xff\xfe!"), "ok\\xff\\xfe!");
        assert_eq!(visible_sql("\u{0085}".as_bytes()), "\\u{0085}");
    }

    /// A spec without `mcp` serializes as before, so an older `klavd`
    /// still takes it.
    #[test]
    fn a_spec_without_mcp_is_the_bytes_an_older_klavd_takes() {
        let json = serde_json::to_value(spec()).unwrap();
        assert!(json.get("mcp").is_none(), "{json}");
        assert_eq!(tool_warnings(&McpSpec::default()), [TOOLS_NONE]);
        let every = McpSpec {
            tools_allow: vec!["*".into()],
            ..McpSpec::default()
        };
        assert_eq!(tool_warnings(&every), [TOOLS_ALLOW_EVERY]);
    }

    fn tunnel_spec(hosts: &[&str], ask: bool) -> ProxyCredentialSpec {
        ProxyCredentialSpec {
            methods: vec!["GET".into()],
            ask_methods: Vec::new(),
            tunnel: Some(TunnelSpec {
                hosts: hosts.iter().map(|h| (*h).to_owned()).collect(),
                path_prefix: String::new(),
                ask,
            }),
            ..spec()
        }
    }

    /// `--tunnels` signs one rule: `GET` with `upgrades: [websocket]` on
    /// the tunnel hosts under `/tunnel`, allowed (or asked with
    /// `--tunnels-ask`). It lets no plain call reach a tunnel host, and no
    /// handshake reach the API host (ADR 0052 §3).
    #[test]
    fn tunnels_sign_one_upgrade_rule_on_their_hosts() {
        let item = ItemId::generate();
        for (ask, want) in [(false, Effect::Allow), (true, Effect::Ask)] {
            let (profile, rules) =
                credential_profile(item, &tunnel_spec(&["tunnel.example.net"], ask)).unwrap();
            let tunnel = profile.tunnel.as_ref().expect("tunnel");
            assert_eq!(tunnel.path_prefix.as_str(), DEFAULT_TUNNEL_PATH_PREFIX);
            assert_eq!(tunnel.hosts.len(), 1);
            let upgrade: Vec<&Rule> = rules.iter().filter(|r| r.scope.uses_upgrades()).collect();
            assert_eq!(upgrade.len(), 1);
            assert_eq!(upgrade[0].effect, want);
            let policy = Policy {
                rules: rules.clone(),
                expires_at: None,
            };
            let handshake = |host: &str, path: &str| Request {
                upgrade: Some(Upgrade::Websocket),
                ..call(item, "GET", host, path)
            };
            assert_eq!(
                evaluate(
                    &policy,
                    &handshake("tunnel.example.net", "/tunnel/projects/p")
                )
                .effect,
                want
            );
            assert_eq!(
                evaluate(&policy, &handshake("tunnel.example.net", "/other")).effect,
                Effect::Deny
            );
            assert_eq!(
                evaluate(&policy, &handshake("api.example.com", "/v1/x")).effect,
                Effect::Deny
            );
            assert_eq!(
                evaluate(
                    &policy,
                    &call(item, "GET", "tunnel.example.net", "/tunnel/x")
                )
                .effect,
                Effect::Deny
            );
            assert_eq!(
                evaluate(&policy, &call(item, "GET", "api.example.com", "/v1/x")).effect,
                Effect::Allow
            );
        }
    }

    /// Hosts are checked before anything is signed: none, too many, the
    /// upstream's, a bad one, or with an MCP profile.
    #[test]
    fn tunnel_hosts_are_refused_before_signing() {
        let item = ItemId::generate();
        let refused = |spec: ProxyCredentialSpec, says: &str| {
            let err = credential_profile(item, &spec).unwrap_err().to_string();
            assert!(err.contains(says), "{err}");
        };
        refused(tunnel_spec(&[], false), "at least one --tunnel-host");
        refused(
            tunnel_spec(
                &[
                    "a.example.net",
                    "b.example.net",
                    "c.example.net",
                    "d.example.net",
                    "e.example.net",
                ],
                false,
            ),
            "at most 4",
        );
        refused(
            tunnel_spec(&["api.example.com"], false),
            "never an API host",
        );
        refused(tunnel_spec(&["*.example.com"], false), "never an API host");
        refused(tunnel_spec(&["not a host"], false), "--tunnel-host");
        let mut mcp = tunnel_spec(&["tunnel.example.net"], false);
        mcp.path_prefixes = vec!["/mcp".into()];
        mcp.mcp = Some(McpSpec {
            endpoint: "/mcp".into(),
            tools_allow: vec!["get_*".into()],
            ..McpSpec::default()
        });
        refused(mcp, "never a tunnel");
        // The same host twice is one host.
        let (profile, _) = credential_profile(
            item,
            &tunnel_spec(&["tunnel.example.net", "TUNNEL.example.net"], false),
        )
        .unwrap();
        assert_eq!(profile.tunnel.unwrap().hosts.len(), 1);
    }

    /// A spec without `tunnel` serializes as before, so an older `klavd`
    /// still takes it, and the warning for a wildcard names it.
    #[test]
    fn a_spec_without_tunnel_is_the_bytes_an_older_klavd_takes() {
        let json = serde_json::to_value(spec()).unwrap();
        assert!(json.get("tunnel").is_none(), "{json}");
        let with = serde_json::to_value(tunnel_spec(&["t.example.net"], false)).unwrap();
        assert_eq!(
            with["tunnel"],
            serde_json::json!({"hosts": ["t.example.net"]})
        );
        assert!(wildcard_tunnel_warning("*.example.net").contains("*.example.net is a wildcard"));
    }

    /// A re-grant keeps the clients on the profiles that stay MCP
    /// profiles, and says who loses what.
    #[test]
    fn local_clients_lose_only_the_profiles_that_go() {
        let client = |name: &str, profiles: &[&str]| LocalClient {
            name: name.into(),
            token_digest: Blob::new(vec![1; 32]),
            profiles: profiles.iter().map(|p| (*p).to_owned()).collect(),
        };
        let before = vec![
            client("claude-code", &["maple", "linear"]),
            client("cursor", &["linear"]),
        ];
        let after = vec![client("claude-code", &["maple"])];
        let mut warnings = Vec::new();
        let names = local_client_loss_warnings(&before, &after, &mut warnings);
        assert_eq!(names, ["claude-code", "cursor"]);
        assert!(
            warnings[0].contains("loses the MCP profile linear"),
            "{warnings:?}"
        );
        assert!(warnings[1].contains("token stops working"), "{warnings:?}");
    }
}

/// What [`Unlocked::approval_sealed_statement`] found in an approval's sealed
/// blob (ADR 0052 §9.6).
#[derive(Debug)]
pub enum SealedStatement {
    /// The statement, checked against the approval's `pg_sql`.
    Opened(klav_core::crypto::pg::OpenedPgStatement),
    /// Over 64 KiB, never sealed: shown as "too large", deny only.
    TooLarge,
}

impl SealedStatement {
    /// What the card shows of it.
    #[must_use]
    pub fn view(&self) -> SealedStatementView {
        match self {
            Self::TooLarge => SealedStatementView::refused(SealedProblem::TooLarge),
            Self::Opened(s) => SealedStatementView {
                problem: None,
                database: Some(s.database().to_owned()),
                statement: Some(visible_sql(s.statement())),
                length: s.statement().len(),
                params: s
                    .params()
                    .iter()
                    .zip(s.param_formats().iter().copied().chain(std::iter::repeat(
                        s.param_formats().first().copied().unwrap_or(0),
                    )))
                    .map(|(p, format)| match p {
                        None => "NULL".to_owned(),
                        Some(bytes) if format == 1 => format!(
                            "binary, {} bytes: {}",
                            bytes.len(),
                            bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
                        ),
                        Some(bytes) => visible_sql(bytes),
                    })
                    .collect(),
            },
        }
    }
}

/// Why a statement's approval can only be denied (ADR 0052 §9.6, T292,
/// risk 119).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SealedProblem {
    /// Over 64 KiB with its parameters: the card cannot show it whole.
    TooLarge,
    /// The sealed statement does not open, or is not the one the approval's
    /// digest names: shown as a security card.
    Tampered,
    /// The server holds no sealed statement for it.
    Missing,
}

impl SealedProblem {
    /// What the card says.
    #[must_use]
    pub fn text(self) -> &'static str {
        match self {
            Self::TooLarge => {
                "too large to show (over 64 KiB with its parameters): it can only be denied"
            }
            Self::Tampered => {
                "SECURITY: the sealed statement does not open or is not the one this approval names (its digest differs). Deny it, and do not approve anything from this proxy until you know why"
            }
            Self::Missing => {
                "the server holds no sealed statement for it, so the exact SQL cannot be shown: it can only be denied"
            }
        }
    }
}

/// A statement as the card shows it (ADR 0052 §9.6): every character a
/// terminal could hide, reorder or act on made visible ([`visible_sql`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedStatementView {
    /// Why it can only be denied, if so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<SealedProblem>,
    /// The database.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    /// The exact statement, escaped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statement: Option<String>,
    /// Its length in bytes, as sent.
    #[serde(default)]
    pub length: usize,
    /// Its parameters, escaped (`NULL`, text, or binary as hex).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub params: Vec<String>,
}

impl SealedStatementView {
    fn refused(problem: SealedProblem) -> Self {
        Self {
            problem: Some(problem),
            database: None,
            statement: None,
            length: 0,
            params: Vec::new(),
        }
    }
}

/// `bytes` (SQL or a parameter, as the agent sent it) made safe to show in
/// a terminal (T294): new lines kept; a backslash doubled; every control,
/// format (bidi overrides, zero-width marks), line or paragraph separator
/// character shown as `\u{XXXX}` (tab and carriage return as `\t`, `\r`);
/// and each byte that is not UTF-8 as `\xNN`. Nothing is dropped or cut.
#[must_use]
pub fn visible_sql(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut rest = bytes;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(text) => {
                push_visible(&mut out, text);
                break;
            }
            Err(e) => {
                let (good, bad) = rest.split_at(e.valid_up_to());
                push_visible(&mut out, std::str::from_utf8(good).unwrap_or_default());
                let n = e.error_len().unwrap_or(bad.len());
                for b in &bad[..n] {
                    out.push_str(&format!("\\x{b:02x}"));
                }
                rest = &bad[n..];
            }
        }
    }
    out
}

fn push_visible(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '\n' => out.push('\n'),
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if klav_core::text::is_hidden(c) => {
                out.push_str(&format!("\\u{{{:04X}}}", u32::from(c)));
            }
            c => out.push(c),
        }
    }
}
