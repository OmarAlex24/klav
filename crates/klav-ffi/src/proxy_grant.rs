//! «Share a credential…» in the Mac's Development › Sandboxes (ADR 0036
//! §2, §7, §14; ADR 0051 §6.1): the account's credential proxy, what it
//! holds, the presets, and granting it one credential through `klavd`.
//!
//! Every check is `klav-client`'s, run by `klavd` exactly as for `klav
//! proxy grant`: the preview (`proxy_grant_preview`) builds the grant and
//! says what it signs, and the grant (`proxy_grant`) builds it again,
//! refuses if it no longer matches what was shown (the grant's version,
//! the item, a pending proxy's words), refuses the account's first per-item
//! grant or first MCP profile without the person's word that every device
//! is updated, asks for Touch ID (or takes the master password), and, for
//! Klav Cloud's proxy, verifies a fresh attestation before it wraps
//! anything. Nothing here checks anything itself, and nothing crossing is
//! a secret: names, hosts, methods, paths, tool patterns and the proxy's
//! six words.

use klav_client::item_grants::ItemGrantReport;
use klav_client::proxy_admin::{
    McpSpec, PROXY_PRESETS, ProxyChangeView, ProxyCredentialSpec, ProxyPreset, ProxyStatus,
    TOOL_WARNINGS,
};
use klav_core::ids::AgentId;
use klav_core::model::preferences::ProxyMode;
use klav_core::policy::Effect;
use klav_proto::agent::AgentStatus;
use klav_proto::agent::McpHeader;

use crate::error::{KlavError, KlavResult};
use crate::hosted::HostedProxyInfo;
use crate::proxy_issuer::ProxyIssuerRowInfo;

/// How a credential goes through the proxy, as the sheet fills it in: a
/// preset's, or the person's own. Becomes a [`ProxyCredentialSpec`] with
/// no per-call ask and the default rate; with `mcp`, an MCP profile.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ProxyGrantSpecInput {
    /// Profile name: the first segment of the proxy's local URL.
    pub profile: String,
    /// `https://host[:port]`.
    pub upstream: String,
    /// The header the value goes in.
    pub header: String,
    /// Text before the value (`Bearer `).
    pub prefix: String,
    /// The field holding the value; none: the item's main secret.
    pub field: Option<String>,
    /// Methods that go through.
    pub methods: Vec<String>,
    /// Methods each call of which asks the person first.
    pub ask_methods: Vec<String>,
    /// Path prefixes (`/`: every path).
    pub path_prefixes: Vec<String>,
    /// WebSocket tunnel hosts (ADR 0052 §2): empty, no tunnels. Each
    /// exact, or `*.base` for one label (shown in red, T287).
    #[uniffi(default = [])]
    pub tunnel_hosts: Vec<String>,
    /// Each tunnel handshake asks first (`--tunnels-ask`).
    #[uniffi(default = false)]
    pub tunnels_ask: bool,
    /// An MCP profile (ADR 0049 §2.1, §5.3), what `--mcp-url` and the
    /// `--tools-…` options give the CLI: absent for every other profile,
    /// so a spec without it is the bytes it was before.
    #[uniffi(default = None)]
    pub mcp: Option<McpSpecInput>,
    /// Agent IDs of the proxy's sandbox issuers that get this profile in
    /// the same signed grant (one Touch ID): «Allow for sandbox issuers».
    /// `klavd` refuses any that is not an active issuer of the proxy's
    /// grant; empty, the grant is the one it was.
    #[uniffi(default = [])]
    pub grant_to_issuers: Vec<String>,
    /// A private bridge's target (ADR 0058 §3.1): the requests go there,
    /// over TLS the proxy terminates (`verify-full` or `pinned-spki`; never
    /// `none` with a credential). Absent for every other profile.
    #[uniffi(default = None)]
    pub bridge: Option<crate::bridges::BridgeProfileInput>,
    /// Seconds the proxy waits for the response headers (1–600; `300` for
    /// a model). Absent: 120.
    #[uniffi(default = None)]
    pub request_timeout_secs: Option<u64>,
}

/// What makes a credential an MCP profile, as the Mac's «Add MCP server…»
/// fills it in (ADR 0049 §2.1, §5.3): the endpoint's path on the
/// upstream, fixed non-secret headers, and the tool patterns of each lane.
/// A tool no pattern names is denied and hidden. `klavd` checks all of it,
/// as for `klav proxy grant --mcp-url`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct McpSpecInput {
    /// The endpoint's path (`/mcp`): the profile's only path prefix too.
    pub endpoint: String,
    /// At most 4 fixed, non-secret headers (`--mcp-header`).
    #[uniffi(default = [])]
    pub headers: Vec<McpHeaderInfo>,
    /// Tool patterns that go through (`get_*`, `query_logs`, `*`).
    #[uniffi(default = [])]
    pub tools_allow: Vec<String>,
    /// Tool patterns each call of which asks the person first.
    #[uniffi(default = [])]
    pub tools_ask: Vec<String>,
    /// Tool patterns refused and hidden from the list.
    #[uniffi(default = [])]
    pub tools_deny: Vec<String>,
}

/// A fixed, non-secret header of an MCP profile (ADR 0049 §2.1).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct McpHeaderInfo {
    /// Lower-case name.
    pub name: String,
    /// Printable ASCII, at most 128 bytes.
    pub value: String,
}

/// The account's WebSocket tunnels switch, for the Mac's sheet (ADR 0052
/// §10). Only the Mac's `DaemonEngine` gives it.
#[cfg(feature = "daemon")]
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ProxyTunnelsInfo {
    /// `None`: the server is older than tunnels.
    pub on: Option<bool>,
    /// Turning it on needs «update every device first».
    pub needs_update_warning: bool,
}

/// The account's sandbox secret requests switch (ADR 0053 §9).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SandboxSecretRequestsInfo {
    /// `None`: the server is older than sandbox secret requests.
    pub on: Option<bool>,
    /// Turning it on needs «update every device first».
    pub needs_update_warning: bool,
}

/// A tunnel host as the sheet shows it (ADR 0052 §2, T287).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TunnelHostInfo {
    pub host: String,
    /// `*.base`: any name one label under it gets the token.
    pub wildcard: bool,
}

fn tunnel_host_infos(profile: Option<&klav_proto::agent::ProxyProfile>) -> Vec<TunnelHostInfo> {
    profile
        .and_then(|p| p.tunnel.as_ref())
        .map(|t| {
            t.hosts
                .iter()
                .map(|h| TunnelHostInfo {
                    host: h.to_string(),
                    wildcard: h.is_wildcard(),
                })
                .collect()
        })
        .unwrap_or_default()
}

/// A preset the sheet offers, with the spec it makes.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ProxyPresetInfo {
    /// `northflank`, `maple`, `anthropic`, `openai`, `github` or `github-git`.
    pub name: String,
    pub spec: ProxyGrantSpecInput,
}

/// The presets of `klav proxy grant --preset`, byte for byte (ADR 0036 §7).
#[uniffi::export]
pub fn proxy_presets() -> Vec<ProxyPresetInfo> {
    PROXY_PRESETS.iter().map(preset_info).collect()
}

fn preset_info(p: &ProxyPreset) -> ProxyPresetInfo {
    ProxyPresetInfo {
        name: p.name.to_owned(),
        spec: spec_input(&ProxyCredentialSpec::from_preset(p)),
    }
}

fn spec_input(s: &ProxyCredentialSpec) -> ProxyGrantSpecInput {
    ProxyGrantSpecInput {
        profile: s.profile.clone(),
        upstream: s.upstream.clone(),
        header: s.header.clone(),
        prefix: s.prefix.clone(),
        field: s.field.clone(),
        methods: s.methods.clone(),
        ask_methods: s.ask_methods.clone(),
        path_prefixes: s.path_prefixes.clone(),
        tunnel_hosts: s
            .tunnel
            .as_ref()
            .map(|t| t.hosts.clone())
            .unwrap_or_default(),
        tunnels_ask: s.tunnel.as_ref().is_some_and(|t| t.ask),
        mcp: s.mcp.as_ref().map(|m| McpSpecInput {
            endpoint: m.endpoint.clone(),
            headers: m.headers.iter().map(header_info).collect(),
            tools_allow: m.tools_allow.clone(),
            tools_ask: m.tools_ask.clone(),
            tools_deny: m.tools_deny.clone(),
        }),
        grant_to_issuers: s.grant_to_issuers.iter().map(ToString::to_string).collect(),
        bridge: s.bridge.as_ref().map(crate::bridges::bridge_profile_input),
        request_timeout_secs: s.request_timeout_secs,
    }
}

fn header_info(h: &McpHeader) -> McpHeaderInfo {
    McpHeaderInfo {
        name: h.name.clone(),
        value: h.value.clone(),
    }
}

/// The spec `klavd` checks. Trimmed, an empty field is the main secret;
/// an issuer that is not an agent ID is refused here, and `klavd` refuses
/// one that is not an active issuer of the proxy.
pub(crate) fn credential_spec(input: &ProxyGrantSpecInput) -> KlavResult<ProxyCredentialSpec> {
    let list = |l: &[String]| -> Vec<String> {
        l.iter()
            .map(|m| m.trim().to_owned())
            .filter(|m| !m.is_empty())
            .collect()
    };
    let grant_to_issuers = list(&input.grant_to_issuers)
        .iter()
        .map(|id| {
            id.parse()
                .map_err(|_| KlavError::invalid("invalid sandbox issuer ID"))
        })
        .collect::<KlavResult<Vec<AgentId>>>()?;
    Ok(ProxyCredentialSpec {
        profile: input.profile.trim().to_owned(),
        upstream: input.upstream.trim().to_owned(),
        header: input.header.trim().to_owned(),
        prefix: input.prefix.clone(),
        field: input
            .field
            .as_ref()
            .map(|f| f.trim().to_owned())
            .filter(|f| !f.is_empty()),
        methods: list(&input.methods),
        path_prefixes: list(&input.path_prefixes),
        ask: false,
        ask_methods: list(&input.ask_methods),
        rate_per_minute: None,
        // Trimmed like the CLI's flags; the header names lower-cased as
        // `--mcp-header` does. klavd checks the rest.
        mcp: input.mcp.as_ref().map(|m| McpSpec {
            endpoint: m.endpoint.trim().to_owned(),
            headers: m
                .headers
                .iter()
                .map(|h| McpHeader {
                    name: h.name.trim().to_ascii_lowercase(),
                    value: h.value.trim().to_owned(),
                })
                .collect(),
            tools_allow: list(&m.tools_allow),
            tools_ask: list(&m.tools_ask),
            tools_deny: list(&m.tools_deny),
        }),
        tunnel: Some(list(&input.tunnel_hosts))
            .filter(|hosts| !hosts.is_empty())
            .map(|hosts| klav_client::proxy_admin::TunnelSpec {
                hosts,
                path_prefix: String::new(),
                ask: input.tunnels_ask,
            }),
        // Postgres profiles come from the CLI for now (ADR 0052 layer 15);
        // the apps' sheet gets them with layer 16.
        pg: None,
        grant_to_issuers,
        bridge: input
            .bridge
            .as_ref()
            .map(crate::bridges::bridge_profile_target)
            .transpose()?,
        request_timeout_secs: input.request_timeout_secs,
    })
}

/// What a grant will sign, before presence: from `klav-client`'s preview,
/// never from what the sheet sent.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ProxyGrantPreviewInfo {
    /// The proxy's agent.
    pub agent_id: String,
    /// Its name (the server's word).
    pub agent: String,
    /// It has no grant yet and is the person's own proxy: the person
    /// compares `pairing_words` with what `klav-proxy init` showed before
    /// sharing. Klav Cloud's proxy never: its attestation stands for them.
    pub first: bool,
    /// The six words of the key the grant is wrapped for.
    pub pairing_words: String,
    /// The grant version this starts from; sent back with the grant.
    pub base_version: u64,
    /// The item, as `klavd` resolved it; sent back with the grant.
    pub item_id: String,
    pub title: String,
    /// `Vault/Project`.
    pub place: String,
    /// Its first website's host.
    pub site: Option<String>,
    /// The profile it gets: name, upstream, header, prefix and field.
    pub profile: String,
    pub upstream: String,
    pub header: String,
    pub prefix: String,
    pub field: Option<String>,
    /// From the rules it signs: the hosts, the methods that go through,
    /// those that ask first, and the path prefixes.
    pub hosts: Vec<String>,
    pub allowed_methods: Vec<String>,
    pub ask_methods: Vec<String>,
    pub path_prefixes: Vec<String>,
    /// The proxy already held the item: this replaces its profile.
    pub replaces: bool,
    /// The account's first per-item grant, or its first MCP or tunnel
    /// profile: older devices break, so the person says every device is
    /// updated first.
    pub needs_every_device_updated: bool,
    /// WebSocket tunnels this signs (ADR 0052 §2): every host, wildcards
    /// marked (T287); empty without tunnels.
    #[uniffi(default = [])]
    pub tunnel_hosts: Vec<TunnelHostInfo>,
    /// The path a handshake must be under.
    #[uniffi(default = None)]
    pub tunnel_path: Option<String>,
    /// Each handshake asks first.
    #[uniffi(default = false)]
    pub tunnels_ask: bool,
    /// This turns the account's WebSocket tunnels on, which can't be
    /// turned off.
    #[uniffi(default = false)]
    pub turns_proxy_tunnels_on: bool,
    /// An MCP profile (ADR 0049 §2.1): the endpoint it forwards, alone;
    /// `None` for every other profile.
    #[uniffi(default = None)]
    pub mcp_endpoint: Option<String>,
    /// Its fixed, non-secret headers.
    #[uniffi(default = [])]
    pub mcp_headers: Vec<McpHeaderInfo>,
    /// Its tool rules (ADR 0049 §5.3), lane by lane, from the rules it
    /// signs: every pattern, in the grant's order. Any tool none names
    /// is denied and hidden.
    #[uniffi(default = [])]
    pub tools_allow: Vec<String>,
    #[uniffi(default = [])]
    pub tools_ask: Vec<String>,
    #[uniffi(default = [])]
    pub tools_deny: Vec<String>,
    /// This turns the account's MCP gateway on, which can't be turned off.
    #[uniffi(default = false)]
    pub turns_mcp_gateway_on: bool,
    /// Sandbox issuers that gain the profile in this grant, as asked in
    /// `grant_to_issuers` (their names, the server's word).
    #[uniffi(default = [])]
    pub issuers_adding: Vec<String>,
    /// Sandbox issuers that already have the profile and keep it, under the
    /// rules this signs (their names). With `issuers_adding`, every issuer
    /// whose sandboxes may use it once this is signed.
    pub issuers_keeping: Vec<String>,
    /// A private bridge's target the profile goes through (ADR 0058 §3.1).
    #[uniffi(default = None)]
    pub bridge: Option<crate::bridges::BridgeProfileInput>,
    /// The signed request timeout (ADR 0058 §4); absent: 120 s.
    #[uniffi(default = None)]
    pub request_timeout_secs: Option<u64>,
    /// This turns the account's private bridges on (ADR 0058 §7), which
    /// can't be turned off.
    #[uniffi(default = false)]
    pub turns_private_bridges_on: bool,
    /// What the person should know before confirming, in English from
    /// `klav-client` (the hosting-provider and older-devices warnings).
    /// Never its tool warnings ([`TOOL_WARNINGS`]), which name the CLI's
    /// `--tools-…` options: the apps show the lanes and say them in their
    /// own words.
    pub warnings: Vec<String>,
}

/// An agent's name as the sheets show it: the agent's own words, cut.
fn text_name(name: &str) -> String {
    klav_core::text::shown(name, 64)
}

pub(crate) fn preview_info(view: &ProxyChangeView) -> ProxyGrantPreviewInfo {
    let mut hosts = Vec::new();
    let mut allowed = Vec::new();
    let mut asked = Vec::new();
    let mut paths = Vec::new();
    let mut tunnels_ask = false;
    let mut tools: [Vec<String>; 3] = Default::default();
    let credential = view.credential.as_ref();
    for rule in credential.map(|c| c.rules.as_slice()).unwrap_or_default() {
        // Tool rules name tools, not methods (ADR 0049 §5.3): each goes to
        // its lane. A tunnel rule lets handshakes through, not calls (ADR
        // 0052 §3).
        if !rule.mcp_tools.is_empty() {
            let lane = &mut tools[match rule.effect {
                Effect::Allow => 0,
                Effect::Ask => 1,
                Effect::Deny => 2,
            }];
            for pattern in &rule.mcp_tools {
                if !lane.contains(pattern) {
                    lane.push(pattern.clone());
                }
            }
            continue;
        }
        if !rule.upgrades.is_empty() {
            tunnels_ask |= rule.effect == Effect::Ask;
            continue;
        }
        let into = match rule.effect {
            Effect::Allow => &mut allowed,
            Effect::Ask => &mut asked,
            Effect::Deny => continue,
        };
        into.extend(rule.methods.iter().cloned());
        paths.extend(rule.path_prefixes.iter().cloned());
        hosts.extend(rule.hosts.iter().cloned());
    }
    for list in [&mut allowed, &mut asked, &mut paths, &mut hosts] {
        list.sort();
        list.dedup();
    }
    allowed.retain(|m| !asked.contains(m));
    let profile = credential.and_then(|c| c.profile.as_ref());
    let mcp = profile.and_then(|p| p.mcp.as_ref());
    let [tools_allow, tools_ask, tools_deny] = tools;
    let text = |s: &str| klav_core::text::shown(s, 120);
    ProxyGrantPreviewInfo {
        agent_id: view.agent_id.to_string(),
        agent: text(&view.agent),
        first: view.first,
        pairing_words: view.pairing_code.clone(),
        base_version: view.base_version,
        item_id: view.item_id.to_string(),
        title: text(&view.title),
        place: text(&view.place),
        site: view.site.as_deref().map(text),
        profile: profile.map(|p| p.name.clone()).unwrap_or_default(),
        upstream: profile.map(|p| p.upstream.clone()).unwrap_or_default(),
        header: profile.map(|p| p.header.clone()).unwrap_or_default(),
        prefix: profile.map(|p| p.prefix.clone()).unwrap_or_default(),
        field: profile.and_then(|p| p.field.clone()),
        hosts,
        allowed_methods: allowed,
        ask_methods: asked,
        path_prefixes: paths,
        replaces: view.replaces,
        needs_every_device_updated: view.first_on_account
            || view.mcp_first
            || view.tunnels_first
            || view.bridges_first,
        tunnel_hosts: tunnel_host_infos(profile),
        tunnel_path: profile
            .and_then(|p| p.tunnel.as_ref())
            .map(|t| t.path_prefix.as_str().to_owned()),
        tunnels_ask,
        turns_proxy_tunnels_on: view.turns_proxy_tunnels_on,
        mcp_endpoint: mcp.map(|m| m.endpoint.clone()),
        mcp_headers: mcp
            .map(|m| m.headers.iter().map(header_info).collect())
            .unwrap_or_default(),
        tools_allow,
        tools_ask,
        tools_deny,
        turns_mcp_gateway_on: view.turns_mcp_gateway_on,
        issuers_adding: view.issuers_adding.iter().map(|n| text_name(n)).collect(),
        issuers_keeping: view.issuers_keeping.iter().map(|n| text_name(n)).collect(),
        bridge: profile
            .and_then(|p| p.bridge.as_ref())
            .map(crate::bridges::bridge_profile_input),
        request_timeout_secs: profile.and_then(|p| p.request_timeout_secs),
        turns_private_bridges_on: view.turns_private_bridges_on,
        warnings: view
            .warnings
            .iter()
            .filter(|w| !TOOL_WARNINGS.contains(&w.as_str()))
            .map(|w| crate::grants::report_text(w))
            .collect(),
    }
}

/// What a grant did.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ProxyGrantReportInfo {
    /// The new grant was uploaded.
    pub granted: bool,
    /// Everything is done; otherwise the same share again finishes it.
    pub complete: bool,
    /// The proxy's grant version now.
    pub grant_version: u64,
    /// What stopped it, in English from `klav-client`.
    pub failed: Option<String>,
    /// Other agents whose grant could not be re-issued (`name: why`).
    pub not_regranted: Vec<String>,
}

pub(crate) fn report_info(report: &ItemGrantReport) -> ProxyGrantReportInfo {
    ProxyGrantReportInfo {
        granted: report.granted,
        complete: report.complete(),
        grant_version: report.agent.grant.as_ref().map_or(0, |g| g.version),
        failed: report.failed.as_deref().map(crate::grants::report_text),
        not_regranted: report
            .not_regranted
            .iter()
            .map(|l| crate::grants::report_text(l))
            .collect(),
    }
}

/// Which proxy the account uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum CredentialProxyMode {
    /// None: nothing to share with.
    None,
    /// An agent of the person's own (`klav-proxy init`).
    Own,
    /// Klav Cloud's, in an attested enclave.
    Klav,
}

/// One credential the proxy holds, without its value.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ProxyCredentialRowInfo {
    pub item_id: String,
    /// Empty when this device no longer sees the item.
    pub title: String,
    pub profile: Option<String>,
    pub upstream: Option<String>,
    /// Its WebSocket tunnel hosts (ADR 0052 §2), wildcards marked.
    #[uniffi(default = [])]
    pub tunnel_hosts: Vec<TunnelHostInfo>,
}

/// The account's credential proxy, for «Share a credential…»: who it is,
/// whether it waits for its first credential, what it holds, and Klav
/// Cloud's row from the same read (one attestation, not two).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CredentialProxyInfo {
    pub mode: CredentialProxyMode,
    pub agent_id: Option<String>,
    /// Its name (the server's word).
    pub agent_name: Option<String>,
    /// Its agent is pending: approved by its first credential.
    pub pending: bool,
    /// Pending or active, the setting reads and nothing is wrong with it:
    /// a credential can be shared with it now (for Klav Cloud's, also only
    /// while `hosted` is verified).
    pub can_share: bool,
    pub credentials: Vec<ProxyCredentialRowInfo>,
    /// The sandbox issuers of the proxy's verified grant (ADR 0036 §4):
    /// empty when it names none or is not known.
    #[uniffi(default = [])]
    pub issuers: Vec<ProxyIssuerRowInfo>,
    /// Klav Cloud's row, as `hosted_proxy` gives it.
    pub hosted: HostedProxyInfo,
}

pub(crate) fn credential_proxy_info(
    status: &ProxyStatus,
    entitled: Option<bool>,
) -> CredentialProxyInfo {
    let hosted = crate::hosted::hosted_info(status, entitled);
    let mode = match status.mode {
        ProxyMode::None => CredentialProxyMode::None,
        ProxyMode::Own => CredentialProxyMode::Own,
        ProxyMode::Klav => CredentialProxyMode::Klav,
    };
    let agent = status.agent.as_ref();
    let live =
        agent.is_some_and(|a| matches!(a.status, AgentStatus::Pending | AgentStatus::Active));
    let can_share = live
        && status.problems.is_empty()
        && match mode {
            CredentialProxyMode::None => false,
            CredentialProxyMode::Own => true,
            CredentialProxyMode::Klav => hosted.state == crate::hosted::HostedProxyState::Verified,
        };
    CredentialProxyInfo {
        mode,
        agent_id: status.agent_id.map(|a| a.to_string()),
        agent_name: agent.map(|a| klav_core::text::shown(&a.name, 64)),
        pending: agent.is_some_and(|a| a.status == AgentStatus::Pending),
        can_share,
        credentials: status
            .credentials
            .iter()
            .map(|c| ProxyCredentialRowInfo {
                item_id: c.item_id.to_string(),
                title: klav_core::text::shown(&c.title, 120),
                profile: c.profile.as_ref().map(|p| p.name.clone()),
                upstream: c.profile.as_ref().map(|p| p.upstream.clone()),
                tunnel_hosts: tunnel_host_infos(c.profile.as_ref()),
            })
            .collect(),
        issuers: status
            .issuers
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(crate::proxy_issuer::row_info)
            .collect(),
        hosted,
    }
}

#[cfg(feature = "daemon")]
mod engine {
    use klav_client::item_grants::ItemGrantReport;
    use klav_client::ops::SecretText;
    use klav_client::proxy_admin::{ProxyChangeView, ProxyStatus};
    use klav_core::ids::ItemId;
    use klav_daemon::protocol::Request;

    use super::{
        CredentialProxyInfo, ProxyGrantPreviewInfo, ProxyGrantReportInfo, ProxyGrantSpecInput,
        credential_proxy_info, credential_spec, preview_info, report_info,
    };
    use crate::daemon::DaemonEngine;
    use crate::error::{KlavError, KlavResult};

    /// A `klavd` older than the operation or one of its fields.
    fn update_klavd() -> KlavError {
        KlavError::NotSupported {
            message: "The klavd running is older than sharing a credential from the app. Update Klav, or use `klav proxy grant` in the terminal.".into(),
        }
    }

    fn item_id(id: &str) -> KlavResult<ItemId> {
        id.trim()
            .parse()
            .map_err(|_| KlavError::invalid("invalid item ID"))
    }

    #[uniffi::export]
    impl DaemonEngine {
        /// The account's credential proxy for «Share a credential…»: who it
        /// is, whether it waits for its first credential, what it holds,
        /// and Klav Cloud's row from the same read (`klavd` checks the
        /// manifest and a fresh attestation once). Takes a moment.
        pub fn credential_proxy(&self) -> KlavResult<CredentialProxyInfo> {
            let status: ProxyStatus = self.call(Request::ProxyStatus)?;
            let entitled = if status.mode == klav_core::model::preferences::ProxyMode::Klav {
                None
            } else {
                self.call_new::<Option<bool>>(Request::ProxyCloudEntitled)?
                    .flatten()
            };
            Ok(credential_proxy_info(&status, entitled))
        }

        /// What sharing `item_id` with the account's proxy would sign, with
        /// every check but the person's: the profile and rules, the proxy's
        /// words while it is pending, and the warnings. Signs nothing and
        /// asks for nothing.
        pub fn proxy_grant_preview(
            &self,
            item_id: String,
            spec: ProxyGrantSpecInput,
        ) -> KlavResult<ProxyGrantPreviewInfo> {
            let id = self::item_id(&item_id)?;
            let view: Option<ProxyChangeView> = self.call_new(Request::ProxyGrantPreview {
                item: id.to_string(),
                credential: credential_spec(&spec)?,
            })?;
            view.as_ref().map(preview_info).ok_or_else(update_klavd)
        }

        /// Stops sharing `item_id` with the account's proxy: `klavd` asks
        /// for Touch ID, signs the grant without it, changes the item's
        /// key and re-issues the grants of the agents that still hold it.
        pub fn proxy_revoke(&self, item_id: String) -> KlavResult<ProxyGrantReportInfo> {
            self.proxy_revoke_with_password(item_id, None)
        }

        /// `proxy_revoke` with the master password instead of Touch ID.
        /// Removing only takes access away; running it again finishes a
        /// half-done one.
        pub fn proxy_revoke_with_password(
            &self,
            item_id: String,
            password: Option<String>,
        ) -> KlavResult<ProxyGrantReportInfo> {
            let id = self::item_id(&item_id)?;
            let report: Option<ItemGrantReport> = self.call_new(Request::ProxyRevoke {
                item: id.to_string(),
                password: password.map(SecretText::new),
            })?;
            report.as_ref().map(report_info).ok_or_else(update_klavd)
        }

        /// Shares `item_id` with the account's proxy, as the preview showed:
        /// `klavd` builds it again and refuses if the proxy's grant version,
        /// the item or a pending proxy's words changed, refuses the first
        /// per-item grant or MCP profile without `every_device_updated`,
        /// asks for Touch ID (or takes `password`), and verifies Klav
        /// Cloud's attestation again before it wraps anything. The issuers
        /// in `spec.grant_to_issuers` gain the profile in the same grant.
        #[allow(clippy::too_many_arguments)]
        pub fn proxy_grant_with_password(
            &self,
            item_id: String,
            spec: ProxyGrantSpecInput,
            base_version: u64,
            shown_words: Option<String>,
            every_device_updated: bool,
            password: Option<String>,
        ) -> KlavResult<ProxyGrantReportInfo> {
            let id = self::item_id(&item_id)?;
            let report: Option<ItemGrantReport> = self.call_new(Request::ProxyGrant {
                item: id.to_string(),
                credential: credential_spec(&spec)?,
                base_version,
                every_device_updated,
                shown_words,
                shown_item: Some(id),
                password: password.map(SecretText::new),
            })?;
            report.as_ref().map(report_info).ok_or_else(update_klavd)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use klav_client::proxy_admin::{ProxyAgentView, ProxyCredentialView, ProxyRuleView};
    use klav_core::ids::{AgentId, ItemId};

    #[test]
    fn the_presets_are_the_clis() {
        let presets = proxy_presets();
        assert_eq!(
            presets.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
            [
                "northflank",
                "maple",
                "anthropic",
                "openai",
                "github",
                "github-git"
            ]
        );
        // Through the sheet and back, the spec klavd checks is the preset's.
        for (shown, shared) in presets.iter().zip(PROXY_PRESETS) {
            let back = credential_spec(&shown.spec).unwrap();
            assert_eq!(
                serde_json::to_value(&back).unwrap(),
                serde_json::to_value(ProxyCredentialSpec::from_preset(&shared)).unwrap()
            );
        }
    }

    #[test]
    fn an_empty_field_is_the_main_secret() {
        let mut input = spec_input(&ProxyCredentialSpec::from_preset(&PROXY_PRESETS[0]));
        input.field = Some("  ".into());
        input.methods.push(" ".into());
        let spec = credential_spec(&input).unwrap();
        assert_eq!(spec.field, None);
        assert_eq!(spec.methods, ["GET", "POST", "PATCH"]);
    }

    /// What `klav-client` signs for `spec`, as the preview reads it.
    fn signed(spec: &ProxyCredentialSpec, title: &str) -> ProxyCredentialView {
        let item = ItemId::generate();
        let (profile, rules) = klav_client::proxy_admin::credential_profile(item, spec).unwrap();
        ProxyCredentialView {
            item_id: item,
            title: title.into(),
            profile: Some(profile),
            rules: rules
                .iter()
                .map(|r| ProxyRuleView {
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
                        .map(|t| t.as_str().to_owned())
                        .collect(),
                    upgrades: r.scope.upgrades.iter().map(ToString::to_string).collect(),
                    sql_classes: r.scope.sql_classes.clone(),
                })
                .collect(),
        }
    }

    fn view(first: bool, first_on_account: bool) -> ProxyChangeView {
        let item = ItemId::generate();
        ProxyChangeView {
            agent_id: AgentId::generate(),
            agent: "klav-proxy".into(),
            first,
            pairing_code: "uno dos tres cuatro cinco seis".into(),
            base_version: 3,
            item_id: item,
            title: "Northflank".into(),
            place: "Personal/General".into(),
            site: None,
            holders: vec![],
            credential: Some(ProxyCredentialView {
                item_id: item,
                title: "Northflank".into(),
                profile: None,
                rules: vec![
                    ProxyRuleView {
                        effect: Effect::Allow,
                        methods: vec!["GET".into(), "POST".into(), "DELETE".into()],
                        hosts: vec!["api.northflank.com".into()],
                        path_prefixes: vec!["/".into()],
                        mcp_tools: vec![],
                        upgrades: Vec::new(),
                        sql_classes: Vec::new(),
                    },
                    ProxyRuleView {
                        effect: Effect::Ask,
                        methods: vec!["DELETE".into()],
                        hosts: vec!["api.northflank.com".into()],
                        path_prefixes: vec!["/".into()],
                        mcp_tools: vec![],
                        upgrades: Vec::new(),
                        sql_classes: Vec::new(),
                    },
                    ProxyRuleView {
                        effect: Effect::Deny,
                        methods: vec![],
                        hosts: vec!["evil.example".into()],
                        path_prefixes: vec![],
                        mcp_tools: vec![],
                        upgrades: Vec::new(),
                        sql_classes: Vec::new(),
                    },
                ],
            }),
            replaces: false,
            dropped: vec![],
            warnings: vec!["update every device".into()],
            first_on_account,
            reissue_only: false,
            issuers_losing: vec![],
            issuers_keeping: vec![],
            issuers_adding: vec![],
            local_clients_losing: vec![],
            turns_mcp_gateway_on: false,
            mcp_first: false,
            tunnels_first: false,
            turns_pg_guard_on: false,
            pg_first: false,
            turns_proxy_tunnels_on: false,
            turns_private_bridges_on: false,
            bridges_first: false,
        }
    }

    #[test]
    fn the_preview_says_what_the_rules_sign() {
        let info = preview_info(&view(true, true));
        assert_eq!(info.hosts, ["api.northflank.com"]);
        // A method that asks is not also shown as going through.
        assert_eq!(info.allowed_methods, ["GET", "POST"]);
        assert_eq!(info.ask_methods, ["DELETE"]);
        assert_eq!(info.path_prefixes, ["/"]);
        assert!(info.first);
        assert_eq!(info.pairing_words, "uno dos tres cuatro cinco seis");
        assert!(info.needs_every_device_updated);
        assert_eq!(info.base_version, 3);
        assert!(!preview_info(&view(false, false)).needs_every_device_updated);
    }

    /// «Allow for sandbox issuers»: the IDs the sheet sends become the
    /// spec's, trimmed, an empty one dropped and a malformed one refused
    /// before klavd; none leaves the spec's bytes as they were; and the
    /// preview names who gains the profile apart from who keeps it.
    #[test]
    fn the_sheets_issuers_reach_the_spec_and_the_preview_names_them() {
        let t3 = AgentId::generate();
        let mut input = spec_input(&ProxyCredentialSpec::from_preset(&PROXY_PRESETS[0]));
        assert!(input.grant_to_issuers.is_empty());
        assert!(
            serde_json::to_value(credential_spec(&input).unwrap())
                .unwrap()
                .get("grant_to_issuers")
                .is_none()
        );
        input.grant_to_issuers = vec![format!(" {t3} "), " ".into()];
        let spec = credential_spec(&input).unwrap();
        assert_eq!(spec.grant_to_issuers, [t3]);
        assert_eq!(spec_input(&spec).grant_to_issuers, [t3.to_string()]);
        input.grant_to_issuers = vec!["t3-code".into()];
        assert!(matches!(
            credential_spec(&input),
            Err(KlavError::Invalid { .. })
        ));

        let mut v = view(false, false);
        assert!(preview_info(&v).issuers_adding.is_empty());
        v.issuers_adding = vec!["sandbox-issuer".into()];
        v.issuers_keeping = vec!["t3-code".into()];
        let info = preview_info(&v);
        assert_eq!(info.issuers_adding, ["sandbox-issuer"]);
        assert_eq!(info.issuers_keeping, ["t3-code"]);
    }

    fn status(mode: ProxyMode, agent: Option<AgentStatus>) -> ProxyStatus {
        let id = AgentId::generate();
        ProxyStatus {
            mode,
            agent_id: agent.map(|_| id),
            agent: agent.map(|status| ProxyAgentView {
                id,
                name: "klav-proxy".into(),
                status,
                pairing_code: String::new(),
                paused: false,
                last_seen_at: None,
            }),
            credentials: vec![],
            problems: vec![],
            lost: vec![],
            issuers: None,
            local_clients: vec![],
            hosted: None,
            auth_none: Vec::new(),
        }
    }

    #[test]
    fn a_pending_own_proxy_can_get_its_first_credential() {
        let info = credential_proxy_info(&status(ProxyMode::Own, Some(AgentStatus::Pending)), None);
        assert_eq!(info.mode, CredentialProxyMode::Own);
        assert!(info.pending);
        assert!(info.can_share);
        // Revoked, or none at all: nothing to share with.
        assert!(
            !credential_proxy_info(&status(ProxyMode::Own, Some(AgentStatus::Revoked)), None)
                .can_share
        );
        assert!(!credential_proxy_info(&status(ProxyMode::None, None), None).can_share);
        // A setting with a problem: nothing new is shared.
        let mut wrong = status(ProxyMode::Own, Some(AgentStatus::Active));
        wrong.problems.push("holds whole projects".into());
        assert!(!credential_proxy_info(&wrong, None).can_share);
    }

    #[test]
    fn klav_clouds_proxy_gets_credentials_only_while_verified() {
        // A klavd older than layer 5 can't check it: not verified.
        let info =
            credential_proxy_info(&status(ProxyMode::Klav, Some(AgentStatus::Pending)), None);
        assert_eq!(info.mode, CredentialProxyMode::Klav);
        assert!(info.pending);
        assert!(!info.can_share);
    }

    /// ADR 0052 §2–§3: the sheet's tunnel hosts become the spec's tunnel,
    /// and the preview says the tunnel apart from the API's hosts and
    /// methods, with wildcards marked (T287).
    #[test]
    fn the_preview_says_tunnels_apart() {
        let mut input = spec_input(&ProxyCredentialSpec::from_preset(&PROXY_PRESETS[0]));
        assert!(credential_spec(&input).unwrap().tunnel.is_none());
        input.tunnel_hosts = vec![
            " t1.example.net ".into(),
            "*.example.org".into(),
            " ".into(),
        ];
        input.tunnels_ask = true;
        let spec = credential_spec(&input).unwrap();
        let t = spec.tunnel.clone().expect("tunnel");
        assert_eq!(t.hosts, ["t1.example.net", "*.example.org"]);
        assert!(t.ask);
        assert_eq!(spec_input(&spec).tunnel_hosts, t.hosts);
        let mut v = view(false, false);
        v.tunnels_first = true;
        v.turns_proxy_tunnels_on = true;
        v.credential = Some(signed(&spec, "Northflank"));
        let info = preview_info(&v);
        assert_eq!(info.hosts, ["api.northflank.com"]);
        assert_eq!(info.path_prefixes, ["/"]);
        assert_eq!(
            info.tunnel_hosts,
            [
                TunnelHostInfo {
                    host: "t1.example.net".into(),
                    wildcard: false
                },
                TunnelHostInfo {
                    host: "*.example.org".into(),
                    wildcard: true
                },
            ]
        );
        assert_eq!(info.tunnel_path.as_deref(), Some("/tunnel"));
        assert!(info.tunnels_ask && info.turns_proxy_tunnels_on && info.needs_every_device_updated);
    }
    /// The Mac's «Add MCP server…» (ADR 0049 §2.2): what it sends is the
    /// spec `--mcp-url` and the `--tools-…` options make, trimmed the same
    /// way, and back again.
    fn zenith() -> ProxyGrantSpecInput {
        ProxyGrantSpecInput {
            profile: " zenith ".into(),
            upstream: "https://zenith.decodelabs.ai".into(),
            header: "authorization".into(),
            prefix: "Bearer ".into(),
            field: None,
            methods: vec!["POST".into(), "GET".into(), "DELETE".into()],
            ask_methods: vec![],
            path_prefixes: vec!["/mcp".into()],
            tunnel_hosts: vec![],
            tunnels_ask: false,
            mcp: Some(McpSpecInput {
                endpoint: " /mcp ".into(),
                headers: vec![McpHeaderInfo {
                    name: " X-Read-Only ".into(),
                    value: " true ".into(),
                }],
                tools_allow: vec![" get_* ".into(), " ".into()],
                tools_ask: vec!["*".into()],
                tools_deny: vec!["delete_project".into()],
            }),
            grant_to_issuers: vec![],
            bridge: None,
            request_timeout_secs: None,
        }
    }

    #[test]
    fn an_mcp_server_from_the_mac_is_the_clis_spec() {
        let spec = credential_spec(&zenith()).unwrap();
        assert_eq!(spec.profile, "zenith");
        let mcp = spec.mcp.clone().expect("an MCP profile");
        assert_eq!(mcp.endpoint, "/mcp");
        assert_eq!(
            mcp.headers,
            [McpHeader {
                name: "x-read-only".into(),
                value: "true".into()
            }]
        );
        assert_eq!(mcp.tools_allow, ["get_*"]);
        assert_eq!(mcp.tools_ask, ["*"]);
        assert_eq!(mcp.tools_deny, ["delete_project"]);
        // Back through the sheet, the same spec.
        assert_eq!(
            serde_json::to_value(credential_spec(&spec_input(&spec)).unwrap()).unwrap(),
            serde_json::to_value(&spec).unwrap()
        );
        // A spec without it keeps the bytes it had (an older klavd).
        let mut plain = zenith();
        plain.mcp = None;
        assert!(
            serde_json::to_value(credential_spec(&plain).unwrap())
                .unwrap()
                .get("mcp")
                .is_none()
        );
    }

    /// ADR 0049 §5.3: the review shows each lane from the rules signed,
    /// apart from the session's methods, and that it turns the gateway on.
    #[test]
    fn the_preview_says_the_tool_lanes_apart() {
        let spec = credential_spec(&zenith()).unwrap();
        let mut v = view(false, false);
        v.mcp_first = true;
        v.turns_mcp_gateway_on = true;
        v.credential = Some(signed(&spec, "Zenith"));
        let info = preview_info(&v);
        assert_eq!(info.mcp_endpoint.as_deref(), Some("/mcp"));
        assert_eq!(info.mcp_headers.len(), 1);
        assert_eq!(info.tools_allow, ["get_*"]);
        assert_eq!(info.tools_ask, ["*"]);
        assert_eq!(info.tools_deny, ["delete_project"]);
        // The session rule: its methods, its host and the endpoint only.
        assert_eq!(info.allowed_methods, ["DELETE", "GET", "POST"]);
        assert!(info.ask_methods.is_empty());
        assert_eq!(info.hosts, ["zenith.decodelabs.ai"]);
        assert_eq!(info.path_prefixes, ["/mcp"]);
        assert!(info.turns_mcp_gateway_on && info.needs_every_device_updated);
        // Any other profile shows no lanes.
        let other = preview_info(&view(false, false));
        assert!(other.mcp_endpoint.is_none() && other.tools_allow.is_empty());
        assert!(!other.turns_mcp_gateway_on);
    }

    /// The review of «Add MCP server…» says what `*` allowed means from
    /// the lanes, in the person's words: `klav-client`'s warnings about
    /// the lanes, which name `--tools-allow` and `--tools-ask`, stay with
    /// the CLI, and every other warning still reaches the app.
    #[test]
    fn the_preview_leaves_the_clis_tool_warnings_out() {
        use klav_client::proxy_admin::{TOOLS_ALLOW_EVERY, TOOLS_NONE, tool_warnings};
        let mut input = zenith();
        let lanes = input.mcp.as_mut().expect("an MCP profile");
        lanes.tools_allow = vec!["*".into()];
        lanes.tools_ask = vec!["delete_*".into()];
        let spec = credential_spec(&input).unwrap();
        // What the CLI prints for this spec, and klavd's preview carries.
        let cli = tool_warnings(spec.mcp.as_ref().expect("mcp"));
        assert_eq!(cli, [TOOLS_ALLOW_EVERY]);
        let mut v = view(false, false);
        v.credential = Some(signed(&spec, "Zenith"));
        v.warnings = std::iter::once("update every device".to_owned())
            .chain(cli)
            .chain(std::iter::once("api.example.com belongs to Fly".to_owned()))
            .collect();
        let info = preview_info(&v);
        assert_eq!(info.tools_allow, ["*"]);
        assert_eq!(
            info.warnings,
            ["update every device", "api.example.com belongs to Fly"]
        );
        // The empty lanes' warning, also the CLI's alone.
        v.warnings = vec![TOOLS_NONE.to_owned()];
        assert!(preview_info(&v).warnings.is_empty());
    }
}
