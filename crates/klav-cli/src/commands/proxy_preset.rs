//! `klav proxy grant ITEM --preset NAME` (ADR 0036 §7, layer 10): a
//! provider's profile as a starting point. It only fills in the
//! [`ProxyCredentialSpec`] the explicit flags would: each flag the person
//! gives replaces that part of it, the confirmation shows the result
//! before presence, and the grant signs exactly that. Nothing of a format,
//! `klavd` or the server changes: a profile made with a preset is the one
//! the same explicit flags make.

use klav_client::proxy_admin::{
    MAX_GRANT_METHODS, McpSpec, ProxyCredentialSpec, TunnelSpec, credential_profile,
};
use klav_core::ids::ItemId;
use klav_core::policy::Effect;
use klav_proto::agent::McpHeader;

use super::sandbox::{GITHUB_PROFILE, MAPLE_MCP_PATH, MAPLE_PROFILE, NORTHFLANK_PROFILE};
use crate::cli::ProxyGrantArgs;
use crate::error::{CliResult, usage};

/// A provider's profile: for mode (a), the base URL, or for the MCP gate
/// (mode (c), which is a mode (a) profile with the proxy's stream limits).
#[derive(Debug)]
pub(crate) struct Preset {
    /// Its name on the command line.
    pub(crate) name: &'static str,
    /// The profile it makes.
    pub(crate) profile: &'static str,
    /// Where calls go.
    pub(crate) upstream: &'static str,
    /// Other hosts of the same provider that `--upstream` may name with
    /// the preset still unchanged (its full note still holds).
    pub(crate) other_upstreams: &'static [&'static str],
    /// The header the value goes in.
    pub(crate) header: &'static str,
    /// Text before the value.
    pub(crate) prefix: &'static str,
    /// Methods that go through.
    pub(crate) methods: &'static [&'static str],
    /// Methods that ask the person first.
    pub(crate) ask_methods: &'static [&'static str],
    /// Path prefixes (`/`: every path).
    pub(crate) path_prefixes: &'static [&'static str],
    /// What the person reads about it before the confirmation.
    pub(crate) note: &'static str,
    /// What the note says of a profile the flags changed.
    pub(crate) caveat: Caveat,
}

/// The sentence the note keeps when the flags changed the preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Caveat {
    /// Northflank: role and token changes are not told apart by path.
    RoleAndTokenChanges,
    /// An MCP server: every tool is the same `POST`, so the key's own
    /// permissions are the limit.
    McpToolsByKey,
    /// An LLM API: the model calls are billable POSTs, so the key needs a
    /// spend cap.
    BillablePost,
    /// GitHub: the token should be a fine-grained PAT scoped to the
    /// repositories the agent needs.
    FineGrainedPat,
}

/// Northflank (ADR 0036 §7, with Omar's decision of 2026-11-16): its API
/// token in `Authorization: Bearer`, every path of `api.northflank.com`.
/// `GET`, `POST` and `PATCH` go through and `DELETE` asks: the four
/// methods one credential may carry ([`MAX_GRANT_METHODS`]), so no `PUT`.
/// Role and token changes are not told apart by path.
pub(crate) const NORTHFLANK: Preset = Preset {
    name: "northflank",
    profile: NORTHFLANK_PROFILE,
    upstream: "https://api.northflank.com",
    header: "authorization",
    prefix: "Bearer ",
    methods: &["GET", "POST", "PATCH"],
    ask_methods: &["DELETE"],
    path_prefixes: &["/"],
    note: "The northflank preset: your API token goes in `Authorization: Bearer` to every path of api.northflank.com. GET, POST and PATCH go through; each DELETE asks you first; PUT and every other method are refused. Nothing in it guards role or token changes by path: a POST or PATCH that changes a role or a token goes through like any other call. A flag you add replaces that part of the preset, and the profile below is what you sign.",
    other_upstreams: &[],
    caveat: Caveat::RoleAndTokenChanges,
};

/// Maple's MCP server (ADR 0036 §7, the MCP gate, with Omar's decisions of
/// 2026-11-19): its API key in `Authorization: Bearer` to the paths under
/// `/mcp` of `api.maple.dev` (`--upstream https://api.eu.maple.dev` for
/// the EU host). `POST`, `GET` and `DELETE` go through and none asks:
/// every MCP call is the same `POST` to `/mcp`, so the proxy cannot ask per
/// tool, and the key's own permissions are the limit. Any other path, such
/// as OAuth discovery, is refused. The rate is the default.
pub(crate) const MAPLE: Preset = Preset {
    name: "maple",
    profile: MAPLE_PROFILE,
    upstream: "https://api.maple.dev",
    header: "authorization",
    prefix: "Bearer ",
    methods: &["POST", "GET", "DELETE"],
    ask_methods: &[],
    path_prefixes: &[MAPLE_MCP_PATH],
    note: "The maple preset: your Maple API key goes in `Authorization: Bearer` to the paths under /mcp of api.maple.dev (or of api.eu.maple.dev with `--upstream https://api.eu.maple.dev`); every other path, OAuth discovery included, is refused. POST, GET and DELETE go through and none asks you first: every MCP call is the same POST to /mcp, so the proxy cannot tell a tool that writes from one that reads, and the key's own permissions are the limit. Use a restricted, read-only key that expires within 90 days. A flag you add replaces that part of the preset, and the profile below is what you sign.",
    other_upstreams: &["https://api.eu.maple.dev"],
    caveat: Caveat::McpToolsByKey,
};

/// Anthropic's API: its key in `x-api-key` to the paths under `/v1` of
/// `api.anthropic.com`. Only `POST` goes through: the model calls are
/// billable POSTs, so the key needs a spend cap.
pub(crate) const ANTHROPIC: Preset = Preset {
    name: "anthropic",
    profile: "anthropic",
    upstream: "https://api.anthropic.com",
    header: "x-api-key",
    prefix: "",
    methods: &["POST"],
    ask_methods: &[],
    path_prefixes: &["/v1"],
    note: "The anthropic preset: your Anthropic API key goes in `x-api-key` to the paths under /v1 of api.anthropic.com; every other path is refused. POST goes through and none asks you first. The model calls are billable POSTs under /v1, so set a spend cap on the API key. A flag you add replaces that part of the preset, and the profile below is what you sign.",
    other_upstreams: &[],
    caveat: Caveat::BillablePost,
};

/// OpenAI's API: its key in `Authorization: Bearer` to the paths under
/// `/v1` of `api.openai.com`. `POST` and `GET` go through: the model
/// calls are billable POSTs, so the key needs a spend cap.
pub(crate) const OPENAI: Preset = Preset {
    name: "openai",
    profile: "openai",
    upstream: "https://api.openai.com",
    header: "authorization",
    prefix: "Bearer ",
    methods: &["POST", "GET"],
    ask_methods: &[],
    path_prefixes: &["/v1"],
    note: "The openai preset: your OpenAI API key goes in `Authorization: Bearer` to the paths under /v1 of api.openai.com; every other path is refused. POST and GET go through and none asks you first. The model calls are billable POSTs under /v1, so set a spend cap on the API key. A flag you add replaces that part of the preset, and the profile below is what you sign.",
    other_upstreams: &[],
    caveat: Caveat::BillablePost,
};

/// GitHub's API: its token in `Authorization: Bearer` to every path of
/// `api.github.com`. `GET`, `POST` and `PATCH` go through and `DELETE`
/// asks: the four methods one credential may carry. A fine-grained PAT
/// scoped to the repositories the agent needs is the least it can use.
pub(crate) const GITHUB: Preset = Preset {
    name: "github",
    profile: GITHUB_PROFILE,
    upstream: "https://api.github.com",
    header: "authorization",
    prefix: "Bearer ",
    methods: &["GET", "POST", "PATCH"],
    ask_methods: &["DELETE"],
    path_prefixes: &["/"],
    note: "The github preset: your GitHub token goes in `Authorization: Bearer` to every path of api.github.com. GET, POST and PATCH go through; each DELETE asks you first; PUT and every other method are refused. Use a fine-grained personal access token scoped to the repositories you want. A flag you add replaces that part of the preset, and the profile below is what you sign.",
    other_upstreams: &[],
    caveat: Caveat::FineGrainedPat,
};

/// Git over HTTPS uses github.com, separate from the GitHub API.
pub(crate) const GITHUB_GIT: Preset = Preset {
    name: "github-git",
    profile: "github-git",
    upstream: "https://github.com",
    header: "authorization",
    prefix: "Bearer ",
    methods: &["GET", "POST"],
    ask_methods: &[],
    path_prefixes: &["/"],
    note: "The github-git preset sends your token in `Authorization: Bearer` to every path on https://github.com for Git over HTTPS. GET and POST go through for clone, fetch and push. Every other method is refused. Use a fine-grained personal access token scoped to the repositories you need. In sandboxes, limit Git's `insteadOf` rewrite to a private repository or owner such as https://github.com/<owner>/. Avoid rewriting all of https://github.com/. Clone only the branch you need with `--single-branch`. This saves hosted proxy traffic on public repositories and unused branches. A flag you add replaces that part of the preset, and the profile below is what you sign.",
    other_upstreams: &[],
    caveat: Caveat::FineGrainedPat,
};

/// The presets `--preset` takes.
const PRESETS: &[&Preset] = &[
    &NORTHFLANK,
    &MAPLE,
    &ANTHROPIC,
    &OPENAI,
    &GITHUB,
    &GITHUB_GIT,
];

/// Providers with no preset on purpose, and why: no partial profile for
/// them.
/// - Railway (ADR 0068 §7): its whole API is `POST /graphql/v2`, and a
///   profile's rules see the method and the path, never the GraphQL query.
///   Its remote MCP server signs in with OAuth only (checked 2027-01-01,
///   docs.railway.com/ai/mcp-server), so it waits for ADR 0059's layers 5
///   and 6.
const NO_PRESET: &[(&str, &str)] = &[(
    "railway",
    "Railway's API is a single endpoint, `POST /graphql/v2`, so a profile's method and path rules can't tell a call that reads from one that deletes a service or reads its variables. Use Railway's remote MCP server instead (https://mcp.railway.com), which has a separate tool for each action; it signs in with OAuth, which Klav's MCP gateway can't hold yet (ADR 0059), so for now your MCP client connects to it directly. And seal the variables that matter in Railway: a sealed value is never given back by its dashboard, API or CLI",
)];

impl Preset {
    /// The spec the preset makes on its own, with no flag on top but
    /// `--upstream`: calls go to `upstream`.
    fn own_spec_at(&self, upstream: &str) -> ProxyCredentialSpec {
        let list = |l: &[&str]| l.iter().map(|m| (*m).to_owned()).collect();
        ProxyCredentialSpec {
            profile: self.profile.to_owned(),
            upstream: upstream.to_owned(),
            header: self.header.to_owned(),
            prefix: self.prefix.to_owned(),
            field: None,
            methods: list(self.methods),
            path_prefixes: list(self.path_prefixes),
            ask: false,
            ask_methods: list(self.ask_methods),
            rate_per_minute: None,
            mcp: None,
            tunnel: None,
            pg: None,
            grant_to_issuers: Vec::new(),
            bridge: None,
            request_timeout_secs: None,
        }
    }
}

/// The MCP gateway's presets (ADR 0049 §2.3), as data: what each one's
/// hand test must confirm before it ships. Until then `--preset NAME` with
/// tool rules is refused, and the person passes `--mcp-url` and the
/// `--tools-…` options instead (ADR 0049 §13, choice 14). `maple` alone
/// stays the MCP gate preset of ADR 0036 above, byte for byte.
pub(crate) const GATEWAY_PRESETS: &[(&str, &str)] = &[
    (
        "maple",
        "api.maple.dev/mcp, a restricted key as a bearer, and its tool names",
    ),
    (
        "github",
        "whether its remote server takes a fine-grained token as a bearer, and its read-only header",
    ),
    (
        "cloudflare",
        "which of Cloudflare's MCP servers take an API token rather than OAuth only",
    ),
    (
        "linear",
        "whether a personal API key works, or the server is OAuth-only",
    ),
    ("stripe", "whether a restricted key works as a bearer"),
];

/// The refusal of a gateway preset not hand-tested yet.
fn untested_gateway_preset(name: &str, what: &str) -> crate::error::CliError {
    usage(format!(
        "the {name} preset of the MCP gateway ships only after its hand test confirms {what} (ADR 0049 §2.3): nothing was granted. Meanwhile, name the server and its tool rules yourself: `klav proxy grant ITEM --profile {name} --mcp-url https://HOST/PATH --tools-allow 'get_*,list_*' --tools-ask 'create_*' --tools-deny …`, and check the vendor's endpoint, auth and tool names first"
    ))
}

/// `https://host[:port]/path` → (`https://host[:port]`, `/path`).
fn split_mcp_url(url: &str) -> CliResult<(String, String)> {
    let bad = || {
        usage(format!(
            "--mcp-url {url:?}: write it as https://host[:port]/path, the MCP server's endpoint, without a query"
        ))
    };
    let rest = url.trim().strip_prefix("https://").ok_or_else(bad)?;
    let slash = rest.find('/').ok_or_else(bad)?;
    let (host, path) = rest.split_at(slash);
    if host.is_empty() || path.len() < 2 || path.contains(['?', '#']) {
        return Err(bad());
    }
    Ok((format!("https://{host}"), path.to_owned()))
}

/// `NAME:VALUE` → a fixed MCP header (checked when the grant is).
fn mcp_header(text: &str) -> CliResult<McpHeader> {
    let (name, value) = text.split_once(':').ok_or_else(|| {
        usage(format!(
            "--mcp-header {text:?}: write it as NAME:VALUE (x-read-only:true)"
        ))
    })?;
    Ok(McpHeader {
        name: name.trim().to_ascii_lowercase(),
        value: value.trim().to_owned(),
    })
}

/// The spec of `--mcp-url` (ADR 0049 §2.2): the flags alone, with an MCP
/// server's defaults where one is missing.
fn mcp_spec(args: &ProxyGrantArgs, url: &str) -> CliResult<ProxyCredentialSpec> {
    let (upstream, endpoint) = split_mcp_url(url)?;
    let profile = args
        .profile
        .clone()
        .ok_or_else(|| usage("--profile is required with --mcp-url"))?;
    let methods = if args.methods.is_empty() {
        vec!["POST".into(), "GET".into(), "DELETE".into()]
    } else {
        args.methods.clone()
    };
    Ok(ProxyCredentialSpec {
        profile,
        upstream,
        header: args
            .header
            .clone()
            .unwrap_or_else(|| "authorization".into()),
        prefix: args.prefix.clone().unwrap_or_else(|| "Bearer ".into()),
        field: args.field.clone(),
        methods,
        path_prefixes: vec![endpoint.clone()],
        ask: false,
        ask_methods: Vec::new(),
        rate_per_minute: args.rate,
        mcp: Some(McpSpec {
            endpoint,
            headers: args
                .mcp_headers
                .iter()
                .map(|h| mcp_header(h))
                .collect::<CliResult<_>>()?,
            tools_allow: args.tools_allow.clone(),
            tools_ask: args.tools_ask.clone(),
            tools_deny: args.tools_deny.clone(),
        }),
        tunnel: None,
        pg: None,
        grant_to_issuers: Vec::new(),
        bridge: None,
        request_timeout_secs: None,
    })
}

/// What the person reads before the profile, derived from the spec that
/// is signed, never from which flags were typed: the preset's full note
/// only when `spec` signs exactly what the preset alone signs (at its host
/// or one of its other hosts); otherwise one line saying the flags changed
/// it, plus the preset's caveat whenever it still applies: for
/// `northflank`, the sentence on role and token changes whenever the
/// profile lets `POST` or `PATCH` through or asks for them; for `maple`,
/// the one on tools whenever it lets `POST` through or asks for it.
fn note_for(preset: &Preset, spec: &ProxyCredentialSpec) -> String {
    // Any item will do: both sides get the same one.
    let item = ItemId::from_bytes([0; 16]);
    let Ok((profile, rules)) = credential_profile(item, spec) else {
        // The grant refuses this spec right after; say nothing about it.
        return changed_line(preset);
    };
    let unchanged = std::iter::once(preset.upstream)
        .chain(preset.other_upstreams.iter().copied())
        .any(|upstream| {
            credential_profile(item, &preset.own_spec_at(upstream))
                .is_ok_and(|(own_profile, own_rules)| own_profile == profile && own_rules == rules)
        });
    if unchanged {
        return preset.note.to_owned();
    }
    let reaches = |method: &str| {
        rules.iter().any(|r| {
            matches!(r.effect, Effect::Allow | Effect::Ask)
                && r.scope.methods.iter().any(|m| m.as_str() == method)
        })
    };
    match preset.caveat {
        Caveat::McpToolsByKey => {
            if !reaches("POST") {
                return changed_line(preset);
            }
            return format!(
                "{} Every MCP call is the same POST: the proxy cannot tell a tool that writes from one that reads, and the key's own permissions are the limit.",
                changed_line(preset)
            );
        }
        Caveat::BillablePost => {
            if !reaches("POST") {
                return changed_line(preset);
            }
            return format!(
                "{} The model calls this profile lets through are billable POSTs: set a spend cap on the API key.",
                changed_line(preset)
            );
        }
        Caveat::FineGrainedPat => {
            return format!(
                "{} Use a fine-grained personal access token scoped to the repositories you want.",
                changed_line(preset)
            );
        }
        Caveat::RoleAndTokenChanges => {}
    }
    let changes = match (reaches("POST"), reaches("PATCH")) {
        (true, true) => "POST or PATCH",
        (true, false) => "POST",
        (false, true) => "PATCH",
        (false, false) => return changed_line(preset),
    };
    format!(
        "{} Nothing in it tells role or token changes apart: a {changes} that changes a role or a token, on the paths below, is treated like any other call with that method.",
        changed_line(preset)
    )
}

/// The note for a preset the flags changed: it says nothing the flags
/// could have made false.
fn changed_line(preset: &Preset) -> String {
    format!(
        "The {} preset, changed by your flags: the profile below is what you sign.",
        preset.name
    )
}

/// The preset called `name`, or why there is none.
fn preset(name: &str) -> CliResult<&'static Preset> {
    let wanted = name.trim().to_ascii_lowercase();
    if let Some(p) = PRESETS.iter().find(|p| p.name == wanted) {
        return Ok(p);
    }
    if let Some((_, why)) = NO_PRESET.iter().find(|(n, _)| *n == wanted) {
        return Err(usage(format!(
            "there is no {wanted} preset, and nothing was granted. {why}"
        )));
    }
    let names: Vec<&str> = PRESETS.iter().map(|p| p.name).collect();
    Err(usage(format!(
        "there is no preset {:?}: the presets are {}, and postgres (`--preset railway` says why Railway has none)",
        name,
        names.join(", ")
    )))
}

/// The spec `klav proxy grant` previews and signs: the preset's parts, each
/// replaced by the flag the person gave for it. Without a preset, the flags
/// alone (clap requires `--profile`, `--upstream` and `--header` then).
/// With one, also the note to print before the profile, derived from that
/// final spec.
pub(crate) fn grant_spec(
    args: &ProxyGrantArgs,
) -> CliResult<(ProxyCredentialSpec, Option<String>)> {
    // A Postgres profile (ADR 0052 §7): its own flags, no HTTP part.
    super::proxy_pg::check_flags(args)?;
    if super::proxy_pg::wanted(args) {
        return Ok((
            super::proxy_pg::spec(args)?,
            Some(super::proxy_pg::NOTE.to_owned()),
        ));
    }
    // The gateway's presets: refused until hand-tested (ADR 0049 §2.3).
    // `maple` alone, without `--mcp-url`, is ADR 0036's MCP gate.
    if let Some(name) = &args.preset {
        let wanted = name.trim().to_ascii_lowercase();
        if let Some((name, what)) = GATEWAY_PRESETS
            .iter()
            .find(|(n, _)| *n == wanted)
            .filter(|(n, _)| args.mcp_url.is_some() || !PRESETS.iter().any(|p| p.name == *n))
        {
            return Err(untested_gateway_preset(name, what));
        }
    }
    let tunnel = tunnel_spec(args)?;
    if let Some(url) = &args.mcp_url {
        return Ok((mcp_spec(args, url)?, None));
    }
    let preset = args.preset.as_deref().map(preset).transpose()?;
    let text = |given: &Option<String>, from: fn(&Preset) -> &'static str, flag: &str| {
        given
            .clone()
            .or_else(|| preset.map(|p| from(p).to_owned()))
            .ok_or_else(|| usage(format!("{flag} is required without --preset")))
    };
    let list = |given: &[String], from: fn(&Preset) -> &'static [&'static str]| {
        if given.is_empty() {
            preset.map_or_else(Vec::new, |p| {
                from(p).iter().map(|m| (*m).to_owned()).collect()
            })
        } else {
            given.to_vec()
        }
    };
    let spec = ProxyCredentialSpec {
        profile: text(&args.profile, |p| p.profile, "--profile")?,
        upstream: text(&args.upstream, |p| p.upstream, "--upstream")?,
        header: text(&args.header, |p| p.header, "--header")?,
        prefix: args
            .prefix
            .clone()
            .or_else(|| preset.map(|p| p.prefix.to_owned()))
            .unwrap_or_default(),
        field: args.field.clone(),
        methods: list(&args.methods, |p| p.methods),
        path_prefixes: list(&args.path_prefixes, |p| p.path_prefixes),
        ask: args.ask,
        ask_methods: list(&args.ask_methods, |p| p.ask_methods),
        rate_per_minute: args.rate,
        mcp: None,
        tunnel: None,
        pg: None,
        grant_to_issuers: Vec::new(),
        bridge: None,
        request_timeout_secs: None,
    };
    let Some(preset) = preset else {
        return Ok((
            ProxyCredentialSpec {
                tunnel: tunnel.clone(),
                ..spec
            },
            None,
        ));
    };
    within_method_limit(&spec, preset)?;
    // The note judges the API part; tunnels are said apart, since no
    // preset fills tunnel hosts yet (ADR 0052 §2, layer 8).
    let mut note = note_for(preset, &spec);
    if let Some(t) = &tunnel {
        note.push_str(&format!(
            " With {}, WebSocket handshakes to the tunnel hosts below {}. Klav has not confirmed which host {} sends tunnels to yet: check each host you typed.",
            if t.ask { "--tunnels-ask" } else { "--tunnels" },
            if t.ask { "ask you first" } else { "also go through" },
            preset.name
        ));
    }
    Ok((ProxyCredentialSpec { tunnel, ..spec }, Some(note)))
}

/// The tunnels `--tunnels`, `--tunnels-ask`, `--tunnel-host` and
/// `--tunnel-path` ask for (ADR 0052 §5, Q4 (a)). Hosts are never filled
/// in for the person: no preset knows its provider's tunnel host until
/// the hand test confirms it (layer 8).
fn tunnel_spec(args: &ProxyGrantArgs) -> CliResult<Option<TunnelSpec>> {
    if !args.tunnels && !args.tunnels_ask {
        if !args.tunnel_hosts.is_empty() || args.tunnel_path.is_some() {
            return Err(usage(
                "--tunnel-host and --tunnel-path need --tunnels (each handshake goes through) or --tunnels-ask (each asks you first)",
            ));
        }
        return Ok(None);
    }
    if args.tunnel_hosts.is_empty() {
        return Err(usage(
            "name the host the provider sends WebSocket tunnels to with --tunnel-host HOST (exact; Klav fills none in for you yet)",
        ));
    }
    Ok(Some(TunnelSpec {
        hosts: args.tunnel_hosts.clone(),
        path_prefix: args.tunnel_path.clone().unwrap_or_default(),
        ask: args.tunnels_ask,
    }))
}

/// A preset plus the flags may name more methods than one credential
/// carries: refused, naming the limit and where each method came from,
/// never cut to fit.
fn within_method_limit(spec: &ProxyCredentialSpec, preset: &Preset) -> CliResult<()> {
    let mut every: Vec<String> = spec
        .methods
        .iter()
        .chain(&spec.ask_methods)
        .map(|m| m.trim().to_ascii_uppercase())
        .collect();
    every.sort();
    every.dedup();
    if every.len() <= MAX_GRANT_METHODS {
        return Ok(());
    }
    Err(usage(format!(
        "with the {name} preset this credential would carry {count} HTTP methods ({list}), and one credential carries at most {MAX_GRANT_METHODS}, so the confirmation can show them all. The preset lets {allowed} through and asks for {asked}; --method replaces the ones that go through and --ask-method the ones that ask. Nothing was granted: name at most {MAX_GRANT_METHODS} in all",
        name = preset.name,
        count = every.len(),
        list = every.join(", "),
        allowed = preset.methods.join(", "),
        asked = preset.ask_methods.join(", "),
    )))
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use klav_core::ids::{ItemId, ProjectId, VaultId};
    use klav_core::policy::{Effect, Permission, Policy, Request, Target, evaluate};

    use super::*;
    use crate::cli::{Cli, Command, ProxyCommand};
    use crate::commands::sandbox::NORTHFLANK_LOGIN_CHECK;
    use crate::error::CliError;

    fn args(extra: &[&str]) -> ProxyGrantArgs {
        let mut argv = vec!["klav", "proxy", "grant", "Northflank"];
        argv.extend_from_slice(extra);
        match Cli::try_parse_from(argv).expect("parses").command {
            Command::Proxy(ProxyCommand::Grant(a)) => *a,
            other => panic!("{other:?}"),
        }
    }

    fn spec(extra: &[&str]) -> ProxyCredentialSpec {
        grant_spec(&args(extra)).expect("spec").0
    }

    fn refused(extra: &[&str]) -> String {
        match grant_spec(&args(extra)) {
            Err(CliError::Usage(m)) => m,
            other => panic!("{other:?}"),
        }
    }

    /// The bytes the grant signs for this spec: its profile and rules.
    fn signed(spec: &ProxyCredentialSpec, item: ItemId) -> Vec<u8> {
        let (profile, rules) =
            klav_client::proxy_admin::credential_profile(item, spec).expect("valid");
        serde_json::to_vec(&(profile, rules)).expect("json")
    }

    /// The explicit flags the northflank preset stands for.
    const NORTHFLANK_FLAGS: &[&str] = &[
        "--profile",
        "northflank",
        "--upstream",
        "https://api.northflank.com",
        "--header",
        "authorization",
        "--prefix",
        "Bearer ",
        "--method",
        "GET,POST,PATCH",
        "--ask-method",
        "DELETE",
        "--path-prefix",
        "/",
    ];

    /// Safe with older clients: a profile made with the preset is the
    /// same profile and rules, byte for byte, as the explicit flags make,
    /// so an older `klav`, `klavd`, proxy or server sees nothing new.
    #[test]
    fn the_preset_signs_the_bytes_its_explicit_flags_sign() {
        let item = ItemId::generate();
        assert_eq!(
            signed(&spec(&["--preset", "northflank"]), item),
            signed(&spec(NORTHFLANK_FLAGS), item)
        );
    }

    /// The apps' presets (`klav_client::proxy_admin::PROXY_PRESETS`, for
    /// «Share a credential…») are this command's, byte for byte: the same
    /// item and preset sign the same profile and rules wherever the person
    /// grants it.
    #[test]
    fn the_apps_presets_sign_the_bytes_the_cli_presets_sign() {
        let item = ItemId::generate();
        let names: Vec<&str> = klav_client::proxy_admin::PROXY_PRESETS
            .iter()
            .map(|p| p.name)
            .collect();
        assert_eq!(
            names,
            PRESETS.iter().map(|p| p.name).collect::<Vec<_>>(),
            "the same presets, in the same order"
        );
        for shared in klav_client::proxy_admin::PROXY_PRESETS {
            assert_eq!(
                signed(&ProxyCredentialSpec::from_preset(&shared), item),
                signed(&spec(&["--preset", shared.name]), item),
                "{}",
                shared.name
            );
        }
    }

    /// The LLM and GitHub presets are only short forms of their explicit
    /// flags too, so nothing they sign is new to an older client or proxy.
    #[test]
    fn the_llm_and_github_presets_sign_the_bytes_their_explicit_flags_sign() {
        let item = ItemId::generate();
        for (preset, flags) in [
            (
                "anthropic",
                vec![
                    "--profile",
                    "anthropic",
                    "--upstream",
                    "https://api.anthropic.com",
                    "--header",
                    "x-api-key",
                    "--prefix",
                    "",
                    "--method",
                    "POST",
                    "--path-prefix",
                    "/v1",
                ],
            ),
            (
                "openai",
                vec![
                    "--profile",
                    "openai",
                    "--upstream",
                    "https://api.openai.com",
                    "--header",
                    "authorization",
                    "--prefix",
                    "Bearer ",
                    "--method",
                    "POST,GET",
                    "--path-prefix",
                    "/v1",
                ],
            ),
            (
                "github",
                vec![
                    "--profile",
                    "github",
                    "--upstream",
                    "https://api.github.com",
                    "--header",
                    "authorization",
                    "--prefix",
                    "Bearer ",
                    "--method",
                    "GET,POST,PATCH",
                    "--ask-method",
                    "DELETE",
                    "--path-prefix",
                    "/",
                ],
            ),
            (
                "github-git",
                vec![
                    "--profile",
                    "github-git",
                    "--upstream",
                    "https://github.com",
                    "--header",
                    "authorization",
                    "--prefix",
                    "Bearer ",
                    "--method",
                    "GET,POST",
                    "--path-prefix",
                    "/",
                ],
            ),
        ] {
            assert_eq!(
                signed(&spec(&["--preset", preset]), item),
                signed(&spec(&flags), item),
                "{preset}"
            );
        }
    }

    /// A preset is a starting point for a compatible gateway too: its host
    /// and auth header can be replaced without losing the rest.
    #[test]
    fn an_llm_preset_takes_a_gateway_upstream_and_auth_header() {
        let flags = [
            "--preset",
            "anthropic",
            "--upstream",
            "https://llm.example.com",
            "--header",
            "authorization",
            "--prefix",
            "Bearer ",
        ];
        let s = spec(&flags);
        assert_eq!(s.profile, "anthropic");
        assert_eq!(s.upstream, "https://llm.example.com");
        assert_eq!(s.header, "authorization");
        assert_eq!(s.prefix, "Bearer ");
        assert_eq!(s.methods, ["POST"]);
        assert_eq!(s.path_prefixes, ["/v1"]);
        klav_client::proxy_admin::credential_profile(ItemId::generate(), &s).expect("valid");
        let n = note(&flags);
        assert!(
            n.starts_with("The anthropic preset, changed by your flags")
                && n.contains("set a spend cap on the API key"),
            "{n}"
        );
    }

    /// The profile lets `northflank login`'s check through without an
    /// approval step, under the name the setup line uses: both read where
    /// `klav sandbox start` defines them.
    #[test]
    fn the_northflank_preset_lets_the_setup_lines_login_through() {
        let item = ItemId::generate();
        let preset = spec(&["--preset", "northflank"]);
        assert_eq!(preset.profile, NORTHFLANK_PROFILE);
        let (profile, rules) =
            klav_client::proxy_admin::credential_profile(item, &preset).expect("valid");
        let (host, _) = profile.upstream_host().expect("host");
        let policy = Policy {
            rules,
            expires_at: None,
        };
        let decide = |method: &str, path: &str| {
            evaluate(
                &policy,
                &Request {
                    permission: Permission::Proxy,
                    vault: Target {
                        id: VaultId::generate(),
                        name: String::new(),
                    },
                    project: Target {
                        id: ProjectId::generate(),
                        name: String::new(),
                    },
                    tags: Vec::new(),
                    domain: Some(host.clone()),
                    item: Some(item),
                    method: Some(method.to_owned()),
                    path: Some(path.to_owned()),
                    now: 1,
                    mcp_tool: None,
                    upgrade: None,
                    sql_class: None,
                    bridge_target: None,
                },
            )
            .effect
        };
        let (method, path) = NORTHFLANK_LOGIN_CHECK;
        assert_eq!(decide(method, path), Effect::Allow, "{method} {path}");
        for method in ["GET", "POST", "PATCH"] {
            assert_eq!(decide(method, "/v1/projects"), Effect::Allow, "{method}");
        }
        assert_eq!(decide("DELETE", "/v1/projects/p"), Effect::Ask);
        assert_eq!(decide("PUT", "/v1/projects/p"), Effect::Deny, "no PUT");
    }

    /// Each flag replaces its part of the preset, and only that part.
    #[test]
    fn a_flag_replaces_its_part_of_the_preset() {
        let s = spec(&[
            "--preset",
            "northflank",
            "--profile",
            "nf",
            "--method",
            "GET",
            "--path-prefix",
            "/v1",
            "--rate",
            "30",
        ]);
        assert_eq!(s.profile, "nf");
        assert_eq!(s.methods, ["GET"]);
        assert_eq!(s.ask_methods, ["DELETE"], "kept from the preset");
        assert_eq!(s.path_prefixes, ["/v1"]);
        assert_eq!(s.upstream, "https://api.northflank.com");
        assert_eq!(s.prefix, "Bearer ");
        assert_eq!(s.rate_per_minute, Some(30));
        assert_eq!(spec(&["--preset", "northflank", "--prefix", ""]).prefix, "");
    }

    /// A fifth method is refused with the limit named, never dropped.
    #[test]
    fn a_fifth_method_is_refused_with_the_limit() {
        let m = refused(&["--preset", "northflank", "--method", "GET,POST,PATCH,PUT"]);
        assert!(
            m.contains("5 HTTP methods (DELETE, GET, PATCH, POST, PUT)"),
            "{m}"
        );
        assert!(m.contains(&format!("at most {MAX_GRANT_METHODS}")), "{m}");
        assert!(m.contains("asks for DELETE"), "{m}");
        let m = refused(&["--preset", "northflank", "--ask-method", "DELETE,PUT"]);
        assert!(m.contains("5 HTTP methods"), "{m}");
        // Four in all is fine: PUT instead of PATCH.
        assert_eq!(
            spec(&["--preset", "northflank", "--method", "GET,POST,PUT"]).methods,
            ["GET", "POST", "PUT"]
        );
    }

    /// Railway has no preset, and says the real reason and what to use; an
    /// unknown name lists the presets. Neither makes a profile.
    #[test]
    fn railway_and_unknown_presets_are_refused() {
        let m = refused(&["--preset", "railway"]);
        for said in [
            "nothing was granted",
            "/graphql/v2",
            "https://mcp.railway.com",
            "OAuth",
            "seal the variables",
        ] {
            assert!(m.contains(said), "{said}: {m}");
        }
        assert!(!m.contains("mode (b)") && !m.contains("HTTPS_PROXY"), "{m}");
        assert!(!m.contains("maple"), "{m}");
        let m = refused(&["--preset", "heroku"]);
        assert!(m.contains(r#"no preset "heroku""#), "{m}");
        assert!(
            m.contains("the presets are northflank, maple, anthropic, openai, github, github-git"),
            "{m}"
        );
        // Without a preset, the three flags stay required.
        let argv = [
            "klav",
            "proxy",
            "grant",
            "X",
            "--profile",
            "p",
            "--upstream",
            "https://h",
        ];
        assert!(Cli::try_parse_from(argv).is_err());
    }

    /// The explicit flags the maple preset stands for.
    const MAPLE_FLAGS: &[&str] = &[
        "--profile",
        "maple",
        "--upstream",
        "https://api.maple.dev",
        "--header",
        "authorization",
        "--prefix",
        "Bearer ",
        "--method",
        "POST,GET,DELETE",
        "--path-prefix",
        "/mcp",
    ];

    /// Safe with older clients, as for northflank: the maple preset signs
    /// the bytes its explicit flags sign, at either host, with no field or
    /// format a released `klav`, `klavd`, proxy or server lacks.
    #[test]
    fn the_maple_preset_signs_the_bytes_its_explicit_flags_sign() {
        let item = ItemId::generate();
        assert_eq!(
            signed(&spec(&["--preset", "maple"]), item),
            signed(&spec(MAPLE_FLAGS), item)
        );
        let eu = ["--upstream", "https://api.eu.maple.dev"];
        let mut eu_flags = MAPLE_FLAGS.to_vec();
        eu_flags[3] = eu[1];
        let mut preset_eu = vec!["--preset", "maple"];
        preset_eu.extend_from_slice(&eu);
        assert_eq!(
            signed(&spec(&preset_eu), item),
            signed(&spec(&eu_flags), item)
        );
        let s = spec(&["--preset", "maple"]);
        assert_eq!(s.profile, MAPLE_PROFILE);
        assert_eq!(s.rate_per_minute, None, "the default rate");
        assert!(s.ask_methods.is_empty() && !s.ask);
    }

    /// What the maple profile lets through, as the policy decides it: the
    /// three methods under `/mcp` without asking, nothing else, and no
    /// other path (OAuth discovery, `/mcpx`).
    #[test]
    fn the_maple_preset_lets_only_the_mcp_path_through() {
        for upstream in [None, Some("https://api.eu.maple.dev")] {
            let item = ItemId::generate();
            let mut flags = vec!["--preset", "maple"];
            if let Some(u) = upstream {
                flags.extend_from_slice(&["--upstream", u]);
            }
            let (profile, rules) =
                klav_client::proxy_admin::credential_profile(item, &spec(&flags)).expect("valid");
            let (host, _) = profile.upstream_host().expect("host");
            assert_eq!(
                host,
                upstream.map_or("api.maple.dev", |_| "api.eu.maple.dev")
            );
            let policy = Policy {
                rules,
                expires_at: None,
            };
            let decide = |method: &str, path: &str| {
                evaluate(
                    &policy,
                    &Request {
                        permission: Permission::Proxy,
                        vault: Target {
                            id: VaultId::generate(),
                            name: String::new(),
                        },
                        project: Target {
                            id: ProjectId::generate(),
                            name: String::new(),
                        },
                        tags: Vec::new(),
                        domain: Some(host.clone()),
                        item: Some(item),
                        method: Some(method.to_owned()),
                        path: Some(path.to_owned()),
                        now: 1,
                        mcp_tool: None,
                        upgrade: None,
                        sql_class: None,
                        bridge_target: None,
                    },
                )
                .effect
            };
            for method in ["POST", "GET", "DELETE"] {
                assert_eq!(decide(method, MAPLE_MCP_PATH), Effect::Allow, "{method}");
                assert_eq!(decide(method, "/mcp/session"), Effect::Allow, "{method}");
            }
            for method in ["PUT", "PATCH"] {
                assert_eq!(decide(method, MAPLE_MCP_PATH), Effect::Deny, "{method}");
            }
            for path in [
                "/",
                "/.well-known/oauth-protected-resource",
                "/mcpx",
                "/v1/mcp",
            ] {
                assert_eq!(decide("GET", path), Effect::Deny, "{path}");
                assert_eq!(decide("POST", path), Effect::Deny, "{path}");
            }
        }
    }

    /// The maple note: full when unchanged (also at the EU host), and one
    /// line plus the tools caveat when the flags change it.
    #[test]
    fn the_maple_note_follows_the_profile_signed() {
        let full = note(&["--preset", "maple"]);
        assert_eq!(full, MAPLE.note);
        assert!(
            full.contains("read-only key that expires within 90 days"),
            "{full}"
        );
        assert!(
            full.contains("OAuth discovery included, is refused"),
            "{full}"
        );
        assert_eq!(
            note(&[
                "--preset",
                "maple",
                "--upstream",
                "https://api.eu.maple.dev"
            ]),
            MAPLE.note
        );
        let mut restated = vec!["--preset", "maple"];
        restated.extend_from_slice(MAPLE_FLAGS);
        assert_eq!(note(&restated), MAPLE.note);
        let n = note(&["--preset", "maple", "--path-prefix", "/"]);
        assert!(
            n.starts_with("The maple preset, changed by your flags")
                && n.contains("the key's own permissions are the limit"),
            "{n}"
        );
        assert!(!n.contains("role"), "{n}");
        let n = note(&["--preset", "maple", "--method", "GET"]);
        assert_eq!(
            n,
            "The maple preset, changed by your flags: the profile below is what you sign."
        );
        // Another host is a change, said as one.
        let n = note(&["--preset", "maple", "--upstream", "https://mcp.example.com"]);
        assert!(
            n.starts_with("The maple preset, changed by your flags"),
            "{n}"
        );
    }

    /// The note printed for these flags.
    fn note(extra: &[&str]) -> String {
        grant_spec(&args(extra)).expect("spec").1.expect("a preset")
    }

    /// The unchanged LLM and GitHub presets print their full notes. Once
    /// flags change them, the note keeps only the caveat that still holds:
    /// the spend cap while POST can reach the API, and the scoped PAT for
    /// GitHub.
    #[test]
    fn the_llm_and_github_notes_follow_the_profile_signed() {
        assert_eq!(note(&["--preset", "anthropic"]), ANTHROPIC.note);
        assert_eq!(note(&["--preset", "openai"]), OPENAI.note);
        assert_eq!(note(&["--preset", "github"]), GITHUB.note);
        assert_eq!(note(&["--preset", "github-git"]), GITHUB_GIT.note);
        for name in ["anthropic", "openai"] {
            let n = note(&["--preset", name, "--path-prefix", "/v1/messages"]);
            assert!(
                n.starts_with(&format!("The {name} preset, changed by your flags"))
                    && n.contains("set a spend cap on the API key"),
                "{name}: {n}"
            );
        }
        let n = note(&["--preset", "openai", "--method", "GET"]);
        assert_eq!(
            n,
            "The openai preset, changed by your flags: the profile below is what you sign."
        );
        for name in ["github", "github-git"] {
            let n = note(&["--preset", name, "--method", "GET"]);
            assert!(
                n.starts_with(&format!("The {name} preset, changed by your flags"))
                    && n.contains("fine-grained personal access token"),
                "{n}"
            );
        }
    }

    const ROLES: &str = "that changes a role or a token";

    /// The unchanged preset prints its full note, also when the flags typed
    /// only restate it: what counts is the profile signed.
    #[test]
    fn the_unchanged_preset_prints_its_full_note() {
        let mut restated = vec!["--preset", "northflank"];
        restated.extend_from_slice(NORTHFLANK_FLAGS);
        for flags in [
            &["--preset", "northflank"][..],
            &["--preset", "northflank", "--method", "patch,get,post,get"],
            &restated,
        ] {
            let n = note(flags);
            assert_eq!(n, NORTHFLANK.note, "{flags:?}");
            assert!(n.contains("PUT and every other method are refused"), "{n}");
            assert!(
                n.contains("Nothing in it guards role or token changes by path"),
                "{n}"
            );
        }
        assert!(
            grant_spec(&args(NORTHFLANK_FLAGS))
                .expect("spec")
                .1
                .is_none()
        );
    }

    /// Flags that change the profile get one line instead of the note,
    /// and it never says PUT is refused when PUT goes through.
    #[test]
    fn a_changed_preset_never_claims_what_the_flags_undid() {
        let n = note(&["--preset", "northflank", "--method", "GET,POST,PUT"]);
        assert!(
            n.starts_with(
                "The northflank preset, changed by your flags: the profile below is what you sign."
            ),
            "{n}"
        );
        assert!(!n.contains("PUT") && !n.contains("refused"), "{n}");
        assert!(n.contains(&format!("a POST {ROLES}")), "{n}");
    }

    /// The sentence on role and token changes stays while the profile lets
    /// POST or PATCH through or asks for them, and goes when neither can.
    #[test]
    fn the_role_sentence_follows_post_and_patch() {
        for (flags, which) in [
            (&["--path-prefix", "/v1"][..], "POST or PATCH"),
            (&["--ask"], "POST or PATCH"),
            (&["--rate", "30"], "POST or PATCH"),
            (&["--method", "GET,PATCH"], "PATCH"),
            (&["--method", "GET", "--ask-method", "post"], "POST"),
        ] {
            let mut argv = vec!["--preset", "northflank"];
            argv.extend_from_slice(flags);
            let n = note(&argv);
            assert!(
                n.starts_with("The northflank preset, changed by your flags"),
                "{n}"
            );
            assert!(n.contains(&format!("a {which} {ROLES}")), "{flags:?}: {n}");
        }
        let n = note(&["--preset", "northflank", "--method", "GET"]);
        assert_eq!(
            n,
            "The northflank preset, changed by your flags: the profile below is what you sign."
        );
    }

    /// ADR 0049 §2.3: the gateway's presets are refused until hand-tested,
    /// with a message that says how to pass `--mcp-url` and `--tools-…`;
    /// `maple` alone stays ADR 0036's MCP gate.
    #[test]
    fn gateway_presets_are_refused_until_hand_tested() {
        for name in ["cloudflare", "linear", "stripe"] {
            let m = refused(&["--preset", name]);
            assert!(m.contains("hand test") && m.contains("--mcp-url"), "{m}");
            assert!(m.contains("--tools-allow"), "{m}");
        }
        let m = refused(&[
            "--preset",
            "maple",
            "--profile",
            "maple",
            "--mcp-url",
            "https://api.maple.dev/mcp",
            "--tools-allow",
            "get_*",
        ]);
        assert!(m.contains("the maple preset of the MCP gateway"), "{m}");
        assert!(spec(&["--preset", "maple"]).mcp.is_none());
        // `github` is an HTTP API preset here; its MCP gateway preset is
        // still the untested one when `--mcp-url` says that is what was meant.
        assert!(spec(&["--preset", "github"]).mcp.is_none());
        let m = refused(&[
            "--preset",
            "github",
            "--mcp-url",
            "https://api.githubcopilot.com/mcp",
            "--tools-allow",
            "get_*",
        ]);
        assert!(m.contains("the github preset of the MCP gateway"), "{m}");
    }

    /// `--mcp-url` splits into the upstream and the endpoint, with an MCP
    /// server's defaults, and `--tools-…` become the tool lists.
    #[test]
    fn the_mcp_url_and_tool_flags_make_an_mcp_spec() {
        let s = spec(&[
            "--profile",
            "acme",
            "--mcp-url",
            "https://mcp.acme.dev:8443/v1/mcp",
            "--tools-allow",
            "get_*,list_*",
            "--tools-ask",
            "create_*",
            "--tools-deny",
            "create_api_key",
            "--mcp-header",
            "X-Read-Only: true",
        ]);
        assert_eq!(s.upstream, "https://mcp.acme.dev:8443");
        assert_eq!(s.path_prefixes, ["/v1/mcp"]);
        assert_eq!(s.methods, ["POST", "GET", "DELETE"]);
        assert_eq!(
            (s.header.as_str(), s.prefix.as_str()),
            ("authorization", "Bearer ")
        );
        let mcp = s.mcp.expect("mcp");
        assert_eq!(mcp.endpoint, "/v1/mcp");
        assert_eq!(mcp.tools_allow, ["get_*", "list_*"]);
        assert_eq!(mcp.tools_ask, ["create_*"]);
        assert_eq!(mcp.tools_deny, ["create_api_key"]);
        assert_eq!(mcp.headers[0].name, "x-read-only");
        assert_eq!(mcp.headers[0].value, "true");
        for bad in [
            "http://h/mcp",
            "https://h",
            "https://h/",
            "https://h/mcp?x=1",
        ] {
            let m = refused(&["--profile", "acme", "--mcp-url", bad]);
            assert!(m.contains("--mcp-url"), "{bad}: {m}");
        }
        // Tool flags need an MCP URL; the URL takes no method asks.
        let argv = [
            "klav",
            "proxy",
            "grant",
            "X",
            "--preset",
            "northflank",
            "--tools-allow",
            "a",
        ];
        assert!(Cli::try_parse_from(argv).is_err());
        let argv = [
            "klav",
            "proxy",
            "grant",
            "X",
            "--profile",
            "p",
            "--mcp-url",
            "https://h/mcp",
            "--ask-method",
            "DELETE",
        ];
        assert!(Cli::try_parse_from(argv).is_err());
    }

    /// ADR 0052 §5, Q4 (a): `--tunnels` adds the hosts it names, allowed;
    /// `--tunnels-ask` asks; neither works without `--tunnel-host`, and a
    /// host without either is refused. The preset's note says the hosts
    /// are the person's to check.
    #[test]
    fn tunnels_need_their_hosts_and_say_whose_they_are() {
        let s = spec(&[
            "--preset",
            "northflank",
            "--tunnels",
            "--tunnel-host",
            "t1.example.net",
        ]);
        let t = s.tunnel.clone().expect("tunnel");
        assert_eq!(t.hosts, ["t1.example.net"]);
        assert!(!t.ask && t.path_prefix.is_empty());
        let (_, note) = grant_spec(&args(&[
            "--preset",
            "northflank",
            "--tunnels-ask",
            "--tunnel-host",
            "t1.example.net",
            "--tunnel-path",
            "/ws",
        ]))
        .unwrap();
        assert!(note.unwrap().contains(
            "--tunnels-ask, WebSocket handshakes to the tunnel hosts below ask you first"
        ));
        let asked = spec(&[
            "--preset",
            "northflank",
            "--tunnels-ask",
            "--tunnel-host",
            "t1.example.net",
            "--tunnel-path",
            "/ws",
        ]);
        let t = asked.tunnel.unwrap();
        assert!(t.ask);
        assert_eq!(t.path_prefix, "/ws");
        // Without a preset, the same.
        let own = spec(&[
            "--profile",
            "nf",
            "--upstream",
            "https://api.example.com",
            "--header",
            "authorization",
            "--method",
            "GET",
            "--path-prefix",
            "/",
            "--tunnels",
            "--tunnel-host",
            "t.example.net",
        ]);
        assert!(own.tunnel.is_some());
        // clap refuses --tunnels without a host, and both flags at once.
        let argv = |extra: &[&str]| {
            let mut v = vec![
                "klav",
                "proxy",
                "grant",
                "Northflank",
                "--preset",
                "northflank",
            ];
            v.extend_from_slice(extra);
            Cli::try_parse_from(v)
        };
        assert!(argv(&["--tunnels"]).is_err());
        assert!(argv(&["--tunnels-ask"]).is_err());
        assert!(
            argv(&[
                "--tunnels",
                "--tunnels-ask",
                "--tunnel-host",
                "a.example.net"
            ])
            .is_err()
        );
        assert!(
            refused(&["--preset", "northflank", "--tunnel-host", "a.example.net"])
                .contains("need --tunnels")
        );
    }
}
