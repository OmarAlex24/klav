//! The only place that reads the grant's per-item format (ADR 0036 §2,
//! spec §13.4): its `profiles`, its `items` and the `proxy` rules of its
//! policy. Everything else in the proxy sees a [`Profile`] and a
//! [`ProxyCall`]: a change to the grant's shape is a change here.

use std::collections::{HashMap, HashSet};

use axum::http::{HeaderName, HeaderValue};
use klav_client::{ClientError, ClientResult};
use klav_core::bridge::{BridgeTargetRef, BridgeTls};
use klav_core::ids::{AgentId, ItemId};
use klav_core::model::Item;
use klav_core::model::item::{FieldKind, ItemKind};
use klav_sdk::grant::OpenGrant;
use klav_sdk::{ProxyCall, Session};
use zeroize::Zeroizing;

/// Where a profile sends its requests: always HTTPS, never an IP literal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    /// Host name, normalized (lower case, no trailing dot).
    pub host: String,
    /// TCP port.
    pub port: u16,
}

impl Upstream {
    /// `https://host[:port]`, without a path.
    pub fn origin(&self) -> String {
        if self.port == 443 {
            format!("https://{}", self.host)
        } else {
            format!("https://{}:{}", self.host, self.port)
        }
    }
}

/// What a profile's calls are about, as the proxy keys what it remembers
/// of them (ADR 0058 §3.3, audit B2): the item whose value it injects, or,
/// for a private bridge's credential-less profile (`auth_none`), the
/// bridge target it reaches, which has no item.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ProfileResource {
    /// The item whose value the profile injects.
    Item(ItemId),
    /// A credential-less profile's bridge and target.
    BridgeTarget(AgentId, String),
}

impl std::fmt::Display for ProfileResource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Item(item) => write!(f, "{item}"),
            Self::BridgeTarget(bridge, target) => write!(f, "bridge:{bridge}/{target}"),
        }
    }
}

/// Where a bridge profile's calls go (ADR 0058 §3.1): one target of one of
/// the grant's private bridges, and the TLS the proxy runs to it through
/// the bridge.
#[derive(Debug, Clone)]
pub struct BridgeRoute {
    /// The bridge agent.
    pub bridge: AgentId,
    /// The bridge's target.
    pub target: String,
    /// The last hop's protection for HTTP and WebSocket calls: never `Off`
    /// with an item. `None` for a Postgres profile, which keeps its own
    /// (`PgTls`).
    pub tls: Option<RouteTls>,
}

/// The TLS a bridge profile's HTTP and WebSocket calls run to their target
/// (`BridgeTls`), ready to use.
#[derive(Debug, Clone)]
pub enum RouteTls {
    /// None: only a credential-less profile (`auth_none`).
    Off,
    /// Checked against the system's roots for `sni`.
    VerifyFull {
        /// The name sent and checked.
        sni: String,
    },
    /// Only the leaf whose SPKI hashes to the signed pin.
    PinnedSpki {
        /// The name sent.
        sni: String,
        /// Its client configuration, built once with the profiles.
        config: std::sync::Arc<rustls::ClientConfig>,
    },
}

/// Runtime form of a signed OAuth profile (ADR 0059): the signed fields
/// byte-for-byte plus the token endpoint already in its canonical shape.
#[derive(Debug, Clone)]
pub struct OAuthRuntime {
    /// The signed profile, exactly as the grant carries it.
    pub signed: klav_proto::agent::OAuthProfile,
    /// Its token endpoint.
    pub endpoint: klav_core::model::oauth::OAuthTokenUrl,
}

impl OAuthRuntime {
    /// Whether `host:port/path` is this profile's token endpoint, with the
    /// same trailing-slash normalization as `klav-proto`'s canonical helper.
    pub(crate) fn matches_https(&self, host: &str, port: u16, path: &str) -> bool {
        let klav_core::model::oauth::OAuthTokenUrl::Https {
            host: token_host,
            port: token_port,
            path: token_path,
        } = &self.endpoint
        else {
            return false;
        };
        token_host == host
            && *token_port == port
            && without_trailing_slash(token_path) == without_trailing_slash(path)
    }

    /// Whether a call through this profile's own private bridge targets the
    /// OAuth token endpoint (`bridge://` token endpoints only).
    pub(crate) fn matches_bridge(&self, target: &str, path: &str) -> bool {
        let klav_core::model::oauth::OAuthTokenUrl::Bridge {
            target: token_target,
            path: token_path,
            ..
        } = &self.endpoint
        else {
            return false;
        };
        token_target == target && without_trailing_slash(token_path) == without_trailing_slash(path)
    }
}

pub(crate) fn without_trailing_slash(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() { "/" } else { trimmed }
}

impl RouteTls {
    /// Ready to use, or `None` when the pinned configuration cannot be
    /// built (the profile is then left out, never sent without it).
    pub(crate) fn of(tls: &BridgeTls) -> Option<Self> {
        Some(match tls {
            BridgeTls::Off => Self::Off,
            BridgeTls::VerifyFull { sni } => Self::VerifyFull { sni: sni.clone() },
            BridgeTls::PinnedSpki { sni, spki_sha256 } => Self::PinnedSpki {
                sni: sni.clone(),
                config: crate::bridge::pinned_config(*spki_sha256).ok()?,
            },
        })
    }

    /// Whether a credential may go through it: anything but `Off`.
    pub fn protects_credentials(&self) -> bool {
        !matches!(self, Self::Off)
    }

    /// The TLS server name, when this route has one.
    pub(crate) fn sni(&self) -> Option<&str> {
        match self {
            Self::Off => None,
            Self::VerifyFull { sni } | Self::PinnedSpki { sni, .. } => Some(sni),
        }
    }
}

impl BridgeRoute {
    /// The target as a policy rule names it.
    pub fn target_ref(&self) -> Option<BridgeTargetRef> {
        BridgeTargetRef::new(self.bridge, &self.target).ok()
    }
}

/// A profile the person signed, ready to use. It holds no value, only
/// where the value goes.
#[derive(Debug, Clone)]
pub struct Profile {
    /// Its name: the first segment of the local URL in mode (a).
    pub name: String,
    /// The item whose value it uses, or the bridge target of a profile
    /// without one (`auth_none`).
    pub resource: ProfileResource,
    pub(crate) field: Option<String>,
    /// The header the value goes in.
    pub header: HeaderName,
    pub(crate) prefix: String,
    /// Where requests go.
    pub upstream: Upstream,
    /// Most calls per minute.
    pub rate_per_minute: u32,
    /// An MCP profile's endpoint and fixed headers (ADR 0049 §2.1): the
    /// proxy forwards only that path and governs its JSON-RPC
    /// ([`crate::mcp`]).
    pub mcp: Option<McpEndpoint>,
    /// Its WebSocket tunnels (`v: 5`, ADR 0052 §2): the hosts a sandbox
    /// may open them to through mode (b), under which path, and for how
    /// long.
    pub tunnel: Option<Tunnel>,
    /// How long a call waits for the provider's answer headers, as the
    /// profile signed it (`request_timeout_secs`, `v: 7`, ADR 0058 §4; at
    /// most 600 s). `None`: the proxy's own (`--timeout`, 120 s by
    /// default). A sandbox's call waits less when its forwarder would cut
    /// the connection first ([`crate::proxy::relay_cap`]).
    pub request_timeout: Option<std::time::Duration>,
    /// A bridge profile's target (`v: 7`, ADR 0058 §3): its calls go
    /// through that private bridge, never to the internet. `upstream` is
    /// then a nominal name: the `Host` written and what rules match.
    pub bridge: Option<BridgeRoute>,
    /// The signed OAuth profile, when this item's credential is an OAuth
    /// access token minted by the proxy (ADR 0059).
    pub oauth: Option<OAuthRuntime>,
    /// `true` when only orchestrator callers may use it (ADR 0059 §5.1):
    /// on every other path it answers as a profile the proxy does not
    /// have.
    pub caller_only: bool,
}

/// What lets a [`Profile`] open WebSocket tunnels, ready to use.
#[derive(Debug, Clone)]
pub struct Tunnel {
    /// The hosts, each exact or `*.base` for one label.
    pub hosts: Vec<klav_core::policy::TunnelHost>,
    /// The path a handshake must be under.
    pub path_prefix: klav_core::policy::PathPrefix,
    /// How long a tunnel may pass no data frame either way.
    pub idle: std::time::Duration,
    /// Longest a tunnel lives (never past its sandbox's expiry).
    pub max: std::time::Duration,
}

impl Tunnel {
    fn of(t: &klav_proto::agent::TunnelProfile) -> Self {
        Self {
            hosts: t.hosts.clone(),
            path_prefix: t.path_prefix.clone(),
            idle: std::time::Duration::from_secs(u64::from(t.idle_secs())),
            max: std::time::Duration::from_secs(u64::from(t.max_secs())),
        }
    }

    /// Whether `host` (lower case, no port) is one of its hosts.
    pub fn has_host(&self, host: &str) -> bool {
        self.hosts.iter().any(|t| t.matches(host))
    }
}

/// What makes a [`Profile`] an MCP profile, ready to use.
#[derive(Debug, Clone)]
pub struct McpEndpoint {
    /// The upstream's MCP endpoint path, canonical.
    pub endpoint: String,
    /// The fixed, non-secret headers the person signed, sent on every
    /// request in place of any the caller sent with the same name.
    pub headers: Vec<(HeaderName, HeaderValue)>,
}

impl McpEndpoint {
    /// From the grant's `mcp`, or `None` when an endpoint or a header does
    /// not parse (the grant was checked when it was opened; this fails
    /// closed on anything a newer format could mean differently).
    fn of(mcp: &klav_proto::agent::McpProfile) -> Option<Self> {
        if !klav_core::policy::is_canonical_path(&mcp.endpoint)
            || mcp.endpoint.len() > klav_proto::agent::MAX_MCP_ENDPOINT
        {
            return None;
        }
        let mut headers = Vec::new();
        for h in &mcp.headers {
            headers.push((
                HeaderName::from_bytes(h.name.as_bytes()).ok()?,
                HeaderValue::from_str(&h.value).ok()?,
            ));
        }
        Some(Self {
            endpoint: mcp.endpoint.clone(),
            headers,
        })
    }
}

/// A `proxy` rule of the grant as a sandbox may read it in its view (ADR
/// 0053 §2, Q9, risk 126): what the rule allows, asks for or denies on one
/// profile. Built only from the dimensions listed here: never the items,
/// vaults, projects or tags it names, nor a host that is not this
/// profile's. Hours, vaults, projects and tags only show as `conditional`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ShownRule {
    /// `allow`, `ask` or `deny`.
    pub effect: &'static str,
    /// «Ask every time» (ADR 0032 §4.2); omitted when false.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub once: bool,
    /// The hosts of this profile the rule covers (its upstream as `host`
    /// or `host:port`, and its tunnel hosts as signed). Omitted on a
    /// Postgres profile, whose rules are judged by item and SQL class.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    /// HTTP methods; empty: any.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    /// Path prefixes; empty: any.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// MCP tool patterns (ADR 0049 §5.3).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<String>,
    /// Protocol upgrades (ADR 0052 §3).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub upgrades: Vec<String>,
    /// SQL classes (ADR 0052 §7).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sql_classes: Vec<String>,
    /// Unix time (seconds) from which it no longer applies.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// It also depends on something the view does not show (hours, a
    /// vault, a project or a tag); omitted when false.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub conditional: bool,
}

impl ShownRule {
    /// Whether it still applies at `now_secs`.
    pub fn in_force(&self, now_secs: u64) -> bool {
        self.expires_at.is_none_or(|t| now_secs < t)
    }
}

/// A host a profile reaches: how its view writes it, and what a rule's
/// domain is matched against.
struct Reached {
    shown: String,
    host: ReachedHost,
}

enum ReachedHost {
    /// An upstream or a Postgres `direct` host.
    Exact(String),
    /// A tunnel host, exact or `*.base`.
    Tunnel(klav_core::policy::TunnelHost),
}

impl Reached {
    /// Whether `domain` names this host or some of the hosts it stands for.
    fn within(&self, domain: &klav_core::policy::DomainPattern) -> bool {
        match &self.host {
            ReachedHost::Exact(host) => domain.matches(host),
            ReachedHost::Tunnel(t) => {
                let text = domain.to_string();
                t.covered_by(domain) || (!text.starts_with('*') && t.matches(&text))
            }
        }
    }
}

/// The `proxy` rules of `policy` that can apply to a profile using one of
/// `items` and reaching `reached`, as its view shows them, each once. A rule with no items or no
/// domains (only a `deny` may have none, [`klav_core::policy::Policy::check_proxy`])
/// applies to every item or host; a rule that names domains shows only
/// those of `reached` it covers, and none of a host that is not this
/// profile's. `with_hosts` is false for a Postgres profile.
///
/// Bridge targets are strict both ways (ADR 0058 §3.3): a rule with
/// `bridge_targets` shows only on the credential-less profile of one of
/// them (`target`), and such a profile shows only those, and a `deny` with
/// neither items nor bridge targets.
fn shown_rules(
    policy: &klav_core::policy::Policy,
    items: &[ItemId],
    target: Option<&BridgeTargetRef>,
    reached: &[Reached],
    with_hosts: bool,
) -> Vec<ShownRule> {
    use klav_core::policy::{Effect, Permission};
    policy
        .rules
        .iter()
        .filter(|r| r.permission == Permission::Proxy)
        .filter(|r| match target {
            _ if !r.scope.bridge_targets.is_empty() => {
                target.is_some_and(|t| r.scope.bridge_targets.contains(t))
            }
            Some(_) => r.scope.items.is_empty() && r.effect == Effect::Deny,
            None => r.scope.items.is_empty() || items.iter().any(|i| r.scope.items.contains(i)),
        })
        .filter_map(|r| {
            let covered: Vec<&Reached> = reached
                .iter()
                .filter(|h| {
                    r.scope.domains.is_empty() || r.scope.domains.iter().any(|d| h.within(d))
                })
                .collect();
            if covered.is_empty() && !r.scope.domains.is_empty() {
                return None;
            }
            let s = &r.scope;
            Some(ShownRule {
                effect: match r.effect {
                    Effect::Allow => "allow",
                    Effect::Ask => "ask",
                    Effect::Deny => "deny",
                },
                once: r.once,
                hosts: if with_hosts {
                    covered.iter().map(|h| h.shown.clone()).collect()
                } else {
                    Vec::new()
                },
                methods: s.methods.iter().map(|m| m.as_str().to_owned()).collect(),
                paths: s.path_prefixes.iter().map(ToString::to_string).collect(),
                tools: s.mcp_tools.iter().map(ToString::to_string).collect(),
                upgrades: s.upgrades.iter().map(|u| u.as_str().to_owned()).collect(),
                sql_classes: s
                    .sql_classes
                    .iter()
                    .map(|c| c.as_str().to_owned())
                    .collect(),
                expires_at: r.expires_at,
                conditional: !(s.hours.is_empty()
                    && s.vaults.is_empty()
                    && s.projects.is_empty()
                    && s.tags.is_empty()),
            })
        })
        .collect()
}

/// The hosts an HTTP profile reaches: its upstream and its tunnel hosts.
fn reached_by(p: &Profile) -> Vec<Reached> {
    let mut out = vec![Reached {
        shown: p.upstream_shown(),
        host: ReachedHost::Exact(p.upstream.host.clone()),
    }];
    for t in p.tunnel.iter().flat_map(|t| &t.hosts) {
        out.push(Reached {
            shown: t.to_string(),
            host: ReachedHost::Tunnel(t.clone()),
        });
    }
    out
}

/// The profiles of the grant in force, by name.
#[derive(Debug, Clone, Default)]
pub struct Profiles {
    by_name: HashMap<String, Profile>,
    /// The Postgres profiles (ADR 0052 §7), apart: they serve no HTTP.
    pg_by_name: HashMap<String, crate::pg::PgTarget>,
    /// Each profile's rules as a sandbox's view shows them (ADR 0053 §2),
    /// HTTP and Postgres alike.
    shown: HashMap<String, Vec<ShownRule>>,
}

impl Profiles {
    /// The items whose OAuth profiles are active in this parsed grant.
    pub(crate) fn oauth_items(&self) -> HashSet<ItemId> {
        self.by_name
            .values()
            .filter(|profile| profile.oauth.is_some())
            .filter_map(Profile::item)
            .collect()
    }

    /// Reads the profiles of `grant`. A profile whose item the grant does
    /// not carry, whose header does not parse or whose upstream is not a
    /// host name is left out (the grant was checked when it was opened; this
    /// fails closed on anything a newer format could mean differently).
    ///
    /// An MCP profile (`v: 4`, ADR 0049 §2.1) keeps its endpoint and
    /// headers, and is served only through [`crate::mcp`], which reads,
    /// checks and filters its JSON-RPC: one whose endpoint or headers do
    /// not parse is left out, never served as a plain profile, whose
    /// session rule would let every tool through.
    pub fn from_grant(grant: &OpenGrant) -> Self {
        let mut by_name = HashMap::new();
        let mut pg_by_name = HashMap::new();
        for p in &grant.payload.profiles {
            // OAuth profiles are active here, and are never degraded into
            // static-Bearer profiles. A `caller_only` profile is parsed
            // like any other and carries its flag: every non-caller path
            // refuses it as unknown (ADR 0059 §5.1, T360).
            let oauth = match &p.oauth {
                Some(signed) => {
                    let Some(endpoint) =
                        klav_core::model::oauth::parse_oauth_token_url(&signed.token_url)
                    else {
                        continue;
                    };
                    if let klav_core::model::oauth::OAuthTokenUrl::Bridge {
                        bridge, target, ..
                    } = &endpoint
                    {
                        let Some(token_bridge) = &signed.token_bridge else {
                            continue;
                        };
                        let Some(bridge_grant) = grant
                            .payload
                            .bridges
                            .iter()
                            .find(|b| b.label == *bridge && b.serves(target))
                        else {
                            continue;
                        };
                        if RouteTls::of(&token_bridge.tls)
                            .is_none_or(|tls| !tls.protects_credentials())
                        {
                            continue;
                        }
                        if token_bridge.target != *target
                            || token_bridge.bridge_agent_id != bridge_grant.agent_id
                        {
                            continue;
                        }
                    }
                    Some(OAuthRuntime {
                        signed: signed.clone(),
                        endpoint,
                    })
                }
                None => None,
            };
            // A profile through a private bridge (ADR 0058 §3) is served
            // only through a bridge of this grant that serves its target:
            // never sent over the internet to the host its upstream names.
            let route = match bridge_route(grant, p) {
                Ok(route) => route,
                Err(()) => continue,
            };
            // With an item the grant carries, or credential-less
            // (`auth_none`, no item): then only through a bridge, and the
            // grant's checks hold again here (defence in depth, audit A5):
            // never `none` TLS on an HTTP profile's last hop with an item.
            // A Postgres profile keeps its own TLS (`PgTls`): SCRAM keeps
            // its password off the wire even without it (ADR 0058 §3.1).
            let resource = match (p.item_id, &route) {
                (Some(item), _) if grant.items.contains_key(&item) => {
                    if route
                        .as_ref()
                        .and_then(|r| r.tls.as_ref())
                        .is_some_and(|tls| !tls.protects_credentials())
                    {
                        continue;
                    }
                    ProfileResource::Item(item)
                }
                (None, Some(r)) if p.auth_none && p.pg.is_none() => {
                    ProfileResource::BridgeTarget(r.bridge, r.target.clone())
                }
                _ => continue,
            };
            // A Postgres profile (ADR 0052 §7) serves no HTTP: it is kept
            // apart, for the channel's Postgres upgrade ([`crate::pg`]),
            // never by its empty upstream or header failing to parse. One
            // whose write item the grant lacks is left out.
            if let Some(pg) = &p.pg {
                let ProfileResource::Item(item) = resource else {
                    continue;
                };
                if pg
                    .write_item_id
                    .is_none_or(|w| grant.items.contains_key(&w))
                    && !p.caller_only
                {
                    pg_by_name.insert(
                        p.name.clone(),
                        crate::pg::PgTarget {
                            name: p.name.clone(),
                            item,
                            pg: pg.clone(),
                        },
                    );
                }
                continue;
            }
            let mcp = match &p.mcp {
                Some(m) => match McpEndpoint::of(m) {
                    Some(m) => Some(m),
                    None => continue,
                },
                None => None,
            };
            let Some((host, port)) = p.upstream_host() else {
                continue;
            };
            if klav_core::policy::is_ip_literal(&host) {
                continue;
            }
            // A credential-less profile has no header of its own: it injects
            // nothing. `Authorization` stands in, which no caller's request
            // carries upstream anyway ([`crate::proxy::forwarded_headers`]).
            let header = match &resource {
                ProfileResource::Item(_) => match HeaderName::from_bytes(p.header.as_bytes()) {
                    Ok(header) => header,
                    Err(_) => continue,
                },
                ProfileResource::BridgeTarget(..) => axum::http::header::AUTHORIZATION,
            };
            by_name.insert(
                p.name.clone(),
                Profile {
                    name: p.name.clone(),
                    resource,
                    field: p.field.clone(),
                    header,
                    prefix: p.prefix.clone(),
                    upstream: Upstream { host, port },
                    rate_per_minute: p.rate(),
                    mcp,
                    tunnel: p.tunnel.as_ref().map(Tunnel::of),
                    request_timeout: p.request_timeout_secs.map(|secs| {
                        std::time::Duration::from_secs(
                            secs.min(klav_proto::agent::MAX_REQUEST_TIMEOUT_SECS),
                        )
                    }),
                    bridge: route,
                    oauth,
                    caller_only: p.caller_only,
                },
            );
        }
        let policy = &grant.payload.policy;
        let mut shown = HashMap::new();
        for p in by_name.values() {
            let target = match &p.resource {
                ProfileResource::BridgeTarget(..) => {
                    p.bridge.as_ref().and_then(BridgeRoute::target_ref)
                }
                ProfileResource::Item(_) => None,
            };
            shown.insert(
                p.name.clone(),
                shown_rules(policy, &p.items(), target.as_ref(), &reached_by(p), true),
            );
        }
        for t in pg_by_name.values() {
            // The host its accesses name (ADR 0052 §9.2): the database's,
            // or the tunnel hosts of the Northflank profile it goes
            // through. Only to choose its rules: never shown.
            let reached = match &t.pg.transport {
                klav_proto::agent::PgTransport::Direct { host, .. } => vec![Reached {
                    shown: String::new(),
                    host: ReachedHost::Exact(host.clone()),
                }],
                klav_proto::agent::PgTransport::NorthflankAddon { profile, .. } => {
                    by_name.get(profile).map(reached_by).unwrap_or_default()
                }
                // Through a private bridge (ADR 0058 §2.4): the transport's
                // `host`, the name its accesses carry.
                klav_proto::agent::PgTransport::Bridge { host, .. } => vec![Reached {
                    shown: String::new(),
                    host: ReachedHost::Exact(host.clone()),
                }],
            };
            // A non-read statement's access names the write item when
            // there is one (ADR 0052 §9.3): its rules are this profile's.
            let items: Vec<ItemId> = std::iter::once(t.item).chain(t.pg.write_item_id).collect();
            shown.insert(
                t.name.clone(),
                shown_rules(policy, &items, None, &reached, false),
            );
        }
        Self {
            by_name,
            pg_by_name,
            shown,
        }
    }

    /// These profiles (tests).
    #[cfg(test)]
    pub(crate) fn from_list(list: Vec<Profile>) -> Self {
        Self {
            by_name: list.into_iter().map(|p| (p.name.clone(), p)).collect(),
            pg_by_name: HashMap::new(),
            shown: HashMap::new(),
        }
    }

    /// The rules of the profile called `name` as a sandbox's view shows
    /// them, lapsed ones included ([`ShownRule::in_force`]).
    pub fn shown_rules(&self, name: &str) -> &[ShownRule] {
        self.shown.get(name).map_or(&[], Vec::as_slice)
    }

    /// The names of the Postgres profiles, sorted.
    pub fn pg_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.pg_by_name.keys().cloned().collect();
        names.sort();
        names
    }

    /// The Postgres profile called `name`.
    pub fn pg(&self, name: &str) -> Option<&crate::pg::PgTarget> {
        self.pg_by_name.get(name)
    }

    /// The profile called `name`.
    pub fn get(&self, name: &str) -> Option<&Profile> {
        self.by_name.get(name)
    }

    /// The profile called `name`, to change (tests: what a newer grant
    /// would sign).
    #[cfg(test)]
    pub(crate) fn get_mut(&mut self, name: &str) -> Option<&mut Profile> {
        self.by_name.get_mut(name)
    }

    /// All of them, sorted by name.
    pub fn all(&self) -> Vec<&Profile> {
        let mut all: Vec<&Profile> = self.by_name.values().collect();
        all.sort_by(|a, b| a.name.cmp(&b.name));
        all
    }

    /// How many there are.
    pub fn len(&self) -> usize {
        self.by_name.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }
}

/// A profile's private bridge and target, when it goes through one: a
/// bridge of `grant`'s `bridges` that serves the target, with TLS whose
/// name is valid (`Ok(None)`: no bridge). `Err` leaves the profile out,
/// never sends it anywhere else.
fn bridge_route(
    grant: &OpenGrant,
    p: &klav_proto::agent::ProxyProfile,
) -> Result<Option<BridgeRoute>, ()> {
    let (bridge, target, tls) = match (&p.bridge, &p.pg) {
        (Some(b), None) => {
            if b.tls.check().is_err() {
                return Err(());
            }
            let tls = RouteTls::of(&b.tls).ok_or(())?;
            (b.bridge_agent_id, b.target.clone(), Some(tls))
        }
        (None, Some(pg)) => match &pg.transport {
            // Postgres keeps its own TLS (`PgProfile::tls`): the route only
            // says where the bytes go.
            klav_proto::agent::PgTransport::Bridge {
                bridge_agent_id,
                target,
                ..
            } => (*bridge_agent_id, target.clone(), None),
            _ => return Ok(None),
        },
        (None, None) => return Ok(None),
        (Some(_), Some(_)) => return Err(()),
    };
    let served = grant
        .payload
        .bridges
        .iter()
        .any(|b| b.agent_id == bridge && b.serves(&target));
    if !served {
        return Err(());
    }
    Ok(Some(BridgeRoute {
        bridge,
        target,
        tls,
    }))
}

impl Profile {
    /// The item whose value it injects; `None` for a credential-less
    /// bridge profile (`auth_none`).
    pub fn item(&self) -> Option<ItemId> {
        match self.resource {
            ProfileResource::Item(item) => Some(item),
            ProfileResource::BridgeTarget(..) => None,
        }
    }

    /// [`Profile::item`], as a list.
    pub(crate) fn items(&self) -> Vec<ItemId> {
        self.item().into_iter().collect()
    }

    /// The private bridge its calls go through, if any.
    pub fn bridge_id(&self) -> Option<AgentId> {
        self.bridge.as_ref().map(|b| b.bridge)
    }

    /// The private bridge and target its calls go through, if any.
    pub(crate) fn bridge_target(&self) -> Option<crate::cuts::BridgeTarget> {
        self.bridge.as_ref().map(|b| (b.bridge, b.target.clone()))
    }

    /// Its upstream as a sandbox's view and status write it: `host`, or
    /// `host:port` off 443.
    pub fn upstream_shown(&self) -> String {
        if self.upstream.port == 443 {
            self.upstream.host.clone()
        } else {
            format!("{}:{}", self.upstream.host, self.upstream.port)
        }
    }

    /// The call to ask the server for: `item` (this profile's) and its
    /// host, with the method and path exactly as they will be sent.
    pub fn call<'a>(
        &'a self,
        item: ItemId,
        method: &'a str,
        path: &'a str,
        tags: &'a [String],
        sandbox: Option<klav_core::ids::SandboxId>,
    ) -> ProxyCall<'a> {
        ProxyCall {
            item,
            host: &self.upstream.host,
            method,
            path,
            tags,
            reason: if sandbox.is_some() {
                "credential proxy call from a sandbox"
            } else {
                "credential proxy call"
            },
            sandbox,
            // An orchestrator caller's access sets it ([`crate::callers`]).
            caller: None,
            mcp_tool: None,
            mcp_args: None,
            local_client: None,
            // A WebSocket handshake sets it, with the tunnel's host
            // ([`crate::tunnel`]).
            upgrade: None,
            // A Postgres access sets it ([`crate::pg`]).
            pg: None,
        }
    }

    /// The field whose value goes in the header: the profile's `field`, or
    /// the item's main secret, which is `password` for a login and
    /// `api_key` for an API key. Any other item type has no main secret
    /// and its profile must name a field (spec §13.4).
    fn field_name<'a>(&'a self, item: &Item) -> ClientResult<&'a str> {
        if let Some(field) = &self.field {
            return Ok(field);
        }
        match item.kind() {
            ItemKind::Login => Ok("password"),
            ItemKind::ApiKey => Ok("api_key"),
            _ => Err(ClientError::Denied(format!(
                "profile {}: the item has no main secret; the profile must name a field",
                self.name
            ))),
        }
    }

    /// The header value: the prefix and the value of the field, in a
    /// header marked sensitive, and the value alone for the response
    /// redactor. A one-time password seed is never sent, nor an empty
    /// value, nor one a header cannot carry. Errors never contain the
    /// value.
    pub fn credential(&self, item: &Item) -> ClientResult<(HeaderValue, Zeroizing<String>)> {
        if item.kind() == ItemKind::OAuth {
            return Err(ClientError::Denied(format!(
                "profile {}: an OAuth item is never injected as a static Bearer token",
                self.name
            )));
        }
        let field = self.field_name(item)?;
        let (kind, value) = klav_sdk::session::field_value(item, field)?;
        if kind == FieldKind::Totp {
            return Err(ClientError::Denied(format!(
                "profile {}: a one-time password seed never goes in a header",
                self.name
            )));
        }
        if value.expose().is_empty() {
            return Err(ClientError::Denied(format!(
                "profile {}: the field {field:?} is empty",
                self.name
            )));
        }
        let mut header = shared_header(HeaderBytes::new(
            self.prefix.as_bytes(),
            value.expose().as_bytes(),
        ))
        .map_err(|_| {
            ClientError::Denied(format!(
                "profile {}: the value of {field:?} cannot go in an HTTP header",
                self.name
            ))
        })?;
        header.set_sensitive(true);
        Ok((header, Zeroizing::new(value.expose().to_owned())))
    }
}

/// The bytes of a header that carries a value (ADR 0044 §3.3): zeroed when
/// the last [`HeaderValue`] sharing them drops. No `Debug`, no `Display`.
pub(crate) struct HeaderBytes(Vec<u8>);

impl HeaderBytes {
    /// `prefix` then `value`, in a buffer sized once, so the value is never
    /// copied by a reallocation.
    pub(crate) fn new(prefix: &[u8], value: &[u8]) -> Self {
        let mut bytes = Vec::with_capacity(prefix.len() + value.len());
        bytes.extend_from_slice(prefix);
        bytes.extend_from_slice(value);
        #[cfg(test)]
        header_bytes_seen::alive(1);
        Self(bytes)
    }
}

impl AsRef<[u8]> for HeaderBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for HeaderBytes {
    fn drop(&mut self) {
        // Every byte, in place, before the buffer is freed (volatile
        // writes: `zeroize`).
        zeroize::Zeroize::zeroize(self.0.as_mut_slice());
        #[cfg(test)]
        {
            header_bytes_seen::alive(-1);
            header_bytes_seen::dropped(
                self.0.len(),
                self.0.capacity(),
                self.0.iter().all(|b| *b == 0),
            );
        }
    }
}

/// What the tests see of [`HeaderBytes`] on this thread: how many are
/// alive, and each one's length, capacity and whether every byte was zero
/// when it dropped.
#[cfg(test)]
mod header_bytes_seen {
    use std::cell::{Cell, RefCell};

    thread_local! {
        static ALIVE: Cell<i64> = const { Cell::new(0) };
        static DROPPED: RefCell<Vec<(usize, usize, bool)>> = const { RefCell::new(Vec::new()) };
    }

    pub(super) fn alive(delta: i64) {
        ALIVE.with(|a| a.set(a.get() + delta));
    }

    pub(super) fn dropped(len: usize, capacity: usize, zeroed: bool) {
        DROPPED.with(|d| d.borrow_mut().push((len, capacity, zeroed)));
    }

    pub(super) fn count() -> i64 {
        ALIVE.with(Cell::get)
    }

    pub(super) fn take() -> Vec<(usize, usize, bool)> {
        DROPPED.with(|d| std::mem::take(&mut *d.borrow_mut()))
    }
}

/// A header value over `owner`'s own buffer, without the copy
/// `HeaderValue::from_bytes` makes: `Bytes::from_owner` keeps `owner` alive
/// until the last clone of the header drops, and
/// `HeaderValue::from_maybe_shared` keeps that `Bytes` as it is when given
/// one (`http` 1.5.0, `HeaderValue::from_shared`). A value a header can't
/// carry drops `owner` here.
pub(crate) fn shared_header<T>(
    owner: T,
) -> Result<HeaderValue, axum::http::header::InvalidHeaderValue>
where
    T: AsRef<[u8]> + Send + 'static,
{
    HeaderValue::from_maybe_shared(bytes::Bytes::from_owner(owner))
}

/// The profiles of `session`'s grant.
pub fn of(session: &Session) -> Profiles {
    Profiles::from_grant(session.grant())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(kind: ItemKind, field: &str, value: &str) -> Item {
        let mut item = Item::from_template(kind, "Provider").unwrap();
        item.field_mut(field).unwrap().set_value(value).unwrap();
        item
    }

    fn profile(field: Option<&str>) -> Profile {
        Profile {
            name: "p".into(),
            resource: ProfileResource::Item(ItemId::generate()),
            field: field.map(str::to_owned),
            header: HeaderName::from_static("authorization"),
            prefix: "Bearer ".into(),
            upstream: Upstream {
                host: "api.example.com".into(),
                port: 443,
            },
            rate_per_minute: 60,
            mcp: None,
            tunnel: None,
            request_timeout: None,
            bridge: None,
            oauth: None,
            caller_only: false,
        }
    }

    #[test]
    fn the_main_secret_is_the_password_or_the_api_key() {
        let login = item(ItemKind::Login, "password", "pw-value");
        let (v, secret) = profile(None).credential(&login).unwrap();
        assert!(v.is_sensitive());
        assert_eq!(v.as_bytes(), b"Bearer pw-value");
        assert_eq!(secret.as_str(), "pw-value");
        let key = item(ItemKind::ApiKey, "api_key", "ak-value");
        assert_eq!(
            profile(None).credential(&key).unwrap().0.as_bytes(),
            b"Bearer ak-value"
        );
        // Another type has none: the profile must name a field.
        let card = item(ItemKind::Card, "number", "4111");
        assert!(profile(None).credential(&card).is_err());
        assert_eq!(
            profile(Some("number"))
                .credential(&card)
                .unwrap()
                .0
                .as_bytes(),
            b"Bearer 4111"
        );
    }

    /// ADR 0044 §3.3: the header is the buffer it was built from, not a
    /// copy, and that buffer goes when the last clone of the header does.
    #[test]
    fn the_header_shares_its_buffer_and_drops_it_with_the_last_clone() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        struct Owner {
            bytes: Vec<u8>,
            dropped: Arc<AtomicBool>,
        }
        impl AsRef<[u8]> for Owner {
            fn as_ref(&self) -> &[u8] {
                &self.bytes
            }
        }
        impl Drop for Owner {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::SeqCst);
            }
        }
        let dropped = Arc::new(AtomicBool::new(false));
        let bytes = b"Bearer value".to_vec();
        let at = bytes.as_ptr();
        let header = shared_header(Owner {
            bytes,
            dropped: Arc::clone(&dropped),
        })
        .unwrap();
        assert_eq!(header.as_bytes().as_ptr(), at, "no copy");
        let clone = header.clone();
        assert_eq!(clone.as_bytes().as_ptr(), at, "a clone shares it");
        drop(header);
        assert!(!dropped.load(Ordering::SeqCst), "the clone keeps it");
        drop(clone);
        assert!(dropped.load(Ordering::SeqCst), "gone with the last clone");
        // A value a header can't carry drops the buffer at once.
        let dropped = Arc::new(AtomicBool::new(false));
        assert!(
            shared_header(Owner {
                bytes: b"a\r\nb".to_vec(),
                dropped: Arc::clone(&dropped),
            })
            .is_err()
        );
        assert!(dropped.load(Ordering::SeqCst));
        // The credential's header is the buffer `HeaderBytes` owns: the same
        // bytes, marked sensitive.
        let login = item(ItemKind::Login, "password", "pw-value");
        let (v, _) = profile(None).credential(&login).unwrap();
        assert!(v.is_sensitive());
        assert_eq!(v.as_bytes(), b"Bearer pw-value");
    }

    /// ADR 0044 §3.3, through `credential` itself: the header lives on the
    /// self-zeroing buffer until its last clone drops (with
    /// `HeaderValue::from_bytes` the buffer would drop inside `credential`,
    /// and the header would be a plain copy), and every byte of that buffer
    /// is zero when it is freed.
    #[test]
    fn the_credential_header_is_the_buffer_that_zeroes_itself() {
        header_bytes_seen::take();
        let login = item(ItemKind::Login, "password", "pw-value");
        let (header, _redactor) = profile(None).credential(&login).unwrap();
        assert_eq!(header_bytes_seen::count(), 1, "the header holds the buffer");
        assert!(header_bytes_seen::take().is_empty(), "nothing freed yet");
        let clone = header.clone();
        drop(header);
        assert_eq!(header_bytes_seen::count(), 1, "the clone keeps it");
        drop(clone);
        assert_eq!(header_bytes_seen::count(), 0);
        let len = b"Bearer pw-value".len();
        assert_eq!(
            header_bytes_seen::take(),
            vec![(len, len, true)],
            "freed once, sized exactly, every byte zero"
        );
        // A value a header can't carry: freed, zeroed, inside `credential`.
        let bad = item(ItemKind::Login, "password", "a\nb");
        assert!(profile(None).credential(&bad).is_err());
        assert_eq!(header_bytes_seen::count(), 0);
        let dropped = header_bytes_seen::take();
        assert_eq!(dropped.len(), 1);
        assert!(dropped[0].2, "zeroed");
    }

    #[test]
    fn seeds_empty_values_and_line_breaks_never_go_in_a_header() {
        let login = item(ItemKind::Login, "totp", "JBSWY3DPEHPK3PXP");
        assert!(profile(Some("totp")).credential(&login).is_err());
        let empty = Item::from_template(ItemKind::Login, "x").unwrap();
        assert!(profile(None).credential(&empty).is_err());
        let split = item(ItemKind::Login, "password", "a\r\nX-Evil: 1");
        let err = profile(None).credential(&split).err().unwrap().to_string();
        assert!(
            !err.contains("X-Evil"),
            "the error must not carry the value"
        );
    }

    /// ADR 0049 layer 4: an MCP profile keeps its endpoint and headers,
    /// ADR 0058 §3, audits A5 and B2: bridge profiles of a `v: 7` grant
    /// load only through a bridge of the grant that serves their target;
    /// a credential-less one is keyed by its bridge target (no item), a
    /// credentialed one never goes without TLS (defence in depth: the grant
    /// checks refuse it first), and a Postgres one keeps its own TLS. Rules
    /// with `bridge_targets` show only on the credential-less profile of one
    /// of them, and such a profile shows no item's rule.
    #[test]
    fn bridge_profiles_load_only_through_a_bridge_of_the_grant() {
        use klav_core::bridge::{BridgeTargetRef, BridgeTls};
        use klav_core::crypto::context::ItemContext;
        use klav_core::crypto::keys::ItemKey;
        use klav_core::ids::{AccountId, AgentId, ProjectId, VaultId};
        use klav_core::policy::{DomainPattern, Effect, Permission, Policy, Rule, Scope};
        use klav_proto::agent::{
            BridgeGrant, BridgeProfileTarget, GrantPayload, PgProfile, PgTls, PgTransport,
            ProxyProfile,
        };
        use klav_sdk::grant::GrantedItemKey;

        let (bridge, stranger) = (AgentId::generate(), AgentId::generate());
        let (lan, off, pg) = (ItemId::generate(), ItemId::generate(), ItemId::generate());
        let through = |name: &str, item_id: Option<ItemId>, target: &str, via, tls| ProxyProfile {
            name: name.into(),
            item_id,
            field: None,
            header: if item_id.is_some() {
                "authorization".into()
            } else {
                String::new()
            },
            prefix: String::new(),
            upstream: format!("https://{name}.lan.test"),
            rate_per_minute: None,
            mcp: None,
            tunnel: None,
            pg: None,
            caller_only: false,
            oauth: None,
            auth_none: item_id.is_none(),
            bridge: Some(BridgeProfileTarget {
                bridge_agent_id: via,
                target: target.into(),
                tls,
            }),
            request_timeout_secs: None,
        };
        let pinned = BridgeTls::PinnedSpki {
            sni: "lan.lan.test".into(),
            spki_sha256: [7; 32],
        };
        let mut pg_profile = through("db", Some(pg), "pg", bridge, BridgeTls::Off);
        pg_profile.bridge = None;
        pg_profile.upstream = String::new();
        pg_profile.header = String::new();
        pg_profile.pg = Some(PgProfile {
            transport: PgTransport::Bridge {
                bridge_agent_id: bridge,
                target: "pg".into(),
                host: "db.lan.test".into(),
            },
            databases: vec!["app".into()],
            user_field: "username".into(),
            tls: PgTls::Off,
            write_item_id: None,
            allow_cleartext_over_tls: false,
        });
        let qwen = BridgeTargetRef::new(bridge, "qwen4").expect("target");
        let rules = vec![
            Rule {
                scope: Scope {
                    bridge_targets: vec![qwen.clone()],
                    domains: vec![DomainPattern::parse("qwen.lan.test").expect("host")],
                    ..Scope::default()
                },
                ..Rule::new(Permission::Proxy, Effect::Allow)
            },
            Rule {
                scope: Scope {
                    items: vec![lan],
                    domains: vec![DomainPattern::parse("lan.lan.test").expect("host")],
                    ..Scope::default()
                },
                ..Rule::new(Permission::Proxy, Effect::Allow)
            },
            Rule::new(Permission::Proxy, Effect::Deny),
        ];
        let key = |item| GrantedItemKey {
            ctx: ItemContext {
                account: AccountId::generate(),
                vault: VaultId::generate(),
                project: ProjectId::generate(),
                item,
            },
            key: ItemKey::generate(),
        };
        let grant = OpenGrant {
            payload: GrantPayload {
                v: 7,
                account_id: AccountId::generate(),
                agent_id: AgentId::generate(),
                version: 1,
                issued_at: 0,
                policy: Policy {
                    rules,
                    expires_at: None,
                },
                projects: Vec::new(),
                items: Vec::new(),
                profiles: vec![
                    through("qwen", None, "qwen4", bridge, BridgeTls::Off),
                    through("lan", Some(lan), "lan", bridge, pinned.clone()),
                    // An item over a plain last hop: never loaded.
                    through("off", Some(off), "off", bridge, BridgeTls::Off),
                    // A bridge the grant does not list, a target its bridge
                    // does not serve.
                    through("elsewhere", Some(lan), "lan", stranger, pinned.clone()),
                    through("router", None, "router", bridge, BridgeTls::Off),
                    pg_profile,
                ],
                issuers: Vec::new(),
                sandbox: None,
                local_clients: Vec::new(),
                released: Vec::new(),
                bridges: vec![BridgeGrant {
                    agent_id: bridge,
                    public_identity: klav_proto::Blob::new(vec![5; 66]),
                    label: "home-lan".into(),
                    targets: vec!["lan".into(), "off".into(), "pg".into(), "qwen4".into()],
                    max_streams: None,
                }],
                callers: Vec::new(),
                bridge: None,
            },
            keys: HashMap::new(),
            items: HashMap::from([(lan, key(lan)), (off, key(off)), (pg, key(pg))]),
        };
        let profiles = Profiles::from_grant(&grant);
        let mut names: Vec<&str> = profiles.all().iter().map(|p| p.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, ["lan", "qwen"]);
        let q = profiles.get("qwen").expect("credential-less");
        assert_eq!(
            q.resource,
            ProfileResource::BridgeTarget(bridge, "qwen4".into())
        );
        assert_eq!(q.item(), None);
        assert_eq!(q.bridge_id(), Some(bridge));
        assert!(matches!(
            q.bridge.as_ref().and_then(|b| b.tls.as_ref()),
            Some(RouteTls::Off)
        ));
        let l = profiles.get("lan").expect("credentialed");
        assert_eq!(l.item(), Some(lan));
        let BridgeTls::PinnedSpki { sni, .. } = &pinned else {
            panic!("pinned");
        };
        assert!(matches!(
            l.bridge.as_ref().and_then(|b| b.tls.as_ref()),
            Some(RouteTls::PinnedSpki { sni: s, .. }) if s == sni
        ));
        let p = profiles
            .pg("db")
            .expect("a Postgres profile through the bridge");
        assert_eq!(p.item, pg);
        // Strict both ways: the bridge rule only on its target, the item's
        // rule never on it, the wide deny on both.
        let effects = |name: &str| {
            profiles
                .shown_rules(name)
                .iter()
                .map(|r| r.effect)
                .collect::<Vec<_>>()
        };
        assert_eq!(effects("qwen"), ["allow", "deny"]);
        assert_eq!(effects("lan"), ["allow", "deny"]);
        assert_eq!(profiles.shown_rules("qwen")[0].hosts, ["qwen.lan.test"]);
        assert_eq!(profiles.shown_rules("lan")[0].hosts, ["lan.lan.test"]);
    }

    /// ADR 0059 §1 guard 1 / T350: a plain static-credential profile must
    /// never turn OAuth material (`refresh_token`, `client_secret`) into a
    /// Bearer header, and the runtime keeps a `caller_only` profile as one
    /// (T360): the forwarder refuses it to every non-caller caller.
    #[test]
    fn oauth_material_is_never_a_static_bearer_and_caller_only_profiles_are_kept_as_caller_only() {
        use klav_core::crypto::context::ItemContext;
        use klav_core::crypto::keys::ItemKey;
        use klav_core::ids::{AccountId, AgentId, ProjectId, VaultId};
        use klav_core::model::item::ItemKind;
        use klav_proto::agent::{GrantPayload, ProxyProfile};
        use klav_sdk::grant::GrantedItemKey;

        let mut item = Item::from_template(ItemKind::OAuth, "Boat").expect("template");
        for (name, value) in [
            ("provider", "boat"),
            ("grant_type", "refresh_token"),
            ("token_url", "https://boat.dev/oauth/token"),
            ("client_id", "client"),
            ("client_secret", "client-secret"),
            ("refresh_token", "refresh-token"),
            ("oauth_epoch", "0123456789abcdef0123456789abcdef"),
            ("token_auth_method", "client_secret_post"),
        ] {
            item.field_mut(name)
                .expect("field")
                .set_value(value)
                .expect("value");
        }
        for field in [None, Some("refresh_token"), Some("client_secret")] {
            assert!(
                profile(field).credential(&item).is_err(),
                "field {field:?} must never become a static header"
            );
        }

        let item_id = ItemId::generate();
        let mut grant = GrantPayload {
            v: 8,
            account_id: AccountId::generate(),
            agent_id: AgentId::generate(),
            version: 1,
            issued_at: 0,
            policy: klav_core::policy::Policy::default(),
            projects: Vec::new(),
            items: Vec::new(),
            profiles: Vec::new(),
            issuers: Vec::new(),
            sandbox: None,
            local_clients: Vec::new(),
            released: Vec::new(),
            bridges: Vec::new(),
            callers: Vec::new(),
            bridge: None,
        };
        grant.profiles.push(ProxyProfile {
            name: "oauth".into(),
            item_id: Some(item_id),
            field: None,
            header: "authorization".into(),
            prefix: "Bearer ".into(),
            upstream: "https://api.example.com".into(),
            rate_per_minute: None,
            mcp: None,
            tunnel: None,
            pg: None,
            caller_only: false,
            oauth: Some(klav_proto::agent::OAuthProfile {
                grant_type: klav_core::model::oauth::OAuthGrantType::RefreshToken,
                token_url: "https://boat.dev/oauth/token".into(),
                token_auth_method: klav_core::model::oauth::OAuthTokenAuthMethod::ClientSecretPost,
                rotating_refresh: true,
                token_bridge: None,
                extra_params: Default::default(),
                min_ttl_secs: 60,
                max_ttl_secs: 3600,
            }),
            auth_none: false,
            bridge: None,
            request_timeout_secs: None,
        });
        let mut caller_only = grant.profiles[0].clone();
        caller_only.name = "caller".into();
        caller_only.oauth = None;
        caller_only.caller_only = true;
        grant.profiles.push(caller_only);
        let key = GrantedItemKey {
            ctx: ItemContext {
                account: grant.account_id,
                vault: VaultId::generate(),
                project: ProjectId::generate(),
                item: item_id,
            },
            key: ItemKey::generate(),
        };
        let grant = OpenGrant {
            payload: grant,
            keys: HashMap::new(),
            items: HashMap::from([(item_id, key)]),
        };
        let profiles = Profiles::from_grant(&grant);
        assert!(profiles.get("oauth").is_some());
        assert!(
            profiles.get("caller").is_some_and(|p| p.caller_only),
            "a caller_only profile is kept, marked, and refused to non-caller callers"
        );
    }

    /// and one whose endpoint does not parse is left out, never served as
    /// a plain profile whose session rule would let every tool through.
    #[test]
    fn mcp_profiles_keep_their_endpoint_and_bad_ones_are_left_out() {
        use klav_core::crypto::context::ItemContext;
        use klav_core::crypto::keys::ItemKey;
        use klav_core::ids::{AccountId, AgentId, ProjectId, VaultId};
        use klav_proto::agent::{GrantPayload, McpProfile, ProxyProfile};
        use klav_sdk::grant::GrantedItemKey;

        let (plain, mcp) = (ItemId::generate(), ItemId::generate());
        let profile = |name: &str, item_id, mcp: Option<McpProfile>| ProxyProfile {
            name: name.into(),
            item_id,
            field: None,
            header: "authorization".into(),
            prefix: "Bearer ".into(),
            upstream: "https://api.example.com".into(),
            rate_per_minute: None,
            mcp,
            tunnel: None,
            pg: None,
            caller_only: false,
            oauth: None,
            auth_none: false,
            bridge: None,
            request_timeout_secs: None,
        };
        let key = |item| GrantedItemKey {
            ctx: ItemContext {
                account: AccountId::generate(),
                vault: VaultId::generate(),
                project: ProjectId::generate(),
                item,
            },
            key: ItemKey::generate(),
        };
        let grant = OpenGrant {
            payload: GrantPayload {
                v: 4,
                account_id: AccountId::generate(),
                agent_id: AgentId::generate(),
                version: 1,
                issued_at: 0,
                policy: klav_core::policy::Policy::default(),
                projects: Vec::new(),
                items: Vec::new(),
                profiles: vec![
                    profile("rest", Some(plain), None),
                    profile(
                        "maple",
                        Some(mcp),
                        Some(McpProfile {
                            endpoint: "/mcp".into(),
                            headers: vec![klav_proto::agent::McpHeader {
                                name: "x-toolsets".into(),
                                value: "read".into(),
                            }],
                        }),
                    ),
                    profile(
                        "broken",
                        Some(mcp),
                        Some(McpProfile {
                            endpoint: "/a/../mcp".into(),
                            headers: Vec::new(),
                        }),
                    ),
                ],
                issuers: Vec::new(),
                sandbox: None,
                local_clients: Vec::new(),
                released: Vec::new(),
                bridges: Vec::new(),
                callers: Vec::new(),
                bridge: None,
            },
            keys: HashMap::new(),
            items: HashMap::from([(plain, key(plain)), (mcp, key(mcp))]),
        };
        let profiles = Profiles::from_grant(&grant);
        assert!(profiles.get("rest").is_some_and(|p| p.mcp.is_none()));
        let maple = profiles
            .get("maple")
            .and_then(|p| p.mcp.as_ref())
            .expect("mcp");
        assert_eq!(maple.endpoint, "/mcp");
        assert_eq!(maple.headers.len(), 1);
        assert!(profiles.get("broken").is_none());
        assert_eq!(profiles.len(), 2);
        // A Postgres profile is never served as an HTTP one, even with an
        // upstream and a header someone left in it.
        let mut grant = grant;
        grant.payload.profiles = vec![ProxyProfile {
            pg: Some(klav_proto::agent::PgProfile {
                transport: klav_proto::agent::PgTransport::Direct {
                    host: "db.example.com".into(),
                    port: 5432,
                },
                databases: vec!["app".into()],
                user_field: "username".into(),
                tls: klav_proto::agent::PgTls::VerifyFull,
                write_item_id: None,
                allow_cleartext_over_tls: false,
            }),
            ..profile("postgres", Some(plain), None)
        }];
        let profiles = Profiles::from_grant(&grant);
        assert!(profiles.is_empty());
        // It is kept apart, for the channel's Postgres upgrade.
        let pg = profiles.pg("postgres").expect("a Postgres profile");
        assert_eq!(
            (pg.item, pg.direct()),
            (plain, Some(("db.example.com", 5432)))
        );
        // One whose write item the grant lacks is left out.
        let mut grant = grant;
        if let Some(pg) = grant.payload.profiles[0].pg.as_mut() {
            pg.write_item_id = Some(klav_core::ids::ItemId::generate());
        }
        assert!(Profiles::from_grant(&grant).pg("postgres").is_none());
        // A signed `request_timeout_secs` (`v: 7`, ADR 0058 §4) is how long
        // the profile's calls wait for the provider; without one, the
        // proxy's own.
        let mut grant = grant;
        grant.payload.profiles = vec![
            ProxyProfile {
                request_timeout_secs: Some(300),
                ..profile("llm", Some(plain), None)
            },
            profile("rest", Some(plain), None),
        ];
        let profiles = Profiles::from_grant(&grant);
        assert_eq!(
            profiles.get("llm").and_then(|p| p.request_timeout),
            Some(std::time::Duration::from_secs(300))
        );
        assert_eq!(profiles.get("rest").map(|p| p.request_timeout), Some(None));
    }

    mod shown {
        use super::*;
        use klav_core::policy::{
            DomainPattern, Effect, HttpMethod, PathPrefix, Permission, Policy, Rule, Scope,
            SqlClass, ToolPattern, TunnelHost,
        };

        fn domains(hosts: &[&str]) -> Vec<DomainPattern> {
            hosts
                .iter()
                .map(|h| DomainPattern::parse(h).unwrap())
                .collect()
        }

        fn proxy(effect: Effect, scope: Scope) -> Rule {
            Rule {
                scope,
                ..Rule::new(Permission::Proxy, effect)
            }
        }

        /// `api.example.com` on 443, with the tunnel hosts `ws.example.com`
        /// and `*.t.example.com`.
        fn tunnelled(item: ItemId) -> Profile {
            let mut p = profile(None);
            p.resource = ProfileResource::Item(item);
            p.tunnel = Some(Tunnel {
                hosts: vec![
                    TunnelHost::parse("ws.example.com").unwrap(),
                    TunnelHost::parse("*.t.example.com").unwrap(),
                ],
                path_prefix: PathPrefix::parse("/tunnel").unwrap(),
                idle: std::time::Duration::from_secs(60),
                max: std::time::Duration::from_secs(600),
            });
            p
        }

        fn shown(policy: &Policy, p: &Profile) -> Vec<ShownRule> {
            shown_rules(policy, &p.items(), None, &reached_by(p), true)
        }

        #[test]
        fn a_rule_shared_with_another_item_shows_only_this_profiles_hosts() {
            let (mine, theirs) = (ItemId::generate(), ItemId::generate());
            let policy = Policy {
                rules: vec![proxy(
                    Effect::Allow,
                    Scope {
                        items: vec![mine, theirs],
                        domains: domains(&["api.example.com", "hidden.example.org"]),
                        methods: vec![HttpMethod::parse("GET").unwrap()],
                        path_prefixes: vec![PathPrefix::parse("/v1").unwrap()],
                        ..Scope::default()
                    },
                )],
                expires_at: None,
            };
            let mut p = profile(None);
            p.resource = ProfileResource::Item(mine);
            let rules = shown(&policy, &p);
            assert_eq!(rules.len(), 1);
            assert_eq!(rules[0].effect, "allow");
            assert_eq!(rules[0].hosts, ["api.example.com"]);
            assert_eq!(rules[0].methods, ["GET"]);
            assert_eq!(rules[0].paths, ["/v1"]);
            let text = serde_json::to_string(&rules).unwrap();
            assert!(!text.contains("hidden.example.org"), "{text}");
            assert!(!text.contains(&theirs.to_string()), "{text}");
            assert!(!text.contains(&mine.to_string()), "{text}");
        }

        #[test]
        fn a_deny_with_no_items_shows_only_where_it_reaches_this_profile() {
            let item = ItemId::generate();
            let policy = Policy {
                rules: vec![
                    // Every item, only another profile's host: not shown.
                    proxy(
                        Effect::Deny,
                        Scope {
                            domains: domains(&["hidden.example.org"]),
                            ..Scope::default()
                        },
                    ),
                    // Every item and host: shown, with all of this profile's.
                    proxy(
                        Effect::Deny,
                        Scope {
                            methods: vec![HttpMethod::parse("PUT").unwrap()],
                            ..Scope::default()
                        },
                    ),
                    // Another item: not shown.
                    proxy(
                        Effect::Allow,
                        Scope {
                            items: vec![ItemId::generate()],
                            domains: domains(&["api.example.com"]),
                            ..Scope::default()
                        },
                    ),
                    // Not a `proxy` rule: not shown.
                    Rule::new(Permission::Reveal, Effect::Deny),
                ],
                expires_at: None,
            };
            let rules = shown(&policy, &tunnelled(item));
            assert_eq!(rules.len(), 1, "{rules:?}");
            assert_eq!(rules[0].effect, "deny");
            assert_eq!(rules[0].methods, ["PUT"]);
            assert_eq!(
                rules[0].hosts,
                ["api.example.com", "ws.example.com", "*.t.example.com"]
            );
        }

        #[test]
        fn tunnel_hosts_show_when_a_rule_covers_some_of_them() {
            let item = ItemId::generate();
            let rule = |hosts: &[&str]| {
                proxy(
                    Effect::Allow,
                    Scope {
                        items: vec![item],
                        domains: domains(hosts),
                        upgrades: vec![klav_core::policy::Upgrade::Websocket],
                        ..Scope::default()
                    },
                )
            };
            let p = tunnelled(item);
            for (hosts, want) in [
                (
                    &["*.example.com"][..],
                    &["api.example.com", "ws.example.com", "*.t.example.com"][..],
                ),
                (&["a.t.example.com"][..], &["*.t.example.com"][..]),
                (&["*.t.example.com"][..], &["*.t.example.com"][..]),
                // The wildcard's base itself is none of the hosts it names.
                (&["t.example.com"][..], &[][..]),
                (&["ws.example.com"][..], &["ws.example.com"][..]),
            ] {
                let policy = Policy {
                    rules: vec![rule(hosts)],
                    expires_at: None,
                };
                let rules = shown(&policy, &p);
                let got: Vec<&str> = rules
                    .first()
                    .map(|r| r.hosts.iter().map(String::as_str).collect())
                    .unwrap_or_default();
                assert_eq!(got, want, "{hosts:?}");
                if let Some(r) = rules.first() {
                    assert_eq!(r.upgrades, ["websocket"]);
                }
            }
        }

        #[test]
        fn hidden_dimensions_show_only_as_conditional_and_tools_and_classes_as_signed() {
            let item = ItemId::generate();
            let policy = Policy {
                rules: vec![
                    proxy(
                        Effect::Ask,
                        Scope {
                            items: vec![item],
                            domains: domains(&["api.example.com"]),
                            tags: vec!["secret-tag-name".into()],
                            mcp_tools: vec![ToolPattern::parse("create_*").unwrap()],
                            ..Scope::default()
                        },
                    ),
                    Rule {
                        once: true,
                        expires_at: Some(100),
                        ..proxy(
                            Effect::Ask,
                            Scope {
                                items: vec![item],
                                domains: domains(&["api.example.com"]),
                                sql_classes: vec![SqlClass::Write, SqlClass::Ddl],
                                ..Scope::default()
                            },
                        )
                    },
                ],
                expires_at: None,
            };
            let mut p = profile(None);
            p.resource = ProfileResource::Item(item);
            let rules = shown(&policy, &p);
            assert!(rules[0].conditional);
            assert_eq!(rules[0].tools, ["create_*"]);
            let text = serde_json::to_string(&rules).unwrap();
            assert!(!text.contains("secret-tag-name"), "{text}");
            assert!(rules[1].once && !rules[1].conditional);
            assert_eq!(rules[1].sql_classes, ["write", "ddl"]);
            assert!(rules[1].in_force(99) && !rules[1].in_force(100));
            // A Postgres profile's rules carry no host.
            let pg = shown_rules(&policy, &[item], None, &reached_by(&p), false);
            assert!(pg.iter().all(|r| r.hosts.is_empty()));
            // The closed set of keys, and nothing else.
            let keys: std::collections::BTreeSet<String> = serde_json::to_value(&rules)
                .unwrap()
                .as_array()
                .unwrap()
                .iter()
                .flat_map(|r| r.as_object().unwrap().keys().cloned().collect::<Vec<_>>())
                .collect();
            for k in &keys {
                assert!(
                    [
                        "effect",
                        "once",
                        "hosts",
                        "methods",
                        "paths",
                        "tools",
                        "upgrades",
                        "sql_classes",
                        "expires_at",
                        "conditional"
                    ]
                    .contains(&k.as_str()),
                    "{k}"
                );
            }
        }
    }
}
