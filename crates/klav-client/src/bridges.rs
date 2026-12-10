//! Private bridges from the person's side (ADR 0058 §2.1, §3.3, §5.1, §7;
//! layer 7): the account's `private_bridges` switch, the bridges of the
//! account and of its credential proxy's grant, pairing a bridge that
//! `klav-bridge init` made, its connection descriptor (`kbr1_…`), the
//! changes to the proxy's grant a bridge needs (its targets, profiles
//! without a credential), and revoking one.
//!
//! A bridge never talks to the server: this client registers it, approves
//! it with a keyless grant (`bridge: { proxy }`) after the person compared
//! its 6 words, and signs it into the proxy's grant (`bridges`), which is
//! what the proxy checks every attach against. Nothing here is a secret:
//! the descriptor carries the account, the proxy's ID, pin and address,
//! and the bridge's ID.

use std::collections::BTreeSet;

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use klav_core::bridge::{BridgeTargetRef, BridgeTls, MAX_BRIDGE_TARGETS, bridge_target_name_ok};
use klav_core::crypto::bridge::BridgeDescriptor;
use klav_core::crypto::identity::PublicIdentity;
use klav_core::ids::{AgentId, ItemId};
use klav_proto::Blob;
use klav_proto::agent::{
    AgentStatus, BridgeGrant, BridgeProfileTarget, BridgeSelfGrant, GRANT_PAYLOAD_VERSION_BRIDGES,
    GrantPayload, MAX_BRIDGE_LABEL, MAX_BRIDGES, PgTls, PgTransport, ProxyProfile, RegisterAgent,
    RegisterAgentResponse, profile_name_ok,
};
use serde::{Deserialize, Serialize};

use crate::agents::AgentView;
use crate::error::{ClientError, ClientResult};
use crate::item_grants::{ItemGrantReport, ItemGrantRequest};
use crate::proxy_admin::{
    AuthNoneView, PairingCheck, ProxyCredentialSpec, ProxyGrant, auth_none_views, check_candidate,
    check_request_timeout, ensure_value_denies, http_rules, keep_local_clients,
};
use crate::revoke::RevokeReport;
use crate::session::Unlocked;

/// What a device or a proxy older than private bridges does once the
/// account turns `private_bridges` on or the proxy's grant first uses them
/// (ADR 0058 §7), said before presence.
pub const OLDER_CLIENTS_BRIDGES: &str = "This turns the account's private bridges (private_bridges) on, or gives the credential proxy its first grant with private bridges, bridge profiles or request timeouts (v: 7), which can't be undone. Devices with a Klav older than private bridges then report tampering in `klav log verify` as soon as a bridge connects or a call without a credential is logged, and a klav-proxy older than them refuses the new grant and stops serving every profile until it is updated. Devices do not report their Klav version, so nothing can check this for you: update Klav on every device (apps, CLI and klavd) and klav-proxy first";

/// Said when a change turns the account's switch on and nothing on the
/// account can be older than it.
pub const PRIVATE_BRIDGES_TURNS_ON: &str = "This also turns the account's private bridges on, which can't be turned off. Nothing older than them can break on this account; a device you add later needs a Klav that knows them";

/// Bridges of one account Klav Cloud's proxy attaches at once (ADR 0058
/// §4): a fifth gets `429 klav_rate_limited`. The grant may name a few
/// more (`MAX_BRIDGES`) so one can be replaced before the old one goes.
pub const CLOUD_ATTACHED_BRIDGES: usize = 4;

/// The note a pairing carries to the server, shown in the agents list.
const PAIRING_NOTE: &str = "private bridge (klav bridge pair)";

/// Where a bridge stands, as the person reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BridgeState {
    /// Registered, not approved yet.
    Pending,
    /// Approved and not paused: the proxy lets it attach while its grant
    /// lists it.
    Active,
    /// Paused, alone or with every agent: the proxy cuts it within 35 s.
    Paused,
    /// Revoked, or gone from the server: never attaches again.
    Revoked,
    /// Its registration was denied or lapsed.
    Denied,
}

impl BridgeState {
    /// The word `klav bridge ls` shows.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
            Self::Paused => "paused",
            Self::Revoked => "revoked",
            Self::Denied => "denied",
        }
    }
}

/// A profile of the proxy's grant that goes through a bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeProfileView {
    /// The profile's name.
    pub profile: String,
    /// The bridge target it reaches.
    pub target: String,
    /// `http` or `postgres`.
    pub kind: String,
    /// TLS toward the target: `verify-full`, `pinned-spki` or `none`.
    pub tls: String,
    /// The name TLS checks (HTTP), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    /// No credential (`auth_none`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub auth_none: bool,
    /// The item whose value it injects, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_id: Option<ItemId>,
    /// The nominal upstream (HTTP) or the database's host (Postgres).
    pub host: String,
    /// The signed request timeout, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_timeout_secs: Option<u64>,
}

/// A private bridge of the account.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeView {
    /// The bridge agent.
    pub id: AgentId,
    /// The name it registered with.
    pub name: String,
    /// Where it stands.
    pub state: BridgeState,
    /// The 6 words of its key.
    pub pairing_code: String,
    /// The proxy its own grant names, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_id: Option<AgentId>,
    /// That proxy's name, when it is an agent of the account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    /// Its label in the account proxy's grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// The account proxy's grant lists it: the proxy lets it attach.
    pub listed: bool,
    /// The targets that grant lets it serve.
    #[serde(default)]
    pub targets: Vec<String>,
    /// Its stream cap in that grant, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_streams: Option<u16>,
    /// The proxy's profiles that go through it.
    #[serde(default)]
    pub profiles: Vec<BridgeProfileView>,
    /// Registration time (Unix ms); 0 when the server no longer lists it.
    pub created_at: i64,
    /// Approval time (Unix ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_at: Option<i64>,
    /// Revocation time (Unix ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<i64>,
}

/// `klav bridge ls`: the switch, the account's proxy and its bridges.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeList {
    /// The account's `private_bridges` switch; `None` from a server older
    /// than private bridges.
    pub private_bridges: Option<bool>,
    /// The account's credential proxy, if it has one this device can read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_id: Option<AgentId>,
    /// Its name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    /// Klav Cloud's proxy: it attaches at most [`CLOUD_ATTACHED_BRIDGES`].
    #[serde(default)]
    pub hosted: bool,
    /// The bridges, by name.
    pub bridges: Vec<BridgeView>,
    /// What could not be read.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// The bridge `wanted` names in `list`: its ID, a unique prefix of it (at
/// least 4 characters), its name or its label.
pub fn find_bridge(list: &[BridgeView], wanted: &str) -> ClientResult<BridgeView> {
    let wanted = wanted.trim();
    let by = |f: &dyn Fn(&BridgeView) -> bool| -> Vec<&BridgeView> {
        list.iter().filter(|b| f(b)).collect()
    };
    for found in [
        by(&|b| b.id.to_string() == wanted),
        by(&|b| b.name == wanted),
        by(&|b| b.label.as_deref() == Some(wanted)),
    ] {
        match found.as_slice() {
            [one] => return Ok((*one).clone()),
            [] => {}
            _ => {
                return Err(ClientError::Invalid(format!(
                    "{wanted:?} names more than one bridge: use its ID (`klav bridge ls`)"
                )));
            }
        }
    }
    if wanted.len() >= 4 {
        let prefix = by(&|b| b.id.to_string().starts_with(wanted));
        if let [one] = prefix.as_slice() {
            return Ok((*one).clone());
        }
        if prefix.len() > 1 {
            return Err(ClientError::Invalid(format!(
                "{wanted:?} is the start of more than one bridge's ID: give more of it"
            )));
        }
    }
    Err(ClientError::NotFound(format!(
        "no private bridge {wanted:?} (`klav bridge ls` lists them)"
    )))
}

/// What `klav bridge pair` (or the Mac app) brings from `klav-bridge init`:
/// the bridge's ID, name and public identity, the 6 words the person
/// compared with the bridge's screen, and optionally the targets the
/// proxy's grant lets it serve and where it reaches the proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgePairing {
    /// The bridge agent's ID (`bridge_agent_id`).
    pub agent_id: AgentId,
    /// Its name (1–64 characters).
    pub name: String,
    /// Its public identity (`0x05`), base64url.
    pub public_identity: String,
    /// The 6 words the person compared.
    pub words: String,
    /// Targets to add to the proxy's grant for it now (empty: none yet).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<String>,
    /// Its label in the proxy's grant (default: its name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// `tls://host:port` where it reaches the proxy (default: Klav Cloud's
    /// channel, or the address the proxy's sandbox issuers already use).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_url: Option<String>,
}

/// What a pairing will do, shown before presence. No secrets.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgePairView {
    /// The bridge agent.
    pub bridge_id: AgentId,
    /// Its name.
    pub name: String,
    /// The 6 words of the key it brings.
    pub pairing_code: String,
    /// The proxy it will attach to.
    pub proxy_id: AgentId,
    /// The proxy's name.
    pub proxy: String,
    /// Where it reaches the proxy.
    pub proxy_url: String,
    /// It is not registered yet: pairing registers it first.
    pub registers: bool,
    /// The targets the proxy's grant gets for it now.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<String>,
    /// The switch is off and pairing turns it on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub turns_private_bridges_on: bool,
    /// Turning it on needs the person's word that every device is updated.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bridges_first: bool,
    /// What the person should know.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// A pairing checked by [`Unlocked::prepare_bridge_pair`], ready to sign.
#[derive(Debug, Clone)]
pub struct PreparedBridgePair {
    view: BridgePairView,
    pairing: BridgePairing,
    public: Blob,
    /// The proxy's grant has profiles, so the targets can join it now.
    adds_targets: bool,
}

impl PreparedBridgePair {
    /// What it will do.
    #[must_use]
    pub fn view(&self) -> &BridgePairView {
        &self.view
    }

    /// Refuses turning the switch on without the person's word.
    pub fn require_updated_devices(&self, every_device_updated: bool) -> ClientResult<()> {
        if self.view.bridges_first && !every_device_updated {
            return Err(ClientError::Invalid(format!(
                "{OLDER_CLIENTS_BRIDGES}, then run it again with --every-device-is-updated"
            )));
        }
        Ok(())
    }
}

/// A bridge's connection descriptor, for `klav-bridge pair --descriptor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeDescriptorView {
    /// The bridge agent.
    pub bridge_id: AgentId,
    /// The proxy it attaches to.
    pub proxy_id: AgentId,
    /// `tls://host:port`.
    pub proxy_url: String,
    /// `SHA-256(SPKI)` of the proxy's key, hex.
    pub proxy_pin: String,
    /// `kbr1_…`: no secret in it.
    pub descriptor: String,
}

/// What [`Unlocked::commit_bridge_pair`] did.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgePairReport {
    /// The bridge, approved.
    pub bridge: AgentView,
    /// Its descriptor.
    pub descriptor: BridgeDescriptorView,
    /// The proxy's new grant with its targets, when pairing added them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<ItemGrantReport>,
    /// Why the targets did not join the proxy's grant, when they did not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_error: Option<String>,
    /// What to do next.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// A profile without a credential through a bridge target (ADR 0058 §3.3,
/// `klav proxy grant --auth-none`): no item, header or prefix; the rule
/// that reaches it names the target in `bridge_targets`, and only allows
/// (never asks: an item-less approval does not exist yet).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthNoneSpec {
    /// Profile name.
    pub profile: String,
    /// The bridge.
    pub bridge: AgentId,
    /// One of its targets.
    pub target: String,
    /// TLS toward the target (`none` allowed: nothing to steal).
    pub tls: BridgeTls,
    /// The nominal `https://host[:port]`: the host the rules match and the
    /// `Host` the proxy writes; never resolved or dialed.
    pub upstream: String,
    /// HTTP methods let through.
    pub methods: Vec<String>,
    /// Path prefixes let through.
    pub path_prefixes: Vec<String>,
    /// Most calls per minute.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_per_minute: Option<u32>,
    /// Seconds to wait for the response headers (1–600).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_timeout_secs: Option<u64>,
}

/// A change to the proxy's grant for a bridge (ADR 0058 §2.1, §3.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BridgeChange {
    /// Lets `bridge` serve more targets, adding it to the grant if it is
    /// not there yet (widens: asks for presence).
    Expose {
        /// The bridge.
        bridge: AgentId,
        /// Targets to add.
        targets: Vec<String>,
        /// Its label when it joins the grant (default: its name).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
    },
    /// Takes targets away from `bridge`, with the profiles through them;
    /// with none left, the bridge leaves the grant.
    Unexpose {
        /// The bridge.
        bridge: AgentId,
        /// Targets to take away.
        targets: Vec<String>,
    },
    /// Takes `bridge` out of the grant with every profile through it.
    Remove {
        /// The bridge.
        bridge: AgentId,
    },
    /// Adds or replaces a profile without a credential (widens).
    AuthNone(AuthNoneSpec),
    /// Takes a profile without a credential away.
    RemoveProfile {
        /// The profile's name.
        profile: String,
    },
}

impl BridgeChange {
    /// Whether it gives the proxy more than it had: asks for presence.
    #[must_use]
    pub fn widens(&self) -> bool {
        matches!(self, Self::Expose { .. } | Self::AuthNone(_))
    }
}

/// What a bridge change will sign, shown before presence. No secrets.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeChangeView {
    /// The proxy.
    pub agent_id: AgentId,
    /// Its name.
    pub agent: String,
    /// The proxy has no grant yet: the person compares its 6 words.
    pub first: bool,
    /// Its 6 words.
    pub pairing_code: String,
    /// The grant version this replaces.
    pub base_version: u64,
    /// The bridge the change is about, if one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge_id: Option<AgentId>,
    /// Its label in the grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge: Option<String>,
    /// Its targets before.
    #[serde(default)]
    pub targets_before: Vec<String>,
    /// Its targets after (empty: it leaves the grant).
    #[serde(default)]
    pub targets_after: Vec<String>,
    /// The profile without a credential it writes, with its rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<AuthNoneView>,
    /// Profiles that go.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profiles_removed: Vec<String>,
    /// Items left shared with the proxy without a profile: their profile
    /// went through the bridge, which never saw their value.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub items_removed: Vec<ItemId>,
    /// Issuers that lose a profile.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issuers_losing: Vec<String>,
    /// It gives the proxy more: asks for presence.
    pub widens: bool,
    /// The switch is off and this turns it on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub turns_private_bridges_on: bool,
    /// The person's word that every device is updated is needed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bridges_first: bool,
    /// What the person should know.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// What exposing targets of a bridge would do to the proxy's grant, read
/// before anything is prepared or asked (`klav bridge expose`, the Mac
/// app's «Add» for a service with a credential): a state to act on, never
/// an error message to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BridgeExposeState {
    /// The grant changes: [`Unlocked::prepare_bridge_change`] previews it,
    /// and signing it asks for presence.
    Widens,
    /// The grant already lets the bridge serve every one of them, none
    /// through a profile without a credential: nothing to sign there.
    AlreadyListed,
    /// One of them already carries a profile without a credential: a
    /// target is reached with a credential or without one, so a service
    /// with a credential takes another name (or that profile goes first).
    ListedWithoutCredential,
    /// The proxy holds no profile yet, and a grant lists bridges only with
    /// one: the first credential shared through the bridge (`klav proxy
    /// grant ITEM --bridge BRIDGE/TARGET …`) adds it.
    NoProfileYet,
    /// The account's own proxy has no grant at all yet (`first`): the
    /// person approves it first, comparing its words.
    NoGrantYet,
}

/// [`BridgeExposeState`] of exposing `targets` of `bridge` in `request`,
/// the proxy's grant as held now; `first` when the account's own proxy has
/// none yet (`grant.payload.is_none() && !grant.hosted`, a change's
/// `first`). The order of [`Unlocked::prepare_bridge_change`]'s refusals.
pub fn expose_state(
    first: bool,
    request: &ItemGrantRequest,
    bridge: AgentId,
    targets: &[String],
) -> BridgeExposeState {
    if first {
        return BridgeExposeState::NoGrantYet;
    }
    if request.profiles.is_empty() {
        return BridgeExposeState::NoProfileYet;
    }
    let without_credential = targets.iter().any(|t| {
        request.profiles.iter().any(|p| {
            p.auth_none
                && p.bridge_target()
                    .is_some_and(|r| r.bridge() == bridge && r.target() == t)
        })
    });
    if without_credential {
        return BridgeExposeState::ListedWithoutCredential;
    }
    let listed = request
        .bridges
        .iter()
        .find(|b| b.agent_id == bridge)
        .is_some_and(|b| targets.iter().all(|t| b.serves(t)));
    if listed {
        BridgeExposeState::AlreadyListed
    } else {
        BridgeExposeState::Widens
    }
}

/// A bridge change checked by [`Unlocked::prepare_bridge_change`].
#[derive(Debug, Clone)]
pub struct PreparedBridgeChange {
    view: BridgeChangeView,
    request: ItemGrantRequest,
}

impl PreparedBridgeChange {
    /// What it will sign.
    #[must_use]
    pub fn view(&self) -> &BridgeChangeView {
        &self.view
    }

    /// Refuses the proxy's first `v: 7` grant, or turning the switch on,
    /// without the person's word that every device is updated.
    pub fn require_updated_devices(&self, every_device_updated: bool) -> ClientResult<()> {
        if self.view.bridges_first && !every_device_updated {
            return Err(ClientError::Invalid(format!(
                "{OLDER_CLIENTS_BRIDGES}, then run it again with --every-device-is-updated"
            )));
        }
        Ok(())
    }
}

/// What [`Unlocked::revoke_bridge`] did.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeRevokeReport {
    /// The revocation of the bridge agent.
    pub revoke: RevokeReport,
    /// What left the proxy's grant with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<BridgeChangeView>,
    /// The proxy's new grant without it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<ItemGrantReport>,
    /// Why the proxy's grant still lists it, when it does. The bridge is
    /// revoked either way: the proxy cuts it within 35 s.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_error: Option<String>,
    /// Why the proxy's grant was left as it was on purpose: it holds
    /// nothing but what went through the bridge, and an empty grant is
    /// never signed. The proxy refuses the revoked bridge all the same.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_note: Option<String>,
}

/// A label the grant takes: 1–64 characters, no spaces around it and no
/// hidden characters.
fn label_ok(label: &str) -> bool {
    !label.is_empty()
        && label.trim() == label
        && label.chars().count() <= MAX_BRIDGE_LABEL
        && !label.chars().any(klav_core::text::is_hidden)
}

fn target_names(targets: &[String]) -> ClientResult<Vec<String>> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(targets.len());
    for t in targets {
        let t = t.trim();
        if !bridge_target_name_ok(t) {
            return Err(ClientError::Invalid(format!(
                "bridge target {t:?}: 1–32 lower-case letters, digits or -, starting with a letter"
            )));
        }
        if seen.insert(t.to_owned()) {
            out.push(t.to_owned());
        }
    }
    if out.len() > MAX_BRIDGE_TARGETS {
        return Err(ClientError::Invalid(format!(
            "a bridge serves at most {MAX_BRIDGE_TARGETS} targets"
        )));
    }
    Ok(out)
}

/// The host of `tls://host:port`, refused when it is an IP address: a
/// bridge attaches on the proxy's channel by name (its SNI).
fn named_proxy_url(url: &str) -> ClientResult<String> {
    let url = url.trim();
    klav_core::crypto::sandbox::check_proxy_url(url).map_err(|e| {
        ClientError::Invalid(format!(
            "--proxy-url: {e} (where the bridge reaches the proxy: tls://host:port)"
        ))
    })?;
    let host = url
        .strip_prefix("tls://")
        .and_then(|r| r.rsplit_once(':'))
        .map_or("", |(h, _)| h);
    if host.starts_with('[') || host.parse::<std::net::Ipv4Addr>().is_ok() {
        return Err(ClientError::Invalid(format!(
            "--proxy-url names the proxy by an IP address ({host}): a bridge attaches on the proxy's channel by its host name (the SNI), so give the name"
        )));
    }
    Ok(url.to_owned())
}

/// What a profile looks like through a bridge, if it goes through one.
fn bridge_profile_view(p: &ProxyProfile) -> Option<BridgeProfileView> {
    let target = p.bridge_target()?;
    let (kind, tls, sni, host) = match (&p.bridge, &p.pg) {
        (Some(b), _) => (
            "http",
            match &b.tls {
                BridgeTls::VerifyFull { .. } => "verify-full",
                BridgeTls::PinnedSpki { .. } => "pinned-spki",
                BridgeTls::Off => "none",
            },
            b.tls.sni().map(str::to_owned),
            p.upstream.clone(),
        ),
        (None, Some(pg)) => (
            "postgres",
            match pg.tls {
                PgTls::VerifyFull => "verify-full",
                PgTls::PinnedSpki { .. } => "pinned-spki",
                PgTls::Off => "none",
            },
            None,
            match &pg.transport {
                PgTransport::Bridge { host, .. } => host.clone(),
                _ => String::new(),
            },
        ),
        (None, None) => return None,
    };
    Some(BridgeProfileView {
        profile: p.name.clone(),
        target: target.target().to_owned(),
        kind: kind.to_owned(),
        tls: tls.to_owned(),
        sni,
        auth_none: p.auth_none,
        item_id: p.item_id,
        host,
        request_timeout_secs: p.request_timeout_secs,
    })
}

/// Takes `bridge` (only `targets` of it, when given) out of the request:
/// the profiles through it, the rules that reach them (an item's `proxy`
/// rules, and the `bridge_targets` naming it: a rule left with none goes,
/// since an empty list would match more), the issuers' and local clients'
/// names of those profiles, and the bridge's entry (or those targets of
/// it). An item whose profile went stays shared with the proxy, without a
/// profile: the bridge never saw its value (TLS the proxy terminates), so
/// it keeps its key; `klav proxy revoke` takes it away. Returns the
/// profiles that went and the items left without one.
pub(crate) fn strip_bridge(
    request: &mut ItemGrantRequest,
    bridge: AgentId,
    targets: Option<&[String]>,
) -> (Vec<String>, Vec<ItemId>) {
    let hit = |t: &BridgeTargetRef| {
        t.bridge() == bridge && targets.is_none_or(|ts| ts.iter().any(|x| x == t.target()))
    };
    let gone: Vec<(String, Option<ItemId>)> = request
        .profiles
        .iter()
        .filter(|p| p.bridge_target().is_some_and(|t| hit(&t)))
        .map(|p| (p.name.clone(), p.item_id))
        .collect();
    let items: Vec<ItemId> = gone.iter().filter_map(|(_, i)| *i).collect();
    let names: Vec<String> = gone.iter().map(|(n, _)| n.clone()).collect();
    request.profiles.retain(|p| !names.contains(&p.name));
    request.policy.rules.retain_mut(|rule| {
        if rule.permission == klav_core::policy::Permission::Proxy
            && rule.scope.items.iter().any(|i| items.contains(i))
        {
            rule.scope.items.retain(|i| !items.contains(i));
            return !rule.scope.items.is_empty();
        }
        if rule.scope.bridge_targets.is_empty() {
            return true;
        }
        rule.scope.bridge_targets.retain(|t| !hit(t));
        !rule.scope.bridge_targets.is_empty()
    });
    for issuer in &mut request.issuers {
        issuer.profiles.retain(|p| !names.contains(p));
    }
    request.issuers.retain(|i| !i.profiles.is_empty());
    keep_local_clients(request);
    match targets {
        None => request.bridges.retain(|b| b.agent_id != bridge),
        Some(ts) => {
            for entry in request.bridges.iter_mut().filter(|b| b.agent_id == bridge) {
                entry.targets.retain(|t| !ts.contains(t));
            }
            request
                .bridges
                .retain(|b| b.agent_id != bridge || !b.targets.is_empty());
        }
    }
    (names, items)
}

/// Takes the profiles without a credential that `matches` picks out of the
/// request, with the rules' `bridge_targets` of their targets and the
/// issuers' names of them. Returns their names.
fn strip_auth_none(
    request: &mut ItemGrantRequest,
    matches: impl Fn(&ProxyProfile) -> bool,
) -> Vec<String> {
    let gone: Vec<(String, Option<BridgeTargetRef>)> = request
        .profiles
        .iter()
        .filter(|p| p.auth_none && matches(p))
        .map(|p| (p.name.clone(), p.bridge_target()))
        .collect();
    let names: Vec<String> = gone.iter().map(|(n, _)| n.clone()).collect();
    let targets: Vec<BridgeTargetRef> = gone.into_iter().filter_map(|(_, t)| t).collect();
    request.profiles.retain(|p| !names.contains(&p.name));
    request.policy.rules.retain_mut(|rule| {
        if rule.scope.bridge_targets.is_empty() {
            return true;
        }
        rule.scope.bridge_targets.retain(|t| !targets.contains(t));
        !rule.scope.bridge_targets.is_empty()
    });
    for issuer in &mut request.issuers {
        issuer.profiles.retain(|p| !names.contains(p));
    }
    request.issuers.retain(|i| !i.profiles.is_empty());
    keep_local_clients(request);
    names
}

/// The profile without a credential, its rules, and how the person reads
/// them (ADR 0058 §3.3).
pub fn auth_none_profile(
    spec: &AuthNoneSpec,
) -> ClientResult<(ProxyProfile, Vec<klav_core::policy::Rule>, AuthNoneView)> {
    let name = spec.profile.trim();
    if !profile_name_ok(name) {
        return Err(ClientError::Invalid(format!(
            "profile name {name:?}: 1–32 lower-case letters, digits or -, starting with a letter"
        )));
    }
    check_request_timeout(spec.request_timeout_secs)?;
    spec.tls
        .check()
        .map_err(|e| ClientError::Invalid(e.to_string()))?;
    let target = BridgeTargetRef::new(spec.bridge, spec.target.trim())
        .map_err(|e| ClientError::Invalid(e.to_string()))?;
    let profile = ProxyProfile {
        name: name.to_owned(),
        item_id: None,
        field: None,
        header: String::new(),
        prefix: String::new(),
        upstream: spec.upstream.trim().to_owned(),
        rate_per_minute: spec.rate_per_minute,
        mcp: None,
        tunnel: None,
        pg: None,
        bridge: Some(BridgeProfileTarget {
            bridge_agent_id: spec.bridge,
            target: target.target().to_owned(),
            tls: spec.tls.clone(),
        }),
        auth_none: true,
        oauth: None,
        caller_only: false,
        request_timeout_secs: spec.request_timeout_secs,
    };
    let (host, _) = profile.upstream_host().ok_or_else(|| {
        ClientError::Invalid(format!(
            "upstream {:?}: write it as https://host or https://host:port, without a path (the host the rules match; the bridge decides where the bytes go)",
            spec.upstream
        ))
    })?;
    let http = ProxyCredentialSpec {
        profile: profile.name.clone(),
        upstream: profile.upstream.clone(),
        methods: spec.methods.clone(),
        path_prefixes: spec.path_prefixes.clone(),
        ..ProxyCredentialSpec::default()
    };
    let rules = http_rules(Vec::new(), vec![target], &host, &http)?;
    let policy = klav_core::policy::Policy {
        rules: rules.clone(),
        expires_at: None,
    };
    let view = auth_none_views(std::slice::from_ref(&profile), &policy)
        .pop()
        .ok_or_else(|| ClientError::Invalid("the profile has no bridge target".into()))?;
    Ok((profile, rules, view))
}

impl Unlocked {
    /// The account's `private_bridges` switch (ADR 0058 §7): `None` from a
    /// server older than private bridges (it answers `404`).
    pub async fn private_bridges_state(&self) -> ClientResult<Option<bool>> {
        let res = self
            .authed(
                reqwest::Method::GET,
                "/v1/account/private-bridges",
                &crate::api::Body::Empty,
            )
            .await;
        match res {
            Ok(res) => {
                let switch: klav_proto::agent::PrivateBridgesSwitch = crate::api::json(res).await?;
                Ok(Some(switch.private_bridges))
            }
            Err(ClientError::Api { status: 404, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Whether the switch is on; an older server is refused with a message
    /// that says so.
    pub async fn private_bridges_switch(&self) -> ClientResult<bool> {
        self.private_bridges_state().await?.ok_or_else(|| {
            ClientError::Invalid(
                "this Klav server is older than private bridges (ADR 0058): update the server first".into(),
            )
        })
    }

    /// Whether the account may hold a Klav or a klav-proxy older than
    /// private bridges, which turning them on would break: what
    /// [`Self::may_hold_older_than_proxy_tunnels`] counts (Klav Cloud's
    /// deployed image included). Fails closed.
    pub async fn may_hold_older_than_private_bridges(&mut self) -> bool {
        if self.sync().await.is_err() {
            return true;
        }
        self.may_hold_older_than_private_bridges_after_sync().await
    }

    /// [`Self::may_hold_older_than_private_bridges`] when the caller just
    /// synced.
    pub async fn may_hold_older_than_private_bridges_after_sync(&self) -> bool {
        self.may_hold_older_than_proxy_tunnels_after_sync().await
    }

    /// Whether a grant `v: 7` of the proxy whose current grant is `proxy`
    /// turns the switch on, and whether it needs the person's word that
    /// every device is updated.
    pub(crate) async fn private_bridges_gate(
        &mut self,
        proxy: Option<&GrantPayload>,
    ) -> ClientResult<(bool, bool)> {
        let on = self.private_bridges_switch().await?;
        let proxy_v7 = proxy.is_some_and(|p| p.v >= GRANT_PAYLOAD_VERSION_BRIDGES);
        let first = (!on || !proxy_v7) && self.may_hold_older_than_private_bridges().await;
        Ok((!on, first))
    }

    /// The account's bridges: every agent approved as a private bridge, and
    /// every bridge the proxy's grant lists (a revoked one that is still
    /// listed too).
    pub async fn bridges(&mut self) -> ClientResult<BridgeList> {
        self.sync().await?;
        self.bridges_after_sync().await
    }

    /// [`Self::bridges`] when the caller just synced.
    pub async fn bridges_after_sync(&self) -> ClientResult<BridgeList> {
        let mut warnings = Vec::new();
        let private_bridges = match self.private_bridges_state().await {
            Ok(state) => state,
            Err(e) => {
                warnings.push(format!("the private bridges switch could not be read: {e}"));
                None
            }
        };
        let agents = self.agents().await?;
        let proxy = match self.current_proxy_after_sync().await {
            Ok(p) => Some(p),
            // No proxy is no warning: there is nothing to attach to.
            Err(ClientError::Invalid(_)) => None,
            Err(e) => {
                warnings.push(format!("the proxy's grant could not be read: {e}"));
                None
            }
        };
        let (listed, profiles) = proxy
            .as_ref()
            .and_then(|p| p.payload.as_ref())
            .map(|p| (p.bridges.clone(), p.profiles.clone()))
            .unwrap_or_default();
        let name_of = |id: AgentId| agents.iter().find(|a| a.id == id).map(|a| a.name.clone());
        let mut out: Vec<BridgeView> = Vec::new();
        for agent in &agents {
            let own = agent.grant.as_ref().and_then(|g| g.bridge.clone());
            let entry = listed.iter().find(|b| b.agent_id == agent.id);
            if own.is_none() && entry.is_none() {
                continue;
            }
            let state = match agent.status {
                AgentStatus::Pending => BridgeState::Pending,
                AgentStatus::Revoked => BridgeState::Revoked,
                AgentStatus::Denied => BridgeState::Denied,
                AgentStatus::Active if agent.paused.is_some() => BridgeState::Paused,
                AgentStatus::Active => BridgeState::Active,
            };
            let proxy_id = own.and_then(|o| o.proxy);
            out.push(BridgeView {
                id: agent.id,
                name: agent.name.clone(),
                state,
                pairing_code: agent.pairing_code.clone(),
                proxy_id,
                proxy: proxy_id.and_then(name_of),
                label: entry.map(|e| e.label.clone()),
                listed: entry.is_some(),
                targets: entry.map(|e| e.targets.clone()).unwrap_or_default(),
                max_streams: entry.and_then(|e| e.max_streams),
                profiles: Vec::new(),
                created_at: agent.created_at,
                approved_at: agent.approved_at,
                revoked_at: agent.revoked_at,
            });
        }
        // Listed by the grant but gone from the server's list.
        let unlisted: Vec<&BridgeGrant> = listed
            .iter()
            .filter(|b| !out.iter().any(|v| v.id == b.agent_id))
            .collect();
        for entry in unlisted {
            let public = PublicIdentity::decode(entry.public_identity.as_bytes()).ok();
            out.push(BridgeView {
                id: entry.agent_id,
                name: entry.label.clone(),
                state: BridgeState::Revoked,
                pairing_code: public
                    .map(|p| klav_core::crypto::agent::pairing_code(&p))
                    .unwrap_or_default(),
                proxy_id: None,
                proxy: None,
                label: Some(entry.label.clone()),
                listed: true,
                targets: entry.targets.clone(),
                max_streams: entry.max_streams,
                profiles: Vec::new(),
                created_at: 0,
                approved_at: None,
                revoked_at: None,
            });
        }
        for view in &mut out {
            view.profiles = profiles
                .iter()
                .filter_map(bridge_profile_view)
                .filter(|p| {
                    profiles.iter().any(|x| {
                        x.name == p.profile
                            && x.bridge_target().is_some_and(|t| t.bridge() == view.id)
                    })
                })
                .collect();
        }
        out.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
        let proxy_id = proxy.as_ref().map(|p| p.id);
        Ok(BridgeList {
            private_bridges,
            proxy_id,
            proxy: proxy.as_ref().map(|p| p.name.clone()),
            hosted: proxy.as_ref().is_some_and(|p| p.hosted),
            bridges: out,
            warnings,
        })
    }

    /// The bridge `wanted` names (its ID, a prefix of it, its name or its
    /// label).
    pub async fn find_bridge(&mut self, wanted: &str) -> ClientResult<BridgeView> {
        find_bridge(&self.bridges().await?.bridges, wanted)
    }

    /// The bridge `bridge` as the proxy's grant takes it: approved, its own
    /// grant naming that proxy, and with the identity the account signed
    /// (its grant opens only with the key the person approved).
    async fn approved_bridge(
        &self,
        proxy: &ProxyGrant,
        bridge: AgentId,
        label: Option<&str>,
    ) -> ClientResult<BridgeGrant> {
        if bridge == proxy.id {
            return Err(ClientError::Invalid(
                "the proxy cannot be its own bridge".into(),
            ));
        }
        if self.cache.revocations.contains_key(&bridge) {
            return Err(ClientError::Security(format!(
                "agent {bridge} was revoked from this device; it is never granted again"
            )));
        }
        let info = self.agent_info(bridge).await?;
        if info.status != AgentStatus::Active {
            return Err(ClientError::Invalid(format!(
                "bridge {:?} is {}: pair it first with `klav bridge pair`",
                info.name,
                info.status.as_str()
            )));
        }
        let public = PublicIdentity::decode(info.public_identity.as_bytes())?;
        let own = match &info.grant {
            Some(g) => self.open_grant(bridge, &public, g)?.bridge,
            None => None,
        };
        match own {
            Some(BridgeSelfGrant { proxy: Some(p) }) if p == proxy.id => {}
            Some(_) => {
                return Err(ClientError::Invalid(format!(
                    "bridge {:?} attaches to another proxy than the account's: pair it again with `klav bridge pair`",
                    info.name
                )));
            }
            None => {
                return Err(ClientError::Invalid(format!(
                    "agent {:?} is not a private bridge: pair one with `klav bridge pair`",
                    info.name
                )));
            }
        }
        let label = label
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .unwrap_or(info.name.as_str())
            .to_owned();
        if !label_ok(&label) {
            return Err(ClientError::Invalid(format!(
                "bridge label {label:?}: 1–{MAX_BRIDGE_LABEL} characters, with no spaces around it and no hidden characters (--label)"
            )));
        }
        Ok(BridgeGrant {
            agent_id: bridge,
            public_identity: info.public_identity,
            label,
            targets: Vec::new(),
            max_streams: None,
        })
    }

    /// Makes the request's bridges serve `target`: adds the target to its
    /// bridge, or the bridge to the grant (checked by
    /// [`Self::approved_bridge`]). Says so in `warnings`. Returns whether
    /// anything was added.
    pub(crate) async fn ensure_bridge_target(
        &self,
        proxy: &ProxyGrant,
        request: &mut ItemGrantRequest,
        target: &BridgeTargetRef,
        label: Option<&str>,
        warnings: &mut Vec<String>,
    ) -> ClientResult<bool> {
        if let Some(entry) = request
            .bridges
            .iter_mut()
            .find(|b| b.agent_id == target.bridge())
        {
            if entry.serves(target.target()) {
                return Ok(false);
            }
            if entry.targets.len() >= MAX_BRIDGE_TARGETS {
                return Err(ClientError::Invalid(format!(
                    "bridge {:?} already serves {MAX_BRIDGE_TARGETS} targets: unexpose one first",
                    entry.label
                )));
            }
            entry.targets.push(target.target().to_owned());
            warnings.push(format!(
                "This lets the private bridge {:?} serve the target {} through the proxy {:?}: the bridge's own targets.json still decides where it goes",
                entry.label,
                target.target(),
                proxy.name
            ));
            return Ok(true);
        }
        let mut entry = self.approved_bridge(proxy, target.bridge(), label).await?;
        if request.bridges.len() >= MAX_BRIDGES {
            return Err(ClientError::Invalid(format!(
                "the proxy's grant already lists {MAX_BRIDGES} bridges: remove one first (`klav bridge revoke`)"
            )));
        }
        if proxy.hosted && request.bridges.len() >= CLOUD_ATTACHED_BRIDGES {
            warnings.push(format!(
                "Klav Cloud's proxy attaches at most {CLOUD_ATTACHED_BRIDGES} bridges of an account at once: with this one the grant lists {}, so one of them is refused (429) while the others are attached. Revoke the bridge this one replaces",
                request.bridges.len() + 1
            ));
        }
        entry.targets.push(target.target().to_owned());
        warnings.push(format!(
            "This adds the private bridge {:?} ({}) to the proxy {:?}'s grant, serving {}: the proxy lets it attach and verifies every attach with the key you approved",
            entry.label,
            entry.agent_id,
            proxy.name,
            target.target()
        ));
        request.bridges.push(entry);
        Ok(true)
    }

    /// Where a bridge reaches `proxy`: `given`, Klav Cloud's verified
    /// channel, or the one address the proxy's sandbox issuers already
    /// use. Always a host name.
    async fn bridge_proxy_url(
        &self,
        proxy: &ProxyGrant,
        given: Option<&str>,
    ) -> ClientResult<String> {
        if let Some(url) = given.map(str::trim).filter(|u| !u.is_empty()) {
            return named_proxy_url(url);
        }
        if proxy.hosted {
            #[cfg(feature = "hosted-proxy")]
            {
                let view = self.hosted_view(Some(proxy.id)).await;
                return match (view.state, view.channel) {
                    (crate::hosted_proxy::HostedState::Verified, Some(channel)) => {
                        named_proxy_url(&format!("tls://{channel}:443"))
                    }
                    _ => Err(ClientError::Invalid(format!(
                        "Klav Cloud's proxy could not be verified ({}), so no bridge is told to trust it",
                        view.message
                    ))),
                };
            }
            #[cfg(not(feature = "hosted-proxy"))]
            return Err(ClientError::Invalid(
                crate::hosted_proxy::UNSUPPORTED.into(),
            ));
        }
        let urls: BTreeSet<String> = self
            .agents()
            .await?
            .into_iter()
            .filter(|a| a.status == AgentStatus::Active)
            .filter_map(|a| a.grant.and_then(|g| g.sandbox))
            .filter_map(|s| s.proxy)
            .filter(|p| p.agent_id == proxy.id)
            .map(|p| p.url)
            .collect();
        match urls.len() {
            1 => named_proxy_url(urls.iter().next().map_or("", String::as_str)),
            0 => Err(ClientError::Invalid(
                "name where the bridge reaches the proxy with --proxy-url tls://HOST:PORT (the host name and port of `klav-proxy serve --channel`)".into(),
            )),
            _ => Err(ClientError::Invalid(format!(
                "the proxy's issuers use {} addresses ({}): name the bridge's with --proxy-url",
                urls.len(),
                urls.into_iter().collect::<Vec<_>>().join(", ")
            ))),
        }
    }

    /// The `kbr1_` descriptor of `bridge` (ADR 0058 §2.1): for a paired
    /// bridge whose own grant names the account's proxy. It changes
    /// nothing and carries no secret; `klav bridge reconnect` hands it out
    /// again when the bridge's host moved or lost its copy.
    pub async fn bridge_descriptor(
        &mut self,
        bridge: AgentId,
        proxy_url: Option<&str>,
    ) -> ClientResult<BridgeDescriptorView> {
        let proxy = self.current_proxy().await?;
        let info = self.agent_info(bridge).await?;
        if info.status != AgentStatus::Active {
            return Err(ClientError::Invalid(format!(
                "bridge {:?} is {}: only an active bridge gets a descriptor",
                info.name,
                info.status.as_str()
            )));
        }
        let public = PublicIdentity::decode(info.public_identity.as_bytes())?;
        let own = match &info.grant {
            Some(g) => self.open_grant(bridge, &public, g)?.bridge,
            None => None,
        };
        if own
            != Some(BridgeSelfGrant {
                proxy: Some(proxy.id),
            })
        {
            return Err(ClientError::Invalid(format!(
                "{:?} is not a private bridge of the account's proxy {:?}: pair it with `klav bridge pair`",
                info.name, proxy.name
            )));
        }
        let url = self.bridge_proxy_url(&proxy, proxy_url).await?;
        self.descriptor_for(&proxy, bridge, url)
    }

    fn descriptor_for(
        &self,
        proxy: &ProxyGrant,
        bridge: AgentId,
        proxy_url: String,
    ) -> ClientResult<BridgeDescriptorView> {
        let proxy_pin = klav_core::crypto::sandbox::proxy_pin(&proxy.public);
        let descriptor = BridgeDescriptor {
            account: self.account().account_id,
            proxy: proxy.id,
            bridge,
            proxy_pin,
            proxy_url: proxy_url.clone(),
        }
        .encode()
        .map_err(|e| ClientError::Invalid(format!("the bridge descriptor: {e}")))?;
        Ok(BridgeDescriptorView {
            bridge_id: bridge,
            proxy_id: proxy.id,
            proxy_url,
            proxy_pin: HEXLOWER.encode(&proxy_pin),
            descriptor,
        })
    }

    /// Checks `klav bridge pair` without changing anything: the bridge's
    /// identity and words, the account's proxy, the switch and where the
    /// bridge reaches the proxy.
    pub async fn prepare_bridge_pair(
        &mut self,
        pairing: &BridgePairing,
    ) -> ClientResult<PreparedBridgePair> {
        let name = pairing.name.trim();
        if !label_ok(name) {
            return Err(ClientError::Invalid(format!(
                "bridge name {name:?}: 1–{MAX_BRIDGE_LABEL} characters, with no spaces around it and no hidden characters"
            )));
        }
        let public_bytes = BASE64URL_NOPAD
            .decode(pairing.public_identity.trim().as_bytes())
            .map_err(|_| {
                ClientError::Invalid("the bridge's public identity is not base64url".into())
            })?;
        let public = PublicIdentity::decode(&public_bytes)
            .map_err(|e| ClientError::Invalid(format!("the bridge's public identity: {e}")))?;
        let pairing_code = klav_core::crypto::agent::pairing_code(&public);
        if !klav_core::crypto::agent::pairing_code_matches(&public, &pairing.words) {
            return Err(ClientError::Security(format!(
                "the pairing words of bridge {name:?} do not match its key; do not pair it"
            )));
        }
        let targets = target_names(&pairing.targets)?;
        let proxy = self.current_proxy().await?;
        if proxy.id == pairing.agent_id {
            return Err(ClientError::Invalid(
                "the bridge's ID is the proxy's: run `klav-bridge init --force` for a new identity"
                    .into(),
            ));
        }
        let registers = match self.agent_info(pairing.agent_id).await {
            Ok(info) => {
                if info.public_identity.as_bytes() != public_bytes.as_slice() {
                    return Err(ClientError::Security(format!(
                        "agent {} is registered with another key than the bridge's: do not pair it",
                        pairing.agent_id
                    )));
                }
                match info.status {
                    AgentStatus::Pending | AgentStatus::Active => false,
                    other => {
                        return Err(ClientError::Invalid(format!(
                            "bridge {:?} is {}: run `klav-bridge init --force` on its host for a new identity, then pair that one",
                            info.name,
                            other.as_str()
                        )));
                    }
                }
            }
            Err(ClientError::NotFound(_) | ClientError::Api { status: 404, .. }) => true,
            Err(e) => return Err(e),
        };
        if self.cache.revocations.contains_key(&pairing.agent_id) {
            return Err(ClientError::Security(format!(
                "agent {} was revoked from this device; it is never paired again",
                pairing.agent_id
            )));
        }
        let adds_targets = !targets.is_empty()
            && proxy
                .payload
                .as_ref()
                .is_some_and(|p| !p.profiles.is_empty());
        let mut warnings = Vec::new();
        let (turns_on, first) = if adds_targets {
            self.private_bridges_gate(proxy.payload.as_ref()).await?
        } else {
            let on = self.private_bridges_switch().await?;
            (!on, !on && self.may_hold_older_than_private_bridges().await)
        };
        if first {
            warnings.push(OLDER_CLIENTS_BRIDGES.to_owned());
        } else if turns_on {
            warnings.push(PRIVATE_BRIDGES_TURNS_ON.to_owned());
        }
        if !targets.is_empty() && !adds_targets {
            warnings.push(format!(
                "The proxy {:?} holds no profile yet, so its grant takes the bridge with its first bridge profile: `klav proxy grant --auth-none --bridge {name}/{} …` or `klav proxy grant ITEM --bridge {name}/{} --bridge-tls …`",
                proxy.name, targets[0], targets[0]
            ));
        }
        let proxy_url = self
            .bridge_proxy_url(&proxy, pairing.proxy_url.as_deref())
            .await?;
        Ok(PreparedBridgePair {
            view: BridgePairView {
                bridge_id: pairing.agent_id,
                name: name.to_owned(),
                pairing_code,
                proxy_id: proxy.id,
                proxy: proxy.name.clone(),
                proxy_url,
                registers,
                targets: if adds_targets { targets } else { Vec::new() },
                turns_private_bridges_on: turns_on,
                bridges_first: first,
                warnings,
            },
            pairing: pairing.clone(),
            public: Blob::new(public_bytes),
            adds_targets,
        })
    }

    /// Pairs the bridge [`Self::prepare_bridge_pair`] checked: turns the
    /// switch on if needed, registers the bridge if it is not yet, approves
    /// it with its keyless grant naming the proxy, adds its targets to the
    /// proxy's grant when that grant has profiles, and makes its
    /// descriptor. The caller asked for presence in between.
    pub async fn commit_bridge_pair(
        &mut self,
        prepared: PreparedBridgePair,
    ) -> ClientResult<BridgePairReport> {
        let PreparedBridgePair {
            view,
            pairing,
            public,
            adds_targets,
        } = prepared;
        if view.turns_private_bridges_on {
            self.turn_private_bridges_on().await?;
        }
        if view.registers {
            let _: RegisterAgentResponse = self
                .api
                .call(
                    reqwest::Method::POST,
                    "/v1/agents/register",
                    &RegisterAgent {
                        id: pairing.agent_id,
                        email: self.account().email.clone(),
                        name: view.name.clone(),
                        public_identity: public,
                        note: Some(PAIRING_NOTE.to_owned()),
                    },
                )
                .await?;
        }
        let bridge = self
            .approve_bridge(pairing.agent_id, Some(view.proxy_id), &pairing.words)
            .await?;
        let mut notes = Vec::new();
        let (grant, grant_error) = if adds_targets {
            let change = BridgeChange::Expose {
                bridge: pairing.agent_id,
                targets: view.targets.clone(),
                label: pairing.label.clone(),
            };
            match self
                .prepare_bridge_change(&change, PairingCheck::Typed(None))
                .await
            {
                Ok(p) => match self.commit_bridge_change(p).await {
                    Ok(r) if r.complete() => (Some(r), None),
                    Ok(r) => {
                        let why = r.failed.clone().unwrap_or_else(|| "not finished".into());
                        (Some(r), Some(why))
                    }
                    Err(e) => (None, Some(e.to_string())),
                },
                Err(e) => (None, Some(e.to_string())),
            }
        } else {
            (None, None)
        };
        if grant_error.is_some() {
            notes.push(format!(
                "The bridge is paired, but the proxy's grant does not list its targets yet: run `klav bridge expose {} {}`",
                view.name,
                view.targets.join(" ")
            ));
        }
        let proxy = self.current_proxy().await?;
        let descriptor = self.descriptor_for(&proxy, pairing.agent_id, view.proxy_url.clone())?;
        notes.push(format!(
            "On the bridge's host: klav-bridge pair --descriptor {}",
            descriptor.descriptor
        ));
        Ok(BridgePairReport {
            bridge,
            descriptor,
            grant,
            grant_error,
            notes,
        })
    }

    /// Checks a change to the proxy's grant for a bridge (ADR 0058 §2.1,
    /// §3.3) without signing. `check` is the proxy's words when its grant
    /// is its first.
    pub async fn prepare_bridge_change(
        &mut self,
        change: &BridgeChange,
        check: PairingCheck<'_>,
    ) -> ClientResult<PreparedBridgeChange> {
        let grant = self.current_proxy().await?;
        if let PairingCheck::Typed(words) = check {
            self.check_words(&grant, words)?;
        }
        let (mut request, _dropped) = self.held_request(&grant)?;
        let issuers_before = request.issuers.clone();
        let mut warnings = Vec::new();
        let mut profiles_removed = Vec::new();
        let mut items_removed = Vec::new();
        let mut profile_view = None;
        let bridge_id = match change {
            BridgeChange::Expose { bridge, .. }
            | BridgeChange::Unexpose { bridge, .. }
            | BridgeChange::Remove { bridge } => Some(*bridge),
            BridgeChange::AuthNone(spec) => Some(spec.bridge),
            BridgeChange::RemoveProfile { profile } => request
                .profiles
                .iter()
                .find(|p| &p.name == profile)
                .and_then(ProxyProfile::bridge_target)
                .map(|t| t.bridge()),
        };
        let entry_before =
            bridge_id.and_then(|id| request.bridges.iter().find(|b| b.agent_id == id).cloned());
        let listed = |id: AgentId, request: &ItemGrantRequest| {
            request
                .bridges
                .iter()
                .find(|b| b.agent_id == id)
                .cloned()
                .ok_or_else(|| {
                    ClientError::NotFound(format!(
                        "bridge {id} is not in the proxy {:?}'s grant",
                        grant.name
                    ))
                })
        };
        match change {
            BridgeChange::Expose {
                bridge,
                targets,
                label,
            } => {
                let targets = target_names(targets)?;
                if targets.is_empty() {
                    return Err(ClientError::Invalid(
                        "name at least one target to expose".into(),
                    ));
                }
                let first = grant.payload.is_none() && !grant.hosted;
                match expose_state(first, &request, *bridge, &targets) {
                    BridgeExposeState::NoProfileYet | BridgeExposeState::NoGrantYet => {
                        return Err(ClientError::Invalid(format!(
                            "the proxy {:?} holds no profile yet, and its grant lists bridges only with one: share one through the bridge first (`klav proxy grant --auth-none --bridge BRIDGE/{}` or `klav proxy grant ITEM --bridge BRIDGE/{} --bridge-tls …`)",
                            grant.name, targets[0], targets[0]
                        )));
                    }
                    BridgeExposeState::AlreadyListed => {
                        return Err(ClientError::Invalid(format!(
                            "the proxy's grant already lets the bridge serve {}",
                            targets.join(", ")
                        )));
                    }
                    BridgeExposeState::ListedWithoutCredential => {
                        return Err(ClientError::Invalid(format!(
                            "a target of {} already carries a profile without a credential: a target is reached with a credential or without one, so pick another target, or take that profile away first (`klav bridge unexpose`)",
                            targets.join(", ")
                        )));
                    }
                    BridgeExposeState::Widens => {}
                }
                let mut added = false;
                for t in &targets {
                    let target = BridgeTargetRef::new(*bridge, t)
                        .map_err(|e| ClientError::Invalid(e.to_string()))?;
                    added |= self
                        .ensure_bridge_target(
                            &grant,
                            &mut request,
                            &target,
                            label.as_deref(),
                            &mut warnings,
                        )
                        .await?;
                }
                if !added {
                    return Err(ClientError::Invalid(format!(
                        "the proxy's grant already lets the bridge serve {}",
                        targets.join(", ")
                    )));
                }
            }
            BridgeChange::Unexpose { bridge, targets } => {
                let entry = listed(*bridge, &request)?;
                let targets = target_names(targets)?;
                if let Some(t) = targets.iter().find(|t| !entry.serves(t)) {
                    return Err(ClientError::Invalid(format!(
                        "the proxy's grant does not let bridge {:?} serve {t}",
                        entry.label
                    )));
                }
                (profiles_removed, items_removed) =
                    strip_bridge(&mut request, *bridge, Some(&targets));
            }
            BridgeChange::Remove { bridge } => {
                listed(*bridge, &request)?;
                (profiles_removed, items_removed) = strip_bridge(&mut request, *bridge, None);
            }
            BridgeChange::AuthNone(spec) => {
                let (profile, rules, view) = auth_none_profile(spec)?;
                let target = profile.bridge_target().ok_or_else(|| {
                    ClientError::Invalid("the profile has no bridge target".into())
                })?;
                if let Some(other) = request
                    .profiles
                    .iter()
                    .find(|p| p.name == profile.name && !p.auth_none)
                {
                    return Err(ClientError::Invalid(format!(
                        "the profile {} belongs to a credential{}: pick another name, or take it away first with `klav proxy revoke`",
                        other.name,
                        other.item_id.map(|i| format!(" ({i})")).unwrap_or_default()
                    )));
                }
                if let Some(other) = request
                    .profiles
                    .iter()
                    .find(|p| !p.auth_none && p.bridge_target().as_ref() == Some(&target))
                {
                    return Err(ClientError::Invalid(format!(
                        "the target {target} already carries the credential profile {}: a target is reached with a credential or without one, so pick another target",
                        other.name
                    )));
                }
                self.ensure_bridge_target(&grant, &mut request, &target, None, &mut warnings)
                    .await?;
                // One profile per target without a credential: a new one
                // replaces the old one, its rules and its name alike.
                let replaced = strip_auth_none(&mut request, |p| {
                    p.name == profile.name || p.bridge_target().as_ref() == Some(&target)
                });
                for name in replaced.iter().filter(|n| **n != profile.name) {
                    profiles_removed.push(name.clone());
                }
                if matches!(spec.tls, BridgeTls::Off) {
                    warnings.push(format!(
                        "TLS none: what the sandbox sends to {target} and what it gets back cross the bridge's host and its network in plaintext (no credential of yours does). Use --bridge-tls verify or pinned-spki when the service speaks TLS"
                    ));
                }
                request.profiles.push(profile);
                request.policy.rules.extend(rules);
                profile_view = Some(view);
            }
            BridgeChange::RemoveProfile { profile } => {
                let found = request
                    .profiles
                    .iter()
                    .find(|p| &p.name == profile)
                    .ok_or_else(|| {
                        ClientError::NotFound(format!("the proxy has no profile {profile}"))
                    })?;
                if !found.auth_none {
                    return Err(ClientError::Invalid(format!(
                        "the profile {profile} carries a credential: take it away with `klav proxy revoke ITEM`"
                    )));
                }
                profiles_removed = strip_auth_none(&mut request, |p| &p.name == profile);
            }
        }
        // A grant without profiles lists no bridge (`klav-proto`): when
        // the last profile went, so do the bridges.
        if request.profiles.is_empty() && !request.bridges.is_empty() {
            warnings.push(format!(
                "The proxy keeps no profile, so its grant lists no bridge either: {} leave it (`klav bridge expose` adds them back with a profile)",
                request
                    .bridges
                    .iter()
                    .map(|b| format!("{:?}", b.label))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            request.bridges.clear();
        }
        ensure_value_denies(&mut request.policy);
        if !items_removed.is_empty() {
            warnings.push(format!(
                "{} credential{} stay{} with the proxy without a profile: the bridge never saw {} (the proxy terminated TLS). `klav proxy revoke ITEM` takes {} away and changes {}",
                items_removed.len(),
                if items_removed.len() == 1 { "" } else { "s" },
                if items_removed.len() == 1 { "s" } else { "" },
                if items_removed.len() == 1 { "its value" } else { "their values" },
                if items_removed.len() == 1 { "it" } else { "them" },
                if items_removed.len() == 1 { "its key" } else { "their keys" },
            ));
        }
        // An empty grant is never signed: the proxy would hold nothing,
        // which is revoking it.
        if request.items.is_empty() && request.profiles.is_empty() {
            return Err(ClientError::Invalid(format!(
                "that leaves the proxy {:?} with nothing to serve, which is taking the proxy away (`klav agent revoke`); to stop the bridge, revoke it (`klav bridge revoke`)",
                grant.name
            )));
        }
        let issuers_losing: Vec<String> = {
            let agents = self.agents().await.unwrap_or_default();
            issuers_before
                .iter()
                .filter(|before| {
                    let after = request
                        .issuers
                        .iter()
                        .find(|i| i.agent_id == before.agent_id);
                    after.is_none_or(|a| a.profiles.len() < before.profiles.len())
                })
                .map(|i| {
                    agents
                        .iter()
                        .find(|a| a.id == i.agent_id)
                        .map_or_else(|| i.agent_id.to_string(), |a| a.name.clone())
                })
                .collect()
        };
        if !issuers_losing.is_empty() {
            warnings.push(format!(
                "{} lose{} the profiles that go: their sandboxes can no longer use them",
                issuers_losing.join(", "),
                if issuers_losing.len() == 1 { "s" } else { "" }
            ));
        }
        let widens = change.widens();
        let (turns_on, first) = if widens {
            self.private_bridges_gate(grant.payload.as_ref()).await?
        } else {
            (false, false)
        };
        if first {
            warnings.push(OLDER_CLIENTS_BRIDGES.to_owned());
        } else if turns_on {
            warnings.push(PRIVATE_BRIDGES_TURNS_ON.to_owned());
        }
        check_candidate(&grant, &request)?;
        let entry_after =
            bridge_id.and_then(|id| request.bridges.iter().find(|b| b.agent_id == id).cloned());
        let view = BridgeChangeView {
            agent_id: grant.id,
            agent: grant.name.clone(),
            first: grant.payload.is_none() && !grant.hosted,
            pairing_code: grant.pairing_code.clone(),
            base_version: grant.payload.as_ref().map_or(0, |p| p.version),
            bridge_id,
            bridge: entry_after
                .as_ref()
                .or(entry_before.as_ref())
                .map(|e| e.label.clone()),
            targets_before: entry_before.map(|e| e.targets).unwrap_or_default(),
            targets_after: entry_after.map(|e| e.targets).unwrap_or_default(),
            profile: profile_view,
            profiles_removed,
            items_removed,
            issuers_losing,
            widens,
            turns_private_bridges_on: turns_on,
            bridges_first: first,
            warnings,
        };
        Ok(PreparedBridgeChange { view, request })
    }

    /// Signs the change [`Self::prepare_bridge_change`] checked. The caller
    /// asked for presence first when it widens.
    pub async fn commit_bridge_change(
        &mut self,
        prepared: PreparedBridgeChange,
    ) -> ClientResult<ItemGrantReport> {
        let PreparedBridgeChange { view, request } = prepared;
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

    /// [`BridgeExposeState`] of exposing `targets` of `bridge` in the
    /// account's proxy's grant: no presence, nothing changed.
    pub async fn bridge_expose_state(
        &mut self,
        bridge: AgentId,
        targets: &[String],
    ) -> ClientResult<BridgeExposeState> {
        let targets = target_names(targets)?;
        if targets.is_empty() {
            return Err(ClientError::Invalid(
                "name at least one target to expose".into(),
            ));
        }
        let grant = self.current_proxy().await?;
        let (request, _dropped) = self.held_request(&grant)?;
        let first = grant.payload.is_none() && !grant.hosted;
        Ok(expose_state(first, &request, bridge, &targets))
    }

    /// Revokes a bridge at once (no presence: it only takes access away),
    /// then takes it out of the proxy's grant with every profile through
    /// it. The revocation alone cuts it: the proxy reads it within 35 s
    /// (`gone_bridges`) or at the next call through it. Taking it out of
    /// the grant is best effort and said in the report when it fails.
    ///
    /// Only a private bridge of the account, as [`Self::bridges`] lists
    /// them (`klav bridge revoke` finds one the same way): the proxy or any
    /// other agent is refused before anything changes, since revoking one
    /// of those has its own preview (`klav agent revoke`).
    pub async fn revoke_bridge(&mut self, bridge: AgentId) -> ClientResult<BridgeRevokeReport> {
        if !self.bridges().await?.bridges.iter().any(|b| b.id == bridge) {
            return Err(ClientError::Invalid(format!(
                "{bridge} is not a private bridge of this account (`klav bridge ls` lists them); revoke another agent with `klav agent revoke`"
            )));
        }
        let revoke = self.revoke_agent(bridge, false).await?;
        let payload = self.current_proxy().await.ok().and_then(|p| p.payload);
        let listed = payload
            .as_ref()
            .is_some_and(|p| p.bridges.iter().any(|b| b.agent_id == bridge));
        let only_through_it = payload.as_ref().is_some_and(|p| {
            p.items.is_empty()
                && p.profiles
                    .iter()
                    .all(|x| x.bridge_target().is_some_and(|t| t.bridge() == bridge))
        });
        if !listed || only_through_it {
            return Ok(BridgeRevokeReport {
                revoke,
                change: None,
                grant: None,
                grant_error: None,
                grant_note: (listed && only_through_it).then(|| {
                    "the proxy's grant holds nothing but this bridge's profiles, and an empty grant is never signed: it still names the bridge, which the proxy now refuses as revoked. Share something else with the proxy, or take the proxy away (`klav agent revoke`)".to_owned()
                }),
            });
        }
        let change = BridgeChange::Remove { bridge };
        let (view, grant, grant_error) = match self
            .prepare_bridge_change(&change, PairingCheck::Typed(None))
            .await
        {
            Ok(prepared) => {
                let view = prepared.view().clone();
                match self.commit_bridge_change(prepared).await {
                    Ok(r) => {
                        let error = (!r.granted)
                            .then(|| r.failed.clone().unwrap_or_else(|| "not finished".into()));
                        (Some(view), Some(r), error)
                    }
                    Err(e) => (Some(view), None, Some(e.to_string())),
                }
            }
            Err(e) => (None, None, Some(e.to_string())),
        };
        Ok(BridgeRevokeReport {
            revoke,
            change: view,
            grant,
            grant_error,
            grant_note: None,
        })
    }
}

#[cfg(test)]
mod tests;
