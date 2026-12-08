//! Private bridges in the apps (ADR 0058 §5.1, layer 7): the account's
//! `private_bridges` switch, the bridges and what each serves, pairing one
//! (its `kbr1_` descriptor), the proxy's grant changes for a bridge
//! (targets, profiles without a credential), pausing through the agents'
//! pause, revoking, and, on a Mac through `klavd`, signing a local bridge's
//! `targets.json`.
//!
//! Every check is `klav-client`'s: the iPhone runs it on its own unlocked
//! account (`KlavCore`, after Face ID), the Mac through `klavd`
//! (`DaemonEngine`), which asks for Touch ID itself before anything that
//! widens. Pausing and revoking never ask. Nothing crossing is a secret:
//! names, targets, hosts, pins and the descriptor (account, proxy and
//! bridge IDs, the proxy's pin and address).

// Without `daemon` (the iOS slices), the engine's helpers are unused.
#![cfg_attr(not(feature = "daemon"), allow(dead_code))]

use klav_client::bridges::{
    AuthNoneSpec, BridgeChange, BridgeChangeView, BridgeDescriptorView, BridgeList,
    BridgePairReport, BridgePairView, BridgePairing, BridgeProfileView, BridgeRevokeReport,
    BridgeState, BridgeView,
};
use klav_client::item_grants::ItemGrantReport;
use klav_client::proxy_admin::PairingCheck;
use klav_core::bridge::BridgeTls;
use klav_proto::agent::BridgeProfileTarget;

use crate::error::{KlavError, KlavResult};
use crate::pause::agent_id;
use crate::{KlavCore, MasterPassword};

/// The account's private bridges switch (ADR 0058 §7).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PrivateBridgesInfo {
    /// `None`: the server is older than private bridges.
    pub on: Option<bool>,
    /// Turning it on needs «update every device first».
    pub needs_update_warning: bool,
}

/// Where a bridge stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum BridgeStateInfo {
    Pending,
    Active,
    Paused,
    Revoked,
    Denied,
}

impl From<BridgeState> for BridgeStateInfo {
    fn from(s: BridgeState) -> Self {
        match s {
            BridgeState::Pending => Self::Pending,
            BridgeState::Active => Self::Active,
            BridgeState::Paused => Self::Paused,
            BridgeState::Revoked => Self::Revoked,
            BridgeState::Denied => Self::Denied,
        }
    }
}

/// A profile of the proxy that goes through a bridge.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BridgeProfileInfo {
    pub profile: String,
    pub target: String,
    /// `http` or `postgres`.
    pub kind: String,
    /// `verify-full`, `pinned-spki` or `none`.
    pub tls: String,
    pub sni: Option<String>,
    /// No credential (`auth_none`).
    pub auth_none: bool,
    pub item_id: Option<String>,
    /// The nominal upstream (HTTP) or the database's host.
    pub host: String,
    pub request_timeout_secs: Option<u64>,
}

/// A private bridge of the account.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BridgeInfo {
    pub id: String,
    pub name: String,
    pub state: BridgeStateInfo,
    /// The 6 words of its key.
    pub pairing_words: String,
    /// The proxy its own grant names.
    pub proxy_id: Option<String>,
    pub proxy: Option<String>,
    /// Its label in the account proxy's grant.
    pub label: Option<String>,
    /// The account proxy's grant lists it (the proxy lets it attach).
    pub listed: bool,
    /// The targets that grant lets it serve.
    pub targets: Vec<String>,
    pub max_streams: Option<u16>,
    pub profiles: Vec<BridgeProfileInfo>,
    pub created_at_ms: i64,
    pub approved_at_ms: Option<i64>,
    pub revoked_at_ms: Option<i64>,
}

/// The account's bridges and its proxy.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BridgeListInfo {
    /// `None`: the server is older than private bridges.
    pub private_bridges: Option<bool>,
    pub proxy_id: Option<String>,
    pub proxy: Option<String>,
    /// Klav Cloud's proxy: it attaches at most 4 bridges at once.
    pub hosted: bool,
    pub bridges: Vec<BridgeInfo>,
    pub warnings: Vec<String>,
}

/// What `klav-bridge init` made, and the words the person compared (the
/// Mac app reads them from its own LaunchAgent's `init`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BridgePairInput {
    /// `bridge_agent_id`.
    pub agent_id: String,
    pub name: String,
    /// base64url of its public identity (`0x05`).
    pub public_identity: String,
    /// The 6 words.
    pub words: String,
    /// Targets the proxy's grant lets it serve now (empty: later).
    #[uniffi(default = [])]
    pub targets: Vec<String>,
    /// Its label in the proxy's grant (default: its name).
    #[uniffi(default = None)]
    pub label: Option<String>,
    /// `tls://host:port` (default: Klav Cloud's channel, or the issuers').
    #[uniffi(default = None)]
    pub proxy_url: Option<String>,
}

/// What a pairing will do, before presence.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BridgePairPreviewInfo {
    pub bridge_id: String,
    pub name: String,
    /// The words of the key the bridge brings.
    pub pairing_words: String,
    pub proxy_id: String,
    pub proxy: String,
    pub proxy_url: String,
    /// It registers the bridge with the account first.
    pub registers: bool,
    /// The targets the proxy's grant gets now.
    pub targets: Vec<String>,
    pub turns_private_bridges_on: bool,
    /// Needs «update every device first».
    pub needs_every_device_updated: bool,
    pub warnings: Vec<String>,
}

/// A bridge's `kbr1_` descriptor: no secret in it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BridgeDescriptorInfo {
    pub bridge_id: String,
    pub proxy_id: String,
    pub proxy_url: String,
    /// `SHA-256(SPKI)` of the proxy's key, hex.
    pub proxy_pin: String,
    /// `kbr1_…`, for `klav-bridge pair --descriptor`.
    pub descriptor: String,
}

/// What a pairing did.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BridgePairResultInfo {
    pub bridge_id: String,
    pub name: String,
    pub descriptor: BridgeDescriptorInfo,
    /// The proxy's grant got its targets.
    pub targets_added: bool,
    /// Why it did not, when targets were asked for.
    pub grant_error: Option<String>,
    pub notes: Vec<String>,
}

/// TLS the proxy runs toward a bridge target (ADR 0058 §3.1).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum BridgeTlsInput {
    /// Web PKI roots, `sni` checked.
    VerifyFull { sni: String },
    /// Only the leaf whose SPKI hashes to `spki_sha256_hex` (64 hex digits).
    PinnedSpki {
        sni: String,
        spki_sha256_hex: String,
    },
    /// Plaintext on the last hop: only without a credential.
    None,
}

fn bridge_tls(input: &BridgeTlsInput) -> KlavResult<BridgeTls> {
    Ok(match input {
        BridgeTlsInput::VerifyFull { sni } => BridgeTls::VerifyFull {
            sni: sni.trim().to_owned(),
        },
        BridgeTlsInput::PinnedSpki {
            sni,
            spki_sha256_hex,
        } => BridgeTls::PinnedSpki {
            sni: sni.trim().to_owned(),
            spki_sha256: data_pin(spki_sha256_hex)?,
        },
        BridgeTlsInput::None => BridgeTls::Off,
    })
}

/// 64 hex digits.
pub(crate) fn data_pin(hex: &str) -> KlavResult<[u8; 32]> {
    let hex = hex.trim();
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(KlavError::invalid(
            "a pinned SPKI is the SHA-256 of the leaf's SubjectPublicKeyInfo: 64 hex digits",
        ));
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)
            .map_err(|_| KlavError::invalid("not hex"))?;
    }
    Ok(out)
}

fn tls_input(tls: &BridgeTls) -> BridgeTlsInput {
    match tls {
        BridgeTls::VerifyFull { sni } => BridgeTlsInput::VerifyFull { sni: sni.clone() },
        BridgeTls::PinnedSpki { sni, spki_sha256 } => BridgeTlsInput::PinnedSpki {
            sni: sni.clone(),
            spki_sha256_hex: spki_sha256.iter().map(|b| format!("{b:02x}")).collect(),
        },
        BridgeTls::Off => BridgeTlsInput::None,
    }
}

/// A credentialed profile's bridge (`ProxyGrantSpecInput::bridge`): the
/// requests go to `target` of `bridge_id`, over `tls` (never `None` with a
/// credential: `klavd` refuses it before signing).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BridgeProfileInput {
    pub bridge_id: String,
    pub target: String,
    pub tls: BridgeTlsInput,
}

pub(crate) fn bridge_profile_target(input: &BridgeProfileInput) -> KlavResult<BridgeProfileTarget> {
    Ok(BridgeProfileTarget {
        bridge_agent_id: agent_id(&input.bridge_id)?,
        target: input.target.trim().to_owned(),
        tls: bridge_tls(&input.tls)?,
    })
}

pub(crate) fn bridge_profile_input(t: &BridgeProfileTarget) -> BridgeProfileInput {
    BridgeProfileInput {
        bridge_id: t.bridge_agent_id.to_string(),
        target: t.target.clone(),
        tls: tls_input(&t.tls),
    }
}

/// A profile with no credential through a bridge target (ADR 0058 §3.3).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AuthNoneProfileInput {
    pub profile: String,
    pub bridge_id: String,
    pub target: String,
    pub tls: BridgeTlsInput,
    /// The nominal `https://host[:port]`: the host the rules match, never
    /// dialed.
    pub upstream: String,
    pub methods: Vec<String>,
    pub path_prefixes: Vec<String>,
    #[uniffi(default = None)]
    pub rate_per_minute: Option<u32>,
    /// 1–600 s (`300` for a model).
    #[uniffi(default = None)]
    pub request_timeout_secs: Option<u64>,
}

/// A change to the proxy's grant for a bridge.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum BridgeChangeInput {
    /// More targets (asks for presence).
    Expose {
        bridge_id: String,
        targets: Vec<String>,
        label: Option<String>,
    },
    /// Fewer targets, with the profiles through them (never asks).
    Unexpose {
        bridge_id: String,
        targets: Vec<String>,
    },
    /// Out of the proxy's grant with every profile through it (never asks).
    Remove { bridge_id: String },
    /// A profile with no credential (asks for presence).
    AuthNone { profile: AuthNoneProfileInput },
    /// Takes a profile with no credential away (never asks).
    RemoveProfile { profile: String },
}

pub(crate) fn bridge_change(input: &BridgeChangeInput) -> KlavResult<BridgeChange> {
    let list = |l: &[String]| -> Vec<String> {
        l.iter()
            .map(|t| t.trim().to_owned())
            .filter(|t| !t.is_empty())
            .collect()
    };
    Ok(match input {
        BridgeChangeInput::Expose {
            bridge_id,
            targets,
            label,
        } => BridgeChange::Expose {
            bridge: agent_id(bridge_id)?,
            targets: list(targets),
            label: label.clone().filter(|l| !l.trim().is_empty()),
        },
        BridgeChangeInput::Unexpose { bridge_id, targets } => BridgeChange::Unexpose {
            bridge: agent_id(bridge_id)?,
            targets: list(targets),
        },
        BridgeChangeInput::Remove { bridge_id } => BridgeChange::Remove {
            bridge: agent_id(bridge_id)?,
        },
        BridgeChangeInput::AuthNone { profile } => BridgeChange::AuthNone(AuthNoneSpec {
            profile: profile.profile.trim().to_owned(),
            bridge: agent_id(&profile.bridge_id)?,
            target: profile.target.trim().to_owned(),
            tls: bridge_tls(&profile.tls)?,
            upstream: profile.upstream.trim().to_owned(),
            methods: list(&profile.methods),
            path_prefixes: list(&profile.path_prefixes),
            rate_per_minute: profile.rate_per_minute,
            request_timeout_secs: profile.request_timeout_secs,
        }),
        BridgeChangeInput::RemoveProfile { profile } => BridgeChange::RemoveProfile {
            profile: profile.trim().to_owned(),
        },
    })
}

/// What a bridge change will sign, before presence.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BridgeChangePreviewInfo {
    pub proxy_id: String,
    pub proxy: String,
    /// The proxy has no grant yet: compare `pairing_words` first.
    pub first: bool,
    pub pairing_words: String,
    pub base_version: u64,
    pub bridge_id: Option<String>,
    pub bridge: Option<String>,
    pub targets_before: Vec<String>,
    pub targets_after: Vec<String>,
    /// The profile with no credential it writes.
    pub profile: Option<String>,
    /// Its nominal host.
    pub profile_host: Option<String>,
    pub profiles_removed: Vec<String>,
    pub items_removed: Vec<String>,
    pub issuers_losing: Vec<String>,
    /// It asks for presence.
    pub widens: bool,
    pub turns_private_bridges_on: bool,
    pub needs_every_device_updated: bool,
    pub warnings: Vec<String>,
}

/// What a bridge change did.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BridgeChangeResultInfo {
    pub granted: bool,
    pub complete: bool,
    pub grant_version: u64,
    pub failed: Option<String>,
}

/// What revoking a bridge did.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BridgeRevokeInfo {
    pub bridge_id: String,
    /// The bridge is revoked (the proxy cuts it within 35 s).
    pub revoked: bool,
    /// The proxy's grant no longer lists it.
    pub removed_from_grant: bool,
    pub profiles_removed: Vec<String>,
    /// Why the proxy's grant still lists it.
    pub grant_error: Option<String>,
    /// Why the proxy's grant was left as it was on purpose (it held only
    /// this bridge's profiles: an empty grant is never signed).
    pub grant_note: Option<String>,
}

/// `targets.json.mac` for a Mac's bridge LaunchAgent. Only the Mac's
/// `DaemonEngine` gives it.
#[cfg(feature = "daemon")]
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BridgeTargetsMacInfo {
    /// The 33 bytes of `targets.json.mac`.
    pub mac: Vec<u8>,
    /// The enabled targets the prompt named (`name (address)`).
    pub targets: Vec<String>,
}

fn text(s: &str) -> String {
    klav_core::text::shown(s, 120)
}

fn profile_info(p: &BridgeProfileView) -> BridgeProfileInfo {
    BridgeProfileInfo {
        profile: p.profile.clone(),
        target: p.target.clone(),
        kind: p.kind.clone(),
        tls: p.tls.clone(),
        sni: p.sni.clone(),
        auth_none: p.auth_none,
        item_id: p.item_id.map(|i| i.to_string()),
        host: p.host.clone(),
        request_timeout_secs: p.request_timeout_secs,
    }
}

fn bridge_info(b: &BridgeView) -> BridgeInfo {
    BridgeInfo {
        id: b.id.to_string(),
        name: text(&b.name),
        state: b.state.into(),
        pairing_words: b.pairing_code.clone(),
        proxy_id: b.proxy_id.map(|p| p.to_string()),
        proxy: b.proxy.as_deref().map(text),
        label: b.label.as_deref().map(text),
        listed: b.listed,
        targets: b.targets.clone(),
        max_streams: b.max_streams,
        profiles: b.profiles.iter().map(profile_info).collect(),
        created_at_ms: b.created_at,
        approved_at_ms: b.approved_at,
        revoked_at_ms: b.revoked_at,
    }
}

pub(crate) fn list_info(l: &BridgeList) -> BridgeListInfo {
    BridgeListInfo {
        private_bridges: l.private_bridges,
        proxy_id: l.proxy_id.map(|p| p.to_string()),
        proxy: l.proxy.as_deref().map(text),
        hosted: l.hosted,
        bridges: l.bridges.iter().map(bridge_info).collect(),
        warnings: l.warnings.clone(),
    }
}

pub(crate) fn pairing(input: &BridgePairInput) -> KlavResult<BridgePairing> {
    Ok(BridgePairing {
        agent_id: agent_id(&input.agent_id)?,
        name: input.name.trim().to_owned(),
        public_identity: input.public_identity.trim().to_owned(),
        words: input.words.clone(),
        targets: input
            .targets
            .iter()
            .map(|t| t.trim().to_owned())
            .filter(|t| !t.is_empty())
            .collect(),
        label: input.label.clone().filter(|l| !l.trim().is_empty()),
        proxy_url: input.proxy_url.clone().filter(|u| !u.trim().is_empty()),
    })
}

pub(crate) fn pair_preview_info(v: &BridgePairView) -> BridgePairPreviewInfo {
    BridgePairPreviewInfo {
        bridge_id: v.bridge_id.to_string(),
        name: text(&v.name),
        pairing_words: v.pairing_code.clone(),
        proxy_id: v.proxy_id.to_string(),
        proxy: text(&v.proxy),
        proxy_url: v.proxy_url.clone(),
        registers: v.registers,
        targets: v.targets.clone(),
        turns_private_bridges_on: v.turns_private_bridges_on,
        needs_every_device_updated: v.bridges_first,
        warnings: v.warnings.clone(),
    }
}

pub(crate) fn descriptor_info(d: &BridgeDescriptorView) -> BridgeDescriptorInfo {
    BridgeDescriptorInfo {
        bridge_id: d.bridge_id.to_string(),
        proxy_id: d.proxy_id.to_string(),
        proxy_url: d.proxy_url.clone(),
        proxy_pin: d.proxy_pin.clone(),
        descriptor: d.descriptor.clone(),
    }
}

pub(crate) fn pair_result_info(r: &BridgePairReport) -> BridgePairResultInfo {
    BridgePairResultInfo {
        bridge_id: r.bridge.id.to_string(),
        name: text(&r.bridge.name),
        descriptor: descriptor_info(&r.descriptor),
        targets_added: r.grant.as_ref().is_some_and(ItemGrantReport::complete),
        grant_error: r.grant_error.clone(),
        notes: r.notes.clone(),
    }
}

pub(crate) fn change_preview_info(v: &BridgeChangeView) -> BridgeChangePreviewInfo {
    BridgeChangePreviewInfo {
        proxy_id: v.agent_id.to_string(),
        proxy: text(&v.agent),
        first: v.first,
        pairing_words: v.pairing_code.clone(),
        base_version: v.base_version,
        bridge_id: v.bridge_id.map(|b| b.to_string()),
        bridge: v.bridge.as_deref().map(text),
        targets_before: v.targets_before.clone(),
        targets_after: v.targets_after.clone(),
        profile: v.profile.as_ref().map(|p| p.profile.name.clone()),
        profile_host: v
            .profile
            .as_ref()
            .and_then(|p| p.profile.upstream_host())
            .map(|(h, _)| h),
        profiles_removed: v.profiles_removed.clone(),
        items_removed: v.items_removed.iter().map(ToString::to_string).collect(),
        issuers_losing: v.issuers_losing.iter().map(|i| text(i)).collect(),
        widens: v.widens,
        turns_private_bridges_on: v.turns_private_bridges_on,
        needs_every_device_updated: v.bridges_first,
        warnings: v.warnings.clone(),
    }
}

pub(crate) fn change_result_info(r: &ItemGrantReport) -> BridgeChangeResultInfo {
    BridgeChangeResultInfo {
        granted: r.granted,
        complete: r.complete(),
        grant_version: r.agent.grant.as_ref().map_or(0, |g| g.version),
        failed: r.failed.clone(),
    }
}

pub(crate) fn revoke_info(r: &BridgeRevokeReport) -> BridgeRevokeInfo {
    BridgeRevokeInfo {
        bridge_id: r.revoke.agent.id.to_string(),
        revoked: r.revoke.agent.status == klav_proto::agent::AgentStatus::Revoked,
        removed_from_grant: r.grant.as_ref().is_some_and(|g| g.granted),
        profiles_removed: r
            .change
            .as_ref()
            .map(|c| c.profiles_removed.clone())
            .unwrap_or_default(),
        grant_error: r.grant_error.clone(),
        grant_note: r.grant_note.clone(),
    }
}

/// The iPhone (and the Mac without `klavd`): the same checks on this
/// device's unlocked account. The app checks Face ID before what widens
/// (pairing, the switch, `apply_bridge_change` when the preview's
/// `widens`); pausing (`pause_agents`) and revoking never ask.
#[uniffi::export]
impl KlavCore {
    /// The account's private bridges switch (ADR 0058 §7).
    pub fn private_bridges(&self) -> KlavResult<PrivateBridgesInfo> {
        self.with(|u| {
            let on = self.runtime.block_on(u.private_bridges_state())?;
            let needs_update_warning = on == Some(false)
                && self
                    .runtime
                    .block_on(u.may_hold_older_than_private_bridges());
            Ok(PrivateBridgesInfo {
                on,
                needs_update_warning,
            })
        })
    }

    /// Turns the account's private bridges on, after «update every device
    /// first» when the info says so (checked again here). Nothing turns
    /// it off.
    pub fn turn_private_bridges_on(&self, every_device_updated: bool) -> KlavResult<bool> {
        self.with(|u| {
            match self.runtime.block_on(u.private_bridges_state())? {
                None => {
                    return Err(KlavError::invalid(
                        "this Klav server is older than private bridges: update the server first",
                    ));
                }
                Some(true) => return Ok(true),
                Some(false) => {}
            }
            if !every_device_updated
                && self
                    .runtime
                    .block_on(u.may_hold_older_than_private_bridges())
            {
                return Err(KlavError::invalid(
                    klav_client::bridges::OLDER_CLIENTS_BRIDGES,
                ));
            }
            Ok(self
                .runtime
                .block_on(u.turn_private_bridges_on())?
                .private_bridges)
        })
    }

    /// The account's bridges, their proxy, targets, profiles and state.
    pub fn bridges(&self) -> KlavResult<BridgeListInfo> {
        self.with(|u| Ok(list_info(&self.runtime.block_on(u.bridges())?)))
    }

    /// What pairing a bridge would do: the words of the key it brings
    /// (refused when `input.words` do not match it), the proxy and where
    /// the bridge reaches it. Changes nothing.
    pub fn bridge_pair_preview(&self, input: BridgePairInput) -> KlavResult<BridgePairPreviewInfo> {
        let pairing = pairing(&input)?;
        self.with(|u| {
            let prepared = self.runtime.block_on(u.prepare_bridge_pair(&pairing))?;
            Ok(pair_preview_info(prepared.view()))
        })
    }

    /// Pairs the bridge (after Face ID): registers it if needed, approves
    /// it for the account's proxy, adds its targets when the proxy holds a
    /// profile, and answers its descriptor.
    pub fn pair_bridge(
        &self,
        input: BridgePairInput,
        every_device_updated: bool,
    ) -> KlavResult<BridgePairResultInfo> {
        let pairing = pairing(&input)?;
        self.with(|u| {
            let prepared = self.runtime.block_on(u.prepare_bridge_pair(&pairing))?;
            prepared.require_updated_devices(every_device_updated)?;
            let report = self.runtime.block_on(u.commit_bridge_pair(prepared))?;
            Ok(pair_result_info(&report))
        })
    }

    /// A paired bridge's descriptor again. Changes nothing.
    pub fn bridge_descriptor(
        &self,
        bridge_id: String,
        proxy_url: Option<String>,
    ) -> KlavResult<BridgeDescriptorInfo> {
        let id = agent_id(&bridge_id)?;
        self.with(|u| {
            let d = self
                .runtime
                .block_on(u.bridge_descriptor(id, proxy_url.as_deref()))?;
            Ok(descriptor_info(&d))
        })
    }

    /// What a bridge change would sign. Changes nothing.
    pub fn bridge_change_preview(
        &self,
        change: BridgeChangeInput,
    ) -> KlavResult<BridgeChangePreviewInfo> {
        let change = bridge_change(&change)?;
        self.with(|u| {
            let prepared = self
                .runtime
                .block_on(u.prepare_bridge_change(&change, PairingCheck::InPrompt))?;
            Ok(change_preview_info(prepared.view()))
        })
    }

    /// Signs a bridge change as the preview showed: refused if the
    /// proxy's grant version changed, or, with no grant yet, unless
    /// `shown_words` are its words. The app checks Face ID first when the
    /// preview `widens`.
    pub fn apply_bridge_change(
        &self,
        change: BridgeChangeInput,
        base_version: u64,
        every_device_updated: bool,
        shown_words: Option<String>,
    ) -> KlavResult<BridgeChangeResultInfo> {
        let change = bridge_change(&change)?;
        self.with(|u| {
            let prepared = self.runtime.block_on(
                u.prepare_bridge_change(&change, PairingCheck::Typed(shown_words.as_deref())),
            )?;
            if prepared.view().base_version != base_version {
                return Err(KlavError::invalid(
                    "the proxy's grant changed since it was shown: look at it again",
                ));
            }
            prepared.require_updated_devices(every_device_updated)?;
            let report = self.runtime.block_on(u.commit_bridge_change(prepared))?;
            Ok(change_result_info(&report))
        })
    }

    /// Revokes a bridge now and takes it out of the proxy's grant. No
    /// Face ID: it only takes access away.
    pub fn revoke_bridge(&self, bridge_id: String) -> KlavResult<BridgeRevokeInfo> {
        let id = agent_id(&bridge_id)?;
        self.with(|u| Ok(revoke_info(&self.runtime.block_on(u.revoke_bridge(id))?)))
    }

    /// `pair_bridge` with the master password, where there is no Face ID:
    /// a wrong one is `WrongCredentials` and nothing is signed.
    pub fn pair_bridge_with_password(
        &self,
        input: BridgePairInput,
        every_device_updated: bool,
        password: String,
    ) -> KlavResult<BridgePairResultInfo> {
        let password = zeroize::Zeroizing::new(password);
        klav_client::unlock_with_password(&self.home, &MasterPassword::new(password.as_str()))
            .map(drop)?;
        self.pair_bridge(input, every_device_updated)
    }
}

#[cfg(feature = "daemon")]
mod engine {
    use klav_client::bridges::{
        BridgeChangeView, BridgeDescriptorView, BridgeList, BridgePairReport, BridgePairView,
        BridgeRevokeReport,
    };
    use klav_client::item_grants::ItemGrantReport;
    use klav_client::ops::SecretText;
    use klav_daemon::protocol::Request;

    use super::{
        BridgeChangeInput, BridgeChangePreviewInfo, BridgeChangeResultInfo, BridgeDescriptorInfo,
        BridgeListInfo, BridgePairInput, BridgePairPreviewInfo, BridgePairResultInfo,
        BridgeRevokeInfo, BridgeTargetsMacInfo, PrivateBridgesInfo, bridge_change,
        change_preview_info, change_result_info, descriptor_info, list_info, pair_preview_info,
        pair_result_info, pairing, revoke_info,
    };
    use crate::daemon::DaemonEngine;
    use crate::error::{KlavError, KlavResult};
    use crate::pause::agent_id;

    /// A `klavd` older than private bridges.
    fn update_klavd() -> KlavError {
        KlavError::NotSupported {
            message: "The klavd running is older than private bridges. Update Klav, or use `klav bridge` in the terminal.".into(),
        }
    }

    #[uniffi::export]
    impl DaemonEngine {
        /// The account's private bridges switch (ADR 0058 §7).
        pub fn private_bridges(&self) -> KlavResult<PrivateBridgesInfo> {
            let on: Option<bool> = self
                .call_new::<Option<bool>>(Request::PrivateBridges)?
                .flatten();
            let needs_update_warning = on == Some(false)
                && self
                    .call_new::<bool>(Request::PrivateBridgesOlder)?
                    .unwrap_or(true);
            Ok(PrivateBridgesInfo {
                on,
                needs_update_warning,
            })
        }

        /// Turns the account's private bridges on: `klavd` checks again
        /// and asks for Touch ID unless `password`. Nothing turns it off.
        pub fn turn_private_bridges_on_with_password(
            &self,
            every_device_updated: bool,
            password: Option<String>,
        ) -> KlavResult<bool> {
            self.call_new(Request::PrivateBridgesOn {
                every_device_updated,
                password: password.map(SecretText::new),
            })?
            .ok_or_else(update_klavd)
        }

        /// The account's bridges, their proxy, targets, profiles and state.
        pub fn bridges(&self) -> KlavResult<BridgeListInfo> {
            let list: Option<BridgeList> = self.call_new(Request::Bridges)?;
            list.as_ref().map(list_info).ok_or_else(update_klavd)
        }

        /// What pairing a bridge would do. Changes nothing.
        pub fn bridge_pair_preview(
            &self,
            input: BridgePairInput,
        ) -> KlavResult<BridgePairPreviewInfo> {
            let view: Option<BridgePairView> = self.call_new(Request::BridgePairPreview {
                pairing: pairing(&input)?,
            })?;
            view.as_ref()
                .map(pair_preview_info)
                .ok_or_else(update_klavd)
        }

        /// Pairs the bridge: `klavd` checks the words again and asks for
        /// Touch ID (or takes `password`), naming the bridge, its words and
        /// the proxy.
        pub fn pair_bridge_with_password(
            &self,
            input: BridgePairInput,
            every_device_updated: bool,
            password: Option<String>,
        ) -> KlavResult<BridgePairResultInfo> {
            let report: Option<BridgePairReport> = self.call_new(Request::BridgePair {
                pairing: pairing(&input)?,
                every_device_updated,
                password: password.map(SecretText::new),
            })?;
            report
                .as_ref()
                .map(pair_result_info)
                .ok_or_else(update_klavd)
        }

        /// A paired bridge's descriptor again. Changes nothing.
        pub fn bridge_descriptor(
            &self,
            bridge_id: String,
            proxy_url: Option<String>,
        ) -> KlavResult<BridgeDescriptorInfo> {
            let d: Option<BridgeDescriptorView> = self.call_new(Request::BridgeDescriptor {
                bridge: agent_id(&bridge_id)?,
                proxy_url,
            })?;
            d.as_ref().map(descriptor_info).ok_or_else(update_klavd)
        }

        /// What a bridge change would sign. Changes nothing.
        pub fn bridge_change_preview(
            &self,
            change: BridgeChangeInput,
        ) -> KlavResult<BridgeChangePreviewInfo> {
            let view: Option<BridgeChangeView> = self.call_new(Request::BridgeChangePreview {
                change: bridge_change(&change)?,
            })?;
            view.as_ref()
                .map(change_preview_info)
                .ok_or_else(update_klavd)
        }

        /// Signs a bridge change as the preview showed: `klavd` builds it
        /// again, refuses if the proxy's grant version (or, with none yet,
        /// its words) changed, and asks for Touch ID only when it widens.
        pub fn apply_bridge_change_with_password(
            &self,
            change: BridgeChangeInput,
            base_version: u64,
            every_device_updated: bool,
            shown_words: Option<String>,
            password: Option<String>,
        ) -> KlavResult<BridgeChangeResultInfo> {
            let report: Option<ItemGrantReport> = self.call_new(Request::BridgeChangeApply {
                change: bridge_change(&change)?,
                base_version,
                every_device_updated,
                shown_words,
                password: password.map(SecretText::new),
            })?;
            report
                .as_ref()
                .map(change_result_info)
                .ok_or_else(update_klavd)
        }

        /// Revokes a bridge now and takes it out of the proxy's grant. No
        /// Touch ID.
        pub fn revoke_bridge(&self, bridge_id: String) -> KlavResult<BridgeRevokeInfo> {
            let report: Option<BridgeRevokeReport> = self.call_new(Request::BridgeRevoke {
                bridge: agent_id(&bridge_id)?,
            })?;
            report.as_ref().map(revoke_info).ok_or_else(update_klavd)
        }

        /// Signs the exact bytes of the LaunchAgent bridge's
        /// `targets.json` with this Mac's bridge key (ADR 0058 §3.2):
        /// `klavd` asks for Touch ID naming each enabled target and its
        /// address, unless `previous_json` and `previous_mac` are the file
        /// it replaces and its MAC, and the new file only takes targets
        /// away (ADR 0058 §3.3). The app writes `mac` as
        /// `targets.json.mac`.
        pub fn sign_bridge_targets_with_password(
            &self,
            targets_json: String,
            previous_json: Option<String>,
            previous_mac: Option<Vec<u8>>,
            password: Option<String>,
        ) -> KlavResult<BridgeTargetsMacInfo> {
            let previous = match (previous_json, previous_mac) {
                (Some(targets_json), Some(mac)) => Some(klav_daemon::protocol::SignedTargets {
                    targets_json,
                    mac: klav_proto::Blob::new(mac),
                }),
                _ => None,
            };
            let signed: Option<klav_daemon::protocol::BridgeTargetsMac> =
                self.call_new(Request::BridgeTargetsMac {
                    targets_json,
                    previous,
                    password: password.map(SecretText::new),
                })?;
            signed
                .map(|s| BridgeTargetsMacInfo {
                    mac: s.mac.as_bytes().to_vec(),
                    targets: s.targets,
                })
                .ok_or_else(update_klavd)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_inputs_round_trip_and_pins_are_64_hex_digits() {
        let hex = "0f".repeat(32);
        let pinned = BridgeTlsInput::PinnedSpki {
            sni: " api.lan ".into(),
            spki_sha256_hex: hex.clone(),
        };
        let tls = bridge_tls(&pinned).expect("pinned");
        assert_eq!(
            tls,
            BridgeTls::PinnedSpki {
                sni: "api.lan".into(),
                spki_sha256: [0x0f; 32]
            }
        );
        assert_eq!(
            tls_input(&tls),
            BridgeTlsInput::PinnedSpki {
                sni: "api.lan".into(),
                spki_sha256_hex: hex
            }
        );
        assert!(data_pin("0f").is_err());
        assert!(data_pin(&"zz".repeat(32)).is_err());
        assert_eq!(
            bridge_tls(&BridgeTlsInput::None).expect("none"),
            BridgeTls::Off
        );
    }

    #[test]
    fn changes_from_the_apps_are_the_clis() {
        let id = klav_core::ids::AgentId::generate();
        let change = bridge_change(&BridgeChangeInput::AuthNone {
            profile: AuthNoneProfileInput {
                profile: " qwen4 ".into(),
                bridge_id: id.to_string(),
                target: "qwen4".into(),
                tls: BridgeTlsInput::None,
                upstream: "https://qwen4.lan".into(),
                methods: vec!["POST".into(), " ".into()],
                path_prefixes: vec!["/v1".into()],
                rate_per_minute: None,
                request_timeout_secs: Some(300),
            },
        })
        .expect("change");
        let BridgeChange::AuthNone(spec) = &change else {
            panic!("auth_none");
        };
        assert_eq!(spec.profile, "qwen4");
        assert_eq!(spec.methods, ["POST"]);
        assert!(change.widens());
        assert!(
            !bridge_change(&BridgeChangeInput::Remove {
                bridge_id: id.to_string()
            })
            .expect("remove")
            .widens()
        );
        assert!(
            bridge_change(&BridgeChangeInput::Remove {
                bridge_id: "nope".into()
            })
            .is_err()
        );
    }

    #[test]
    fn a_pairing_from_the_app_trims_what_it_carries() {
        let id = klav_core::ids::AgentId::generate();
        let p = pairing(&BridgePairInput {
            agent_id: format!(" {id} "),
            name: " home-lan ".into(),
            public_identity: " abc ".into(),
            words: "a b c d e f".into(),
            targets: vec![" qwen4".into(), String::new()],
            label: Some(" ".into()),
            proxy_url: None,
        })
        .expect("pairing");
        assert_eq!(p.agent_id, id);
        assert_eq!(p.name, "home-lan");
        assert_eq!(p.public_identity, "abc");
        assert_eq!(p.targets, ["qwen4"]);
        assert!(p.label.is_none());
    }
}
