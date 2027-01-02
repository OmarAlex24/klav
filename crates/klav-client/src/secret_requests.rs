//! Agent secret requests as the person sees and fulfills them (ADR 0046).
//!
//! Each pending request carries an HPKE-encrypted proposal (`proposal_blob`,
//! kind `0x25`, spec §13.14) sealed to the account's X25519 identity. This
//! module opens it locally, checks its SHA-256 digest against the server's
//! `proposal_digest`, validates `setup_url` (T235), resolves existing item
//! metadata from the person's own vault in `update` mode (never trusting an
//! agent's label), keeps agent-suggested `login` URLs unchecked by default
//! (T234), enforces T236 when saving outside the asking agent's grant
//! (`in_grant: false`, omitting `vault_id`/`project_id`/`item_id`), and signs
//! the decision with `klav/v1/sig/secret-request-decision`.
//!
//! A request a credential proxy raises on behalf of one of its sandboxes
//! (ADR 0053 §3) is shown with the sandbox as this device's verified audit
//! chain has it (label, issuer, whether it still lives), never the server's
//! copy (T299). Its sealed proposal must name that same sandbox, or the card
//! refuses it (layer 4). The card refuses a profile name the proxy already
//! has and offers `<name>-2` (Q7, T300), and may attach the new base-URL
//! profile to the live sandbox that asked (`attach_sandbox`, Q6). With that
//! attach, the person may also add the profile to the issuer that started the
//! sandbox, for its future ones (`future_sandboxes`, ADR 0068 §4).
//!
//! The person may also answer with something they have, an item of their
//! vault or a profile of the proxy, instead of typing a value (ADR 0068 §8):
//! see [`crate::proxy_access`].

use std::collections::{HashMap, HashSet};

use klav_core::crypto::agent::{
    self, SecretRequestDecisionToSign, sign_secret_request_decision, verify_secret_request_decision,
};
use klav_core::crypto::identity::PublicIdentity;
use klav_core::crypto::sign::{SIGNATURE_LEN, Signature};
use klav_core::ids::{AccountId, AgentId, ItemId, ProjectId, SandboxId, SecretRequestId, VaultId};
use klav_core::model::environment::is_production_name;
use klav_core::model::item::{FieldKind, ItemKind, validate_field_name};
use klav_core::model::reference::{Reference, Selector};
use klav_core::permission_request::PermissionRequestProposal;
use klav_core::secret_request::{
    EnvLinkDecision, EnvLinkProposal, ProxyProposal, SECRET_REQUEST_FORMAT_VERSION,
    SecretRequestDecision, SecretRequestMode, SecretRequestProposal, SecretRequestStatus,
    validate_setup_url,
};
use klav_proto::Blob;
use klav_proto::agent::AgentStatus;
use klav_proto::secret_request::{
    DecideSecretRequest, SecretRequestInfo, SecretRequestList, SecretRequestState,
};
use reqwest::Method;
use serde::{Deserialize, Serialize};

use crate::api::Body;
use crate::audit::{AuditRead, Download, SandboxRecord};
use crate::error::{ClientError, ClientResult};
use crate::issuers::MAX_ISSUER_PROFILES;
use crate::ops::{FieldInput, ItemPatch, NewItem, SecretText};
use crate::permission_requests::PermissionsCard;
use crate::proxy_access::{ExistingItemChoice, ExistingProxyProfile, ProxyIssuerChoice};
use crate::proxy_admin::{PairingCheck, ProxyCredentialSpec};
use crate::sandboxes::SandboxStatus;
use crate::session::{ItemSummary, SessionRead, Unlocked, now_ms};

/// The sandbox a credential proxy asked for (ADR 0053 §3.3), as this
/// device's verified audit chain shows it: never the server's copy (T299).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretRequestSandbox {
    /// The sandbox.
    pub sandbox_id: SandboxId,
    /// Its label, as the proxy signed it in `sandbox.issued`: the issuer's
    /// text, shown "according to the proxy" (risk 123).
    pub label: String,
    /// The issuer that started it, as the proxy signed it.
    pub issuer_id: AgentId,
    /// The issuer's name, as the server lists it (absent when it no longer
    /// does).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Where it stands, by the chain and this device's clock.
    pub status: SandboxStatus,
    /// Whether it still lives: only then may the card attach a profile.
    pub live: bool,
    /// When it expires, as the proxy signed it (Unix ms).
    pub expires_at: i64,
}

/// Validated `setup_url` surfaced on a [`SecretRequestCard`] (T235).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretRequestSetupUrl {
    /// Canonical `https://…` URL.
    pub url: String,
    /// Lowercase ASCII host to display prominently in the warning banner.
    pub host: String,
    /// `true` when any label starts with `xn--` (IDN homograph cue).
    pub has_punycode: bool,
}

/// An `env_link` proposal as this device's vault resolves it on the card
/// (ADR 0054 §3): whether the environment exists in the proposed project,
/// and whether linking there is protected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretRequestEnvLink {
    /// Target environment item name.
    pub environment: String,
    /// Target variable name.
    pub variable: String,
    /// The environment item already exists in the proposed project.
    pub exists: bool,
    /// ADR 0032's effective protection (`production`/`prod` fail closed
    /// when the environment does not exist yet).
    pub protected: bool,
}

/// A secret request as the person sees it (CLI, `klavd`, Mac, iOS, extension).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretRequestCard {
    /// Request ID.
    pub id: SecretRequestId,
    /// Lifecycle state on the server.
    pub status: SecretRequestState,
    /// Asking agent ID.
    pub agent_id: AgentId,
    /// Asking agent name.
    pub agent: String,
    /// `create` or `update`.
    pub mode: SecretRequestMode,
    /// Target item ID in `update` mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_item_id: Option<ItemId>,
    /// `klav://Vault/Project/Title` resolved from this device's own vault in
    /// `update` mode (never taken from the agent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_reference: Option<String>,
    /// Existing item title from this device's vault in `update` mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_title: Option<String>,
    /// Existing item kind from this device's vault in `update` mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_kind: Option<ItemKind>,
    /// Plaintext reason supplied by the agent.
    pub reason: String,
    /// Created at (Unix ms).
    pub created_at: i64,
    /// Expires at (Unix ms).
    pub expires_at: i64,
    /// Decided at (Unix ms), if decided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<i64>,
    /// Lowercase hex SHA-256 of the canonical proposal JSON (ADR 0030 §5):
    /// passed back when fulfilling or denying so nothing is signed if the
    /// server swaps the proposal.
    pub proposal_digest: String,
    /// Decrypted and validated proposal (present while pending and valid).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal: Option<SecretRequestProposal>,
    /// The proposal's environment link as this device's vault resolves it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_link: Option<SecretRequestEnvLink>,
    /// Why a pending proposal could not be opened or validated (refuses
    /// fulfillment while set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal_error: Option<String>,
    /// Validated `setup_url` with host and punycode cue (T235).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup_url: Option<SecretRequestSetupUrl>,
    /// Projects currently in the asking agent's verified grant, so the UI can
    /// tell the person whether their chosen destination is `in_grant`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub agent_projects: Vec<(VaultId, ProjectId)>,
    /// Verified decision once fulfilled or denied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<SecretRequestDecision>,
    /// The server says a credential proxy raised this request on behalf of
    /// this sandbox (ADR 0053 §3.2): the card shows the "From a sandbox"
    /// badge. Absent for every other request and from an older `klavd`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_id: Option<SandboxId>,
    /// With `sandbox_id`: that sandbox as this device's verified chain
    /// shows it. Absent when the chain could not be checked or does not
    /// show it, and then a pending card has a `proposal_error`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<SecretRequestSandbox>,
    /// A sandbox's proposal names a profile the proxy already has: the
    /// card refuses that name (Q7, T300) and offers
    /// [`Self::proxy_profile_suggested`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub proxy_profile_taken: bool,
    /// With `proxy_profile_taken`: the first free `<name>-N`, the name the
    /// proxy grant uses unless the person picks another free one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_profile_suggested: Option<String>,
    /// With `proxy_profile_taken`: the issuers whose sandboxes use the
    /// existing profile of that name (their names), which a grant under it
    /// would re-point.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proxy_issuers_keeping: Vec<String>,
    /// The card may offer "Also let this sandbox use it now" (Q6 (a)): a
    /// sandbox's pending request, the sandbox still live, a base-URL proxy
    /// proposal, and the account's credential proxy is the one that asked.
    /// Unchecked by default.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub attach_available: bool,
    /// The card may offer "Also for its future sandboxes" (ADR 0068 §4),
    /// under the attach: `attach_available`, and the sandbox's issuer is
    /// still one of the proxy's signed grant, with room for a profile.
    /// Unchecked by default.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub future_available: bool,
    /// The agent asks for permissions, not for a secret (ADR 0067): what
    /// it asks for, as it wrote it. `proposal` is then absent, and
    /// `proposal_error` tells an app that doesn't know this field to
    /// update; one that does ignores that text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission_proposal: Option<PermissionRequestProposal>,
    /// With `permission_proposal`: what approving it would change, from
    /// this device's vault and the agent's verified grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<PermissionsCard>,
    /// With a proxy proposal this account's proxy can serve: the version of
    /// its grant the rest of the card comes from (0: none yet). An answer
    /// with something the person has gives it back (ADR 0068 §8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_base_version: Option<u64>,
    /// The proxy's profiles for the very host the request names. For the
    /// person: the asker never learns whether there are any (T394).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub existing_profiles: Vec<ExistingProxyProfile>,
    /// Items of the person's saved for that host and not on the proxy yet.
    /// Suggestions: they may pick any other.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub existing_items: Vec<ExistingItemChoice>,
    /// On a local agent's request: the sandbox issuers the person may give
    /// the profile to, the one that asks first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proxy_issuers: Vec<ProxyIssuerChoice>,
}

/// What an app older than ADR 0067 shows for a permission request.
const PERMISSIONS_NEED_UPDATE: &str =
    "this asks for permissions, not for a secret: update Klav on this device to decide it";

impl SecretRequestCard {
    /// Whether the person can still fulfill or deny this request.
    pub fn is_pending(&self) -> bool {
        self.status == SecretRequestState::Pending
    }

    /// Whether it asks for permissions, not for a secret (ADR 0067): by its
    /// proposal while it waits, by its decision once decided.
    pub fn asks_permissions(&self) -> bool {
        self.permission_proposal.is_some()
            || self.decision.as_ref().is_some_and(|d| {
                d.field.as_deref()
                    == Some(klav_core::permission_request::PERMISSIONS_DECISION_FIELD)
            })
    }

    /// Whether a credential proxy raised it on behalf of a sandbox (the
    /// "From a sandbox" badge).
    pub fn from_sandbox(&self) -> bool {
        self.sandbox_id.is_some()
    }

    /// Whether `item` lives in a project the asking agent may already see
    /// (T236). Never for a sandbox's request: it is a proxy's, which has no
    /// projects (T302).
    pub(crate) fn in_grant(&self, item: &ItemSummary) -> bool {
        self.sandbox_id.is_none()
            && self
                .agent_projects
                .iter()
                .any(|(v, p)| *v == item.vault_id && *p == item.project_id)
    }
}

/// Inputs supplied by the person when fulfilling a pending secret request.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FulfillSecretRequest {
    /// [`SecretRequestCard::proposal_digest`] (hex) of the card the person
    /// reviewed.
    pub digest: String,
    /// Secret value entered by the person (hidden input / stdin). Never logged.
    /// Empty when they answer with something they have (`existing_item` or
    /// `existing_profile`).
    #[serde(default)]
    pub secret: SecretText,
    /// Destination vault name or ID (`create` mode; defaults to the proposal's
    /// `vault_id` or the default vault).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<String>,
    /// Destination project name or ID (`create` mode; defaults to the
    /// proposal's `project_id` or the default project).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// Title override (`create` mode; defaults to `proposal.title`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Field name override (defaults to `proposal.field`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// Login URLs explicitly confirmed by the person (`create` mode for
    /// `login` items). `None` saves **no** agent-suggested URLs (T234).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub urls: Option<Vec<String>>,
    /// Notes override (`create` mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<SecretText>,
    /// Allow creating an item whose title matches another live item in the
    /// same project.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_duplicate: bool,
    /// Whether the person explicitly opted in to granting `klav-proxy` access
    /// to this item (unchecked by default, ADR 0046 Q3 / T239).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub grant_proxy: bool,
    /// Expected proxy grant version shown in the preview when `grant_proxy` is
    /// `true` (staleness check, same as `ProxyGrant`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_base_version: Option<u64>,
    /// Person confirmed every device is updated when this is the account's
    /// first per-item grant.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub every_device_updated: bool,
    /// Pairing words shown when the proxy has no grant yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shown_words: Option<String>,
    /// Optional edited proxy credential spec (defaults to
    /// `proxy_spec_from_proposal(&proposal.proxy_proposal, field)`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_credential: Option<Box<ProxyCredentialSpec>>,
    /// Link the saved field into this environment variable (ADR 0054 §3).
    /// `None` means the person did not enable the link. Forbidden on a
    /// sandbox's request (T315).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_link: Option<EnvLinkProposal>,
    /// The profile name to grant under, in place of the proposal's (ADR
    /// 0053 Q7). For a sandbox's request whose name is taken, the default
    /// is [`SecretRequestCard::proxy_profile_suggested`]; a taken name is
    /// refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_profile: Option<String>,
    /// Also let the sandbox that asked use the new profile now, until it
    /// ends (ADR 0053 §5, Q6 (a)): only with `grant_proxy`, only for a
    /// live sandbox's request and a base-URL profile. Unchecked by default;
    /// signed inside the decision (`attach_sandbox`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub attach_sandbox: bool,
    /// Also add the new profile to the issuer that started the sandbox, in
    /// the same signed grant, so the sandboxes it starts from now on may use
    /// it (ADR 0068 §4): only with `attach_sandbox`, or with
    /// `existing_profile`. The issuer is the verified log's, never the
    /// request's. Unchecked by default.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub future_sandboxes: bool,
    /// Answer with this item of the person's vault instead of a typed value
    /// (ADR 0068 §8): the proxy gets it under the proposed profile, and it
    /// isn't copied or changed. `field` names the field that holds the value
    /// (default: its main secret). Only with `grant_proxy` and
    /// `proxy_base_version`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existing_item: Option<ItemId>,
    /// Answer with this profile the proxy already has (ADR 0068 §8), which
    /// doesn't change: `attach_sandbox`, `future_sandboxes` or both say who
    /// gets it, or `grant_to_issuers` on a local agent's request. Only with
    /// `grant_proxy` and `proxy_base_version`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existing_profile: Option<String>,
    /// The person saw that the item, or the profile, is for another host
    /// than the one the value goes to, or was asked for, and wants it
    /// anyway.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub accept_other_site: bool,
    /// On a local agent's request with `grant_proxy`: the sandbox issuers
    /// the person gives the profile to, by ID, each named before presence
    /// (ADR 0068 §8). Never on a sandbox's request, whose only issuer is the
    /// verified log's (`future_sandboxes`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grant_to_issuers: Vec<AgentId>,
}

/// Result of fulfilling a secret request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FulfillSecretResult {
    /// Updated card (status `fulfilled`).
    pub card: SecretRequestCard,
    /// Item created, updated or used from the person's vault.
    pub item: ItemSummary,
    /// Whether the saved item lives in a project granted to the asking agent.
    pub in_grant: bool,
    /// Profile name granted to `klav-proxy`, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_profile: Option<String>,
    /// Any warnings produced by the optional proxy grant step.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proxy_warnings: Vec<String>,
    /// The sandbox the signed decision attached the profile to (ADR 0053
    /// §5), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attached_sandbox: Option<SandboxId>,
    /// The issuer that gained the profile for its future sandboxes (ADR
    /// 0068 §4), if the person asked for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub future_issuer: Option<AgentId>,
    /// On a local agent's request: the issuers whose sandboxes may use the
    /// profile from now on (`grant_to_issuers`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issuers: Vec<AgentId>,
}

/// A pending request the person is answering, read again and checked.
pub(crate) struct Pending {
    pub(crate) info: SecretRequestInfo,
    pub(crate) ctx: CardContext,
    pub(crate) card: SecretRequestCard,
    pub(crate) proposal: SecretRequestProposal,
}

/// What an answer did, to sign in the decision and tell the person.
pub(crate) struct Fulfilled {
    pub(crate) item: ItemSummary,
    pub(crate) in_grant: bool,
    /// The field the decision names.
    pub(crate) field: String,
    pub(crate) proxy_profile: Option<String>,
    pub(crate) env_linked: Option<EnvLinkDecision>,
    /// The sandbox the decision attaches the profile to.
    pub(crate) attach: Option<SandboxId>,
    /// The issuers that may use the profile for their next sandboxes.
    pub(crate) issuers: Vec<AgentId>,
    pub(crate) warnings: Vec<String>,
    pub(crate) ending: Ending,
}

/// What stands when the sandbox ends before the decision reaches the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ending {
    /// A typed value was saved, and the proxy has its profile.
    Saved,
    /// The proxy has an item of the person's under a new profile.
    ItemShared,
    /// The profile was there before.
    ProfileExisted,
}

impl Ending {
    /// What the person is told then (T308).
    fn text(self, future: bool) -> String {
        let stands = match self {
            Self::Saved => {
                "the item is saved and your credential proxy has the profile, but that sandbox can't use it"
            }
            Self::ItemShared => {
                "your credential proxy has the profile, but that sandbox can't use it"
            }
            Self::ProfileExisted => "that sandbox did not get the profile",
        };
        format!(
            "this sandbox ended before your decision reached the server: {stands}. {}",
            if future {
                "The sandboxes its issuer starts from now on can"
            } else {
                "A new sandbox can, once you add the profile to its issuer"
            }
        )
    }
}

/// A credential proxy's profile names, and its issuers with the profile
/// names each may use.
type ProxyProfiles = (Vec<String>, Vec<(AgentId, Vec<String>)>);

/// What every card of one answer is built against: the agents' verified
/// grants and names, the account's proxy, and, only when a request names a
/// sandbox, the sandboxes of the verified audit chain.
#[derive(Default)]
pub(crate) struct CardContext {
    /// Projects in each agent's verified grant.
    projects: HashMap<AgentId, Vec<(VaultId, ProjectId)>>,
    /// Each credential proxy's profile names, and its issuers with theirs.
    proxies: HashMap<AgentId, ProxyProfiles>,
    /// Agents' names, as the server lists them.
    names: HashMap<AgentId, String>,
    /// The agents the server lists as active and this device never revoked.
    active_agents: HashSet<AgentId>,
    /// The agents, with their verified grants (permission requests).
    agents: HashMap<AgentId, crate::agents::AgentView>,
    /// The account's credential proxy, from this device's preferences.
    current_proxy: Option<AgentId>,
    /// The verified chain's sandboxes, or why the chain did not verify;
    /// `None` when no request names a sandbox (the chain is not fetched).
    sandboxes: Option<Result<Vec<SandboxRecord>, String>>,
    /// This device's clock.
    now: i64,
}

impl CardContext {
    fn projects_of(&self, agent: AgentId) -> Vec<(VaultId, ProjectId)> {
        self.projects.get(&agent).cloned().unwrap_or_default()
    }

    fn profiles_of(&self, proxy: AgentId) -> &[String] {
        self.proxies.get(&proxy).map_or(&[], |(p, _)| p.as_slice())
    }

    /// Whether `issuer` may gain one more profile of `proxy`: an active
    /// agent that the proxy's signed grant lists as an issuer, with fewer
    /// than [`MAX_ISSUER_PROFILES`].
    fn issuer_can_gain(&self, proxy: AgentId, issuer: AgentId) -> bool {
        self.active_agents.contains(&issuer)
            && self.proxies.get(&proxy).is_some_and(|(_, issuers)| {
                issuers
                    .iter()
                    .any(|(id, names)| *id == issuer && names.len() < MAX_ISSUER_PROFILES)
            })
    }

    /// Whether `issuer`, an issuer of `proxy`'s signed grant, has `profile`.
    pub(crate) fn issuer_has(&self, proxy: AgentId, issuer: AgentId, profile: &str) -> bool {
        self.proxies.get(&proxy).is_some_and(|(_, issuers)| {
            issuers
                .iter()
                .any(|(id, names)| *id == issuer && names.iter().any(|n| n == profile))
        })
    }

    /// Whether `issuer` may use `profile` of `proxy` once the person says
    /// so: active, listed in the signed grant, and with it already or with
    /// room for it.
    pub(crate) fn issuer_may_have(&self, proxy: AgentId, issuer: AgentId, profile: &str) -> bool {
        self.issuer_can_gain(proxy, issuer)
            || (self.active_agents.contains(&issuer) && self.issuer_has(proxy, issuer, profile))
    }

    /// The account's credential proxy, from this device's preferences.
    pub(crate) fn current_proxy(&self) -> Option<AgentId> {
        self.current_proxy
    }

    /// `agent`'s verified grant.
    pub(crate) fn grant_of(&self, agent: AgentId) -> Option<&crate::agents::GrantView> {
        self.agents.get(&agent)?.grant.as_ref()
    }

    /// The active issuers of `proxy`'s signed grant, the agent that asks
    /// first.
    pub(crate) fn issuer_choices(&self, proxy: AgentId, asking: AgentId) -> Vec<ProxyIssuerChoice> {
        let mut out: Vec<ProxyIssuerChoice> = self
            .proxies
            .get(&proxy)
            .map(|(_, issuers)| issuers.as_slice())
            .unwrap_or_default()
            .iter()
            .filter(|(id, _)| self.active_agents.contains(id))
            .map(|(id, profiles)| ProxyIssuerChoice {
                agent_id: *id,
                name: self
                    .names
                    .get(id)
                    .cloned()
                    .unwrap_or_else(|| id.to_string()),
                asking: *id == asking,
                room: self.issuer_can_gain(proxy, *id),
                profiles: profiles.clone(),
            })
            .collect();
        out.sort_by_key(|i| !i.asking);
        out
    }

    /// The sandbox `info` names, as the verified chain has it, and only if
    /// the asking proxy issued it; else why the card can't show it.
    fn sandbox_of(&self, info: &SecretRequestInfo) -> Option<Result<SecretRequestSandbox, String>> {
        let wanted = info.sandbox_id?;
        let records = match self.sandboxes.as_ref() {
            Some(Ok(records)) => records,
            Some(Err(why)) => {
                return Some(Err(format!(
                    "this request names a sandbox, which only the verified audit log can show, and the log did not verify: {why}"
                )));
            }
            None => return Some(Err("the audit log was not checked".into())),
        };
        let Some(record) = records
            .iter()
            .find(|r| r.sandbox_id == wanted && r.proxy == info.agent_id)
        else {
            return Some(Err(format!(
                "the verified audit log shows no sandbox {wanted} started through the proxy that asked"
            )));
        };
        let status = crate::sandboxes::status(record, self.now);
        Some(Ok(SecretRequestSandbox {
            sandbox_id: wanted,
            label: record.label.clone(),
            issuer_id: record.issuer,
            issuer: self.names.get(&record.issuer).cloned(),
            status,
            live: matches!(status, SandboxStatus::Waiting | SandboxStatus::Active),
            expires_at: record.expires_at,
        }))
    }
}

/// The first `<name>-N` (N from 2) that is a valid profile name and not in
/// `taken` (ADR 0053 Q7): what the card offers for a sandbox's proposal
/// whose name the proxy already has.
pub fn free_profile_name(name: &str, taken: &[String]) -> Option<String> {
    use klav_proto::agent::{MAX_PROFILE_NAME, profile_name_ok};
    (2u32..1000).find_map(|n| {
        let suffix = format!("-{n}");
        let room = MAX_PROFILE_NAME.saturating_sub(suffix.len());
        let base: String = name.chars().take(room).collect();
        let base = base.trim_end_matches('-');
        let candidate = format!("{base}{suffix}");
        (profile_name_ok(&candidate) && !taken.iter().any(|t| t == &candidate)).then_some(candidate)
    })
}

/// Converts a validated [`ProxyProposal`] into a [`ProxyCredentialSpec`] for
/// [`Unlocked::prepare_proxy_grant`] / [`Unlocked::preview_proxy_grant`].
pub fn proxy_spec_from_proposal(proposal: &ProxyProposal, field: &str) -> ProxyCredentialSpec {
    ProxyCredentialSpec {
        profile: proposal.profile.clone(),
        upstream: proposal.upstream.clone(),
        header: proposal.header.clone(),
        prefix: proposal.prefix.clone(),
        field: Some(field.to_owned()),
        methods: proposal.methods.clone(),
        path_prefixes: proposal.path_prefixes.clone(),
        ask: false,
        ask_methods: proposal.ask_methods.clone(),
        rate_per_minute: proposal.rate_per_minute,
        mcp: None,
        tunnel: None,
        pg: None,
        grant_to_issuers: Vec::new(),
        bridge: None,
        request_timeout_secs: None,
    }
}

/// Finds a secret request by full ID or unique prefix.
pub fn find_secret_request<'a>(
    cards: &'a [SecretRequestCard],
    wanted: &str,
) -> ClientResult<&'a SecretRequestCard> {
    let wanted = wanted.trim();
    if wanted.is_empty() {
        return Err(ClientError::Invalid("secret request ID is empty".into()));
    }
    if let Ok(id) = wanted.parse::<SecretRequestId>() {
        return cards
            .iter()
            .find(|c| c.id == id)
            .ok_or_else(|| ClientError::NotFound(format!("secret request {id}")));
    }
    let matches: Vec<&SecretRequestCard> = cards
        .iter()
        .filter(|c| c.id.to_string().starts_with(wanted))
        .collect();
    match matches.as_slice() {
        [one] => Ok(*one),
        [] => Err(ClientError::NotFound(format!("secret request {wanted:?}"))),
        _ => Err(ClientError::Ambiguous(format!(
            "secret request prefix {wanted:?} matches {} requests; give more characters",
            matches.len()
        ))),
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// The version of a pending request's proposal when it is newer than any
/// this build reads (above 2), so it can be told apart from tampering.
fn newer_proposal_version(info: &SecretRequestInfo) -> Option<u8> {
    let (version, _) =
        klav_core::crypto::encoding::peek_header(info.proposal_blob.as_ref()?.as_bytes()).ok()?;
    (version > klav_core::crypto::encoding::FORMAT_VERSION_V2).then_some(version)
}

/// A pending request's proposal, opened and checked.
#[derive(Debug)]
enum OpenedProposal {
    /// A secret request (ADR 0046).
    Secret(Box<SecretRequestProposal>, Option<SecretRequestSetupUrl>),
    /// A permission request (ADR 0067).
    Permissions(PermissionRequestProposal),
}

/// Opens and validates a pending request's HPKE `proposal_blob`, checking its
/// SHA-256 digest against `info.proposal_digest` and mode/target consistency.
fn open_and_check_proposal(
    identity: &klav_core::crypto::identity::IdentityKeyPair,
    account_id: AccountId,
    info: &SecretRequestInfo,
) -> Result<OpenedProposal, String> {
    let Some(blob) = info.proposal_blob.as_ref() else {
        return Err("missing proposal blob on pending secret request".into());
    };
    // v1 or v2 by its header (ADR 0057 layer 08). A newer version says
    // "update Klav", never that the proposal was tampered with.
    let plaintext = klav_core::crypto::v2::open_secret_request_any(
        identity,
        account_id,
        info.agent_id,
        info.id,
        blob.as_bytes(),
    )
    .map_err(|e| match e.newer_format() {
        Some(version) => ClientError::UnsupportedVersion(version).to_string(),
        None => format!("cannot decrypt proposal: {e}"),
    })?;
    let actual_digest = agent::body_digest(&plaintext);
    if info.proposal_digest.as_bytes() != actual_digest.as_slice() {
        return Err("proposal digest does not match decrypted proposal".into());
    }
    if PermissionRequestProposal::is(&plaintext) {
        // The server lists it as a request for a new item, and only a local
        // agent can ask: a sandbox has no grant to widen.
        if info.mode != SecretRequestMode::Create
            || info.target_item_id.is_some()
            || info.sandbox_id.is_some()
        {
            return Err(
                "a permission request with an item or a sandbox: it was tampered with".into(),
            );
        }
        return PermissionRequestProposal::from_plaintext(&plaintext)
            .map(OpenedProposal::Permissions);
    }
    let proposal: SecretRequestProposal =
        serde_json::from_slice(&plaintext).map_err(|e| format!("proposal JSON is invalid: {e}"))?;
    // ADR 0053 layer 4: the sealed proposal names the sandbox the server
    // says asked, and only then. A server that moves a sandbox's proposal
    // to another sandbox of the proxy, or strips the sandbox to pass it off
    // as a local agent's, gets a card that refuses it.
    if proposal.sandbox_id != info.sandbox_id {
        return Err(
            "the proposal names another sandbox than the server says asked: it was tampered with"
                .into(),
        );
    }
    proposal
        .validate_for(info.sandbox_id)
        .map_err(|e| format!("proposal failed validation: {e}"))?;
    if proposal.mode != info.mode {
        return Err("proposal mode does not match request mode".into());
    }
    if proposal.target_item_id != info.target_item_id {
        return Err("proposal target_item_id does not match request".into());
    }
    let setup_url = proposal
        .setup_url
        .as_deref()
        .map(validate_setup_url)
        .transpose()
        .map_err(|e| format!("setup_url is invalid: {e}"))?
        .map(|u| SecretRequestSetupUrl {
            url: u.url,
            host: u.host,
            has_punycode: u.has_punycode,
        });
    Ok(OpenedProposal::Secret(Box::new(proposal), setup_url))
}

/// Verifies a decided request's signed [`SecretRequestDecision`] against
/// `account`.
pub fn verify_decision(
    account: &PublicIdentity,
    info: &SecretRequestInfo,
) -> ClientResult<Option<SecretRequestDecision>> {
    let (Some(bytes), Some(sig), Some(decided_at)) =
        (&info.decision, &info.signature, info.decided_at)
    else {
        if matches!(
            info.status,
            SecretRequestState::Fulfilled | SecretRequestState::Denied
        ) {
            return Err(ClientError::Security(format!(
                "secret request {} is {} without a signed decision",
                info.id,
                info.status.as_str()
            )));
        }
        return Ok(None);
    };
    let digest: [u8; 32] = info
        .proposal_digest
        .as_bytes()
        .try_into()
        .map_err(|_| ClientError::Security("proposal digest has a wrong length".into()))?;
    let sig_bytes: [u8; SIGNATURE_LEN] = sig
        .as_bytes()
        .try_into()
        .map_err(|_| ClientError::Security("secret request signature has a wrong length".into()))?;
    let decided_at_ms = u64::try_from(decided_at).unwrap_or(0);
    verify_secret_request_decision(
        account,
        &SecretRequestDecisionToSign {
            request: info.id,
            agent: info.agent_id,
            proposal_digest: &digest,
            decision: bytes.as_bytes(),
            decided_at_ms,
        },
        &Signature::from_bytes(sig_bytes),
    )
    .map_err(|_| {
        ClientError::Security(format!(
            "the decision of secret request {} is not signed by the account",
            info.id
        ))
    })?;
    let decision: SecretRequestDecision = serde_json::from_slice(bytes.as_bytes())
        .map_err(|e| ClientError::Corrupt(format!("secret request {}: decision: {e}", info.id)))?;
    decision.validate_for(info.sandbox_id).map_err(|e| {
        ClientError::Security(format!(
            "the decision of secret request {} is invalid: {e}",
            info.id
        ))
    })?;
    let status_matches = matches!(
        (info.status, decision.status),
        (
            SecretRequestState::Fulfilled,
            SecretRequestStatus::Fulfilled
        ) | (SecretRequestState::Denied, SecretRequestStatus::Denied)
    );
    if decision.request_id != info.id || decision.agent_id != info.agent_id || !status_matches {
        return Err(ClientError::Security(format!(
            "the decision of secret request {} does not match the request",
            info.id
        )));
    }
    Ok(Some(decision))
}

/// Builds a [`SecretRequestDecision`] enforcing T236: when `in_grant` is
/// `false`, `vault_id`, `project_id` and `item_id` are omitted. For a
/// sandbox's request (`sandbox`), `attach_sandbox` may name it (ADR 0053
/// §5), checked by [`SecretRequestDecision::validate_for`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_fulfillment_decision(
    request_id: SecretRequestId,
    agent_id: AgentId,
    item: &ItemSummary,
    in_grant: bool,
    field: String,
    proxy_profile: Option<String>,
    env_linked: Option<EnvLinkDecision>,
    sandbox: Option<SandboxId>,
    attach_sandbox: Option<SandboxId>,
) -> ClientResult<SecretRequestDecision> {
    let decision = SecretRequestDecision {
        v: SECRET_REQUEST_FORMAT_VERSION,
        request_id,
        agent_id,
        status: SecretRequestStatus::Fulfilled,
        in_grant,
        vault_id: in_grant.then_some(item.vault_id),
        project_id: in_grant.then_some(item.project_id),
        item_id: in_grant.then_some(item.id),
        field: Some(field),
        proxy_profile,
        env_linked,
        attach_sandbox,
    };
    decision
        .validate_for(sandbox)
        .map_err(|e| ClientError::Invalid(e.to_string()))?;
    Ok(decision)
}

impl<S: SessionRead> AuditRead<'_, S> {
    /// What the cards of `infos` are built against (see [`CardContext`]).
    /// The audit chain is verified only when one of them names a sandbox,
    /// once for all of them; a chain that does not verify fails only the
    /// sandbox cards.
    async fn card_context(&self, infos: &[&SecretRequestInfo]) -> ClientResult<CardContext> {
        let mut ctx = CardContext {
            now: now_ms(),
            ..CardContext::default()
        };
        if let Ok(agents) = self.agents().await {
            for a in agents {
                ctx.names.insert(a.id, a.name.clone());
                if a.status == AgentStatus::Active {
                    ctx.active_agents.insert(a.id);
                }
                ctx.agents.insert(a.id, a.clone());
                if let Some(grant) = a.grant {
                    let projects = grant
                        .projects
                        .into_iter()
                        .map(|p| (p.vault_id, p.project_id))
                        .collect();
                    ctx.projects.insert(a.id, projects);
                    if !grant.profiles.is_empty() || !grant.issuers.is_empty() {
                        ctx.proxies.insert(
                            a.id,
                            (
                                grant.profiles.into_iter().map(|p| p.name).collect(),
                                grant
                                    .issuers
                                    .into_iter()
                                    .map(|i| (i.agent_id, i.profiles))
                                    .collect(),
                            ),
                        );
                    }
                }
            }
        }
        {
            let session = self.read_session().await?;
            let person = session.as_ref();
            ctx.active_agents
                .retain(|id| !person.cache.revocations.contains_key(id));
            if let Ok(crate::preferences::PreferencesRead::Read(p)) = person.read_preferences() {
                ctx.current_proxy = p.proxy().agent_id;
            }
        }
        if infos.iter().any(|i| i.sandbox_id.is_some()) {
            // A decision may already hold the session exclusively. Never
            // wait for a verifier that needs to borrow it to finish. If
            // busy, still verify every event and leave posting to it.
            // The apps read the cards every few seconds while a request
            // waits, so only what is new is downloaded, as for the list of
            // sandboxes (ADR 0066).
            let turn = self.verification.try_lock().ok();
            ctx.sandboxes = Some(
                self.verify_log(Download::Sandbox, turn.is_some())
                    .await
                    .map(|(report, _)| report.sandboxes)
                    .map_err(|e| ClientError::from(e).to_string()),
            );
        }
        Ok(ctx)
    }

    /// Lists secret requests for this account (newest first). When `all` is
    /// `false`, returns only pending requests.
    pub async fn secret_requests(&self, all: bool) -> ClientResult<Vec<SecretRequestCard>> {
        let list: SecretRequestList = self.get("/v1/secret-requests").await?;
        let shown: Vec<&SecretRequestInfo> = list
            .secret_requests
            .iter()
            .filter(|info| all || info.status == SecretRequestState::Pending)
            .collect();
        let ctx = self.card_context(&shown).await?;
        let held = self.read_session().await?;
        shown
            .into_iter()
            .map(|info| held.as_ref().build_secret_request_card(info, &ctx))
            .collect()
    }
}

impl Unlocked {
    async fn secret_request_info(
        &mut self,
        id: SecretRequestId,
    ) -> ClientResult<SecretRequestInfo> {
        let res = self
            .authed(
                Method::GET,
                &format!("/v1/secret-requests/{id}"),
                &Body::Empty,
            )
            .await?;
        crate::api::json(res).await
    }

    /// Resolves a proposal's `env_link` against the project the card starts
    /// with (the update target's project, the proposal's project, or the
    /// default project). The person can still change the destination; the UI
    /// recomputes or refuses a mismatch before fulfilling.
    fn env_link_status(
        &self,
        info: &SecretRequestInfo,
        proposal: Option<&SecretRequestProposal>,
    ) -> Option<SecretRequestEnvLink> {
        let link = proposal?.env_link.as_ref()?;
        let project = match proposal?.mode {
            SecretRequestMode::Update => info
                .target_item_id
                .and_then(|id| self.find_item(&id.to_string()).ok())
                .map(|loc| loc.project),
            SecretRequestMode::Create => proposal?.project_id.or_else(|| {
                self.destination(None, None)
                    .ok()
                    .map(|(_, project)| project)
            }),
        }?;
        let existing = self
            .find_environment(project, &link.environment)
            .ok()
            .flatten();
        let protected = existing.as_ref().map_or_else(
            || is_production_name(&link.environment),
            |entry| {
                self.protection
                    .contributions
                    .get(&entry.loc.item)
                    .map(|contribution| contribution.protected)
                    .or_else(|| {
                        self.open_item(entry.loc).ok().map(|item| {
                            item.environment().is_some_and(|env| env.protected())
                                || is_production_name(item.title())
                        })
                    })
                    .unwrap_or(true)
            },
        );
        Some(SecretRequestEnvLink {
            environment: link.environment.clone(),
            variable: link.variable.clone(),
            exists: existing.is_some(),
            protected,
        })
    }

    fn build_secret_request_card(
        &self,
        info: &SecretRequestInfo,
        ctx: &CardContext,
    ) -> ClientResult<SecretRequestCard> {
        let pending = info.status == SecretRequestState::Pending;
        let mut permission_proposal = None;
        let (mut proposal, setup_url, mut proposal_error) = if pending {
            match open_and_check_proposal(&self.identity, self.account.account_id, info) {
                Ok(OpenedProposal::Secret(p, s)) => (Some(*p), s, None),
                Ok(OpenedProposal::Permissions(p)) => {
                    permission_proposal = Some(p);
                    (None, None, Some(PERMISSIONS_NEED_UPDATE.to_owned()))
                }
                Err(err) => (None, None, Some(err)),
            }
        } else {
            (None, None, None)
        };
        let permissions = permission_proposal
            .as_ref()
            // Counted from when it was asked, so the card reads the same
            // every time it is drawn (a server that says «later» changes
            // nothing: an approval's end is checked against the clock).
            .map(|p| {
                let asked = info.created_at.min(ctx.now);
                self.permissions_card(ctx.agents.get(&info.agent_id), p, asked)
            });
        let sandbox = match ctx.sandbox_of(info) {
            Some(Ok(sandbox)) => Some(sandbox),
            Some(Err(why)) => {
                if pending && proposal_error.is_none() {
                    proposal_error = Some(why);
                    proposal = None;
                }
                None
            }
            None => None,
        };
        let decision = verify_decision(self.identity.public(), info)?;
        let env_link = self.env_link_status(info, proposal.as_ref());
        let (target_reference, target_title, target_kind) = match info.target_item_id {
            Some(item_id) => match self
                .find_item(&item_id.to_string())
                .and_then(|loc| self.item_summary(loc))
            {
                Ok(s) => (
                    Some(format!("klav://{}/{}/{}", s.vault, s.project, s.title)),
                    Some(s.title),
                    Some(s.kind),
                ),
                Err(_) => (None, None, None),
            },
            None => (None, None, None),
        };
        // Q7 (T300): a sandbox's proposal never takes a profile name the
        // proxy already has.
        let mut proxy_profile_taken = false;
        let mut proxy_profile_suggested = None;
        let mut proxy_issuers_keeping = Vec::new();
        let mut attach_available = false;
        let mut future_available = false;
        if let (Some(sandbox), Some(pp)) = (
            &sandbox,
            proposal.as_ref().and_then(|p| p.proxy_proposal.as_ref()),
        ) {
            let profiles = ctx.profiles_of(info.agent_id);
            if profiles.iter().any(|p| p == &pp.profile) {
                proxy_profile_taken = true;
                proxy_profile_suggested = free_profile_name(&pp.profile, profiles);
                if let Some((_, issuers)) = ctx.proxies.get(&info.agent_id) {
                    proxy_issuers_keeping = issuers
                        .iter()
                        .filter(|(_, names)| names.iter().any(|n| n == &pp.profile))
                        .map(|(id, _)| ctx.names.get(id).cloned().unwrap_or_else(|| id.to_string()))
                        .collect();
                }
            }
            attach_available = pending
                && sandbox.live
                && ctx.current_proxy == Some(info.agent_id)
                && (!proxy_profile_taken || proxy_profile_suggested.is_some());
            future_available =
                attach_available && ctx.issuer_can_gain(info.agent_id, sandbox.issuer_id);
        }
        // What the person could answer with besides a typed value.
        let options = proposal
            .as_ref()
            .filter(|p| pending && p.mode == SecretRequestMode::Create)
            .and_then(|p| p.proxy_proposal.as_ref())
            .map(|pp| self.access_options(ctx, info.agent_id, sandbox.as_ref(), pp))
            .unwrap_or_default();
        Ok(SecretRequestCard {
            id: info.id,
            status: info.status,
            agent_id: info.agent_id,
            agent: info.agent_name.clone(),
            mode: info.mode,
            target_item_id: info.target_item_id,
            target_reference,
            target_title,
            target_kind,
            reason: info.reason.clone(),
            created_at: info.created_at,
            expires_at: info.expires_at,
            decided_at: info.decided_at,
            proposal_digest: hex_encode(info.proposal_digest.as_bytes()),
            proposal,
            env_link,
            proposal_error,
            setup_url,
            agent_projects: ctx.projects_of(info.agent_id),
            decision,
            sandbox_id: info.sandbox_id,
            sandbox,
            proxy_profile_taken,
            proxy_profile_suggested,
            proxy_issuers_keeping,
            attach_available,
            future_available,
            permission_proposal,
            permissions,
            proxy_base_version: options.base_version,
            existing_profiles: options.profiles,
            existing_items: options.items,
            proxy_issuers: options.issuers,
        })
    }

    /// Lists secret requests for this account, newest first.
    pub async fn secret_requests(&self, all: bool) -> ClientResult<Vec<SecretRequestCard>> {
        self.audit_read(self).secret_requests(all).await
    }

    /// Loads one secret request by full ID or unique prefix.
    pub async fn secret_request(&mut self, wanted: &str) -> ClientResult<SecretRequestCard> {
        if let Ok(id) = wanted.trim().parse::<SecretRequestId>() {
            let info = self.secret_request_info(id).await?;
            let ctx = self.audit_read(self).card_context(&[&info]).await?;
            return self.build_secret_request_card(&info, &ctx);
        }
        let cards = self.secret_requests(true).await?;
        Ok(find_secret_request(&cards, wanted)?.clone())
    }

    /// Applies the person's approved environment link to the item just
    /// saved. The reference is stored by four IDs (ADR 0032 §1), and
    /// [`Unlocked::commit_environment`] reissues affected grants before a
    /// protection-growing environment version is uploaded (ADR 0032 §3.1).
    async fn link_secret_request_environment(
        &mut self,
        item: &ItemSummary,
        field: &str,
        link: &EnvLinkProposal,
    ) -> ClientResult<EnvLinkDecision> {
        let loc = self.find_item(&item.id.to_string())?;
        let opened = self.open_item(loc)?;
        let field_id = opened
            .field(field)
            .ok_or_else(|| ClientError::NotFound(format!("field {field:?}")))?
            .id();
        let reference = Reference {
            vault: Selector::Id(item.vault_id),
            project: Selector::Id(item.project_id),
            item: Selector::Id(item.id),
            field: Selector::Id(field_id),
        };
        let project = item.project_id.to_string();
        let edit = crate::environments::EnvironmentEdit {
            create: true,
            set: vec![crate::environments::NewVariable {
                name: link.variable.clone(),
                value: None,
                reference: Some(reference.to_string()),
            }],
            ..crate::environments::EnvironmentEdit::default()
        };
        let prepared = self
            .prepare_environment(Some(&project), &link.environment, &edit)
            .await?;
        self.commit_environment(prepared).await?;
        Ok(EnvLinkDecision {
            environment: link.environment.clone(),
            variable: link.variable.clone(),
        })
    }

    /// Reads pending request `id` again and opens its proposal, refusing one
    /// that is decided, unreadable, or not the one the person reviewed
    /// (`digest`).
    pub(crate) async fn pending_request(
        &mut self,
        id: SecretRequestId,
        digest: &str,
    ) -> ClientResult<Pending> {
        let info = self.secret_request_info(id).await?;
        if info.id != id {
            return Err(ClientError::Security(format!(
                "the server answered with another secret request than {id}"
            )));
        }
        if info.status != SecretRequestState::Pending {
            return Err(ClientError::Invalid(format!(
                "secret request {id} is {}, not pending",
                info.status.as_str()
            )));
        }
        let actual_hex = hex_encode(info.proposal_digest.as_bytes());
        if actual_hex != digest.trim().to_ascii_lowercase() {
            return Err(ClientError::Security(format!(
                "secret request {id} changed since it was shown; reload and review it again"
            )));
        }
        // A proposal in a newer format than this build reads: update Klav,
        // which is no sign of tampering (ADR 0057 §3.4).
        if let Some(version) = newer_proposal_version(&info) {
            return Err(ClientError::UnsupportedVersion(version));
        }
        let ctx = self.audit_read(self).card_context(&[&info]).await?;
        let card = self.build_secret_request_card(&info, &ctx)?;
        if let Some(err) = card.proposal_error.clone() {
            return Err(ClientError::Security(format!(
                "secret request {id} cannot be fulfilled: {err}"
            )));
        }
        let proposal = card.proposal.clone().ok_or_else(|| {
            ClientError::Security(format!("secret request {id} has no decrypted proposal"))
        })?;
        Ok(Pending {
            info,
            ctx,
            card,
            proposal,
        })
    }

    /// Fulfills pending secret request `id`: saves the secret into the person's
    /// vault (creating a new item or updating the requested field), optionally
    /// grants a `klav-proxy` profile if `input.grant_proxy` is set, and posts
    /// the account-signed [`SecretRequestDecision`]. With an item or a profile
    /// the person has, nothing is saved: see [`Self::prepare_proxy_access`].
    pub async fn fulfill_secret_request(
        &mut self,
        id: SecretRequestId,
        input: &FulfillSecretRequest,
    ) -> ClientResult<FulfillSecretResult> {
        if input.uses_existing() {
            let prepared = Box::pin(self.prepare_proxy_access(id, input)).await?;
            return Box::pin(self.commit_proxy_access(prepared)).await;
        }
        input.check_shape()?;
        if input.secret.expose().is_empty() {
            return Err(ClientError::Invalid("secret value cannot be empty".into()));
        }
        let Pending {
            info,
            ctx,
            card,
            proposal,
        } = self.pending_request(id, &input.digest).await?;
        if let Some(link) = &input.env_link {
            if info.sandbox_id.is_some() {
                return Err(ClientError::Invalid(
                    "env_link is not allowed on a sandbox's secret request".into(),
                ));
            }
            link.validate()
                .map_err(|e| ClientError::Invalid(e.to_string()))?;
        }

        let field = input
            .field
            .clone()
            .unwrap_or_else(|| proposal.field.clone());
        validate_field_name(&field)
            .map_err(|_| ClientError::Invalid(format!("invalid field name {field:?}")))?;

        // Everything that can refuse is checked before the item is written.
        let mut spec = if input.grant_proxy {
            let mut spec = match (&input.proxy_credential, &proposal.proxy_proposal) {
                (Some(s), _) => (**s).clone(),
                (None, Some(pp)) => proxy_spec_from_proposal(pp, &field),
                (None, None) => {
                    return Err(ClientError::Invalid(
                        "grant_proxy requested, but neither the proposal nor the caller supplied a proxy profile".into(),
                    ));
                }
            };
            if let Some(name) = &input.proxy_profile {
                spec.profile = name.trim().to_owned();
            } else if let Some(suggested) = &card.proxy_profile_suggested {
                spec.profile = suggested.clone();
            }
            Some(spec)
        } else {
            None
        };
        let attach = check_sandbox_fulfillment(&card, &ctx, input, spec.as_ref())?;
        let issuers = check_issuers(&card, &ctx, input, spec.as_ref())?;
        if let Some(spec) = spec.as_mut() {
            spec.grant_to_issuers.clone_from(&issuers);
        }

        let item = match proposal.mode {
            SecretRequestMode::Create => {
                let kind = proposal.kind.ok_or_else(|| {
                    ClientError::Invalid("create proposal is missing item kind".into())
                })?;
                let title = input
                    .title
                    .clone()
                    .or_else(|| proposal.title.clone())
                    .ok_or_else(|| {
                        ClientError::Invalid("create proposal is missing item title".into())
                    })?;
                let vault = input
                    .vault
                    .clone()
                    .or_else(|| proposal.vault_id.map(|v| v.to_string()));
                let project = input
                    .project
                    .clone()
                    .or_else(|| proposal.project_id.map(|p| p.to_string()));
                let mut fields = vec![FieldInput {
                    name: field.clone(),
                    value: input.secret.clone(),
                    kind: (kind == ItemKind::Totp && field == "totp").then_some(FieldKind::Totp),
                    secret: true,
                }];
                if kind == ItemKind::ApiKey
                    && let Some(base_url) = &proposal.base_url
                {
                    fields.push(FieldInput {
                        name: "base_url".into(),
                        value: SecretText::new(base_url.clone()),
                        kind: Some(FieldKind::Url),
                        secret: false,
                    });
                }
                // T234: never auto-save agent-suggested `proposal.urls` on
                // login items; only save URLs explicitly confirmed by the person.
                let urls = input.urls.clone().unwrap_or_default();
                let notes = input
                    .notes
                    .clone()
                    .or_else(|| proposal.notes.clone().map(SecretText::new));
                let new_item = NewItem {
                    kind,
                    title,
                    vault,
                    project,
                    fields,
                    urls,
                    tags: Vec::new(),
                    notes,
                    expires_at_ms: None,
                    allow_duplicate: input.allow_duplicate,
                };
                self.create(&new_item).await?
            }
            SecretRequestMode::Update => {
                let target_id = proposal.target_item_id.ok_or_else(|| {
                    ClientError::Invalid("update proposal is missing target_item_id".into())
                })?;
                let patch = ItemPatch {
                    set: vec![FieldInput {
                        name: field.clone(),
                        value: input.secret.clone(),
                        kind: None,
                        secret: true,
                    }],
                    ..ItemPatch::default()
                };
                self.edit(&target_id.to_string(), &patch).await?
            }
        };

        let in_grant = card.in_grant(&item);
        let env_linked = match &input.env_link {
            Some(link) => {
                let linked = self
                    .link_secret_request_environment(&item, &field, link)
                    .await?;
                in_grant.then_some(linked)
            }
            None => None,
        };

        let mut proxy_profile = None;
        let mut proxy_warnings = Vec::new();
        if let Some(spec) = spec {
            let prepared = self
                .prepare_proxy_grant(&item.id.to_string(), &spec, PairingCheck::InPrompt)
                .await?;
            let view = prepared.view();
            if let Some(expected_version) = input.proxy_base_version
                && view.base_version != expected_version
            {
                return Err(ClientError::Invalid(format!(
                    "the grant of the proxy {:?} changed since it was shown (version {}); try again",
                    view.agent, view.base_version
                )));
            }
            if view.first && input.shown_words.as_deref() != Some(view.pairing_code.as_str()) {
                return Err(ClientError::Security(format!(
                    "the key of the proxy {:?} is not the one whose words were shown; nothing granted",
                    view.agent
                )));
            }
            prepared.require_updated_devices(input.every_device_updated)?;
            proxy_warnings.extend(view.warnings.iter().cloned());
            self.commit_proxy_change(prepared).await?;
            proxy_profile = Some(spec.profile);
        }

        self.finish_fulfillment(
            &info,
            &ctx,
            Fulfilled {
                item,
                in_grant,
                field,
                proxy_profile,
                env_linked,
                attach,
                issuers,
                warnings: proxy_warnings,
                ending: Ending::Saved,
            },
        )
        .await
    }

    /// Signs and sends the decision of an answer whose vault and grant
    /// changes are done.
    pub(crate) async fn finish_fulfillment(
        &mut self,
        info: &SecretRequestInfo,
        ctx: &CardContext,
        done: Fulfilled,
    ) -> ClientResult<FulfillSecretResult> {
        let decision = |attach| {
            build_fulfillment_decision(
                info.id,
                info.agent_id,
                &done.item,
                done.in_grant,
                done.field.clone(),
                done.proxy_profile.clone(),
                done.env_linked.clone(),
                info.sandbox_id,
                attach,
            )
        };
        let mut attached_sandbox = done.attach;
        let mut proxy_warnings = done.warnings.clone();
        let card = match self
            .send_secret_request_decision(info, &decision(done.attach)?, ctx)
            .await
        {
            // The sandbox ended between the card and the decision (T308):
            // what was saved and granted stands, so decide again without
            // attaching it rather than leave the request pending.
            Err(ClientError::Api { status: 409, .. }) if done.attach.is_some() => {
                attached_sandbox = None;
                proxy_warnings.push(done.ending.text(!done.issuers.is_empty()));
                self.send_secret_request_decision(info, &decision(None)?, ctx)
                    .await?
            }
            other => other?,
        };
        let sandbox = info.sandbox_id.is_some();
        Ok(FulfillSecretResult {
            card,
            in_grant: done.in_grant,
            proxy_profile: done.proxy_profile,
            proxy_warnings,
            attached_sandbox,
            future_issuer: done.issuers.first().copied().filter(|_| sandbox),
            issuers: if sandbox { Vec::new() } else { done.issuers },
            item: done.item,
        })
    }

    /// Denies pending secret request `id` with an account-signed decision.
    pub async fn deny_secret_request(
        &mut self,
        id: SecretRequestId,
        digest: &str,
    ) -> ClientResult<SecretRequestCard> {
        let info = self.secret_request_info(id).await?;
        if info.id != id {
            return Err(ClientError::Security(format!(
                "the server answered with another secret request than {id}"
            )));
        }
        if info.status != SecretRequestState::Pending {
            return Err(ClientError::Invalid(format!(
                "secret request {id} is {}, not pending",
                info.status.as_str()
            )));
        }
        let actual_hex = hex_encode(info.proposal_digest.as_bytes());
        if actual_hex != digest.trim().to_ascii_lowercase() {
            return Err(ClientError::Security(format!(
                "secret request {id} changed since it was shown; reload and review it again"
            )));
        }
        let ctx = self.audit_read(self).card_context(&[&info]).await?;
        let decision = SecretRequestDecision {
            v: SECRET_REQUEST_FORMAT_VERSION,
            request_id: id,
            agent_id: info.agent_id,
            status: SecretRequestStatus::Denied,
            in_grant: false,
            vault_id: None,
            project_id: None,
            item_id: None,
            field: None,
            proxy_profile: None,
            env_linked: None,
            attach_sandbox: None,
        };
        decision
            .validate_for(info.sandbox_id)
            .map_err(|e| ClientError::Invalid(e.to_string()))?;
        self.send_secret_request_decision(&info, &decision, &ctx)
            .await
    }

    /// "Stop this sandbox" on a sandbox's secret request card (ADR 0053
    /// §3.3): the person's revocation of that one sandbox (ADR 0036 E2.3),
    /// without presence. The sandbox and its proxy come from the verified
    /// chain, never from the server's copy of the request.
    pub async fn stop_secret_request_sandbox(
        &mut self,
        id: SecretRequestId,
    ) -> ClientResult<crate::sandbox_revoke::RevokeOutcome> {
        let (proxy, sandbox) = self.secret_request_origin(id).await?;
        self.revoke_sandboxes_outcome(
            proxy,
            klav_proto::sandbox::RevokeTarget::One(sandbox.sandbox_id),
        )
        .await
    }

    /// The asking proxy and its sandbox, as the verified chain shows them,
    /// for a sandbox's secret request.
    pub(crate) async fn secret_request_origin(
        &mut self,
        id: SecretRequestId,
    ) -> ClientResult<(AgentId, SecretRequestSandbox)> {
        let info = self.secret_request_info(id).await?;
        if info.id != id {
            return Err(ClientError::Security(format!(
                "the server answered with another secret request than {id}"
            )));
        }
        let ctx = self.audit_read(self).card_context(&[&info]).await?;
        match ctx.sandbox_of(&info) {
            Some(Ok(sandbox)) => Ok((info.agent_id, sandbox)),
            Some(Err(why)) => Err(ClientError::Security(why)),
            None => Err(ClientError::Invalid(format!(
                "secret request {id} is not from a sandbox"
            ))),
        }
    }

    /// Signs and sends `decision` for pending request `id`, reading it again
    /// first.
    pub(crate) async fn decide_secret_request(
        &mut self,
        id: SecretRequestId,
        decision: &SecretRequestDecision,
    ) -> ClientResult<SecretRequestCard> {
        let info = self.secret_request_info(id).await?;
        if info.id != id {
            return Err(ClientError::Security(format!(
                "the server answered with another secret request than {id}"
            )));
        }
        decision
            .validate_for(info.sandbox_id)
            .map_err(|e| ClientError::Invalid(e.to_string()))?;
        let ctx = self.audit_read(self).card_context(&[&info]).await?;
        self.send_secret_request_decision(&info, decision, &ctx)
            .await
    }

    async fn send_secret_request_decision(
        &mut self,
        info: &SecretRequestInfo,
        decision: &SecretRequestDecision,
        ctx: &CardContext,
    ) -> ClientResult<SecretRequestCard> {
        let digest: [u8; 32] = info
            .proposal_digest
            .as_bytes()
            .try_into()
            .map_err(|_| ClientError::Security("proposal digest has a wrong length".into()))?;
        let bytes = serde_json::to_vec(decision)
            .map_err(|e| ClientError::Invalid(format!("decision: {e}")))?;
        let decided_at = now_ms();
        let decided_at_ms = u64::try_from(decided_at).unwrap_or(0);
        let signature = sign_secret_request_decision(
            &self.identity,
            &SecretRequestDecisionToSign {
                request: info.id,
                agent: info.agent_id,
                proposal_digest: &digest,
                decision: &bytes,
                decided_at_ms,
            },
        );
        let decided: SecretRequestInfo = self
            .send_json(
                Method::POST,
                &format!("/v1/secret-requests/{}/decide", info.id),
                &DecideSecretRequest {
                    decision: Blob::new(bytes),
                    signature: Blob::new(signature.to_bytes().to_vec()),
                    decided_at,
                },
            )
            .await?;
        if decided.id != info.id || decided.sandbox_id != info.sandbox_id {
            return Err(ClientError::Security(format!(
                "the server answered with another secret request than {}",
                info.id
            )));
        }
        self.build_secret_request_card(&decided, ctx)
    }
}

/// The checks of a sandbox's request before anything is written (ADR 0053
/// §3.3, §5): the profile name is free (Q7), only a base-URL profile, only
/// to the proxy that asked, and an attach only with a proxy grant to a live
/// sandbox. Returns the sandbox to attach, if any.
pub(crate) fn check_sandbox_fulfillment(
    card: &SecretRequestCard,
    ctx: &CardContext,
    input: &FulfillSecretRequest,
    spec: Option<&ProxyCredentialSpec>,
) -> ClientResult<Option<SandboxId>> {
    let Some(sandbox_id) = card.sandbox_id else {
        if input.attach_sandbox {
            return Err(ClientError::Invalid(
                "attach_sandbox is only for a secret request from a sandbox".into(),
            ));
        }
        return Ok(None);
    };
    let sandbox = card.sandbox.as_ref().ok_or_else(|| {
        ClientError::Security(format!(
            "secret request {} names a sandbox the verified audit log does not show",
            card.id
        ))
    })?;
    if let Some(spec) = spec {
        if spec.mcp.is_some() || spec.tunnel.is_some() || spec.pg.is_some() {
            return Err(ClientError::Invalid(
                "a sandbox's request may get only a base-URL proxy profile: grant an MCP, Postgres or tunnel profile with `klav proxy grant`".into(),
            ));
        }
        if ctx
            .profiles_of(card.agent_id)
            .iter()
            .any(|p| p == &spec.profile)
        {
            return Err(ClientError::Invalid(format!(
                "your credential proxy already has a profile named {:?}: a sandbox's request can't take it (it would change it for every sandbox that uses it){}",
                spec.profile,
                card.proxy_profile_suggested
                    .as_deref()
                    .map(|s| format!("; grant it as {s:?}"))
                    .unwrap_or_default()
            )));
        }
        if ctx.current_proxy != Some(card.agent_id) {
            return Err(ClientError::Invalid(
                "your account's credential proxy is not the one that asked: save the item without the proxy grant".into(),
            ));
        }
    }
    if !input.attach_sandbox {
        return Ok(None);
    }
    if spec.is_none() {
        return Err(ClientError::Invalid(
            "attaching the profile to the sandbox needs the proxy grant too".into(),
        ));
    }
    if !sandbox.live {
        return Err(ClientError::Invalid(format!(
            "sandbox {:?} has ended: save the item without attaching the profile to it",
            sandbox.label
        )));
    }
    Ok(Some(sandbox_id))
}

/// The issuers that gain the profile for their next sandboxes, checked
/// before anything is written: on a sandbox's request, only the one that
/// started it ([`check_future_sandboxes`]); on a local agent's, those the
/// person picked by ID, each an active issuer of the proxy's signed grant
/// with room (ADR 0068 §8).
pub(crate) fn check_issuers(
    card: &SecretRequestCard,
    ctx: &CardContext,
    input: &FulfillSecretRequest,
    spec: Option<&ProxyCredentialSpec>,
) -> ClientResult<Vec<AgentId>> {
    let future = check_future_sandboxes(card, ctx, input, spec)?;
    if input.grant_to_issuers.is_empty() {
        return Ok(future.into_iter().collect());
    }
    if card.from_sandbox() {
        return Err(ClientError::Invalid(
            "only the issuer that started the sandbox that asked can get the profile here (`future_sandboxes`); nothing was saved".into(),
        ));
    }
    let Some(proxy) = ctx.current_proxy.filter(|_| spec.is_some()) else {
        return Err(ClientError::Invalid(
            "giving the profile to sandbox issuers needs the proxy grant too; nothing was saved"
                .into(),
        ));
    };
    if let Some(id) = input
        .grant_to_issuers
        .iter()
        .find(|id| !ctx.issuer_can_gain(proxy, **id))
    {
        return Err(ClientError::Invalid(format!(
            "{:?} can't get the profile: it is not an active sandbox issuer of your credential proxy, or it already has {MAX_ISSUER_PROFILES} profiles. Nothing was saved",
            ctx.names.get(id).cloned().unwrap_or_else(|| id.to_string())
        )));
    }
    Ok(input.grant_to_issuers.clone())
}

/// The issuer that gains the profile for its future sandboxes (ADR 0068
/// §4), checked before anything is written: only when the person asked, only
/// on top of an attach, and only the issuer that the verified log says
/// started this sandbox, if the proxy's signed grant still lists it and it
/// has room. A spec that names issuers on its own is refused on any request:
/// nothing would show the person who gains the profile.
fn check_future_sandboxes(
    card: &SecretRequestCard,
    ctx: &CardContext,
    input: &FulfillSecretRequest,
    spec: Option<&ProxyCredentialSpec>,
) -> ClientResult<Option<AgentId>> {
    if spec.is_some_and(|s| !s.grant_to_issuers.is_empty()) {
        return Err(ClientError::Invalid(
            "a secret request's proxy profile can't name sandbox issuers: only the issuer that started the asking sandbox can get it here (`future_sandboxes`); give it to others with `klav proxy issuer add`".into(),
        ));
    }
    if !input.future_sandboxes {
        return Ok(None);
    }
    let sandbox = match &card.sandbox {
        Some(sandbox) if input.attach_sandbox && spec.is_some() => sandbox,
        _ => {
            return Err(ClientError::Invalid(
                "allowing future sandboxes goes with attaching the profile to the sandbox that asked".into(),
            ));
        }
    };
    if !ctx.issuer_can_gain(card.agent_id, sandbox.issuer_id) {
        let name = sandbox
            .issuer
            .clone()
            .unwrap_or_else(|| sandbox.issuer_id.to_string());
        return Err(ClientError::Invalid(format!(
            "{name:?} can't get the profile for its future sandboxes: it is no longer an active sandbox issuer of your credential proxy, or it already has {MAX_ISSUER_PROFILES} profiles. Nothing was saved; try again for this sandbox only"
        )));
    }
    Ok(Some(sandbox.issuer_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use klav_core::crypto::agent::seal_secret_request;
    use klav_core::crypto::identity::IdentityKeyPair;

    fn sample_proposal() -> SecretRequestProposal {
        SecretRequestProposal {
            v: SECRET_REQUEST_FORMAT_VERSION,
            mode: SecretRequestMode::Create,
            kind: Some(ItemKind::ApiKey),
            title: Some("Stripe API key".into()),
            vault_id: None,
            project_id: None,
            target_item_id: None,
            field: "api_key".into(),
            placeholder: Some("sk_live_…".into()),
            setup_url: Some("https://dashboard.stripe.com/apikeys".into()),
            base_url: Some("https://api.stripe.com".into()),
            urls: vec![],
            notes: Some("Needed for billing tests".into()),
            proxy_proposal: Some(ProxyProposal {
                preset: None,
                profile: "stripe".into(),
                upstream: "https://api.stripe.com".into(),
                header: "authorization".into(),
                prefix: "Bearer ".into(),
                methods: vec!["GET".into(), "POST".into()],
                ask_methods: vec!["DELETE".into()],
                path_prefixes: vec!["/v1".into()],
                rate_per_minute: Some(60),
            }),
            env_link: None,
            sandbox_id: None,
        }
    }

    #[test]
    fn open_and_check_proposal_verifies_digest_and_setup_url() {
        let account_id = AccountId::generate();
        let identity = IdentityKeyPair::generate();
        let agent_id = AgentId::generate();
        let req_id = SecretRequestId::generate();
        let proposal = sample_proposal();
        let canonical = serde_json::to_vec(&proposal).unwrap();
        let digest = agent::body_digest(&canonical);
        let blob = seal_secret_request(identity.public(), account_id, agent_id, req_id, &canonical)
            .unwrap();
        let mut info = SecretRequestInfo {
            id: req_id,
            agent_id,
            agent_name: "claude".into(),
            mode: SecretRequestMode::Create,
            target_item_id: None,
            reason: "Need Stripe key".into(),
            proposal_digest: Blob::new(digest.to_vec()),
            proposal_blob: Some(Blob::new(blob)),
            status: SecretRequestState::Pending,
            created_at: 1_700_000_000_000,
            expires_at: 1_700_003_600_000,
            decided_at: None,
            decision: None,
            signature: None,
            sandbox_id: None,
            sandbox_label: None,
        };
        let OpenedProposal::Secret(opened, setup) =
            open_and_check_proposal(&identity, account_id, &info).unwrap()
        else {
            panic!("a secret request");
        };
        assert_eq!(*opened, proposal);
        let setup = setup.unwrap();
        assert_eq!(setup.host, "dashboard.stripe.com");
        assert!(!setup.has_punycode);

        // Tampered digest is rejected.
        let mut bad_digest = digest;
        bad_digest[0] ^= 0xff;
        info.proposal_digest = Blob::new(bad_digest.to_vec());
        let err = open_and_check_proposal(&identity, account_id, &info).unwrap_err();
        assert!(err.contains("digest"), "{err}");
    }

    #[test]
    fn build_fulfillment_decision_enforces_t236_and_verifies() {
        let identity = IdentityKeyPair::generate();
        let req_id = SecretRequestId::generate();
        let agent_id = AgentId::generate();
        let item = ItemSummary {
            id: ItemId::generate(),
            reference: "klav://Personal/Private/Stripe".into(),
            vault_id: VaultId::generate(),
            vault: "Personal".into(),
            project_id: ProjectId::generate(),
            project: "Private".into(),
            kind: ItemKind::ApiKey,
            title: "Stripe".into(),
            username: None,
            urls: vec![],
            confirmed_urls: vec![],
            pending_urls: vec![],
            tags: vec![],
            version: 1,
            updated_at: 0,
            trashed: false,
            expires_at_ms: None,
            passkey: None,
            author_agent_id: None,
            protected_by: Vec::new(),
        };

        // Outside grant: IDs must be omitted (T236).
        let outside = build_fulfillment_decision(
            req_id,
            agent_id,
            &item,
            false,
            "api_key".into(),
            Some("stripe".into()),
            None,
            None,
            None,
        )
        .unwrap();
        assert!(!outside.in_grant);
        assert!(outside.vault_id.is_none());
        assert!(outside.project_id.is_none());
        assert!(outside.item_id.is_none());
        assert_eq!(outside.proxy_profile.as_deref(), Some("stripe"));

        // In grant: IDs included and signature round-trips.
        let inside = build_fulfillment_decision(
            req_id,
            agent_id,
            &item,
            true,
            "api_key".into(),
            None,
            None,
            None,
            None,
        )
        .unwrap();
        let digest = [0x42u8; 32];
        let bytes = serde_json::to_vec(&inside).unwrap();
        let decided_at = 1_700_000_000_000i64;
        let sig = sign_secret_request_decision(
            &identity,
            &SecretRequestDecisionToSign {
                request: req_id,
                agent: agent_id,
                proposal_digest: &digest,
                decision: &bytes,
                decided_at_ms: u64::try_from(decided_at).unwrap(),
            },
        );
        let info = SecretRequestInfo {
            id: req_id,
            agent_id,
            agent_name: "claude".into(),
            mode: SecretRequestMode::Create,
            target_item_id: None,
            reason: "Need Stripe key".into(),
            proposal_digest: Blob::new(digest.to_vec()),
            proposal_blob: None,
            status: SecretRequestState::Fulfilled,
            created_at: decided_at - 1000,
            expires_at: decided_at + 3_600_000,
            decided_at: Some(decided_at),
            decision: Some(Blob::new(bytes)),
            signature: Some(Blob::new(sig.to_bytes().to_vec())),
            sandbox_id: None,
            sandbox_label: None,
        };
        let verified = verify_decision(identity.public(), &info).unwrap().unwrap();
        assert_eq!(verified, inside);

        // Proxy spec conversion preserves every field.
        let spec = proxy_spec_from_proposal(
            sample_proposal().proxy_proposal.as_ref().unwrap(),
            "api_key",
        );
        assert_eq!(spec.profile, "stripe");
        assert_eq!(spec.field.as_deref(), Some("api_key"));
        assert!(!spec.ask);
    }

    /// A pending sandbox's request sealed by `proxy` for `sandbox`, with
    /// the proposal naming `named` (ADR 0053 layer 4).
    fn sandbox_info(
        identity: &IdentityKeyPair,
        account_id: AccountId,
        proxy: AgentId,
        sandbox: Option<SandboxId>,
        named: Option<SandboxId>,
    ) -> SecretRequestInfo {
        let req_id = SecretRequestId::generate();
        let mut proposal = sample_proposal();
        proposal.sandbox_id = named;
        let canonical = serde_json::to_vec(&proposal).unwrap();
        let digest = agent::body_digest(&canonical);
        let blob =
            seal_secret_request(identity.public(), account_id, proxy, req_id, &canonical).unwrap();
        SecretRequestInfo {
            id: req_id,
            agent_id: proxy,
            agent_name: "klav-proxy".into(),
            mode: SecretRequestMode::Create,
            target_item_id: None,
            reason: "the sandbox needs Stripe".into(),
            proposal_digest: Blob::new(digest.to_vec()),
            proposal_blob: Some(Blob::new(blob)),
            status: SecretRequestState::Pending,
            created_at: 1_700_000_000_000,
            expires_at: 1_700_003_600_000,
            decided_at: None,
            decision: None,
            signature: None,
            sandbox_id: sandbox,
            sandbox_label: Some("server's label".into()),
        }
    }

    /// ADR 0053 layer 4: a server can't move a sandbox's proposal to
    /// another sandbox of the proxy, nor strip the sandbox to show it as the
    /// proxy's own, nor label a local agent's proposal as a sandbox's.
    #[test]
    fn a_proposal_naming_another_sandbox_than_the_request_is_tampered() {
        let account_id = AccountId::generate();
        let identity = IdentityKeyPair::generate();
        let proxy = AgentId::generate();
        let sandbox = SandboxId::generate();

        let honest = sandbox_info(&identity, account_id, proxy, Some(sandbox), Some(sandbox));
        let OpenedProposal::Secret(opened, _) =
            open_and_check_proposal(&identity, account_id, &honest).unwrap()
        else {
            panic!("a secret request");
        };
        assert_eq!(opened.sandbox_id, Some(sandbox));

        // Swapped: the server names another sandbox of the same proxy.
        let mut swapped = honest.clone();
        swapped.sandbox_id = Some(SandboxId::generate());
        let err = open_and_check_proposal(&identity, account_id, &swapped).unwrap_err();
        assert!(err.contains("tampered"), "{err}");

        // Stripped: the server drops the sandbox to show it as the
        // proxy's own request.
        let mut stripped = honest;
        stripped.sandbox_id = None;
        let err = open_and_check_proposal(&identity, account_id, &stripped).unwrap_err();
        assert!(err.contains("tampered"), "{err}");

        // A proposal that names no sandbox, shown as a sandbox's.
        let unnamed = sandbox_info(&identity, account_id, proxy, Some(sandbox), None);
        let err = open_and_check_proposal(&identity, account_id, &unnamed).unwrap_err();
        assert!(err.contains("tampered"), "{err}");
    }

    /// ADR 0067: a permission request opens as itself, and a server that
    /// ties it to an item or a sandbox gets a card that refuses it.
    #[test]
    fn a_permission_request_opens_only_as_a_local_agents_own() {
        use klav_core::permission_request::WantedProject;
        let account_id = AccountId::generate();
        let identity = IdentityKeyPair::generate();
        let agent = AgentId::generate();
        let mut info = sandbox_info(&identity, account_id, agent, None, None);
        let wanted = PermissionRequestProposal {
            projects: vec![WantedProject::parse("Personal/Atlas")],
            ..PermissionRequestProposal::default()
        };
        let canonical = serde_json::to_vec(&wanted).unwrap();
        info.proposal_digest = Blob::new(agent::body_digest(&canonical).to_vec());
        info.proposal_blob = Some(Blob::new(
            seal_secret_request(identity.public(), account_id, agent, info.id, &canonical).unwrap(),
        ));
        let open = |info: &SecretRequestInfo| open_and_check_proposal(&identity, account_id, info);
        assert!(matches!(
            open(&info).unwrap(),
            OpenedProposal::Permissions(p) if p == wanted
        ));
        for change in [
            (|i| i.mode = SecretRequestMode::Update) as fn(&mut SecretRequestInfo),
            |i| i.target_item_id = Some(ItemId::generate()),
            |i| i.sandbox_id = Some(SandboxId::generate()),
        ] {
            let mut moved = info.clone();
            change(&mut moved);
            let err = open(&moved).unwrap_err();
            assert!(err.contains("tampered"), "{err}");
        }
        // Another agent's name on it: the envelope is bound to who asked.
        let mut other = info.clone();
        other.agent_id = AgentId::generate();
        assert!(open(&other).unwrap_err().contains("decrypt"));
    }

    #[test]
    fn a_taken_profile_name_gets_the_next_free_suffix() {
        let taken = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            free_profile_name("github", &taken(&["github"])).as_deref(),
            Some("github-2")
        );
        assert_eq!(
            free_profile_name("github", &taken(&["github", "github-2", "github-3"])).as_deref(),
            Some("github-4")
        );
        // Never longer than a profile name may be.
        let long = "a".repeat(klav_proto::agent::MAX_PROFILE_NAME);
        let free = free_profile_name(&long, &taken(&[long.as_str()])).unwrap();
        assert!(klav_proto::agent::profile_name_ok(&free), "{free}");
        assert!(free.ends_with("-2"));
        // A trailing `-` is not doubled.
        assert_eq!(
            free_profile_name("a-", &taken(&["a-"])).as_deref(),
            Some("a-2")
        );
    }

    fn origin(live: bool) -> SecretRequestSandbox {
        SecretRequestSandbox {
            sandbox_id: SandboxId::generate(),
            label: "ci-runner".into(),
            issuer_id: AgentId::generate(),
            issuer: Some("boat".into()),
            status: if live {
                SandboxStatus::Active
            } else {
                SandboxStatus::Ended
            },
            live,
            expires_at: 1,
        }
    }

    fn card_for(proxy: AgentId, sandbox: Option<SecretRequestSandbox>) -> SecretRequestCard {
        SecretRequestCard {
            id: SecretRequestId::generate(),
            status: SecretRequestState::Pending,
            agent_id: proxy,
            agent: "klav-proxy".into(),
            mode: SecretRequestMode::Create,
            target_item_id: None,
            target_reference: None,
            target_title: None,
            target_kind: None,
            reason: String::new(),
            created_at: 0,
            expires_at: 1,
            decided_at: None,
            proposal_digest: String::new(),
            proposal: Some(sample_proposal()),
            env_link: None,
            proposal_error: None,
            setup_url: None,
            agent_projects: Vec::new(),
            decision: None,
            sandbox_id: sandbox.as_ref().map(|s| s.sandbox_id),
            sandbox,
            proxy_profile_taken: false,
            proxy_profile_suggested: None,
            proxy_issuers_keeping: Vec::new(),
            attach_available: false,
            future_available: false,
            permission_proposal: None,
            permissions: None,
            proxy_base_version: None,
            existing_profiles: Vec::new(),
            existing_items: Vec::new(),
            proxy_issuers: Vec::new(),
        }
    }

    fn fulfill_input(grant_proxy: bool, attach_sandbox: bool) -> FulfillSecretRequest {
        FulfillSecretRequest {
            secret: SecretText::new("sk_test"),
            grant_proxy,
            attach_sandbox,
            ..FulfillSecretRequest::default()
        }
    }

    /// Q6 (a) and Q7: the checks before anything is written. An attach
    /// only with the proxy grant, to a live sandbox, of a base-URL profile
    /// under a free name, through the proxy that asked.
    #[test]
    fn a_sandbox_fulfillment_attaches_only_a_free_base_url_profile_to_a_live_sandbox() {
        let proxy = AgentId::generate();
        let mut ctx = CardContext {
            current_proxy: Some(proxy),
            ..CardContext::default()
        };
        ctx.proxies
            .insert(proxy, (vec!["github".into()], Vec::new()));
        let spec = proxy_spec_from_proposal(
            sample_proposal().proxy_proposal.as_ref().unwrap(),
            "api_key",
        );
        let live = card_for(proxy, Some(origin(true)));
        let sandbox = live.sandbox_id;

        // Attach, with the grant, to a live sandbox: the decision names it.
        assert_eq!(
            check_sandbox_fulfillment(&live, &ctx, &fulfill_input(true, true), Some(&spec))
                .unwrap(),
            sandbox
        );
        // Unchecked by default: nothing attached.
        assert_eq!(
            check_sandbox_fulfillment(&live, &ctx, &fulfill_input(true, false), Some(&spec))
                .unwrap(),
            None
        );
        // Never without the proxy grant.
        assert!(check_sandbox_fulfillment(&live, &ctx, &fulfill_input(false, true), None).is_err());
        // Never to an ended sandbox.
        let ended = card_for(proxy, Some(origin(false)));
        assert!(
            check_sandbox_fulfillment(&ended, &ctx, &fulfill_input(true, true), Some(&spec))
                .is_err()
        );
        // The grant without attach still works for an ended sandbox.
        assert_eq!(
            check_sandbox_fulfillment(&ended, &ctx, &fulfill_input(true, false), Some(&spec))
                .unwrap(),
            None
        );
        // Never an MCP, Postgres or tunnel profile.
        let mut mcp = spec.clone();
        mcp.mcp = Some(Default::default());
        assert!(
            check_sandbox_fulfillment(&live, &ctx, &fulfill_input(true, false), Some(&mcp))
                .is_err()
        );
        // Q7: a taken name is refused, even typed in by the caller.
        let mut taken = spec.clone();
        taken.profile = "github".into();
        let err = check_sandbox_fulfillment(&live, &ctx, &fulfill_input(true, false), Some(&taken))
            .unwrap_err();
        assert!(
            err.to_string().contains("already has a profile named"),
            "{err}"
        );
        // Only through the proxy that asked.
        let other = CardContext {
            current_proxy: Some(AgentId::generate()),
            ..CardContext::default()
        };
        assert!(
            check_sandbox_fulfillment(&live, &other, &fulfill_input(true, false), Some(&spec))
                .is_err()
        );
        // A local agent's request never attaches.
        let local = card_for(proxy, None);
        assert!(
            check_sandbox_fulfillment(&local, &ctx, &fulfill_input(true, true), Some(&spec))
                .is_err()
        );
        assert_eq!(
            check_sandbox_fulfillment(&local, &ctx, &fulfill_input(true, false), Some(&spec))
                .unwrap(),
            None
        );
    }

    /// ADR 0068 §4: future sandboxes only when the person asks, only on top
    /// of an attach, and only for the issuer the verified log names, while
    /// it is an active issuer of the proxy's grant with room.
    #[test]
    fn future_sandboxes_reach_only_the_verified_issuer_and_only_when_asked() {
        let proxy = AgentId::generate();
        let live = card_for(proxy, Some(origin(true)));
        let issuer = live.sandbox.as_ref().unwrap().issuer_id;
        let ctx_with = |profiles: usize, active: bool| {
            let names = (0..profiles).map(|n| format!("p{n}")).collect();
            let mut ctx = CardContext {
                current_proxy: Some(proxy),
                ..CardContext::default()
            };
            ctx.proxies
                .insert(proxy, (Vec::new(), vec![(issuer, names)]));
            if active {
                ctx.active_agents.insert(issuer);
            }
            ctx
        };
        let ctx = ctx_with(1, true);
        let spec = proxy_spec_from_proposal(
            sample_proposal().proxy_proposal.as_ref().unwrap(),
            "api_key",
        );
        assert!(spec.grant_to_issuers.is_empty());
        let asked = |grant: bool, attach: bool| FulfillSecretRequest {
            future_sandboxes: true,
            ..fulfill_input(grant, attach)
        };

        // Off by default, with and without the attach.
        for attach in [false, true] {
            let input = fulfill_input(true, attach);
            assert_eq!(
                check_future_sandboxes(&live, &ctx, &input, Some(&spec)).unwrap(),
                None
            );
        }
        // Checked: the issuer of the verified log, and no other.
        assert_eq!(
            check_future_sandboxes(&live, &ctx, &asked(true, true), Some(&spec)).unwrap(),
            Some(issuer)
        );
        // Never without the attach, without the grant, or on a local
        // agent's request.
        let local = card_for(proxy, None);
        for (card, input, spec) in [
            (&live, asked(true, false), Some(&spec)),
            (&live, asked(false, true), None),
            (&local, asked(true, true), Some(&spec)),
        ] {
            assert!(check_future_sandboxes(card, &ctx, &input, spec).is_err());
        }
        // Never an issuer with no room, one that is not active, or one the
        // proxy's grant does not list.
        for refused in [
            ctx_with(MAX_ISSUER_PROFILES, true),
            ctx_with(1, false),
            CardContext::default(),
        ] {
            let err = check_future_sandboxes(&live, &refused, &asked(true, true), Some(&spec))
                .unwrap_err();
            assert!(err.to_string().contains("Nothing was saved"), "{err}");
        }
        // Issuers smuggled in the edited profile are refused, whatever the
        // rest says: no prompt would name them.
        let mut smuggled = spec.clone();
        smuggled.grant_to_issuers = vec![issuer];
        for input in [fulfill_input(true, false), asked(true, true)] {
            assert!(check_future_sandboxes(&live, &ctx, &input, Some(&smuggled)).is_err());
            assert!(check_future_sandboxes(&local, &ctx, &input, Some(&smuggled)).is_err());
        }
        // An older client's fulfillment says nothing, and means no; what it
        // does not say is not written, so an older `klavd` still reads it.
        let older: FulfillSecretRequest =
            serde_json::from_value(serde_json::json!({"digest": "00", "secret": "x"})).unwrap();
        assert!(!older.future_sandboxes);
        assert!(
            serde_json::to_value(&older)
                .unwrap()
                .get("future_sandboxes")
                .is_none()
        );
    }

    /// The decision on a sandbox's request: never `in_grant`, and
    /// `attach_sandbox` only equal to the request's sandbox.
    #[test]
    fn a_sandbox_decision_is_built_for_its_sandbox() {
        let sandbox = SandboxId::generate();
        let item = ItemSummary {
            id: ItemId::generate(),
            vault_id: VaultId::generate(),
            project_id: ProjectId::generate(),
            reference: "klav://Personal/Default/Maple".into(),
            vault: "Personal".into(),
            project: "Default".into(),
            kind: ItemKind::ApiKey,
            title: "Maple".into(),
            username: None,
            urls: vec![],
            confirmed_urls: vec![],
            pending_urls: vec![],
            tags: vec![],
            version: 1,
            updated_at: 0,
            trashed: false,
            expires_at_ms: None,
            passkey: None,
            author_agent_id: None,
            protected_by: Vec::new(),
        };
        let (req, proxy) = (SecretRequestId::generate(), AgentId::generate());
        let attach = build_fulfillment_decision(
            req,
            proxy,
            &item,
            false,
            "api_key".into(),
            Some("github-2".into()),
            None,
            Some(sandbox),
            Some(sandbox),
        )
        .unwrap();
        assert_eq!(attach.attach_sandbox, Some(sandbox));
        assert!(attach.item_id.is_none());
        // Another sandbox, an attach without a profile, or `in_grant` on a
        // sandbox's request: refused before signing.
        assert!(
            build_fulfillment_decision(
                req,
                proxy,
                &item,
                false,
                "api_key".into(),
                Some("github-2".into()),
                None,
                Some(sandbox),
                Some(SandboxId::generate()),
            )
            .is_err()
        );
        assert!(
            build_fulfillment_decision(
                req,
                proxy,
                &item,
                false,
                "api_key".into(),
                None,
                None,
                Some(sandbox),
                Some(sandbox),
            )
            .is_err()
        );
        assert!(
            build_fulfillment_decision(
                req,
                proxy,
                &item,
                true,
                "api_key".into(),
                None,
                None,
                Some(sandbox),
                None,
            )
            .is_err()
        );
    }
}
