//! Answering a request with what the person already has (ADR 0068 §8).
//!
//! A sandbox, or a local agent, asks for access to a service through the
//! credential proxy with a secret request that carries a `proxy_proposal`
//! (ADR 0046, ADR 0053). Instead of typing a new secret, the person may
//! answer with:
//!
//! - **a profile the proxy already has** (`existing_profile`): it is attached
//!   to the sandbox that asked, given to issuers for their next sandboxes, or
//!   both. The profile itself never changes;
//! - **an item of their vault** (`existing_item`): the proxy gets it under
//!   the profile the request proposes. The item isn't copied or changed.
//!
//! What keeps it safe:
//!
//! - **The asker names a service, never a credential.** What the card offers
//!   ([`AccessOptions`]) is worked out here, on the person's device, from
//!   their vault and the proxy's verified grant. None of it is sent: the
//!   asker gets the same answer whether or not there was a match (T394).
//! - **Matches go by address, never by name.** A profile is offered when it
//!   goes to the very host the request names, and an item when a site the
//!   person saved on it covers that host. The names in a request are the
//!   asker's words, so they are never compared (T395).
//! - **Nothing that exists is re-pointed (ADR 0053 Q7, T300).** An item the
//!   proxy already holds has one profile, and granting it again would replace
//!   that profile for everyone: it is refused, and the card offers the
//!   profile instead. Answering with a profile changes only which issuers
//!   have it.
//! - **Nothing half-chosen is guessed.** An answer names exactly one source,
//!   the version of the grant the card was built from, and nothing that has
//!   no meaning for it; anything else is refused before presence (T397).
//! - **Presence always**, between [`Unlocked::prepare_proxy_access`] and
//!   [`Unlocked::commit_proxy_access`], with the item's own title.

use klav_core::ids::{AgentId, ItemId, SandboxId, SecretRequestId};
use klav_core::model::item::{FieldKind, FieldValue, Item, ItemKind, main_secret_field};
use klav_core::secret_request::{ProxyProposal, SecretRequestMode, SecretRequestProposal};
use klav_core::site;
use klav_proto::agent::{GrantPayload, ProxyProfile};
use klav_proto::secret_request::SecretRequestInfo;
use serde::{Deserialize, Serialize};

use crate::error::{ClientError, ClientResult};
use crate::issuers::MAX_ISSUER_PROFILES;
use crate::proxy_admin::{
    PairingCheck, PreparedProfileIssuers, PreparedProxyChange, ProxyRuleView, credential_view,
};
use crate::secret_requests::{
    CardContext, Ending, FulfillSecretRequest, FulfillSecretResult, Fulfilled, Pending,
    SecretRequestCard, SecretRequestSandbox, check_issuers, check_sandbox_fulfillment,
    proxy_spec_from_proposal,
};
use crate::session::{ItemFilter, ItemSummary, Unlocked};

/// Most items a card suggests. The person can pick any other.
const MAX_ITEM_SUGGESTIONS: usize = 5;

/// A profile the account's proxy already has for the host a request names.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExistingProxyProfile {
    /// Its name, which an answer gives back in `existing_profile`.
    pub name: String,
    /// The item whose value it uses.
    pub item_id: ItemId,
    /// That item's title, from this device's vault.
    pub title: String,
    /// Where it goes.
    pub upstream: String,
    /// What it lets through, which may be more or less than what was asked.
    pub rules: Vec<ProxyRuleView>,
    /// The sandbox that asked can get it now. Only a base-URL profile can
    /// reach a sandbox already running; one with tunnels needs a new one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub attachable: bool,
    /// The issuer of the sandbox that asked can get it for its next ones.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub future_available: bool,
    /// That issuer has it already: its next sandboxes may use it as it is.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub issuer_has: bool,
}

/// An item of the person's that a site saved on it ties to the host a
/// request names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExistingItemChoice {
    /// The item, which an answer gives back in `existing_item`.
    pub item_id: ItemId,
    /// Its title.
    pub title: String,
    /// `Vault/Project`.
    pub place: String,
    /// Its type.
    pub kind: ItemKind,
}

/// A sandbox issuer the person may give the profile to, on a local agent's
/// request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyIssuerChoice {
    /// The issuer, which an answer gives back in `grant_to_issuers`.
    pub agent_id: AgentId,
    /// Its name, which the agent chose: two may share one.
    pub name: String,
    /// It is the agent that asks.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub asking: bool,
    /// It has room for one more profile.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub room: bool,
    /// The profiles its sandboxes may use today.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<String>,
}

/// What a card offers besides typing a new secret. For the person only.
#[derive(Debug, Default)]
pub(crate) struct AccessOptions {
    pub(crate) base_version: Option<u64>,
    pub(crate) profiles: Vec<ExistingProxyProfile>,
    pub(crate) items: Vec<ExistingItemChoice>,
    pub(crate) issuers: Vec<ProxyIssuerChoice>,
}

/// How the sites saved on an item stand to the host its value would go to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteCheck {
    /// One of them covers it (the same host, or a parent of it).
    Matches,
    /// It has none, so there is nothing to compare.
    Unknown,
    /// It is for somewhere else: nothing is signed until the person says it
    /// belongs there (`accept_other_site`).
    Other,
}

/// What an answer with an existing item or profile signs, to show before
/// presence. No secret, and nothing the asker wrote but the names it chose.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyAccessView {
    /// Who asks: the local agent, or the proxy for its sandbox.
    pub agent: String,
    /// The account's credential proxy.
    pub proxy: String,
    /// The title of the item whose value is used, from this device's vault.
    pub title: String,
    /// `Vault/Project` of that item.
    pub place: String,
    /// Where its value goes.
    pub upstream: String,
    /// Whether the item, or the request, is for that host.
    pub site: SiteCheck,
    /// The profile's name.
    pub profile: String,
    /// The proxy had the profile already, and it doesn't change.
    pub existing: bool,
    /// What the profile lets through once this is signed.
    pub rules: Vec<ProxyRuleView>,
    /// The sandbox that may use it now, by its label in the verified log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<String>,
    /// The issuers whose next sandboxes may use it, by name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issuers: Vec<String>,
    /// The version of the proxy's grant this is built on.
    pub base_version: u64,
    /// The proxy has no grant yet, so its words must be compared.
    pub first: bool,
    /// Its six words.
    pub pairing_code: String,
    /// Older devices or proxies would stop reading the grant: the person
    /// must say that every one is updated.
    pub needs_every_device_updated: bool,
    /// What the person should know first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// An answer checked by [`Unlocked::prepare_proxy_access`], ready to sign.
pub struct PreparedProxyAccess {
    view: ProxyAccessView,
    info: SecretRequestInfo,
    ctx: CardContext,
    fulfilled: Fulfilled,
    change: Change,
    /// What the person was shown and accepted.
    shown: Shown,
}

/// What an answer changes in the proxy's grant before the decision.
enum Change {
    /// The item joins it, under a new profile.
    Grant(Box<PreparedProxyChange>),
    /// More issuers get a profile it has.
    Issuers(Box<PreparedProfileIssuers>),
    /// Nothing: the decision alone attaches the profile.
    Nothing,
}

struct Shown {
    base_version: Option<u64>,
    words: Option<String>,
    every_device_updated: bool,
    accept_other_site: bool,
}

impl PreparedProxyAccess {
    /// What it will sign.
    #[must_use]
    pub fn view(&self) -> &ProxyAccessView {
        &self.view
    }

    /// Refuses, before presence, an answer the person gave to something
    /// else: the grant changed since the card, or the value would go
    /// somewhere the item isn't for and they didn't say it may.
    pub fn check_accepted(&self) -> ClientResult<()> {
        let view = &self.view;
        let base_version = self.shown.base_version.ok_or_else(|| {
            ClientError::Invalid(
                "an answer with an existing item or profile needs the version of the proxy's grant the card showed (`proxy_base_version`)".into(),
            )
        })?;
        match &self.change {
            Change::Grant(change) => change.check_shown(
                base_version,
                None,
                self.shown.words.as_deref(),
                self.shown.every_device_updated,
            )?,
            Change::Issuers(_) | Change::Nothing => {
                if view.base_version != base_version {
                    return Err(ClientError::Invalid(format!(
                        "the grant of the proxy {:?} changed since it was shown (version {}); run it again",
                        view.proxy, view.base_version
                    )));
                }
            }
        }
        if view.site == SiteCheck::Other && !self.shown.accept_other_site {
            return Err(ClientError::Invalid(if view.existing {
                format!(
                    "the profile {:?} goes to {}, which is not what was asked for; nothing was shared. Confirm it to answer with it anyway (`--accept-other-site`)",
                    view.profile, view.upstream
                )
            } else {
                format!(
                    "{:?} is saved for another site than {}; nothing was shared. Confirm that its value may go there to share it anyway (`--accept-other-site`)",
                    view.title, view.upstream
                )
            }));
        }
        Ok(())
    }
}

impl FulfillSecretRequest {
    /// Whether it answers with an item or a profile the person has, instead
    /// of a typed value.
    #[must_use]
    pub fn uses_existing(&self) -> bool {
        self.existing_item.is_some() || self.existing_profile.is_some()
    }

    /// Refuses an answer that mixes sources or carries something with no
    /// meaning for the one it names: a toggle left on from another choice
    /// would otherwise be ignored, or worse, obeyed (T397).
    pub(crate) fn check_shape(&self) -> ClientResult<()> {
        let refuse = |what: &str| Err(ClientError::Invalid(format!("{what}; nothing was shared")));
        if !self.uses_existing() {
            return if self.accept_other_site {
                refuse("`accept_other_site` only goes with an existing item or profile")
            } else {
                Ok(())
            };
        }
        if self.existing_item.is_some() && self.existing_profile.is_some() {
            return refuse("answer with an existing item or an existing profile, not both");
        }
        if !self.secret.expose().is_empty() {
            return refuse("answer with a typed value or with something you have, not both");
        }
        if !self.grant_proxy {
            return refuse(
                "an existing item or profile only answers a request through the credential proxy (`grant_proxy`)",
            );
        }
        if self.vault.is_some()
            || self.project.is_some()
            || self.title.is_some()
            || self.urls.is_some()
            || self.notes.is_some()
            || self.allow_duplicate
            || self.env_link.is_some()
            || self.proxy_credential.is_some()
        {
            return refuse(
                "an existing item stays as it is: no title, place, sites, notes, environment or edited profile goes with it",
            );
        }
        if self.existing_profile.is_some() && (self.proxy_profile.is_some() || self.field.is_some())
        {
            return refuse("an existing profile keeps its name and its field");
        }
        Ok(())
    }
}

/// Whether a sandbox that is already running can get `profile` (ADR 0053
/// §5): only a base-URL one, as the proxy checks too.
fn attachable(profile: &ProxyProfile) -> bool {
    profile.mcp.is_none()
        && profile.tunnel.is_none()
        && profile.pg.is_none()
        && !profile.caller_only
}

/// How the sites the person saved on `item` stand to `upstream`. A site an
/// agent added and the person hasn't confirmed doesn't count, and neither
/// does the base URL of an item an agent wrote last: either would let an
/// agent vouch for its own address.
fn site_check(summary: &ItemSummary, item: &Item, upstream: &str) -> SiteCheck {
    let mut sites = summary.confirmed_urls.clone();
    if summary.author_agent_id.is_none()
        && let Some(FieldValue::Plain(base)) = item.field("base_url").map(|f| f.value())
        && !base.trim().is_empty()
    {
        sites.push(base.clone());
    }
    if sites.is_empty() {
        SiteCheck::Unknown
    } else if site::url_matches(upstream, &sites) {
        SiteCheck::Matches
    } else {
        SiteCheck::Other
    }
}

/// The field of `item` whose value the proxy would use: the one the person
/// names, or the main secret of a login or an API key. Never the one the
/// request names, which would let the asker choose what is read from an item
/// it can't see (T396). A one-time password seed is never shared.
fn value_field(summary: &ItemSummary, item: &Item, named: Option<&str>) -> ClientResult<String> {
    let title = &summary.title;
    let name = match (named.map(str::trim), summary.kind) {
        (Some(name), _) => name,
        (None, ItemKind::Login | ItemKind::ApiKey) => {
            main_secret_field(summary.kind).unwrap_or_default()
        }
        (None, _) => {
            return Err(ClientError::Invalid(format!(
                "{title:?} is neither a login nor an API key: name the field that holds the value"
            )));
        }
    };
    let field = item.field(name).filter(|f| !f.is_empty()).ok_or_else(|| {
        ClientError::NotFound(format!("a value in the field {name:?} of {title:?}"))
    })?;
    if field.kind() == FieldKind::Totp || !matches!(field.value(), FieldValue::Secret(_)) {
        return Err(ClientError::Invalid(format!(
            "the field {name:?} of {title:?} can't be a credential for the proxy: pick one that holds a token or a password"
        )));
    }
    Ok(name.to_owned())
}

/// The profile of `payload` that uses `item`, if the proxy holds it; an
/// empty name when it holds it as another profile's second item.
fn held_as(payload: &GrantPayload, item: ItemId) -> Option<String> {
    payload.items.iter().any(|i| i.item_id == item).then(|| {
        payload
            .profiles
            .iter()
            .find(|p| p.item_id == Some(item))
            .map(|p| p.name.clone())
            .unwrap_or_default()
    })
}

/// Who an answer with a profile the proxy has reaches: the sandbox that
/// asked, and the issuers. At least one, each checked against the verified
/// log and the proxy's signed grant.
fn profile_reach(
    card: &SecretRequestCard,
    ctx: &CardContext,
    input: &FulfillSecretRequest,
    profile: &ProxyProfile,
) -> ClientResult<(Option<SandboxId>, Vec<AgentId>)> {
    let refuse = |what: String| Err(ClientError::Invalid(format!("{what}; nothing was shared")));
    let name = &profile.name;
    let Some(sandbox_id) = card.sandbox_id else {
        if input.attach_sandbox || input.future_sandboxes {
            return refuse(
                "this request isn't from a sandbox: choose the issuers that get the profile".into(),
            );
        }
        if input.grant_to_issuers.is_empty() {
            return refuse(format!(
                "choose at least one sandbox issuer to give {name:?} to"
            ));
        }
        return Ok((None, input.grant_to_issuers.clone()));
    };
    let sandbox = card.sandbox.as_ref().ok_or_else(|| {
        ClientError::Security(format!(
            "secret request {} names a sandbox the verified audit log does not show",
            card.id
        ))
    })?;
    if !input.grant_to_issuers.is_empty() {
        return refuse(
            "only the issuer that started the sandbox that asked can get the profile here (`future_sandboxes`)".into(),
        );
    }
    if ctx.current_proxy() != Some(card.agent_id) {
        return refuse("your account's credential proxy is not the one that asked".into());
    }
    if !input.attach_sandbox && !input.future_sandboxes {
        return refuse(format!(
            "choose who may use {name:?}: the sandbox that asked, its issuer's next ones, or both"
        ));
    }
    if input.attach_sandbox {
        if !sandbox.live {
            return refuse(format!(
                "sandbox {:?} has ended, so it can't get {name:?}",
                sandbox.label
            ));
        }
        if !attachable(profile) {
            return refuse(format!(
                "{name:?} is an MCP, Postgres or tunnel profile, which only a new sandbox can use: give it to the issuer's next sandboxes instead"
            ));
        }
    }
    let issuers = if input.future_sandboxes {
        if !ctx.issuer_may_have(card.agent_id, sandbox.issuer_id, name) {
            return refuse(format!(
                "{:?} can't get {name:?} for its next sandboxes: it is no longer an active sandbox issuer of your credential proxy, or it already has {MAX_ISSUER_PROFILES} profiles",
                sandbox
                    .issuer
                    .clone()
                    .unwrap_or_else(|| sandbox.issuer_id.to_string())
            ));
        }
        vec![sandbox.issuer_id]
    } else {
        Vec::new()
    };
    Ok((input.attach_sandbox.then_some(sandbox_id), issuers))
}

impl Unlocked {
    /// What a pending card offers for `proposal` from the person's own vault
    /// and the proxy's verified grant ([`AccessOptions`]).
    pub(crate) fn access_options(
        &self,
        ctx: &CardContext,
        asking: AgentId,
        sandbox: Option<&SecretRequestSandbox>,
        proposal: &ProxyProposal,
    ) -> AccessOptions {
        let Some(proxy) = ctx
            .current_proxy()
            // A sandbox's request is its proxy's: another one can't serve it.
            .filter(|proxy| sandbox.is_none() || *proxy == asking)
        else {
            return AccessOptions::default();
        };
        let grant = ctx.grant_of(proxy);
        let held: Vec<ItemId> = grant
            .map(|g| g.items.iter().map(|i| i.item_id).collect())
            .unwrap_or_default();
        let profiles = grant
            .into_iter()
            .flat_map(|g| g.profiles.iter().map(move |p| (g, p)))
            .filter(|(_, p)| !p.caller_only && site::same_origin(&p.upstream, &proposal.upstream))
            .filter_map(|(g, p)| {
                let item_id = p.item_id?;
                // One whose item this device can't see can't be shown.
                let title = self.item_summary(self.locate_item(item_id)?).ok()?.title;
                let has = sandbox.is_some_and(|s| ctx.issuer_has(proxy, s.issuer_id, &p.name));
                Some(ExistingProxyProfile {
                    name: p.name.clone(),
                    item_id,
                    title: title.clone(),
                    upstream: p.upstream.clone(),
                    rules: credential_view(item_id, title, &g.profiles, &g.policy).rules,
                    attachable: sandbox.is_some_and(|s| s.live) && attachable(p),
                    future_available: !has
                        && sandbox
                            .is_some_and(|s| ctx.issuer_may_have(proxy, s.issuer_id, &p.name)),
                    issuer_has: has,
                })
            })
            .collect();
        AccessOptions {
            base_version: Some(grant.map_or(0, |g| g.version)),
            profiles,
            items: self.items_for(&proposal.upstream, &held),
            issuers: if sandbox.is_none() {
                ctx.issuer_choices(proxy, asking)
            } else {
                Vec::new()
            },
        }
    }

    /// The person's API keys, then logins, that a site they saved ties to
    /// `upstream`, without those the proxy holds (`held`: their profile is
    /// the answer). An item is never matched by its title: a request could
    /// name `github.attacker.example` to have the GitHub token suggested.
    fn items_for(&self, upstream: &str, held: &[ItemId]) -> Vec<ExistingItemChoice> {
        let filter = ItemFilter {
            kinds: vec![ItemKind::ApiKey, ItemKind::Login],
            ..ItemFilter::default()
        };
        let mut found: Vec<ItemSummary> = self
            .list_items(&filter)
            .unwrap_or_default()
            .into_iter()
            .filter(|s| !held.contains(&s.id))
            // Opening every login on every poll would be slow in a large
            // vault: only one whose sites already match, or an API key the
            // person wrote, whose base URL is inside.
            .filter(|s| {
                site::url_matches(upstream, &s.confirmed_urls)
                    || (s.kind == ItemKind::ApiKey && s.author_agent_id.is_none())
            })
            .filter(|s| {
                self.locate_item(s.id)
                    .and_then(|loc| self.open_item(loc).ok())
                    .is_some_and(|item| {
                        site_check(s, &item, upstream) == SiteCheck::Matches
                            && value_field(s, &item, None).is_ok()
                    })
            })
            .collect();
        found.sort_by_key(|s| (s.kind != ItemKind::ApiKey, s.title.to_lowercase()));
        found.truncate(MAX_ITEM_SUGGESTIONS);
        found
            .into_iter()
            .map(|s| ExistingItemChoice {
                item_id: s.id,
                title: s.title,
                place: format!("{}/{}", s.vault, s.project),
                kind: s.kind,
            })
            .collect()
    }

    /// Checks answering pending request `id` with an item or a profile the
    /// person has ([`FulfillSecretRequest::uses_existing`]), and builds all
    /// it would sign. Nothing is written and nothing is asked: callers show
    /// [`PreparedProxyAccess::view`], ask for presence, and then
    /// [`Self::commit_proxy_access`].
    pub async fn prepare_proxy_access(
        &mut self,
        id: SecretRequestId,
        input: &FulfillSecretRequest,
    ) -> ClientResult<PreparedProxyAccess> {
        input.check_shape()?;
        let pending = self.pending_request(id, &input.digest).await?;
        if pending.proposal.mode != SecretRequestMode::Create {
            return Err(ClientError::Invalid(
                "this request asks for a new value of a credential it has: type it, since another item can't take its place".into(),
            ));
        }
        match (&input.existing_item, &input.existing_profile) {
            (Some(item), None) => self.prepare_with_item(pending, input, *item).await,
            (None, Some(profile)) => self.prepare_with_profile(pending, input, profile).await,
            _ => Err(ClientError::Invalid(
                "this answer names no existing item or profile".into(),
            )),
        }
    }

    async fn prepare_with_item(
        &mut self,
        pending: Pending,
        input: &FulfillSecretRequest,
        item_id: ItemId,
    ) -> ClientResult<PreparedProxyAccess> {
        let Pending {
            info,
            ctx,
            card,
            proposal,
        } = pending;
        let asked = proposal.proxy_proposal.as_ref().ok_or_else(|| {
            ClientError::Invalid(
                "this request doesn't say which service the credential is for, so an existing item can't answer it".into(),
            )
        })?;
        let grant = self.current_proxy().await?;
        let loc = self.find_item(&item_id.to_string())?;
        let summary = self.item_summary(loc)?;
        if summary.trashed {
            return Err(ClientError::Invalid(format!(
                "{:?} is in the trash: restore it first",
                summary.title
            )));
        }
        if let Some(held) = grant.payload.as_ref().and_then(|p| held_as(p, item_id)) {
            return Err(ClientError::Invalid(if held.is_empty() {
                format!(
                    "your credential proxy already uses {:?} for another profile; nothing was shared",
                    summary.title
                )
            } else {
                format!(
                    "your credential proxy already has {:?} as the profile {held:?}: answer with that profile. Sharing it again would change it for every sandbox that uses it",
                    summary.title
                )
            }));
        }
        let item = self.open_item(loc)?;
        let field = value_field(&summary, &item, input.field.as_deref())?;
        let mut spec = proxy_spec_from_proposal(asked, &field);
        if let Some(name) = &input.proxy_profile {
            spec.profile = name.trim().to_owned();
        } else if let Some(free) = &card.proxy_profile_suggested {
            spec.profile.clone_from(free);
        }
        // A sandbox's request can't take a name in use (Q7); neither can
        // this one, whoever asks: it only ever adds a profile.
        if grant
            .payload
            .as_ref()
            .is_some_and(|p| p.profiles.iter().any(|p| p.name == spec.profile))
        {
            return Err(ClientError::Invalid(format!(
                "your credential proxy already has a profile named {:?}: answer with that profile, or give this one another name",
                spec.profile
            )));
        }
        let attach = check_sandbox_fulfillment(&card, &ctx, input, Some(&spec))?;
        let issuers = check_issuers(&card, &ctx, input, Some(&spec))?;
        spec.grant_to_issuers.clone_from(&issuers);
        let site = site_check(&summary, &item, &spec.upstream);
        drop(item);
        let change = self
            .prepare_proxy_grant(&item_id.to_string(), &spec, PairingCheck::InPrompt)
            .await?;
        let signed = change.view();
        let mut warnings = Vec::new();
        if site == SiteCheck::Unknown {
            warnings.push(format!(
                "{:?} has no site saved, so Klav can't tell whether it is for {}: check the address",
                summary.title, spec.upstream
            ));
        }
        warnings.extend(signed.warnings.iter().cloned());
        let view = ProxyAccessView {
            agent: card.agent.clone(),
            proxy: signed.agent.clone(),
            title: summary.title.clone(),
            place: signed.place.clone(),
            upstream: spec.upstream.clone(),
            site,
            profile: spec.profile.clone(),
            existing: false,
            rules: signed
                .credential
                .as_ref()
                .map(|c| c.rules.clone())
                .unwrap_or_default(),
            sandbox: attach.and(card.sandbox.as_ref()).map(|s| s.label.clone()),
            issuers: signed.issuers_adding.clone(),
            base_version: signed.base_version,
            first: signed.first,
            pairing_code: signed.pairing_code.clone(),
            needs_every_device_updated: change.require_updated_devices(false).is_err(),
            warnings,
        };
        let fulfilled = Fulfilled::with_existing(
            &card,
            &proposal,
            summary,
            field,
            spec.profile,
            attach,
            issuers,
            Ending::ItemShared,
        );
        Ok(PreparedProxyAccess {
            view,
            info,
            ctx,
            fulfilled,
            change: Change::Grant(Box::new(change)),
            shown: Shown::of(input),
        })
    }

    async fn prepare_with_profile(
        &mut self,
        pending: Pending,
        input: &FulfillSecretRequest,
        name: &str,
    ) -> ClientResult<PreparedProxyAccess> {
        let Pending {
            info,
            ctx,
            card,
            proposal,
        } = pending;
        let grant = self.current_proxy().await?;
        let payload = grant.payload.as_ref().ok_or_else(|| {
            ClientError::Invalid(format!(
                "the proxy {:?} holds no credentials yet",
                grant.name
            ))
        })?;
        let profile = payload
            .profiles
            .iter()
            .find(|p| p.name == name.trim())
            .cloned()
            .ok_or_else(|| {
                ClientError::NotFound(format!("profile {name:?} on the proxy {:?}", grant.name))
            })?;
        // Only what this device can show by name, and that works: one whose
        // item is gone, expired or not there at all is the CLI's to sort out.
        let loc = profile
            .item_id
            .and_then(|item| self.locate_item(item))
            .ok_or_else(|| {
                ClientError::Invalid(format!(
                    "the profile {:?} has no credential this device can see; nothing was shared",
                    profile.name
                ))
            })?;
        let summary = self.item_summary(loc)?;
        self.open_item(loc)?;
        let (attach, issuers) = profile_reach(&card, &ctx, input, &profile)?;
        let base_version = payload.version;
        let rules = credential_view(
            summary.id,
            summary.title.clone(),
            &payload.profiles,
            &payload.policy,
        )
        .rules;
        let site = match &proposal.proxy_proposal {
            Some(asked) if site::same_origin(&asked.upstream, &profile.upstream) => {
                SiteCheck::Matches
            }
            // Another host, or a request that names none.
            _ => SiteCheck::Other,
        };
        let change = if issuers.is_empty() {
            None
        } else {
            Some(
                self.prepare_profile_issuers(&grant, &profile.name, &issuers)
                    .await?,
            )
        };
        let view = ProxyAccessView {
            agent: card.agent.clone(),
            proxy: grant.name.clone(),
            title: summary.title.clone(),
            place: format!("{}/{}", summary.vault, summary.project),
            upstream: profile.upstream.clone(),
            site,
            profile: profile.name.clone(),
            existing: true,
            rules,
            sandbox: attach.and(card.sandbox.as_ref()).map(|s| s.label.clone()),
            issuers: change.as_ref().map(|c| c.names.clone()).unwrap_or_default(),
            base_version,
            first: false,
            pairing_code: grant.pairing_code.clone(),
            needs_every_device_updated: false,
            warnings: change
                .as_ref()
                .map(|c| c.warnings.clone())
                .unwrap_or_default(),
        };
        let field = profile
            .field
            .clone()
            .or_else(|| main_secret_field(summary.kind).map(str::to_owned))
            .unwrap_or_else(|| proposal.field.clone());
        let fulfilled = Fulfilled::with_existing(
            &card,
            &proposal,
            summary,
            field,
            profile.name,
            attach,
            issuers,
            Ending::ProfileExisted,
        );
        Ok(PreparedProxyAccess {
            view,
            info,
            ctx,
            fulfilled,
            change: change.map_or(Change::Nothing, |c| Change::Issuers(Box::new(c))),
            shown: Shown::of(input),
        })
    }

    /// Signs an answer checked by [`Self::prepare_proxy_access`], after
    /// presence: first the proxy's grant, when it changes, then the
    /// request's decision. If the connection drops in between, the request
    /// stays pending and the card offers the profile the proxy now has.
    pub async fn commit_proxy_access(
        &mut self,
        prepared: PreparedProxyAccess,
    ) -> ClientResult<FulfillSecretResult> {
        prepared.check_accepted()?;
        let PreparedProxyAccess {
            view,
            info,
            ctx,
            mut fulfilled,
            change,
            ..
        } = prepared;
        match change {
            Change::Grant(change) => {
                let report = self.commit_proxy_change(*change).await?;
                if !report.granted {
                    return Err(ClientError::Invalid(format!(
                        "the credential proxy did not get {:?}: {}",
                        view.title,
                        report.failed.as_deref().unwrap_or("try again")
                    )));
                }
            }
            Change::Issuers(change) => self.commit_profile_issuers(*change).await?,
            Change::Nothing => {}
        }
        fulfilled.warnings = view.warnings;
        self.finish_fulfillment(&info, &ctx, fulfilled).await
    }
}

impl Shown {
    fn of(input: &FulfillSecretRequest) -> Self {
        Self {
            base_version: input.proxy_base_version,
            words: input.shown_words.clone(),
            every_device_updated: input.every_device_updated,
            accept_other_site: input.accept_other_site,
        }
    }
}

impl Fulfilled {
    /// The outcome of answering with something the person has. The asker
    /// learns the profile's name and, unless the item is in its own grant,
    /// the field **it** named: the vault's name for it is the vault's (T394).
    #[allow(clippy::too_many_arguments)]
    fn with_existing(
        card: &SecretRequestCard,
        proposal: &SecretRequestProposal,
        item: ItemSummary,
        field: String,
        profile: String,
        attach: Option<SandboxId>,
        issuers: Vec<AgentId>,
        ending: Ending,
    ) -> Self {
        let in_grant = card.in_grant(&item);
        Self {
            field: if in_grant {
                field
            } else {
                proposal.field.clone()
            },
            item,
            in_grant,
            proxy_profile: Some(profile),
            env_linked: None,
            attach,
            issuers,
            warnings: Vec::new(),
            ending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::SecretText;
    use klav_core::ids::{ProjectId, VaultId};

    fn answer(item: bool, profile: bool) -> FulfillSecretRequest {
        FulfillSecretRequest {
            existing_item: item.then(ItemId::generate),
            existing_profile: profile.then(|| "github".into()),
            grant_proxy: true,
            proxy_base_version: Some(1),
            ..FulfillSecretRequest::default()
        }
    }

    /// T397: one source, and nothing left on from another choice.
    #[test]
    fn an_answer_names_one_source_and_nothing_that_does_not_go_with_it() {
        answer(true, false).check_shape().unwrap();
        answer(false, true).check_shape().unwrap();
        FulfillSecretRequest {
            secret: SecretText::new("typed"),
            ..FulfillSecretRequest::default()
        }
        .check_shape()
        .unwrap();
        type Edit = fn(&mut FulfillSecretRequest);
        let both: &[Edit] = &[
            |i| i.secret = SecretText::new("typed"),
            |i| i.grant_proxy = false,
            |i| i.title = Some("t".into()),
            |i| i.vault = Some("v".into()),
            |i| i.project = Some("p".into()),
            |i| i.urls = Some(Vec::new()),
            |i| i.notes = Some(SecretText::new("n")),
            |i| i.allow_duplicate = true,
            |i| i.proxy_credential = Some(Box::default()),
            |i| {
                i.env_link = Some(klav_core::secret_request::EnvLinkProposal {
                    environment: "development".into(),
                    variable: "TOKEN".into(),
                });
            },
        ];
        for edit in both {
            for (item, profile) in [(true, false), (false, true)] {
                let mut input = answer(item, profile);
                edit(&mut input);
                assert!(input.check_shape().is_err(), "{input:?}");
            }
        }
        assert!(answer(true, true).check_shape().is_err());
        // A profile keeps its own name and field; an item may take others.
        for edit in [(|i| i.proxy_profile = Some("other".into())) as Edit, |i| {
            i.field = Some("token".into())
        }] {
            let mut input = answer(false, true);
            edit(&mut input);
            assert!(input.check_shape().is_err());
            let mut input = answer(true, false);
            edit(&mut input);
            input.check_shape().unwrap();
        }
        // And the acknowledgement means nothing for a typed value.
        let typed = FulfillSecretRequest {
            accept_other_site: true,
            ..FulfillSecretRequest::default()
        };
        assert!(typed.check_shape().is_err());
    }

    /// What an older client sends is what it always was, and what it doesn't
    /// know is not written, so an older `klavd` still reads a typed answer.
    #[test]
    fn a_typed_answer_keeps_its_bytes() {
        let typed: FulfillSecretRequest =
            serde_json::from_value(serde_json::json!({"digest": "00", "secret": "x"})).unwrap();
        assert!(!typed.uses_existing());
        let back = serde_json::to_value(&typed).unwrap();
        for key in [
            "existing_item",
            "existing_profile",
            "accept_other_site",
            "grant_to_issuers",
        ] {
            assert!(back.get(key).is_none(), "{key}");
        }
    }

    fn summary(kind: ItemKind, urls: &[&str]) -> ItemSummary {
        ItemSummary {
            id: ItemId::generate(),
            vault_id: VaultId::generate(),
            project_id: ProjectId::generate(),
            reference: "klav://Personal/General/GitHub".into(),
            vault: "Personal".into(),
            project: "General".into(),
            kind,
            title: "GitHub".into(),
            username: None,
            urls: urls.iter().map(|u| (*u).to_owned()).collect(),
            confirmed_urls: urls.iter().map(|u| (*u).to_owned()).collect(),
            pending_urls: vec![],
            tags: vec![],
            version: 1,
            updated_at: 0,
            trashed: false,
            expires_at_ms: None,
            passkey: None,
            author_agent_id: None,
            protected_by: Vec::new(),
        }
    }

    /// T395: only what the person saved on the item says where it belongs.
    #[test]
    fn an_item_belongs_where_the_person_saved_it() {
        let item = Item::from_template(ItemKind::ApiKey, "GitHub").unwrap();
        let api = "https://api.github.com";
        let check = |s: &ItemSummary, item: &Item, url: &str| site_check(s, item, url);
        let github = summary(ItemKind::Login, &["https://github.com/login"]);
        assert_eq!(check(&github, &item, api), SiteCheck::Matches);
        // A look-alike with the same words in it is another site.
        for other in [
            "https://api.github.com.evil.example",
            "https://github.evil.example",
            "https://notgithub.com",
        ] {
            assert_eq!(check(&github, &item, other), SiteCheck::Other, "{other}");
        }
        let none = summary(ItemKind::ApiKey, &[]);
        assert_eq!(check(&none, &item, api), SiteCheck::Unknown);
        // A site an agent added and nobody confirmed says nothing.
        let mut unconfirmed = none.clone();
        unconfirmed.urls = vec![api.into()];
        unconfirmed.pending_urls = vec![api.into()];
        assert_eq!(check(&unconfirmed, &item, api), SiteCheck::Unknown);
        // An API key's base URL counts, unless an agent wrote the item.
        let mut with_base = item.clone();
        with_base
            .field_mut("base_url")
            .unwrap()
            .set_value(api)
            .unwrap();
        assert_eq!(check(&none, &with_base, api), SiteCheck::Matches);
        let mut by_agent = none.clone();
        by_agent.author_agent_id = Some(AgentId::generate());
        assert_eq!(check(&by_agent, &with_base, api), SiteCheck::Unknown);
    }

    /// T396: the person picks the field, or it is the main secret.
    #[test]
    fn the_value_is_the_main_secret_or_the_field_the_person_names() {
        let mut item = Item::from_template(ItemKind::ApiKey, "GitHub").unwrap();
        let s = summary(ItemKind::ApiKey, &[]);
        assert!(value_field(&s, &item, None).is_err(), "empty");
        item.field_mut("api_key").unwrap().set_value("tok").unwrap();
        item.field_mut("base_url")
            .unwrap()
            .set_value("https://api.github.com")
            .unwrap();
        assert_eq!(value_field(&s, &item, None).unwrap(), "api_key");
        assert_eq!(
            value_field(&s, &item, Some(" api_key ")).unwrap(),
            "api_key"
        );
        assert!(value_field(&s, &item, Some("nope")).is_err());
        assert!(
            value_field(&s, &item, Some("base_url")).is_err(),
            "not a secret"
        );
        // A one-time password seed is never a credential for the proxy.
        let mut code = Item::from_template(ItemKind::Totp, "GitHub").unwrap();
        let name = code
            .fields()
            .iter()
            .find(|f| f.kind() == FieldKind::Totp)
            .unwrap()
            .name()
            .to_owned();
        code.field_mut(&name)
            .unwrap()
            .set_value("JBSWY3DPEHPK3PXP")
            .unwrap();
        let s = summary(ItemKind::Totp, &[]);
        assert!(value_field(&s, &code, Some(&name)).is_err());
        assert!(value_field(&s, &code, None).is_err());
    }
}
