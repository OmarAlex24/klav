//! `klav proxy issuer add|remove` (ADR 0036 §4, E6.2): the person lets an
//! agent start sandboxes through the account's credential proxy, and with
//! what. Two grants change together, each signed by the account: the
//! proxy's (`issuers`, what each issuer may ask for) and the issuer's
//! (`sandbox`, which proxy it talks to and where). Both are `v: 3`.
//!
//! Like `klav proxy grant`, the change is prepared first (every check, the
//! names and limits to show), then `klavd` asks for presence with what it
//! is about to sign, then it is committed. Nothing here touches an item key
//! or a value.

use std::collections::HashSet;

use klav_core::crypto::agent::pairing_code;
use klav_core::crypto::identity::PublicIdentity;
use klav_core::ids::AgentId;
use klav_core::policy::{Effect, Permission, Policy, Rule};
use klav_proto::Blob;
use klav_proto::agent::{
    AgentStatus, DEFAULT_LIVE_SANDBOXES, DEFAULT_SANDBOX_TTL_SECS, GRANT_PAYLOAD_VERSION,
    GRANT_PAYLOAD_VERSION_SANDBOXES, GrantPayload, IssuerGrant, MAX_LIVE_SANDBOXES,
    MAX_SANDBOX_TTL_SECS, MIN_SANDBOX_TTL_SECS, OLDER_MAX_LIVE_SANDBOXES, SandboxIssuer,
    SandboxProxy,
};
use serde::{Deserialize, Serialize};

use crate::agents::AgentView;
use crate::error::{ClientError, ClientResult};
use crate::proxy_admin::{PairingCheck, ProxyGrant};
use crate::session::Unlocked;

/// What devices too old for sandbox issuers lose once the account signs
/// its first `v: 3` grant (`klav proxy issuer add`), shown before it and
/// in the refusal without `--every-device-is-updated`.
pub const OLDER_CLIENTS_ISSUERS: &str = "The first sandbox issuer changes the credential proxy's grant to a format older versions cannot read: a klav-proxy older than this one stops serving every credential until it is updated; an agent made an issuer gets a grant in that format too, so with an older Klav it can no longer read its own grant and its `run`, `inject` and MCP stop; devices with a Klav from before sandboxes can no longer list agents (CLI, klavd, and the request lists of the iPhone and Mac apps), and their `klav log verify` fails on the new grant. This lasts: `issuer remove` and revoking the agents do not undo it, since the issuer's grant keeps its new format, the server keeps revoked agents' grants and the log keeps every grant. Devices do not report their Klav version, so nothing can check this for you: update klav-proxy and Klav on every device (apps, CLI and klavd) first";

/// What the person is told before the account's first issuer with more live
/// sandboxes than older builds take ([`OLDER_MAX_LIVE_SANDBOXES`]).
pub const OLDER_CLIENTS_LIVE_LIMIT: &str = "An issuer with more than 50 live sandboxes gives the credential proxy's grant a limit older versions refuse, and they refuse the whole grant: a proxy older than this one, Klav Cloud's included, stops serving every credential until it is updated, and devices with an older Klav can no longer list agents (CLI, klavd, and the request lists of the iPhone and Mac apps). Setting the issuer back to 50 or fewer undoes it. Devices do not report their Klav version, so nothing can check this for you: update the proxy and Klav on every device (apps, CLI and klavd) first";

/// Most profiles one issuer may be given: the confirmation shows each.
/// The format refuses more (`GrantPayload::check_format`).
pub const MAX_ISSUER_PROFILES: usize = klav_proto::agent::MAX_ISSUER_PROFILES;

/// What the person asks for in `klav proxy issuer add`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerSpec {
    /// Profiles of the proxy its sandboxes may use.
    pub profiles: Vec<String>,
    /// Where a sandbox reaches the proxy: `tls://host:port` (spec §13.10).
    pub url: String,
    /// Longest TTL it may give a sandbox, in seconds (default 8 h).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_ttl_secs: Option<u64>,
    /// Most of its sandboxes alive at once (default 3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_live: Option<u32>,
    /// Put `inject` in `ask` in the issuer's grant (ADR 0036 E6.2, Q-D).
    #[serde(default)]
    pub inject_ask: bool,
    /// Whether its sandboxes may ask the person for secrets through the
    /// proxy (ADR 0053 Q3 (a), `--secret-requests`): `Some(true)` turns the
    /// opt-in on, `Some(false)` off, and `None` keeps it as signed (off for
    /// a new issuer). Absent from an older client: kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_requests: Option<bool>,
}

/// What an issuer change does, to show before presence. Names, limits,
/// the proxy's address and the issuer's words: never a key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssuerChangeView {
    /// The issuer.
    pub issuer_id: AgentId,
    /// Its name.
    pub issuer: String,
    /// The issuer is pending: this approves it, with its words.
    pub pending: bool,
    /// Its 6 pairing words, from the key this change signs for.
    pub pairing_code: String,
    /// The credential proxy.
    pub proxy_id: AgentId,
    /// Its name.
    pub proxy: String,
    /// `true` for `issuer remove`.
    pub remove: bool,
    /// The proxy's address the issuer's grant names (empty on remove).
    #[serde(default)]
    pub url: String,
    /// Profiles its sandboxes may use.
    #[serde(default)]
    pub profiles: Vec<String>,
    /// Longest TTL, in seconds.
    #[serde(default)]
    pub max_ttl_secs: u64,
    /// Most live sandboxes.
    #[serde(default)]
    pub max_live: u32,
    /// The issuer's policy lets it `inject` somewhere without asking.
    #[serde(default)]
    pub inject_allowed: bool,
    /// This change puts `inject` in `ask` for it.
    #[serde(default)]
    pub inject_ask: bool,
    /// The account's first `v: 3` grant: older devices break.
    #[serde(default)]
    pub first_on_account: bool,
    /// The proxy's grant version this change is built on.
    pub proxy_base_version: u64,
    /// The issuer's grant version this change is built on (0: none).
    pub issuer_base_version: u64,
    /// Which grants change: the issuer's, the proxy's.
    pub issuer_changes: bool,
    /// See `issuer_changes`.
    pub proxy_changes: bool,
    /// Warnings to show before presence.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// Its sandboxes may ask the person for secrets once this is signed
    /// (ADR 0053 Q3 (a)). Absent from an older client: no.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub secret_requests: bool,
    /// This changes the opt-in (on or off), not only the issuer's limits.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub secret_requests_changes: bool,
    /// The account's `sandbox_secret_requests` switch is off and this turns
    /// it on before the proxy's grant is signed (ADR 0053 §9).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub turns_sandbox_secret_requests_on: bool,
    /// This turns the opt-in on while the switch is off or the proxy's
    /// grant holds none yet, and the account may hold an older device or
    /// proxy: it needs the person's word that every device is updated
    /// ([`crate::proxy_admin::OLDER_CLIENTS_SANDBOX_REQUESTS`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sandbox_secret_requests_first: bool,
    /// The proxy's grant gets its first issuer with more live sandboxes
    /// than older builds take: it needs the person's word that every device
    /// and the proxy are updated ([`OLDER_CLIENTS_LIVE_LIMIT`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub live_limit_first: bool,
}

/// A checked issuer change, ready to sign.
pub struct PreparedIssuerChange {
    view: IssuerChangeView,
    issuer_public: PublicIdentity,
    /// The issuer's grant as it is (`None`: pending, no grant).
    issuer_current: Option<GrantPayload>,
    /// The issuer's grant to sign, when it changes.
    issuer_next: Option<IssuerNext>,
    proxy_public: PublicIdentity,
    /// The proxy's grant to sign, when it changes (opened, with the new
    /// `issuers`).
    proxy_next: Option<GrantPayload>,
}

/// What a sheet showed of an issuer change, sent back to sign it.
#[derive(Debug, Clone, Copy)]
pub struct IssuerShown<'a> {
    /// [`IssuerChangeView::issuer_id`].
    pub issuer: AgentId,
    /// [`IssuerChangeView::proxy_id`].
    pub proxy: AgentId,
    /// [`IssuerChangeView::proxy_base_version`].
    pub proxy_base_version: u64,
    /// [`IssuerChangeView::issuer_base_version`].
    pub issuer_base_version: u64,
    /// A pending issuer's words, as the person compared them.
    pub words: Option<&'a str>,
}

/// The issuer's new grant: a change of the one it has, or its first.
enum IssuerNext {
    Change(Box<GrantPayload>),
    First {
        policy: Policy,
        sandbox: IssuerGrant,
    },
}

impl PreparedIssuerChange {
    /// What it does.
    #[must_use]
    pub fn view(&self) -> &IssuerChangeView {
        &self.view
    }

    /// Refuses a change that is no longer the one the person was shown,
    /// before presence: either grant's version, the issuer, the proxy or a
    /// pending issuer's words changed, or older devices would break and
    /// nobody said they are updated.
    pub fn check_shown(
        &self,
        shown: &IssuerShown<'_>,
        every_device_updated: bool,
    ) -> ClientResult<()> {
        let view = &self.view;
        if view.proxy_base_version != shown.proxy_base_version
            || view.issuer_base_version != shown.issuer_base_version
        {
            return Err(ClientError::Invalid(format!(
                "the grant of {:?} or of the proxy {:?} changed since it was shown; run it again",
                view.issuer, view.proxy
            )));
        }
        if view.issuer_id != shown.issuer || view.proxy_id != shown.proxy {
            return Err(ClientError::Invalid(format!(
                "{:?} or the account's proxy is another agent than the one shown; nothing signed. Run it again",
                view.issuer
            )));
        }
        if view.pending && shown.words != Some(view.pairing_code.as_str()) {
            return Err(ClientError::Security(format!(
                "the key of agent {:?} is not the one whose words were shown; nothing signed. Run it again and compare the words",
                view.issuer
            )));
        }
        self.require_updated_devices(every_device_updated)
    }

    /// Refuses a change older builds cannot read (the account's first
    /// `v: 3` grant, its first issuer over [`OLDER_MAX_LIVE_SANDBOXES`], the
    /// first opt-in to secret requests) unless every device was updated
    /// (`--every-device-is-updated`), saying what breaks.
    pub fn require_updated_devices(&self, every_device_updated: bool) -> ClientResult<()> {
        if self.view.first_on_account && !every_device_updated {
            return Err(ClientError::Invalid(format!(
                "this is the account's first sandbox issuer. {OLDER_CLIENTS_ISSUERS}, then run it again with --every-device-is-updated"
            )));
        }
        if self.view.live_limit_first && !every_device_updated {
            return Err(ClientError::Invalid(format!(
                "{OLDER_CLIENTS_LIVE_LIMIT}, then run it again with --every-device-is-updated"
            )));
        }
        if self.view.sandbox_secret_requests_first && !every_device_updated {
            return Err(ClientError::Invalid(format!(
                "{}, then run it again with --every-device-is-updated",
                crate::proxy_admin::OLDER_CLIENTS_SANDBOX_REQUESTS
            )));
        }
        Ok(())
    }
}

/// What an issuer change did. Both grants or neither is the goal; the
/// order makes a half-done change harmless (the proxy refuses an issuer
/// it does not list), and running the same command again finishes it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssuerReport {
    /// The issuer, as it is now.
    pub issuer: AgentView,
    /// The issuer's grant was uploaded (or had nothing to change).
    pub issuer_done: bool,
    /// The proxy's grant was uploaded (or had nothing to change).
    pub proxy_done: bool,
    /// What stopped it, if it stopped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed: Option<String>,
}

impl IssuerReport {
    /// Whether both grants are as the person asked.
    #[must_use]
    pub fn complete(&self) -> bool {
        self.issuer_done && self.proxy_done && self.failed.is_none()
    }
}

/// The issuers of re-signs that a change of the proxy setting did.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IssuerResign {
    /// Issuers whose grant now names no proxy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub done: Vec<String>,
    /// Issuers whose grant could not be re-signed (`name: why`). Running
    /// `klav proxy use` again finishes them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed: Vec<String>,
}

/// Whether `policy` lets the agent `inject` somewhere without asking: no
/// `inject` rule (the default is `allow`, design §5.2) or an `allow` one.
#[must_use]
pub fn inject_allowed(policy: &Policy) -> bool {
    let rules: Vec<&Rule> = policy
        .rules
        .iter()
        .filter(|r| r.permission == Permission::Inject)
        .collect();
    // A stricter rule that matches everything wins over every `allow`.
    if rules
        .iter()
        .any(|r| r.effect != Effect::Allow && covers_all(r))
    {
        return false;
    }
    rules.is_empty() || rules.iter().any(|r| r.effect == Effect::Allow)
}

/// A rule with no scope that never expires: it matches every request.
fn covers_all(rule: &Rule) -> bool {
    rule.scope == klav_core::policy::Scope::default() && rule.expires_at.is_none()
}

/// `policy` with every `inject` that is not a `deny` asking first: an
/// `ask` rule with no scope, which wins over any `allow` (the stricter
/// matching rule wins). The `deny` rules stay.
fn inject_asks(mut policy: Policy) -> Policy {
    let asks = policy
        .rules
        .iter()
        .any(|r| r.permission == Permission::Inject && r.effect != Effect::Allow && covers_all(r));
    if !asks {
        policy
            .rules
            .push(Rule::new(Permission::Inject, Effect::Ask));
    }
    policy
}

impl Unlocked {
    /// Checks `klav proxy issuer add <agent>`: the account's proxy, the
    /// agent (pending or active, never the proxy, never a holder of
    /// credentials), the profiles (the proxy's own) and the limits. With
    /// a pending agent this approves it with no projects: an issuer holds
    /// no keys (ADR 0036 §4).
    pub async fn prepare_issuer_add(
        &mut self,
        agent: &str,
        spec: &IssuerSpec,
        check: PairingCheck<'_>,
    ) -> ClientResult<PreparedIssuerChange> {
        let proxy = self.current_proxy().await?;
        let Some(proxy_payload) = proxy.payload.clone() else {
            return Err(ClientError::Invalid(format!(
                "the proxy {:?} holds no credentials yet: grant it one with `klav proxy grant` first",
                proxy.name
            )));
        };
        let issuer = self.agent(agent).await?;
        let (issuer_public, issuer_current, pending) =
            self.issuer_candidate(&issuer, proxy.id).await?;
        if pending {
            match check {
                PairingCheck::Typed(Some(w))
                    if klav_core::crypto::agent::pairing_code_matches(&issuer_public, w) => {}
                PairingCheck::Typed(Some(_)) => {
                    return Err(ClientError::Security(format!(
                        "the pairing words of agent {:?} do not match; do not approve it",
                        issuer.name
                    )));
                }
                PairingCheck::Typed(None) => {
                    return Err(ClientError::Invalid(format!(
                        "agent {:?} is pending: compare its 6 pairing words first",
                        issuer.name
                    )));
                }
                PairingCheck::InPrompt => {}
            }
        }
        let profiles = self.issuer_profiles(&proxy_payload, &spec.profiles)?;
        let max_ttl_secs = spec.max_ttl_secs.unwrap_or(DEFAULT_SANDBOX_TTL_SECS);
        if !(MIN_SANDBOX_TTL_SECS..=MAX_SANDBOX_TTL_SECS).contains(&max_ttl_secs) {
            return Err(ClientError::Invalid(format!(
                "--max-ttl must be between {} minutes and {} hours",
                MIN_SANDBOX_TTL_SECS / 60,
                MAX_SANDBOX_TTL_SECS / 3600
            )));
        }
        let max_live = spec.max_live.unwrap_or(DEFAULT_LIVE_SANDBOXES);
        if !(1..=MAX_LIVE_SANDBOXES).contains(&max_live) {
            return Err(ClientError::Invalid(format!(
                "--max-live must be between 1 and {MAX_LIVE_SANDBOXES}"
            )));
        }
        let url = spec.url.trim().to_owned();
        klav_core::crypto::sandbox::check_proxy_url(&url).map_err(|e| {
            ClientError::Invalid(format!(
                "--url: {e} (give where a sandbox reaches the proxy: tls://host:port)"
            ))
        })?;

        let sandbox = IssuerGrant {
            proxy: Some(SandboxProxy {
                agent_id: proxy.id,
                public_identity: Blob::new(proxy.public.encode().to_vec()),
                url: url.clone(),
            }),
        };
        let current_policy = issuer_current
            .as_ref()
            .map_or_else(Policy::default, |p| p.policy.clone());
        // With or without projects: `klav agent approve` can give it some
        // later, and signs the policy that command is given, whose default
        // allows `inject` (ADR 0036 E6.2, Q-D).
        let inject_allowed = inject_allowed(&current_policy);
        let policy = if spec.inject_ask {
            inject_asks(current_policy)
        } else {
            current_policy
        };
        let issuer_next = match &issuer_current {
            Some(current) => {
                let mut next = current.clone();
                next.sandbox = Some(sandbox);
                next.policy = policy;
                (next.sandbox != current.sandbox || next.policy != current.policy)
                    .then(|| IssuerNext::Change(Box::new(next)))
            }
            None => Some(IssuerNext::First { policy, sandbox }),
        };
        // The opt-in of ADR 0053 (Q3 (a)) is kept as signed unless the
        // person asks (`--secret-requests`): re-adding an issuer never
        // turns it on or off by itself, and a new issuer starts off.
        let kept = proxy_payload
            .issuers
            .iter()
            .any(|i| i.agent_id == issuer.id && i.secret_requests);
        let secret_requests = spec.secret_requests.unwrap_or(kept);
        let entry = SandboxIssuer {
            agent_id: issuer.id,
            public_identity: Blob::new(issuer_public.encode().to_vec()),
            profiles: profiles.clone(),
            max_ttl_secs,
            max_live,
            secret_requests,
        };
        let mut proxy_next = proxy_payload.clone();
        proxy_next.issuers.retain(|i| i.agent_id != issuer.id);
        proxy_next.issuers.push(entry);
        let proxy_next = (proxy_next.issuers != proxy_payload.issuers).then_some(proxy_next);
        if issuer_next.is_none() && proxy_next.is_none() {
            return Err(ClientError::Invalid(format!(
                "agent {:?} is already an issuer of the proxy {:?} with these profiles and limits",
                issuer.name, proxy.name
            )));
        }
        let first_on_account = !self.any_sandbox_grant().await?;
        let live_limit_first = max_live > OLDER_MAX_LIVE_SANDBOXES
            && proxy_payload
                .issuers
                .iter()
                .all(|i| i.max_live <= OLDER_MAX_LIVE_SANDBOXES);
        let mut warnings = Vec::new();
        if live_limit_first {
            warnings.push(OLDER_CLIENTS_LIVE_LIMIT.to_owned());
        }
        let (turns_on, requests_first) = if secret_requests && !kept {
            self.sandbox_requests_switch(&proxy_payload, &mut warnings)
                .await?
        } else {
            (false, false)
        };
        if first_on_account {
            warnings.push(OLDER_CLIENTS_ISSUERS.to_owned());
        } else if issuer_current.as_ref().is_none_or(|p| p.sandbox.is_none()) {
            // Only the account's first issuer gets the whole warning; every
            // agent that becomes one gets a grant older Klav cannot read.
            warnings.push(format!(
                "agent {:?} gets a grant in a format a Klav older than this one cannot read: if it runs an older Klav, its `run`, `inject` and MCP stop until it is updated",
                issuer.name
            ));
        }
        if inject_allowed && !spec.inject_ask {
            let holds = issuer_current
                .as_ref()
                .is_some_and(|p| !p.projects.is_empty());
            warnings.push(format!(
                "agent {:?} may `inject` without asking{}: it could pass a provider's token to the command that creates a sandbox, which is what sandboxes avoid (T171). Run it again with --inject-ask to make each `inject` ask you first",
                issuer.name,
                if holds {
                    ""
                } else {
                    " once it is approved for a project (a later `klav agent approve` signs the policy that command is given, and by default that policy allows `inject`)"
                }
            ));
        }
        if spec.inject_ask {
            warnings.push(format!(
                "the `inject: ask` this adds to agent {:?} lasts until its next `klav agent approve`, which signs only the policy that command is given: run it with `--ask inject` to keep it",
                issuer.name
            ));
        }
        let view = IssuerChangeView {
            issuer_id: issuer.id,
            issuer: issuer.name.clone(),
            pending,
            pairing_code: pairing_code(&issuer_public),
            proxy_id: proxy.id,
            proxy: proxy.name.clone(),
            remove: false,
            url,
            profiles,
            max_ttl_secs,
            max_live,
            inject_allowed,
            inject_ask: spec.inject_ask,
            first_on_account,
            proxy_base_version: proxy_payload.version,
            issuer_base_version: issuer_current.as_ref().map_or(0, |p| p.version),
            issuer_changes: issuer_next.is_some(),
            proxy_changes: proxy_next.is_some(),
            warnings,
            secret_requests,
            secret_requests_changes: secret_requests != kept,
            turns_sandbox_secret_requests_on: turns_on,
            sandbox_secret_requests_first: requests_first,
            live_limit_first,
        };
        Ok(PreparedIssuerChange {
            view,
            issuer_public,
            issuer_current,
            issuer_next,
            proxy_public: proxy.public,
            proxy_next,
        })
    }

    /// Whether turning an issuer's opt-in on also turns the account's
    /// `sandbox_secret_requests` switch on, and whether it needs the
    /// person's word that every device is updated (ADR 0053 §9): the
    /// switch is off or the proxy's grant has no opt-in yet, and the
    /// account may hold an older device or proxy. An older server is
    /// refused. Pushes what the person should read.
    async fn sandbox_requests_switch(
        &mut self,
        proxy_payload: &GrantPayload,
        warnings: &mut Vec<String>,
    ) -> ClientResult<(bool, bool)> {
        let on = self.sandbox_secret_requests_state().await?.ok_or_else(|| {
            ClientError::Invalid(
                "this Klav server is older than sandbox secret requests (ADR 0053): update the server before letting sandboxes ask for secrets".into(),
            )
        })?;
        let first = (!on || !proxy_payload.uses_sandbox_secret_requests())
            && self.may_hold_older_than_sandbox_secret_requests().await;
        if first {
            warnings.push(crate::proxy_admin::OLDER_CLIENTS_SANDBOX_REQUESTS.to_owned());
        } else if !on {
            warnings.push(crate::proxy_admin::SANDBOX_SECRET_REQUESTS_TURNS_ON.to_owned());
        }
        Ok((!on, first))
    }

    /// Checks turning `agent`'s opt-in on or off (ADR 0053 Q3 (a)): only the
    /// proxy's grant changes, re-signed with the issuer's `secret_requests`
    /// as asked. Off is the card's "Don't let `<issuer>`'s sandboxes ask
    /// again" (T297); on is `klav proxy issuer add --secret-requests`'s
    /// effect for an issuer already there.
    pub async fn prepare_issuer_secret_requests(
        &mut self,
        agent: &str,
        on: bool,
    ) -> ClientResult<PreparedIssuerChange> {
        let listed = self.listed_issuer(agent).await?;
        if listed.entry.secret_requests == on {
            return Err(ClientError::Invalid(format!(
                "the sandboxes of {:?} {} already",
                listed.issuer.name,
                if on {
                    "may ask for secrets"
                } else {
                    "can't ask for secrets"
                }
            )));
        }
        let mut warnings = Vec::new();
        let (turns_on, first) = if on {
            self.sandbox_requests_switch(&listed.payload, &mut warnings)
                .await?
        } else {
            (false, false)
        };
        let mut prepared = listed.change(|entry| entry.secret_requests = on)?;
        prepared.view.warnings = warnings;
        prepared.view.secret_requests_changes = true;
        prepared.view.turns_sandbox_secret_requests_on = turns_on;
        prepared.view.sandbox_secret_requests_first = first;
        Ok(prepared)
    }

    /// Checks replacing the profiles an issuer's sandboxes may use (ADR 0068
    /// §9): what the iPhone's «Allowed profiles» signs. Only the proxy's
    /// grant changes, and in it only that list: the issuer's limits, its
    /// opt-in and its own grant, with the address its sandboxes use, stay as
    /// signed, so nobody has to type them again to add one.
    pub async fn prepare_issuer_profiles(
        &mut self,
        agent: &str,
        profiles: &[String],
    ) -> ClientResult<PreparedIssuerChange> {
        let listed = self.listed_issuer(agent).await?;
        if listed.issuer.status != AgentStatus::Active
            || self.cache.revocations.contains_key(&listed.issuer.id)
        {
            return Err(ClientError::Invalid(format!(
                "agent {:?} is not active: its profiles can't change, only be taken away with the issuer",
                listed.issuer.name
            )));
        }
        let wanted = self.issuer_profiles(&listed.payload, profiles)?;
        if wanted == listed.entry.profiles {
            return Err(ClientError::Invalid(format!(
                "the sandboxes of {:?} have these profiles already",
                listed.issuer.name
            )));
        }
        listed.change(|entry| entry.profiles = wanted)
    }

    /// The issuer `agent` as the account's proxy lists it.
    async fn listed_issuer(&mut self, agent: &str) -> ClientResult<ListedIssuer> {
        let proxy = self.current_proxy().await?;
        let Some(payload) = proxy.payload.clone() else {
            return Err(ClientError::Invalid(format!(
                "the proxy {:?} holds no credentials yet",
                proxy.name
            )));
        };
        let issuer = self.agent(agent).await?;
        let Some(entry) = payload
            .issuers
            .iter()
            .find(|i| i.agent_id == issuer.id)
            .cloned()
        else {
            return Err(ClientError::Invalid(format!(
                "agent {:?} is not an issuer of the proxy {:?}",
                issuer.name, proxy.name
            )));
        };
        Ok(ListedIssuer {
            proxy,
            payload,
            issuer,
            entry,
        })
    }

    /// The card's "Don't let `<issuer>`'s sandboxes ask again" (ADR 0053
    /// §3.3, T297): the issuer of the sandbox that raised secret request
    /// `id`, from the verified chain, with its opt-in turned off. Signed
    /// with [`Self::commit_issuer_change`], after presence.
    pub async fn prepare_secret_request_issuer_off(
        &mut self,
        id: klav_core::ids::SecretRequestId,
    ) -> ClientResult<PreparedIssuerChange> {
        let (proxy, sandbox) = self.secret_request_origin(id).await?;
        let prepared = self
            .prepare_issuer_secret_requests(&sandbox.issuer_id.to_string(), false)
            .await?;
        if prepared.view.proxy_id != proxy {
            return Err(ClientError::Invalid(
                "the sandbox that asked was started through another credential proxy than the account's".into(),
            ));
        }
        Ok(prepared)
    }

    /// What [`Self::prepare_issuer_add`] would sign, with every check but
    /// the words: the person compares the words this shows.
    pub async fn preview_issuer_add(
        &mut self,
        agent: &str,
        spec: &IssuerSpec,
    ) -> ClientResult<IssuerChangeView> {
        Ok(self
            .prepare_issuer_add(agent, spec, PairingCheck::InPrompt)
            .await?
            .view)
    }

    /// Checks `klav proxy issuer remove <agent>`: the proxy's grant drops
    /// it first, then its own grant stops naming the proxy: with projects
    /// it loses `sandbox` (and goes back to the version they need);
    /// without, it keeps `sandbox` with no proxy, since a grant needs
    /// something in it. Running it again finishes a half-done one.
    pub async fn prepare_issuer_remove(
        &mut self,
        agent: &str,
    ) -> ClientResult<PreparedIssuerChange> {
        let proxy = self.current_proxy().await?;
        let issuer = self.agent(agent).await?;
        let issuer_public =
            PublicIdentity::decode(self.agent_info(issuer.id).await?.public_identity.as_bytes())?;
        let issuer_current = match self.agent_info(issuer.id).await?.grant {
            Some(g) => Some(self.open_grant(issuer.id, &issuer_public, &g)?),
            None => None,
        };
        let proxy_payload = proxy.payload.clone().unwrap_or_else(|| GrantPayload {
            v: GRANT_PAYLOAD_VERSION,
            account_id: self.account.account_id,
            agent_id: proxy.id,
            version: 0,
            issued_at: 0,
            policy: Policy::default(),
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
        });
        let mut proxy_next = proxy_payload.clone();
        proxy_next.issuers.retain(|i| i.agent_id != issuer.id);
        let proxy_next = (proxy_next.issuers != proxy_payload.issuers).then_some(proxy_next);
        let issuer_next = issuer_current.as_ref().and_then(|current| {
            let names_proxy = current
                .sandbox
                .as_ref()
                .and_then(|s| s.proxy.as_ref())
                .is_some_and(|p| p.agent_id == proxy.id);
            // With projects it keeps them and loses `sandbox`; without, a
            // grant needs `sandbox`, so it names no proxy (as after `use`).
            (names_proxy && issuer.status == AgentStatus::Active).then(|| {
                let mut next = current.clone();
                next.sandbox = if current.projects.is_empty() {
                    Some(klav_proto::agent::IssuerGrant { proxy: None })
                } else {
                    None
                };
                IssuerNext::Change(Box::new(next))
            })
        });
        if proxy_next.is_none() && issuer_next.is_none() {
            return Err(ClientError::NotFound(format!(
                "agent {:?} among the issuers of the proxy {:?}",
                issuer.name, proxy.name
            )));
        }
        let view = IssuerChangeView {
            issuer_id: issuer.id,
            issuer: issuer.name.clone(),
            pending: false,
            pairing_code: pairing_code(&issuer_public),
            proxy_id: proxy.id,
            proxy: proxy.name.clone(),
            remove: true,
            url: String::new(),
            profiles: Vec::new(),
            max_ttl_secs: 0,
            max_live: 0,
            inject_allowed: false,
            inject_ask: false,
            first_on_account: false,
            proxy_base_version: proxy_payload.version,
            issuer_base_version: issuer_current.as_ref().map_or(0, |p| p.version),
            issuer_changes: issuer_next.is_some(),
            proxy_changes: proxy_next.is_some(),
            warnings: Vec::new(),
            secret_requests: false,
            secret_requests_changes: false,
            turns_sandbox_secret_requests_on: false,
            sandbox_secret_requests_first: false,
            live_limit_first: false,
        };
        Ok(PreparedIssuerChange {
            view,
            issuer_public,
            issuer_current,
            issuer_next,
            proxy_public: proxy.public,
            proxy_next,
        })
    }

    /// Signs and uploads a checked issuer change. Adding signs the
    /// issuer's grant first, removing the proxy's: in between, the proxy
    /// does not list an issuer that names it, and refuses it.
    pub async fn commit_issuer_change(
        &mut self,
        prepared: PreparedIssuerChange,
    ) -> ClientResult<IssuerReport> {
        let PreparedIssuerChange {
            view,
            issuer_public,
            issuer_current,
            issuer_next,
            proxy_public,
            proxy_next,
        } = prepared;
        let mut report = IssuerReport {
            issuer: self.agent(&view.issuer_id.to_string()).await?,
            issuer_done: issuer_next.is_none(),
            proxy_done: proxy_next.is_none(),
            failed: None,
        };
        let floor = issuer_current
            .as_ref()
            .map_or(GRANT_PAYLOAD_VERSION, |p| p.v);
        if view.remove {
            if let Some(next) = proxy_next {
                let reissued = match self.agent_recipient(view.proxy_id, &proxy_public).await {
                    Ok(proxy) => self.reissue_grant(view.proxy_id, &proxy, next).await,
                    Err(e) => Err(e),
                };
                match reissued {
                    Ok(_) => report.proxy_done = true,
                    Err(e) => {
                        report.failed = Some(format!("changing the proxy's grant: {e}"));
                        return Ok(report);
                    }
                }
            }
            if let Some(next) = issuer_next {
                match self
                    .sign_issuer(view.issuer_id, &issuer_public, next, floor)
                    .await
                {
                    Ok(issuer) => {
                        report.issuer = issuer;
                        report.issuer_done = true;
                    }
                    Err(e) => report.failed = Some(format!("changing the issuer's grant: {e}")),
                }
            }
        } else {
            if let Some(next) = issuer_next {
                match self
                    .sign_issuer(view.issuer_id, &issuer_public, next, floor)
                    .await
                {
                    Ok(issuer) => {
                        report.issuer = issuer;
                        report.issuer_done = true;
                    }
                    Err(e) => {
                        report.failed = Some(format!("changing the issuer's grant: {e}"));
                        return Ok(report);
                    }
                }
            }
            if let Some(next) = proxy_next {
                // After presence and before signing: the server takes no
                // `v: 6` grant without the switch (ADR 0053 §9).
                if view.turns_sandbox_secret_requests_on
                    && let Err(e) = self.turn_sandbox_secret_requests_on().await
                {
                    report.failed = Some(format!("turning sandbox secret requests on: {e}"));
                    return Ok(report);
                }
                let reissued = match self.agent_recipient(view.proxy_id, &proxy_public).await {
                    Ok(proxy) => self.reissue_grant(view.proxy_id, &proxy, next).await,
                    Err(e) => Err(e),
                };
                match reissued {
                    Ok(_) => report.proxy_done = true,
                    Err(e) => report.failed = Some(format!("changing the proxy's grant: {e}")),
                }
            }
        }
        Ok(report)
    }

    /// Re-signs every active issuer whose grant names a proxy other than
    /// `now` (the proxy setting just written) with `proxy: null` (ADR 0036
    /// §3, D7): the person makes it an issuer of the new one with `klav
    /// proxy issuer add`. Idempotent, so `klav proxy use` again finishes
    /// what failed.
    pub async fn resign_issuers(&mut self, now: Option<AgentId>) -> ClientResult<IssuerResign> {
        self.resign_issuers_where(|names, _| Some(names) != now)
            .await
    }

    /// Re-signs with `proxy: null` only the active issuers whose grant
    /// names one of `retired` (the hosted agents being revoked or
    /// replaced) or a proxy that is no longer a live agent (revoked,
    /// denied, gone, or revoked from this device). Issuers of another live
    /// proxy, such as the person's own `klav-proxy` kept beside Klav
    /// Cloud's (ADR 0051 Q5 (a)), are left as they are. Idempotent: running
    /// it again finishes what failed.
    pub async fn resign_issuers_of(&mut self, retired: &[AgentId]) -> ClientResult<IssuerResign> {
        self.resign_issuers_where(|names, live| names_retired_proxy(names, retired, live))
            .await
    }

    /// Re-signs with `proxy: null` every active issuer whose proxy
    /// `clear` picks, given the agents that are still live proxies.
    async fn resign_issuers_where(
        &mut self,
        clear: impl Fn(AgentId, &HashSet<AgentId>) -> bool,
    ) -> ClientResult<IssuerResign> {
        let mut out = IssuerResign::default();
        let agents = self.agents().await?;
        let live: HashSet<AgentId> = agents
            .iter()
            .filter(|a| matches!(a.status, AgentStatus::Active | AgentStatus::Pending))
            .filter(|a| !self.cache.revocations.contains_key(&a.id))
            .map(|a| a.id)
            .collect();
        for agent in agents {
            let names = agent
                .grant
                .as_ref()
                .and_then(|g| g.sandbox.as_ref())
                .and_then(|s| s.proxy.as_ref())
                .map(|p| p.agent_id);
            let Some(names) = names else { continue };
            if agent.status != AgentStatus::Active || !clear(names, &live) {
                continue;
            }
            let result = async {
                let info = self.agent_info(agent.id).await?;
                let public = PublicIdentity::decode(info.public_identity.as_bytes())?;
                let recipient = crate::agents::share_recipient(&info, &public)?;
                let grant = info
                    .grant
                    .ok_or_else(|| ClientError::NotFound("its grant".into()))?;
                let mut payload = self.open_grant(agent.id, &public, &grant)?;
                payload.sandbox = Some(IssuerGrant { proxy: None });
                self.reissue_grant(agent.id, &recipient, payload).await
            }
            .await;
            match result {
                Ok(_) => out.done.push(agent.name),
                Err(e) => out.failed.push(format!("{}: {e}", agent.name)),
            }
        }
        Ok(out)
    }

    /// The agent `issuer` as an issuer candidate: its key, its grant as
    /// signed, and whether it is pending. Its key is either the one a
    /// grant this account signed vouches for, or (pending) the one whose
    /// words the person compares.
    async fn issuer_candidate(
        &mut self,
        issuer: &AgentView,
        proxy: AgentId,
    ) -> ClientResult<(PublicIdentity, Option<GrantPayload>, bool)> {
        if issuer.id == proxy {
            return Err(ClientError::Invalid(format!(
                "agent {:?} is the credential proxy: an issuer is another agent",
                issuer.name
            )));
        }
        if self.cache.revocations.contains_key(&issuer.id) {
            return Err(ClientError::Security(format!(
                "agent {:?} was revoked from this device",
                issuer.name
            )));
        }
        let info = self.agent_info(issuer.id).await?;
        let public = PublicIdentity::decode(info.public_identity.as_bytes())?;
        match info.status {
            AgentStatus::Pending => Ok((public, None, true)),
            AgentStatus::Active => {
                let grant = info.grant.ok_or_else(|| {
                    ClientError::Invalid(format!("agent {:?} has no grant", issuer.name))
                })?;
                let payload = self.open_grant(issuer.id, &public, &grant)?;
                if !payload.items.is_empty() || !payload.profiles.is_empty() {
                    return Err(ClientError::Invalid(format!(
                        "agent {:?} holds credentials one by one (a credential proxy): an issuer holds none",
                        issuer.name
                    )));
                }
                Ok((public, Some(payload), false))
            }
            other => Err(ClientError::Invalid(format!(
                "agent {:?} is {}; it cannot be an issuer",
                issuer.name,
                other.as_str()
            ))),
        }
    }

    /// `wanted` checked against the proxy's profiles: each one there, no
    /// repeats, at least one, at most [`MAX_ISSUER_PROFILES`].
    fn issuer_profiles(
        &self,
        proxy: &GrantPayload,
        wanted: &[String],
    ) -> ClientResult<Vec<String>> {
        let mut out: Vec<String> = Vec::new();
        for name in wanted {
            let name = name.trim();
            if !proxy.profiles.iter().any(|p| p.name == name) {
                return Err(ClientError::Invalid(format!(
                    "the proxy has no profile {name:?} (`klav proxy status` lists them)"
                )));
            }
            if !out.iter().any(|n| n == name) {
                out.push(name.to_owned());
            }
        }
        if out.is_empty() {
            return Err(ClientError::Invalid(
                "name at least one of the proxy's profiles with --profile".into(),
            ));
        }
        if out.len() > MAX_ISSUER_PROFILES {
            return Err(ClientError::Invalid(format!(
                "one issuer gets at most {MAX_ISSUER_PROFILES} profiles, so the confirmation can show them all"
            )));
        }
        Ok(out)
    }

    /// Whether any agent of the account already has a `v: 3` grant.
    async fn any_sandbox_grant(&mut self) -> ClientResult<bool> {
        Ok(self.agents().await?.iter().any(|a| {
            a.grant
                .as_ref()
                .is_some_and(|g| g.v >= GRANT_PAYLOAD_VERSION_SANDBOXES)
        }))
    }

    /// Signs the issuer's new grant: a change of its grant, or its first
    /// (no projects: an issuer holds no keys).
    async fn sign_issuer(
        &mut self,
        id: AgentId,
        public: &PublicIdentity,
        next: IssuerNext,
        floor: u32,
    ) -> ClientResult<AgentView> {
        let recipient = self.agent_recipient(id, public).await?;
        match next {
            IssuerNext::Change(payload) => self.reissue_grant(id, &recipient, *payload).await,
            IssuerNext::First { policy, sandbox } => {
                self.issue_grant(
                    id,
                    &recipient,
                    crate::agents::GrantSlot { version: 1, floor },
                    policy,
                    Vec::new(),
                    Some(sandbox),
                )
                .await
            }
        }
    }
}

/// An issuer of the account's proxy, with the grant that lists it.
struct ListedIssuer {
    proxy: ProxyGrant,
    /// The proxy's grant.
    payload: GrantPayload,
    issuer: AgentView,
    /// Its entry in `payload`.
    entry: SandboxIssuer,
}

impl ListedIssuer {
    /// The proxy's grant with only this issuer's entry changed by `edit`.
    fn change(self, edit: impl FnOnce(&mut SandboxIssuer)) -> ClientResult<PreparedIssuerChange> {
        let Self {
            proxy,
            payload,
            issuer,
            mut entry,
        } = self;
        let issuer_public =
            PublicIdentity::decode(entry.public_identity.as_bytes()).map_err(|e| {
                ClientError::newer_or(&e, || {
                    ClientError::Corrupt("issuer identity in the proxy's grant".into())
                })
            })?;
        edit(&mut entry);
        let url = issuer
            .grant
            .as_ref()
            .and_then(|g| g.sandbox.as_ref())
            .and_then(|s| s.proxy.as_ref())
            .map(|p| p.url.clone())
            .unwrap_or_default();
        let view = IssuerChangeView {
            issuer_id: issuer.id,
            issuer: issuer.name,
            pending: false,
            pairing_code: pairing_code(&issuer_public),
            proxy_id: proxy.id,
            proxy: proxy.name,
            remove: false,
            url,
            profiles: entry.profiles.clone(),
            max_ttl_secs: entry.max_ttl_secs,
            max_live: entry.max_live,
            inject_allowed: false,
            inject_ask: false,
            first_on_account: false,
            proxy_base_version: payload.version,
            issuer_base_version: 0,
            issuer_changes: false,
            proxy_changes: true,
            warnings: Vec::new(),
            secret_requests: entry.secret_requests,
            secret_requests_changes: false,
            turns_sandbox_secret_requests_on: false,
            sandbox_secret_requests_first: false,
            live_limit_first: false,
        };
        let mut next = payload;
        for listed in &mut next.issuers {
            if listed.agent_id == entry.agent_id {
                listed.clone_from(&entry);
            }
        }
        Ok(PreparedIssuerChange {
            view,
            issuer_public,
            issuer_current: None,
            issuer_next: None,
            proxy_public: proxy.public,
            proxy_next: Some(next),
        })
    }
}

/// Whether an issuer that names the proxy `names` must be re-signed with
/// no proxy when the hosted agents `retired` go: it names one of them, or
/// a proxy that is not among the `live` agents. An issuer of another live
/// proxy keeps it (ADR 0051 Q5 (a)).
fn names_retired_proxy(names: AgentId, retired: &[AgentId], live: &HashSet<AgentId>) -> bool {
    retired.contains(&names) || !live.contains(&names)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The live bug: `klav proxy cloud stop` cleared Boat's issuer, which
    /// named the person's own proxy. Only issuers of the hosted agent that
    /// goes, or of a proxy no longer live, are cleared.
    #[test]
    fn only_issuers_of_the_retired_or_dead_proxy_are_cleared() {
        let own = AgentId::generate();
        let cloud = AgentId::generate();
        let dead = AgentId::generate();
        let live: HashSet<AgentId> = [own, cloud].into_iter().collect();
        // Stop: the hosted agent is retired; the own proxy's issuer stays.
        assert!(names_retired_proxy(cloud, &[cloud], &live));
        assert!(!names_retired_proxy(own, &[cloud], &live));
        // Stop after the revocation: the hosted agent is no longer live.
        let after: HashSet<AgentId> = [own].into_iter().collect();
        assert!(names_retired_proxy(cloud, &[cloud], &after));
        assert!(names_retired_proxy(cloud, &[], &after));
        assert!(!names_retired_proxy(own, &[cloud], &after));
        // A proxy that is gone (revoked earlier, or a 404) is always cleared.
        assert!(names_retired_proxy(dead, &[], &live));
        // `use klav` retires nothing: issuers of live proxies stay.
        assert!(!names_retired_proxy(own, &[], &live));
        assert!(!names_retired_proxy(cloud, &[], &live));
    }

    #[test]
    fn inject_counts_as_allowed_by_default_or_by_an_allow_rule() {
        assert!(inject_allowed(&Policy::default()));
        let deny = Policy {
            rules: vec![Rule::new(Permission::Inject, Effect::Deny)],
            expires_at: None,
        };
        assert!(!inject_allowed(&deny));
        // An `allow` next to a broader `ask` asks.
        let mut both = Policy {
            rules: vec![Rule::new(Permission::Inject, Effect::Allow)],
            expires_at: None,
        };
        assert!(inject_allowed(&both));
        both = inject_asks(both);
        assert!(!inject_allowed(&both));
        let asks = inject_asks(Policy::default());
        assert!(!inject_allowed(&asks));
        // Asking twice adds one rule.
        assert_eq!(inject_asks(asks.clone()).rules.len(), asks.rules.len());
    }
}
