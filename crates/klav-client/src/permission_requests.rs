//! Agents' permission requests as the person sees and approves them (ADR
//! 0067).
//!
//! The sealed proposal is the agent's words: names of projects, permissions
//! and sites it would like. This module compares it with the grant in force
//! and with the person's own vault, and only then says what would change
//! ([`PermissionsCard`]). Approving signs a new grant with what the person
//! left checked ([`Unlocked::prepare_permission_approval`], then
//! [`Unlocked::commit_permission_approval`]) and then the request's decision.
//!
//! What keeps it safe:
//!
//! - **It only adds.** The new grant starts from the one in force, which this
//!   device verifies again: every project and permission the agent had stays.
//! - **Nothing the person didn't see is signed.** The approval names the
//!   proposal's digest, the version of the grant the card was built from and
//!   projects by ID. If any of them changed meanwhile, nothing is signed.
//! - **It never goes past the request.** An effect, a site or a date looser
//!   than what the agent asked for is refused, whatever the caller sends.
//! - **Presence always.** Every approval widens; the callers ask for Touch
//!   ID, Face ID or the master password between prepare and commit.

use std::collections::BTreeSet;

use klav_core::ids::{AgentId, ProjectId, SecretRequestId, VaultId};
use klav_core::permission_request::{
    PERMISSIONS_DECISION_FIELD, PermissionRequestProposal, WantedPermission, WantedProject,
};
use klav_core::policy::{DomainPattern, Effect, Permission, Policy};
use klav_core::secret_request::{
    SECRET_REQUEST_FORMAT_VERSION, SecretRequestDecision, SecretRequestStatus,
};
use klav_proto::agent::AgentStatus;
use serde::{Deserialize, Serialize};

use crate::agents::{AgentView, GrantView};
use crate::error::{ClientError, ClientResult};
use crate::grant_change::{
    ChangeLine, ChangePolicy, ChangeWhat, EditorPolicy, GrantChange, PermissionSetting,
    PreparedGrantChange, ReadOnlyReason, policy_lines, window_text,
};
use crate::secret_requests::SecretRequestCard;
use crate::session::{Unlocked, now_ms};

const DAY: u64 = 24 * 60 * 60;
/// How far past the exact day an approved end may be: the card was drawn a
/// while before the person approved.
const END_SLACK: u64 = DAY;

/// Where one thing the agent asked for stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AskState {
    /// Approving it changes the grant.
    Changes,
    /// The agent has it already.
    Already,
    /// The person has no project with that name (projects only).
    Missing,
    /// Several projects have that name (projects only).
    Ambiguous,
    /// This grant can't express it from a card: its rules were written by
    /// hand, or it already limits `fill` in a way this would contradict.
    Unavailable,
}

/// A project of the person's, to choose from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectChoice {
    /// Its ID, which the approval names.
    pub id: ProjectId,
    /// `Vault/Project`.
    pub name: String,
}

/// One project the agent asked for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectAsk {
    /// As the agent wrote it.
    pub wanted: String,
    /// Where it stands.
    pub state: AskState,
    /// The person's project with that name (`changes` and `already`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectChoice>,
    /// With `missing`: the vault it would be created in, when the agent
    /// named one the person has, or their default vault.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<VaultId>,
    /// With `missing`: the project name alone, to create it with.
    pub name: String,
}

/// One permission the agent asked for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionAsk {
    /// The permission.
    pub permission: Permission,
    /// What it asks for: `allow` or `ask`.
    pub wanted: Effect,
    /// What it has now.
    pub before: Effect,
    /// Where it stands.
    pub state: AskState,
    /// Worth a second look: the card starts with it unchecked.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sensitive: bool,
}

/// The sites the agent asked to fill.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SitesAsk {
    /// The ones it asked for and does not have.
    pub wanted: Vec<String>,
    /// The ones it may fill now; none is "wherever `fill` says".
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub before: Vec<String>,
    /// Where it stands.
    pub state: AskState,
}

/// Its weekly hours, which it asked to drop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoursAsk {
    /// The windows it has now.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub before: Vec<String>,
    /// Where it stands.
    pub state: AskState,
}

/// The end of its grant, which it asked to move.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndAsk {
    /// How many days it asked for.
    pub days: u32,
    /// When it ends now (Unix seconds); none is "never".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<u64>,
    /// When it would end (Unix seconds): the approval sends this back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<u64>,
    /// Where it stands.
    pub state: AskState,
}

/// What a grant's policy says about a request, without the projects. The
/// agent computes it too, from its own copy of its grant, to not bother the
/// person with what it already has.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyAsk {
    /// One per permission asked for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<PermissionAsk>,
    /// The sites, if it asked for any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sites: Option<SitesAsk>,
    /// The hours, if it asked to drop them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hours: Option<HoursAsk>,
    /// The end, if it asked to move it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<EndAsk>,
}

/// The policy without the rules protected environments add (ADR 0032
/// §3.1): they are written back whenever a grant is signed, and only
/// tighten, so the card reads what the person chose.
#[must_use]
pub fn chosen_rules(policy: &Policy) -> Policy {
    let mut policy = policy.clone();
    policy.rules.retain(|r| !r.is_protected());
    policy
}

impl PolicyAsk {
    /// Compares `proposal` with `policy` at `now_s`. `starts_sandboxes`
    /// says the agent is an issuer, for which `inject` without asking is
    /// worth a second look (T171).
    #[must_use]
    pub fn new(
        policy: &Policy,
        proposal: &PermissionRequestProposal,
        now_s: u64,
        starts_sandboxes: bool,
    ) -> Self {
        let model = EditorPolicy::from_policy(&chosen_rules(policy));
        let permissions = proposal
            .permissions
            .iter()
            .map(|w| permission_ask(model.as_ref(), *w, starts_sandboxes))
            .collect();
        let sites = (!proposal.fill_sites.is_empty())
            .then(|| sites_ask(model.as_ref(), &proposal.fill_sites));
        let hours = proposal.any_hour.then(|| {
            let before: Vec<String> = model
                .as_ref()
                .map(|m| m.hours.iter().map(window_text).collect())
                .unwrap_or_default();
            HoursAsk {
                state: match &model {
                    None => AskState::Unavailable,
                    Some(_) if before.is_empty() => AskState::Already,
                    Some(_) => AskState::Changes,
                },
                before,
            }
        });
        let end = proposal.extend_days.map(|days| {
            let before = policy.expires_at;
            let after = now_s.saturating_add(u64::from(days) * DAY);
            let changes = before.is_some_and(|b| b < after);
            EndAsk {
                days,
                before,
                after: changes.then_some(after),
                state: if model.is_none() {
                    AskState::Unavailable
                } else if changes {
                    AskState::Changes
                } else {
                    AskState::Already
                },
            }
        });
        Self {
            permissions,
            sites,
            hours,
            end,
        }
    }

    /// The states of everything it asks for.
    pub fn states(&self) -> impl Iterator<Item = AskState> + '_ {
        self.permissions
            .iter()
            .map(|p| p.state)
            .chain(self.sites.iter().map(|s| s.state))
            .chain(self.hours.iter().map(|h| h.state))
            .chain(self.end.iter().map(|e| e.state))
    }
}

fn permission_ask(
    model: Option<&EditorPolicy>,
    wanted: WantedPermission,
    starts_sandboxes: bool,
) -> PermissionAsk {
    let WantedPermission { permission, effect } = wanted;
    let sensitive = matches!(permission, Permission::Reveal | Permission::Delete)
        || (starts_sandboxes && permission == Permission::Inject && effect == Effect::Allow);
    let (before, state) = match model {
        None => (permission.default_effect(), AskState::Unavailable),
        Some(m) if permission == Permission::Fill && !m.fill_sites.is_empty() => (
            Effect::Allow,
            // Every site is more than some; "ask everywhere" would take
            // away the sites it fills without asking.
            if effect == Effect::Allow {
                AskState::Changes
            } else {
                AskState::Unavailable
            },
        ),
        Some(m) => {
            let before = m.effective(permission);
            let state = if effect < before {
                AskState::Changes
            } else {
                AskState::Already
            };
            (before, state)
        }
    };
    PermissionAsk {
        permission,
        wanted: effect,
        before,
        state,
        sensitive,
    }
}

/// The sites of `wanted` that `have` does not cover.
fn new_sites(have: &[DomainPattern], wanted: &[DomainPattern]) -> Vec<DomainPattern> {
    wanted
        .iter()
        .filter(|w| {
            !have.iter().any(|h| {
                h == *w || {
                    // `*.github.com` covers `github.com` and
                    // `gist.github.com`, never `*.com`.
                    let text = w.to_string();
                    !text.starts_with("*.") && h.matches(&text)
                }
            })
        })
        .cloned()
        .collect()
}

fn sites_ask(model: Option<&EditorPolicy>, wanted: &[DomainPattern]) -> SitesAsk {
    let text = |l: &[DomainPattern]| l.iter().map(ToString::to_string).collect::<Vec<_>>();
    let Some(m) = model else {
        return SitesAsk {
            wanted: text(wanted),
            before: Vec::new(),
            state: AskState::Unavailable,
        };
    };
    if m.fill_sites.is_empty() {
        return SitesAsk {
            wanted: text(wanted),
            before: Vec::new(),
            state: match m.effective(Permission::Fill) {
                Effect::Allow => AskState::Already,
                // With sites, `fill` is refused everywhere else: it would
                // take away the asking it has today.
                Effect::Ask => AskState::Unavailable,
                Effect::Deny => AskState::Changes,
            },
        };
    }
    let new = new_sites(&m.fill_sites, wanted);
    SitesAsk {
        state: if new.is_empty() {
            AskState::Already
        } else {
            AskState::Changes
        },
        wanted: text(if new.is_empty() { wanted } else { &new }),
        before: text(&m.fill_sites),
    }
}

/// A permission request as the person sees it: every line built from the
/// person's own vault and the grant in force, never from the agent's word
/// for what it has.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermissionsCard {
    /// The version of the grant the card was built from: the approval sends
    /// it back.
    #[serde(default)]
    pub grant_version: u64,
    /// Why nothing here can be approved, if so (the agent isn't active, or
    /// it is the credential proxy).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked: Option<ReadOnlyReason>,
    /// The projects the agent has now (`Vault/Project`). They all stay.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub current_projects: Vec<String>,
    /// The projects it asked for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub projects: Vec<ProjectAsk>,
    /// The person's other projects, to share one of them instead of a name
    /// that is missing or ambiguous. Only with such a name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub choices: Vec<ProjectChoice>,
    /// The rest of what it asked for.
    pub policy: PolicyAsk,
}

impl PermissionsCard {
    /// Whether approving can change anything as the card stands: some line
    /// changes the grant, or a missing project can be chosen or created.
    #[must_use]
    pub fn can_approve(&self) -> bool {
        self.blocked.is_none()
            && (self.projects.iter().any(|p| {
                matches!(
                    p.state,
                    AskState::Changes | AskState::Missing | AskState::Ambiguous
                )
            }) || self.policy.states().any(|s| s == AskState::Changes))
    }

    /// The agent has everything it asked for: the person gave it from
    /// Agents meanwhile, or an approval signed the grant and lost the
    /// connection. Approving it, with nothing chosen, only signs the
    /// decision, so the agent stops waiting.
    #[must_use]
    pub fn has_it_all(&self) -> bool {
        let mut states = self
            .projects
            .iter()
            .map(|p| p.state)
            .chain(self.policy.states())
            .peekable();
        self.blocked.is_none() && states.peek().is_some() && states.all(|s| s == AskState::Already)
    }
}

/// What the person left checked on the card.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovePermissions {
    /// The card's `proposal_digest`.
    pub digest: String,
    /// The card's `grant_version`.
    pub grant_version: u64,
    /// Projects to share, by ID: the ones the card found, or the ones the
    /// person chose or created for a missing name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub projects: Vec<ProjectId>,
    /// Permissions to grant, each as asked for or stricter (`ask` for an
    /// `allow`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<WantedPermission>,
    /// Sites to add, from the ones asked for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fill_sites: Vec<DomainPattern>,
    /// Drop the weekly hours.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub any_hour: bool,
    /// The new end (Unix seconds): the card's `after`, or sooner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

impl ApprovePermissions {
    /// Everything the card would change, for callers without checkboxes
    /// (`klav permission-request approve`). Sensitive permissions and
    /// missing projects are left for the person to name.
    #[must_use]
    pub fn all_of(digest: &str, card: &PermissionsCard, with_sensitive: bool) -> Self {
        let changes = |s: AskState| s == AskState::Changes;
        Self {
            digest: digest.to_owned(),
            grant_version: card.grant_version,
            projects: card
                .projects
                .iter()
                .filter(|p| changes(p.state))
                .filter_map(|p| p.project.as_ref().map(|c| c.id))
                .collect(),
            permissions: card
                .policy
                .permissions
                .iter()
                .filter(|p| changes(p.state) && (with_sensitive || !p.sensitive))
                .map(|p| WantedPermission {
                    permission: p.permission,
                    effect: p.wanted,
                })
                .collect(),
            fill_sites: card
                .policy
                .sites
                .iter()
                .filter(|s| changes(s.state))
                .flat_map(|s| s.wanted.iter().filter_map(|w| w.parse().ok()))
                .collect(),
            any_hour: card.policy.hours.as_ref().is_some_and(|h| changes(h.state)),
            expires_at: card.policy.end.as_ref().and_then(|e| e.after),
        }
    }

    fn is_empty(&self) -> bool {
        self.projects.is_empty()
            && self.permissions.is_empty()
            && self.fill_sites.is_empty()
            && !self.any_hour
            && self.expires_at.is_none()
    }

    /// Refuses anything the agent did not ask for, or looser than it did.
    /// A project is the person's own choice: only how many is checked.
    fn within(&self, proposal: &PermissionRequestProposal, now_s: u64) -> ClientResult<()> {
        let refuse = |what: &str| {
            Err(ClientError::Invalid(format!(
                "{what} is not part of this request; change the agent's permissions in Agents instead"
            )))
        };
        if self.is_empty() {
            return Err(ClientError::Invalid(
                "nothing is chosen: choose at least one thing, or deny the request".into(),
            ));
        }
        let projects: BTreeSet<&ProjectId> = self.projects.iter().collect();
        if projects.len() > proposal.projects.len() {
            return refuse("that many projects");
        }
        for p in &self.permissions {
            match proposal.wanted(p.permission) {
                Some(asked) if p.effect >= asked && p.effect != Effect::Deny => {}
                _ => {
                    return refuse(&format!("`{}` ({:?})", p.permission, p.effect).to_lowercase());
                }
            }
        }
        if let Some(site) = self
            .fill_sites
            .iter()
            .find(|s| !proposal.fill_sites.contains(s))
        {
            return refuse(&format!("the site {site}"));
        }
        if self.any_hour && !proposal.any_hour {
            return refuse("dropping its hours");
        }
        if let Some(end) = self.expires_at {
            let latest = proposal
                .extend_days
                .map(|d| now_s.saturating_add(u64::from(d) * DAY + END_SLACK));
            if latest.is_none_or(|l| end > l) {
                return refuse("that end date");
            }
        }
        Ok(())
    }

    /// `model` with what the person chose, never narrower than it was.
    fn apply(&self, model: &EditorPolicy) -> EditorPolicy {
        let mut new = model.clone();
        for p in &self.permissions {
            let limited = p.permission == Permission::Fill && !new.fill_sites.is_empty();
            if limited {
                if p.effect == Effect::Allow {
                    new.fill_sites.clear();
                }
                continue;
            }
            if p.effect >= new.effective(p.permission) {
                continue;
            }
            new.permissions.retain(|s| s.permission != p.permission);
            if p.effect != p.permission.default_effect() {
                new.permissions.push(PermissionSetting {
                    permission: p.permission,
                    effect: Some(p.effect),
                });
            }
        }
        if !self.fill_sites.is_empty() {
            let limited = !new.fill_sites.is_empty();
            if limited || new.effective(Permission::Fill) == Effect::Deny {
                new.permissions.retain(|s| s.permission != Permission::Fill);
                let add = new_sites(&new.fill_sites, &self.fill_sites);
                new.fill_sites.extend(add);
            }
        }
        if self.any_hour {
            new.hours.clear();
        }
        if let (Some(before), Some(after)) = (new.expires_at, self.expires_at)
            && after > before
        {
            new.expires_at = Some(after);
        }
        new
    }
}

/// An approval checked by [`Unlocked::prepare_permission_approval`]: ask
/// for presence with [`Self::lines`], then commit.
#[derive(Debug, Clone)]
pub struct PreparedPermissionApproval {
    card: SecretRequestCard,
    /// `None` when the grant already has everything chosen: a first try
    /// signed it and then lost the connection. Only the decision is left.
    change: Option<PreparedGrantChange>,
    lines: Vec<ChangeLine>,
    warnings: Vec<String>,
}

impl PreparedPermissionApproval {
    /// The agent's name.
    #[must_use]
    pub fn agent(&self) -> &str {
        &self.card.agent
    }

    /// What the agent gets, one per line. Empty when it has it already.
    #[must_use]
    pub fn lines(&self) -> &[ChangeLine] {
        &self.lines
    }

    /// What the person should know (an issuer that could pass a token on).
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

/// What approving a permission request did.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovePermissionsResult {
    /// The decided card.
    pub card: SecretRequestCard,
    /// What the agent got, one per line.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lines: Vec<ChangeLine>,
}

/// Why a card can't be approved at all, from the agent as listed and its
/// verified grant.
fn blocked(agent: Option<&AgentView>) -> Option<ReadOnlyReason> {
    let Some(agent) = agent else {
        return Some(ReadOnlyReason::NotActive);
    };
    if agent.status != AgentStatus::Active {
        return Some(ReadOnlyReason::NotActive);
    }
    let Some(grant) = agent.grant.as_ref() else {
        return Some(if agent.grant_error.is_some() {
            ReadOnlyReason::Unreadable
        } else {
            ReadOnlyReason::NoGrant
        });
    };
    let proxy = agent.credential_proxy
        || !grant.items.is_empty()
        || !grant.profiles.is_empty()
        || !grant.issuers.is_empty()
        || grant.bridge.is_some()
        || grant.policy.may_proxy();
    proxy.then_some(ReadOnlyReason::Proxy)
}

impl Unlocked {
    /// The card of `proposal`, from this device's vault and the agent's
    /// verified grant.
    pub(crate) fn permissions_card(
        &self,
        agent: Option<&AgentView>,
        proposal: &PermissionRequestProposal,
        now: i64,
    ) -> PermissionsCard {
        let empty = Policy::default();
        let grant: Option<&GrantView> = agent.and_then(|a| a.grant.as_ref());
        let has: BTreeSet<ProjectId> = grant
            .map(|g| g.projects.iter().map(|p| p.project_id).collect())
            .unwrap_or_default();
        let projects: Vec<ProjectAsk> = proposal
            .projects
            .iter()
            .map(|w| self.project_ask(w, &has))
            .collect();
        let pick = projects
            .iter()
            .any(|p| matches!(p.state, AskState::Missing | AskState::Ambiguous));
        let mut current_projects: Vec<String> = has.iter().map(|p| self.place(*p)).collect();
        current_projects.sort();
        PermissionsCard {
            grant_version: grant.map_or(0, |g| g.version),
            blocked: blocked(agent),
            current_projects,
            choices: if pick {
                self.projects(None)
                    .into_iter()
                    .filter(|p| !has.contains(&p.id))
                    .map(|p| ProjectChoice {
                        id: p.id,
                        name: format!("{}/{}", p.vault, p.name),
                    })
                    .collect()
            } else {
                Vec::new()
            },
            projects,
            policy: PolicyAsk::new(
                grant.map_or(&empty, |g| &g.policy),
                proposal,
                u64::try_from(now / 1000).unwrap_or(0),
                grant.is_some_and(|g| g.sandbox.is_some()),
            ),
        }
    }

    fn project_ask(&self, wanted: &WantedProject, has: &BTreeSet<ProjectId>) -> ProjectAsk {
        let vault = wanted.vault.as_deref().map(|v| self.find_vault(v));
        let found = match &vault {
            Some(Ok(vault)) => self.find_project(*vault, &wanted.project),
            // A vault name the agent got wrong never hides the project.
            Some(Err(_)) | None => self.find_project_anywhere(&wanted.project),
        };
        let mut ask = ProjectAsk {
            wanted: wanted.to_string(),
            state: AskState::Missing,
            project: None,
            vault_id: None,
            name: wanted.project.clone(),
        };
        match found {
            Ok(id) => {
                ask.state = if has.contains(&id) {
                    AskState::Already
                } else {
                    AskState::Changes
                };
                ask.project = Some(ProjectChoice {
                    id,
                    name: self.place(id),
                });
            }
            Err(ClientError::Ambiguous(_)) => ask.state = AskState::Ambiguous,
            Err(_) => {
                ask.vault_id = match vault {
                    Some(Ok(vault)) => Some(vault),
                    _ => self.default_vault().ok(),
                };
            }
        }
        ask
    }

    /// Checks an approval against the request, the grant in force and the
    /// person's vault, without signing. Ask for presence after this, with
    /// [`PreparedPermissionApproval::lines`], and then commit.
    ///
    /// # Errors
    ///
    /// [`ClientError::Security`] when the request or the grant changed since
    /// the card was shown, [`ClientError::Invalid`] when the choice isn't
    /// part of the request or this grant can't be changed here.
    pub async fn prepare_permission_approval(
        &mut self,
        id: SecretRequestId,
        input: &ApprovePermissions,
    ) -> ClientResult<PreparedPermissionApproval> {
        let card = self.secret_request(&id.to_string()).await?;
        if card.id != id {
            return Err(ClientError::Security(format!(
                "the server answered with another request than {id}"
            )));
        }
        if !card.is_pending() {
            return Err(ClientError::Invalid(format!(
                "request {id} is {}, not pending",
                card.status.as_str()
            )));
        }
        if card.expires_at <= now_ms() {
            return Err(ClientError::Invalid(format!(
                "request {id} expired: the agent has to ask again"
            )));
        }
        if card.proposal_digest != input.digest.trim().to_ascii_lowercase() {
            return Err(ClientError::Security(format!(
                "request {id} changed since it was shown; reload and review it again"
            )));
        }
        let Some(proposal) = card.permission_proposal.clone() else {
            return Err(ClientError::Invalid(card.proposal_error.clone().unwrap_or(
                format!("request {id} asks for a secret, not for permissions"),
            )));
        };
        let nothing_left = card.permissions.as_ref().is_some_and(|p| p.has_it_all());
        if nothing_left && input.is_empty() {
            return Ok(PreparedPermissionApproval {
                card,
                change: None,
                lines: Vec::new(),
                warnings: Vec::new(),
            });
        }
        let now_s = u64::try_from(now_ms() / 1000).unwrap_or(0);
        input.within(&proposal, now_s)?;
        self.prepare_widening(card, input).await
    }

    /// The new grant: the one in force plus what the person chose.
    async fn prepare_widening(
        &mut self,
        card: SecretRequestCard,
        input: &ApprovePermissions,
    ) -> ClientResult<PreparedPermissionApproval> {
        let agent: AgentId = card.agent_id;
        let views = self.agents().await?;
        let view = views.into_iter().find(|a| a.id == agent);
        if let Some(reason) = blocked(view.as_ref()) {
            return Err(ClientError::Invalid(format!(
                "agent {} {}",
                card.agent,
                match reason {
                    ReadOnlyReason::NotActive => "is not active: its permissions can't change",
                    ReadOnlyReason::NoGrant => "has no permissions yet: approve it first",
                    ReadOnlyReason::Unreadable =>
                        "has a grant this device can't read: update Klav here",
                    _ => "is the credential proxy: change what it holds with `klav proxy …`",
                }
            )));
        }
        let grant = view
            .and_then(|v| v.grant)
            .ok_or_else(|| ClientError::Invalid(format!("agent {} has no grant", card.agent)))?;

        // A project deleted since then can't be granted again: its key is
        // gone from this device and the items with it.
        let mut wanted: Vec<ProjectId> = grant
            .projects
            .iter()
            .map(|p| p.project_id)
            .filter(|p| self.projects.contains_key(p))
            .collect();
        let had: BTreeSet<ProjectId> = grant.projects.iter().map(|p| p.project_id).collect();
        let mut lines = Vec::new();
        for project in &input.projects {
            if had.contains(project) || wanted.contains(project) {
                continue;
            }
            // By ID, and only one this vault has.
            let project = self.find_project_anywhere(&project.to_string())?;
            wanted.push(project);
            lines.push(ChangeLine {
                what: ChangeWhat::ProjectAdded {
                    project: self.place(project),
                },
                widens: true,
            });
        }
        let old = chosen_rules(&grant.policy);
        let policy = if input.permissions.is_empty()
            && input.fill_sites.is_empty()
            && !input.any_hour
            && input.expires_at.is_none()
        {
            grant.policy.clone()
        } else {
            let model = EditorPolicy::from_policy(&old).ok_or_else(|| {
                ClientError::Invalid(format!(
                    "agent {} has rules written by hand: only projects can be approved here; use `klav agent approve {} --policy-file <file>` for the rest",
                    card.agent, card.agent
                ))
            })?;
            let mut new = input
                .apply(&model)
                .to_policy()
                .map_err(ClientError::Invalid)?;
            lines.extend(policy_lines(&old, &new, true));
            // What a protected environment adds stays (ADR 0032 §4.3);
            // signing recomputes it anyway.
            new.rules.extend(
                grant
                    .policy
                    .rules
                    .iter()
                    .filter(|r| r.is_protected())
                    .cloned(),
            );
            new
        };
        if lines.is_empty() {
            return Ok(PreparedPermissionApproval {
                card,
                change: None,
                lines,
                warnings: Vec::new(),
            });
        }
        let change = GrantChange {
            projects: wanted.iter().map(ToString::to_string).collect(),
            vaults: Vec::new(),
            policy: ChangePolicy::Rules(policy),
            rotate_removed: false,
        };
        let prepared = Box::pin(self.prepare_grant_change(agent, &change)).await?;
        // The card's version, and the one this approval was built from.
        if prepared.preview().version != input.grant_version + 1
            || grant.version != input.grant_version
        {
            return Err(ClientError::Security(format!(
                "the permissions of agent {} changed while you were looking at the request: nothing was signed; open it again",
                card.agent
            )));
        }
        let warnings = prepared.preview().warnings.clone();
        Ok(PreparedPermissionApproval {
            card,
            change: Some(prepared),
            lines,
            warnings,
        })
    }

    /// Signs the new grant and then the decision, after presence. If the
    /// connection is lost between the two, approving again only signs the
    /// decision.
    ///
    /// # Errors
    ///
    /// Whatever stopped either step.
    pub async fn commit_permission_approval(
        &mut self,
        prepared: PreparedPermissionApproval,
    ) -> ClientResult<ApprovePermissionsResult> {
        let PreparedPermissionApproval {
            card,
            change,
            lines,
            ..
        } = prepared;
        if let Some(change) = change {
            Box::pin(self.commit_grant_change(change)).await?;
        }
        let decision = SecretRequestDecision {
            v: SECRET_REQUEST_FORMAT_VERSION,
            request_id: card.id,
            agent_id: card.agent_id,
            status: SecretRequestStatus::Fulfilled,
            in_grant: false,
            vault_id: None,
            project_id: None,
            item_id: None,
            field: Some(PERMISSIONS_DECISION_FIELD.to_owned()),
            proxy_profile: None,
            env_linked: None,
            attach_sandbox: None,
        };
        let card = self.decide_secret_request(card.id, &decision).await?;
        Ok(ApprovePermissionsResult { card, lines })
    }
}

#[cfg(test)]
mod tests {
    use klav_core::policy::{Rule, TimeWindow};

    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn sites(list: &[&str]) -> Vec<DomainPattern> {
        list.iter().map(|s| s.parse().unwrap()).collect()
    }

    fn want(list: &[(Permission, Effect)]) -> Vec<WantedPermission> {
        list.iter()
            .map(|(permission, effect)| WantedPermission {
                permission: *permission,
                effect: *effect,
            })
            .collect()
    }

    fn ask(list: &[(Permission, Effect)]) -> PermissionRequestProposal {
        PermissionRequestProposal {
            permissions: want(list),
            ..PermissionRequestProposal::default()
        }
    }

    fn states(policy: &Policy, proposal: &PermissionRequestProposal) -> Vec<AskState> {
        PolicyAsk::new(policy, proposal, NOW, false)
            .states()
            .collect()
    }

    #[test]
    fn a_line_says_what_the_agent_has_today_not_what_it_claims() {
        use Effect::*;
        use Permission::*;
        let asked = ask(&[(Inject, Allow), (Totp, Allow), (Reveal, Ask), (Update, Ask)]);
        let card = PolicyAsk::new(&Policy::default(), &asked, NOW, false);
        assert_eq!(
            card.permissions
                .iter()
                .map(|p| (p.before, p.state, p.sensitive))
                .collect::<Vec<_>>(),
            [
                (Allow, AskState::Already, false),
                (Ask, AskState::Changes, false),
                (Deny, AskState::Changes, true),
                (Ask, AskState::Already, false),
            ]
        );
        // An agent that starts sandboxes could hand a token to one (T171).
        let issuer = PolicyAsk::new(&Policy::default(), &ask(&[(Inject, Allow)]), NOW, true);
        assert!(issuer.permissions[0].sensitive);
    }

    #[test]
    fn approving_only_ever_widens() {
        use Effect::*;
        use Permission::*;
        let model = EditorPolicy {
            permissions: vec![
                PermissionSetting {
                    permission: Reveal,
                    effect: Some(Ask),
                },
                PermissionSetting {
                    permission: Inject,
                    effect: Some(Deny),
                },
            ],
            hours: vec!["mon-fri 09:00-18:00 -06:00".parse::<TimeWindow>().unwrap()],
            expires_at: Some(NOW + DAY),
            ..EditorPolicy::default()
        };
        let input = ApprovePermissions {
            permissions: want(&[(Inject, Allow), (Totp, Allow), (Reveal, Ask)]),
            ..ApprovePermissions::default()
        };
        let new = input.apply(&model);
        // `inject` back to its default is no rule at all.
        assert_eq!(new.effect(Inject), None);
        assert_eq!(new.effective(Inject), Allow);
        assert_eq!(new.effect(Totp), Some(Allow));
        assert_eq!(new.effect(Reveal), Some(Ask));
        // What it didn't ask for stays.
        assert_eq!((new.hours.len(), new.expires_at), (1, Some(NOW + DAY)));
        let lines = policy_lines(&model.to_policy().unwrap(), &new.to_policy().unwrap(), true);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines.iter().all(|l| l.widens));

        // An older end or a stricter effect never narrows the grant.
        let stale = ApprovePermissions {
            permissions: want(&[(List, Ask)]),
            expires_at: Some(NOW),
            ..ApprovePermissions::default()
        };
        assert_eq!(stale.apply(&model), model);
        // No end stays no end.
        let forever = ApprovePermissions {
            expires_at: Some(NOW + 9 * DAY),
            ..ApprovePermissions::default()
        };
        assert_eq!(forever.apply(&EditorPolicy::default()).expires_at, None);
    }

    #[test]
    fn sites_are_added_to_the_ones_it_has() {
        let limited = EditorPolicy {
            fill_sites: sites(&["*.github.com"]),
            ..EditorPolicy::default()
        };
        let policy = limited.to_policy().unwrap();
        let asked = |list: &[&str]| PermissionRequestProposal {
            fill_sites: sites(list),
            ..PermissionRequestProposal::default()
        };
        // Covered already, by the wildcard.
        assert_eq!(
            states(&policy, &asked(&["gist.github.com"])),
            [AskState::Already]
        );
        // Only what it lacks, and a wider wildcard is not covered.
        let wider = PolicyAsk::new(
            &policy,
            &asked(&["*.example.com", "github.com"]),
            NOW,
            false,
        );
        let wider = wider.sites.unwrap();
        assert_eq!(
            (wider.state, wider.wanted),
            (AskState::Changes, vec!["*.example.com".to_owned()])
        );
        let input = ApprovePermissions {
            fill_sites: sites(&["gitlab.com"]),
            ..ApprovePermissions::default()
        };
        assert_eq!(
            input.apply(&limited).fill_sites,
            sites(&["*.github.com", "gitlab.com"])
        );
        // Every site: the limit goes away.
        let all = ApprovePermissions {
            permissions: want(&[(Permission::Fill, Effect::Allow)]),
            ..ApprovePermissions::default()
        };
        let new = all.apply(&limited);
        assert!(new.fill_sites.is_empty());
        assert_eq!(new.effective(Permission::Fill), Effect::Allow);

        // `fill` denied: only those sites open.
        let denied = EditorPolicy {
            permissions: vec![PermissionSetting {
                permission: Permission::Fill,
                effect: Some(Effect::Deny),
            }],
            ..EditorPolicy::default()
        };
        assert_eq!(
            states(&denied.to_policy().unwrap(), &asked(&["gitlab.com"])),
            [AskState::Changes]
        );
        assert_eq!(input.apply(&denied).fill_sites, sites(&["gitlab.com"]));
        assert!(input.apply(&denied).to_policy().is_ok());
        // `fill` allowed everywhere: nothing to add, and no new limit.
        assert_eq!(
            states(&Policy::default(), &asked(&["gitlab.com"])),
            [AskState::Already]
        );
        assert_eq!(
            input.apply(&EditorPolicy::default()),
            EditorPolicy::default()
        );
        // `fill` asks everywhere: a list of sites would refuse the rest.
        let asks = EditorPolicy {
            permissions: vec![PermissionSetting {
                permission: Permission::Fill,
                effect: Some(Effect::Ask),
            }],
            ..EditorPolicy::default()
        };
        assert_eq!(
            states(&asks.to_policy().unwrap(), &asked(&["gitlab.com"])),
            [AskState::Unavailable]
        );
        assert_eq!(input.apply(&asks), asks);
    }

    #[test]
    fn hours_and_end() {
        let grant = EditorPolicy {
            hours: vec!["mon-fri 09:00-18:00 -06:00".parse().unwrap()],
            expires_at: Some(NOW + DAY),
            ..EditorPolicy::default()
        };
        let asked = PermissionRequestProposal {
            any_hour: true,
            extend_days: Some(30),
            ..PermissionRequestProposal::default()
        };
        let card = PolicyAsk::new(&grant.to_policy().unwrap(), &asked, NOW, false);
        assert_eq!(card.end.as_ref().unwrap().after, Some(NOW + 30 * DAY));
        assert_eq!(card.hours.as_ref().unwrap().before.len(), 1);
        assert!(card.states().all(|s| s == AskState::Changes));
        // No hours and no end: it has them already.
        assert!(
            states(&Policy::default(), &asked)
                .iter()
                .all(|s| *s == AskState::Already)
        );
    }

    #[test]
    fn rules_written_by_hand_leave_only_projects() {
        let by_hand = Policy {
            rules: vec![Rule {
                expires_at: Some(NOW + 5),
                ..Rule::new(Permission::Reveal, Effect::Allow)
            }],
            expires_at: None,
        };
        assert_eq!(
            states(&by_hand, &ask(&[(Permission::Totp, Effect::Allow)])),
            [AskState::Unavailable]
        );
        // What a protected environment adds is not "by hand".
        let mut inherited = Policy::default();
        crate::environments::write_protection(
            &mut inherited,
            &[klav_core::ids::ItemId::generate()].into(),
        );
        assert_eq!(
            states(&inherited, &ask(&[(Permission::Totp, Effect::Allow)])),
            [AskState::Changes]
        );
    }

    #[test]
    fn an_approval_never_goes_past_the_request() {
        use Effect::*;
        use Permission::*;
        let asked = PermissionRequestProposal {
            projects: vec![WantedProject::parse("Personal/Atlas")],
            permissions: want(&[(Reveal, Ask), (Totp, Allow)]),
            fill_sites: sites(&["github.com"]),
            extend_days: Some(7),
            ..PermissionRequestProposal::default()
        };
        let ok = |input: ApprovePermissions| input.within(&asked, NOW).is_ok();
        let none = ApprovePermissions::default;
        assert!(!ok(none()), "nothing chosen");
        assert!(ok(ApprovePermissions {
            permissions: want(&[(Reveal, Ask), (Totp, Ask)]),
            ..none()
        }));
        for (permission, effect) in [(Reveal, Allow), (Delete, Ask), (Totp, Deny)] {
            assert!(!ok(ApprovePermissions {
                permissions: want(&[(permission, effect)]),
                ..none()
            }));
        }
        assert!(!ok(ApprovePermissions {
            projects: vec![ProjectId::generate(), ProjectId::generate()],
            ..none()
        }));
        assert!(!ok(ApprovePermissions {
            fill_sites: sites(&["evil.com"]),
            ..none()
        }));
        assert!(!ok(ApprovePermissions {
            any_hour: true,
            ..none()
        }));
        assert!(ok(ApprovePermissions {
            expires_at: Some(NOW + 7 * DAY),
            ..none()
        }));
        assert!(!ok(ApprovePermissions {
            expires_at: Some(NOW + 9 * DAY),
            ..none()
        }));
    }
}
