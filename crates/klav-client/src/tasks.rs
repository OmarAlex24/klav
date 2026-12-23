//! Task requests as the person sees them (ADR 0021 §3–4, §8).
//!
//! The card never repeats what the agent said about an item: titles, user
//! names and hosts come from the person's own vault, and the client
//! completes the proposal (`totp` added to a `fill` on a login with TOTP, a
//! site that does not match left unchecked, what the policy denies struck
//! through) with [`klav_core::task::propose`]. Approving signs the exact
//! decision (spec §13.8) with the account identity; ending a task signs
//! `task-end`.

use std::collections::HashMap;
use std::sync::PoisonError;

use klav_core::crypto::agent::{self, TaskDecisionToSign};
use klav_core::crypto::identity::PublicIdentity;
use klav_core::crypto::sign::{SIGNATURE_LEN, Signature};
use klav_core::ids::{AgentId, ApprovalId, ItemId, ProjectId, TaskId, VaultId};
use klav_core::model::{FieldKind, ItemKind};
use klav_core::policy::{self, Decision, Effect, Permission, Target};
use klav_core::task::TaskAccessDecision;
use klav_core::task::{self, ItemFacts, Proposal, TaskAccessRequest, TaskDecision, TaskRequest};
use klav_proto::Blob;
use klav_proto::agent::{ApprovalInfo, ApprovalRequest, ApprovalStatus};
use klav_proto::task::{DecideTask, EndTask, TaskEndedBy, TaskInfo, TaskList, TaskStatus};
use reqwest::Method;
use serde::{Deserialize, Serialize};

use crate::agents::{ApprovalView, GrantView, check_shown};
use crate::api::Body;
use crate::audit::{AuditRead, LogFilter, LogLine, log_unreadable};
use crate::error::{ClientError, ClientResult};
use crate::session::{ItemLocation, SessionRead, Unlocked, now_ms};

/// Agents whose grant one task listing asks the server for.
const MAX_GRANT_LOOKUPS: usize = 64;
/// Immutable task/agent routing hints kept to overlap independent fresh
/// reads. Bounded even if a server lists endless tasks.
const MAX_TASK_AGENT_HINTS: usize = 1024;

/// One permission on a task card.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskCardPermission {
    /// The permission.
    pub permission: Permission,
    /// Checked: approved if the person leaves it (or approved, once decided).
    pub checked: bool,
    /// The agent asked for it.
    pub asked: bool,
    /// Added by Klav («Added by Klav»), not by the agent.
    pub added_by_klav: bool,
    /// The person's policy denies it: struck through, cannot be checked.
    pub denied_by_policy: bool,
    /// It checks the site and the item has none («No site», ADR 0030 §6):
    /// cannot be checked.
    #[serde(default)]
    pub no_site: bool,
    /// The grant says `ask once` for it (ADR 0032 §4.2): «Always asks for
    /// approval», unchecked, and it cannot be checked. Omitted when false,
    /// so the card's JSON stays what the apps read.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub always_asks: bool,
}

/// One item on a task card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskCardRow {
    /// Vault.
    pub vault_id: VaultId,
    /// Project.
    pub project_id: ProjectId,
    /// Item.
    pub item_id: ItemId,
    /// `klav://vault/project/item` from the vault, or `item <id>` when this
    /// device does not have it.
    pub reference: String,
    /// Title, from the vault.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// User name, from the vault.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// The item is not in the vault, is in the trash, or is outside the
    /// agent's grant: it cannot be approved.
    pub missing: bool,
    /// The host the agent gave, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asked_domain: Option<String>,
    /// The agent's host matches none of the item's URLs («The site does not
    /// match the item»): the row is unchecked and cannot be checked (T92).
    pub domain_mismatch: bool,
    /// The item has no valid host and a permission on the row checks the
    /// site («No site», ADR 0030 §6).
    #[serde(default)]
    pub no_site: bool,
    /// `domains` is the host the agent asked for, on a card or an identity
    /// (no URL by nature): shown «according to the agent».
    #[serde(default)]
    pub domain_claimed: bool,
    /// The hosts that are (or will be) approved.
    pub domains: Vec<String>,
    /// Permissions, in order.
    pub permissions: Vec<TaskCardPermission>,
}

/// A task as the person sees it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskCard {
    /// ID.
    pub id: TaskId,
    /// State.
    pub status: TaskStatus,
    /// The agent.
    pub agent_id: AgentId,
    /// Its name.
    pub agent: String,
    /// Title, in the agent's words (the person's, if [`Self::offered`]).
    pub task: String,
    /// Why, in the agent's words (the person's, if [`Self::offered`]).
    pub reason: String,
    /// Offered by the person, without a request from the agent (ADR 0022
    /// §6).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub offered: bool,
    /// Requested duration (seconds), counted from the approval.
    pub duration_secs: u64,
    /// Asked at (Unix ms).
    pub created_at: i64,
    /// Decide before (Unix ms).
    pub decide_by: i64,
    /// Decided at (Unix ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<i64>,
    /// Revision of the decision in force (0 while pending).
    pub revision: u64,
    /// When an approved task ends (Unix ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    /// When it ended (Unix ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<i64>,
    /// Who ended it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_by: Option<TaskEndedBy>,
    /// One row per item: the proposal while pending, what was approved
    /// (and what was left out, unchecked) once decided.
    pub rows: Vec<TaskCardRow>,
    /// `SHA-256` (hex) of the exact request bytes this card was built from
    /// (ADR 0030 §5): deciding passes it back, and nothing is signed if
    /// the request changed in between.
    pub request_digest: String,
}

impl TaskCard {
    /// Whether the person can still approve or deny it.
    pub fn is_pending(&self) -> bool {
        self.status == TaskStatus::Pending
    }

    /// Whether it is running.
    pub fn is_live(&self) -> bool {
        self.status == TaskStatus::Approved
    }

    /// How many items approving with `choice` would give access to: the
    /// rows left with a permission checked, by the same rules as
    /// [`Unlocked::decide_task`] (a checked box the rules refuse stays
    /// unchecked). Only a count for the Touch ID prompt: deciding still
    /// checks the choice.
    #[must_use]
    pub fn approved_items(&self, choice: &TaskChoice) -> usize {
        let mut rows: Vec<task::ProposalRow> =
            self.rows.iter().map(TaskCardRow::proposal).collect();
        for (marks, checked) in [(&choice.with, true), (&choice.without, false)] {
            for (item, permission) in marks {
                if let Some(row) = rows.iter_mut().find(|r| r.item_id == *item) {
                    row.set(*permission, checked);
                }
            }
        }
        rows.iter()
            .filter(|r| !r.missing && r.any_checked())
            .count()
    }
}

impl TaskCardRow {
    /// The row as `klav-core` checks it.
    fn proposal(&self) -> task::ProposalRow {
        task::ProposalRow {
            vault_id: self.vault_id,
            project_id: self.project_id,
            item_id: self.item_id,
            missing: self.missing,
            domain_mismatch: self.domain_mismatch,
            no_site: self.no_site,
            domain_claimed: self.domain_claimed,
            domains: self.domains.clone(),
            permissions: self
                .permissions
                .iter()
                .map(|p| task::ProposedPermission {
                    permission: p.permission,
                    checked: p.checked,
                    added_by_klav: p.added_by_klav,
                    denied_by_policy: p.denied_by_policy,
                    no_site: p.no_site,
                    always_asks: p.always_asks,
                })
                .collect(),
        }
    }
}

/// What the person changed on the card before approving.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskChoice {
    /// Unchecked: a whole item (`None`) or one of its permissions.
    #[serde(default)]
    pub without: Vec<(ItemId, Option<Permission>)>,
    /// Checked by hand: what Klav offered unchecked (a `passkey`). Never
    /// what the policy denies, a permission without a site or a row whose
    /// site does not match (T92).
    #[serde(default)]
    pub with: Vec<(ItemId, Option<Permission>)>,
    /// A shorter duration (seconds); never longer than requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub for_secs: Option<u64>,
}

/// `klav log --task` (ADR 0021 §9): the task, its events and what the
/// agent got approved outside it while it ran.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskLog {
    /// The task.
    pub task_id: TaskId,
    /// Its card, while the server still lists it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card: Option<TaskCard>,
    /// Its events, oldest first: requested, decided (and each revision),
    /// every use, ended.
    pub events: Vec<LogLine>,
    /// The agent's requests and uses with an approval of their own while
    /// the task ran («Outside the task»), oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outside: Vec<LogLine>,
    /// In a task with `rotate` (ADR 0022 §6): each site, changed, pending
    /// or failed according to its `rotate.*` events.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sites: Vec<crate::offer::SiteProgress>,
    /// Why there are no events: the audit log could not be read as this
    /// device holds it (ADR 0033 §8.4). The card still comes from the
    /// server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_warning: Option<String>,
}

/// The running task an approval request falls outside of (ADR 0021 §6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutsideTask {
    /// The task.
    pub id: TaskId,
    /// Its title, in the agent's words.
    pub task: String,
    /// When it ends (Unix ms).
    pub expires_at: i64,
    /// «Add to the task» is offered: a permission a task can hold (`fill`,
    /// `totp`, `inject`, `update`) on an item, and for `fill` a site that
    /// matches the item. `reveal` and `delete` only get «Approve once».
    pub can_add: bool,
}

/// A running task with its verified decision.
pub(crate) struct LiveTask {
    info: TaskInfo,
    title: String,
    decision: TaskDecision,
}

/// The hosts of an item's URLs, normalized and deduplicated.
pub(crate) fn hosts_of(urls: &[String]) -> Vec<String> {
    let mut hosts = Vec::new();
    for host in urls.iter().filter_map(|u| klav_core::site::item_host(u)) {
        if let Some(host) = policy::normalize_host(&host)
            && !hosts.contains(&host)
        {
            hosts.push(host);
        }
    }
    hosts
}

/// A card or an identity: no URL by nature (ADR 0030 §6).
fn is_siteless(kind: ItemKind) -> bool {
    matches!(kind, ItemKind::Card | ItemKind::Identity)
}

/// What the person's vault says about an item, for the proposal: only
/// the sites the person confirmed count (ADR 0030 §7).
pub(crate) fn facts_of(item: &klav_core::model::Item, summary: &crate::ItemSummary) -> ItemFacts {
    let has = |kind: FieldKind| {
        item.fields()
            .iter()
            .any(|f| f.kind() == kind && !f.is_empty())
    };
    ItemFacts {
        is_login: item.kind() == ItemKind::Login,
        siteless: is_siteless(item.kind()),
        urls: summary.confirmed_urls.clone(),
        pending_urls: summary.pending_urls.clone(),
        has_totp: has(FieldKind::Totp),
        has_password: has(FieldKind::Password),
        has_passkey: item.passkey().is_some(),
    }
}

fn signature(blob: &Blob, what: &str) -> ClientResult<Signature> {
    let bytes: [u8; SIGNATURE_LEN] = blob
        .as_bytes()
        .try_into()
        .map_err(|_| ClientError::Corrupt(format!("{what}: signature length")))?;
    Ok(Signature::from_bytes(bytes))
}

/// Parses the stored request of `info` and checks it belongs to the task.
/// An offered task (ADR 0022 §6) has no request: see [`request_of`].
pub fn parse_request(info: &TaskInfo) -> ClientResult<TaskRequest> {
    let request: TaskRequest = serde_json::from_slice(info.request.as_bytes())
        .map_err(|e| ClientError::Corrupt(format!("task {}: request: {e}", info.id)))?;
    request
        .validate()
        .map_err(|e| ClientError::Corrupt(format!("task {}: request: {e}", info.id)))?;
    Ok(request)
}

/// The request of `info`, or, for a task the person offered (empty request,
/// ADR 0022 §6), the one its verified `decision` stands for: the person's
/// title and reason, and no accesses.
pub fn request_of(info: &TaskInfo, decision: Option<&TaskDecision>) -> ClientResult<TaskRequest> {
    if !info.request.as_bytes().is_empty() {
        return parse_request(info);
    }
    decision
        .zip(info.decided_at)
        .and_then(|(d, at)| d.offered_request(u64::try_from(at).unwrap_or(0)))
        .ok_or_else(|| {
            ClientError::Corrupt(format!(
                "task {}: no request and no offer signed by the person",
                info.id
            ))
        })
}

/// Verifies the account's signature on the decision of `info` and
/// parses it (`None` while pending or expired undecided).
pub(crate) fn verify_decision(
    account: &PublicIdentity,
    info: &TaskInfo,
) -> ClientResult<Option<TaskDecision>> {
    let (Some(decision), Some(sig), Some(decided_at)) =
        (&info.decision, &info.signature, info.decided_at)
    else {
        return Ok(None);
    };
    let parsed: TaskDecision = serde_json::from_slice(decision.as_bytes())
        .map_err(|e| ClientError::Corrupt(format!("task {}: decision: {e}", info.id)))?;
    let approve = !parsed.access.is_empty();
    agent::verify_task_decision(
        account,
        &TaskDecisionToSign {
            task: info.id,
            agent: info.agent_id,
            request: info.request.as_bytes(),
            decision: decision.as_bytes(),
            approve,
            decided_at_ms: u64::try_from(decided_at).unwrap_or(0),
        },
        &signature(sig, "task decision")?,
    )
    .map_err(|_| {
        ClientError::Security(format!(
            "the decision of task {} is not signed by this account; the server may have altered it",
            info.id
        ))
    })?;
    if parsed.task_id != info.id
        || parsed.agent_id != info.agent_id
        || parsed.revision != info.revision
    {
        return Err(ClientError::Security(format!(
            "the decision of task {} names another task, agent or revision",
            info.id
        )));
    }
    parsed
        .validate(approve)
        .map_err(|e| ClientError::Corrupt(format!("task {}: decision: {e}", info.id)))?;
    // No request: the person offered it (ADR 0022 §6), and the decision
    // carries their title and reason.
    if info.request.as_bytes().is_empty() {
        let offered = if parsed.revision == 1 {
            parsed
                .check_offered(u64::try_from(decided_at).unwrap_or(0))
                .is_ok()
        } else {
            parsed.offer.is_some()
        };
        if !approve || !offered {
            return Err(ClientError::Security(format!(
                "task {} has no request and its decision is not an offer",
                info.id
            )));
        }
    }
    Ok(Some(parsed))
}

/// Finds a task among `cards` by ID or a unique prefix (6+ characters).
pub fn find_task<'a>(cards: &'a [TaskCard], wanted: &str) -> ClientResult<&'a TaskCard> {
    let wanted = wanted.trim();
    let found: Vec<&TaskCard> = cards
        .iter()
        .filter(|c| {
            let id = c.id.to_string();
            id == wanted || (wanted.len() >= 6 && id.starts_with(wanted))
        })
        .collect();
    match found.as_slice() {
        [one] => Ok(one),
        [] => Err(ClientError::NotFound(format!("task {wanted:?}"))),
        _ => Err(ClientError::Ambiguous(format!(
            "several tasks start with {wanted:?}; use more of the ID"
        ))),
    }
}

impl Unlocked {
    /// Verifies the account's signature on the decision of `info` and
    /// parses it (`None` while pending or expired undecided).
    fn verified_decision(&self, info: &TaskInfo) -> ClientResult<Option<TaskDecision>> {
        verify_decision(self.identity.public(), info)
    }

    /// The vault's facts about a requested item, if it is there, not in
    /// the trash, and in a project of the agent's grant.
    fn task_item_facts(&self, asked: &TaskAccessRequest, grant: &GrantView) -> Option<ItemFacts> {
        if !grant
            .projects
            .iter()
            .any(|p| p.project_id == asked.project_id && p.vault_id == asked.vault_id)
        {
            return None;
        }
        let loc = ItemLocation {
            vault: asked.vault_id,
            project: asked.project_id,
            item: asked.item_id,
        };
        let summary = self.item_summary(loc).ok()?;
        if summary.trashed || summary.project_id != asked.project_id {
            return None;
        }
        self.open_item(loc)
            .ok()
            .map(|item| facts_of(&item, &summary))
    }

    /// The grant policy's decision for `permission` on a requested item.
    /// Its `once` also says, without trusting the claims, whether the target
    /// may always ask ([`policy::Policy::may_require_once`], ADR 0032 §4.2):
    /// such a target never goes in a task.
    pub(crate) fn task_effect(
        &self,
        grant: &GrantView,
        asked: &TaskAccessRequest,
        permission: Permission,
        domain: Option<&str>,
    ) -> Decision {
        let loc = ItemLocation {
            vault: asked.vault_id,
            project: asked.project_id,
            item: asked.item_id,
        };
        let Ok(summary) = self.item_summary(loc) else {
            return Decision {
                effect: Effect::Deny,
                reason: policy::Reason::OutOfScope,
                once: false,
            };
        };
        let request = policy::Request {
            permission,
            vault: Target {
                id: summary.vault_id,
                name: summary.vault,
            },
            project: Target {
                id: summary.project_id,
                name: summary.project,
            },
            tags: summary.tags,
            domain: domain.map(str::to_owned),
            item: Some(loc.item),
            method: None,
            path: None,
            mcp_tool: None,
            upgrade: None,
            sql_class: None,
            now: u64::try_from(now_ms() / 1000).unwrap_or(0),
            bridge_target: None,
        };
        let decision = policy::evaluate(&grant.policy, &request);
        Decision {
            // The protected set as this device knows it counts too, even if
            // the grant does not say so yet (ADR 0032 §3.1).
            once: grant.policy.may_require_once(&request) || self.always_asks(loc.item),
            ..decision
        }
    }

    /// The proposal for a pending request (ADR 0021 §3), against the
    /// agent's current grant.
    fn proposal(&self, request: &TaskRequest, grant: Option<&GrantView>) -> Proposal {
        match grant {
            Some(grant) => task::propose(
                request,
                |asked| self.task_item_facts(asked, grant),
                |asked, permission, domain| self.task_effect(grant, asked, permission, domain),
            ),
            None => task::propose(
                request,
                |_| None,
                |_, _, _| Decision {
                    effect: Effect::Deny,
                    reason: policy::Reason::OutOfScope,
                    once: false,
                },
            ),
        }
    }

    fn row_names(&self, vault: VaultId, project: ProjectId, item: ItemId) -> TaskCardRow {
        let summary = self
            .item_summary(ItemLocation {
                vault,
                project,
                item,
            })
            .ok();
        TaskCardRow {
            vault_id: vault,
            project_id: project,
            item_id: item,
            reference: summary
                .as_ref()
                .map_or_else(|| format!("item {item}"), |s| s.reference.clone()),
            title: summary.as_ref().map(|s| s.title.clone()),
            username: summary.as_ref().and_then(|s| s.username.clone()),
            missing: false,
            asked_domain: None,
            domain_mismatch: false,
            no_site: false,
            domain_claimed: false,
            domains: Vec::new(),
            permissions: Vec::new(),
        }
    }

    fn proposal_rows(&self, request: &TaskRequest, proposal: &Proposal) -> Vec<TaskCardRow> {
        proposal
            .rows
            .iter()
            .map(|row| {
                let asked = request.access_for(row.item_id);
                let mut card = self.row_names(row.vault_id, row.project_id, row.item_id);
                card.missing = row.missing;
                card.asked_domain = asked.and_then(|a| a.domain.clone());
                card.domain_mismatch = row.domain_mismatch;
                card.no_site = row.no_site;
                card.domain_claimed = row.domain_claimed;
                card.domains.clone_from(&row.domains);
                card.permissions = row
                    .permissions
                    .iter()
                    .map(|p| TaskCardPermission {
                        permission: p.permission,
                        checked: p.checked,
                        asked: asked.is_some_and(|a| a.permissions.contains(&p.permission)),
                        added_by_klav: p.added_by_klav,
                        denied_by_policy: p.denied_by_policy,
                        no_site: p.no_site,
                        always_asks: p.always_asks,
                    })
                    .collect();
                card
            })
            .collect()
    }

    fn decision_rows(&self, request: &TaskRequest, decision: &TaskDecision) -> Vec<TaskCardRow> {
        let mut rows: Vec<TaskCardRow> = decision
            .access
            .iter()
            .map(|a| {
                let asked = request.access_for(a.item_id);
                let mut card = self.row_names(a.vault_id, a.project_id, a.item_id);
                card.asked_domain = asked.and_then(|r| r.domain.clone());
                card.domains.clone_from(&a.domains);
                card.domain_claimed = self.siteless_item(a.vault_id, a.project_id, a.item_id);
                card.permissions = a
                    .permissions
                    .iter()
                    .map(|&permission| TaskCardPermission {
                        permission,
                        checked: true,
                        asked: asked.is_some_and(|r| r.permissions.contains(&permission)),
                        added_by_klav: a.added_by_klav.contains(&permission),
                        denied_by_policy: false,
                        no_site: false,
                        always_asks: false,
                    })
                    .collect();
                card
            })
            .collect();
        // What the agent asked for and the person left out.
        for removed in decision.removed_from(request) {
            let row = match rows.iter_mut().find(|r| r.item_id == removed.item_id) {
                Some(row) => row,
                None => {
                    let mut card =
                        self.row_names(removed.vault_id, removed.project_id, removed.item_id);
                    card.asked_domain.clone_from(&removed.domain);
                    rows.push(card);
                    rows.last_mut().expect("just pushed")
                }
            };
            for permission in removed.permissions {
                row.permissions.push(TaskCardPermission {
                    permission,
                    checked: false,
                    asked: true,
                    added_by_klav: false,
                    denied_by_policy: false,
                    no_site: false,
                    always_asks: false,
                });
            }
        }
        rows
    }

    fn remember_task_agent(&self, info: &TaskInfo) {
        let mut hints = self
            .task_agents
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !hints.contains_key(&info.id) && hints.len() >= MAX_TASK_AGENT_HINTS {
            hints.clear();
        }
        hints.insert(info.id, (info.agent_id, info.status == TaskStatus::Pending));
    }

    fn pending_task_agent_hint(&self, id: TaskId) -> Option<AgentId> {
        self.task_agents
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&id)
            .and_then(|(agent, pending)| pending.then_some(*agent))
    }

    pub(crate) async fn grant_of(&self, agent: AgentId) -> ClientResult<Option<GrantView>> {
        self.audit_read(self).grant_of(agent).await
    }

    pub(crate) async fn card(&self, info: &TaskInfo) -> ClientResult<TaskCard> {
        self.audit_read(self).card(info).await
    }

    pub(crate) async fn task_info(&self, id: TaskId) -> ClientResult<TaskInfo> {
        self.audit_read(self).task_info(id).await
    }

    /// The account's tasks, newest first: pending and running ones, or all
    /// recent ones.
    pub async fn tasks(&self, all: bool) -> ClientResult<Vec<TaskCard>> {
        self.audit_read(self).tasks(all).await
    }

    /// One task, by ID or a unique ID prefix (6+ characters).
    pub async fn task(&self, wanted: &str) -> ClientResult<TaskCard> {
        self.audit_read(self).task(wanted).await
    }
}

impl<S: SessionRead> AuditRead<'_, S> {
    pub(crate) async fn grant_of(&self, agent: AgentId) -> ClientResult<Option<GrantView>> {
        let info = self.agent_info(agent).await?;
        Ok(self.read_session().await?.as_ref().view(info)?.grant)
    }

    pub(crate) async fn card(&self, info: &TaskInfo) -> ClientResult<TaskCard> {
        self.card_with(info, &mut HashMap::new()).await
    }

    /// [`Self::card`], asking the server for each agent's grant once per
    /// listing (`grants`), not once per task.
    async fn card_with(
        &self,
        info: &TaskInfo,
        grants: &mut HashMap<AgentId, Option<GrantView>>,
    ) -> ClientResult<TaskCard> {
        let decision = {
            let held = self.read_session().await?;
            let u = held.as_ref();
            u.remember_task_agent(info);
            u.verified_decision(info)?
        };
        let request = request_of(info, decision.as_ref())?;
        let rows = match (&decision, info.status) {
            (Some(decision), _) => self
                .read_session()
                .await?
                .as_ref()
                .decision_rows(&request, decision),
            (None, TaskStatus::Pending) => {
                let grant = match grants.get(&info.agent_id) {
                    Some(g) => g.clone(),
                    None => {
                        // A hostile server must not turn one listing into
                        // thousands of requests.
                        if grants.len() >= MAX_GRANT_LOOKUPS {
                            return Err(ClientError::Security(format!(
                                "the server lists pending tasks of more than \
                                 {MAX_GRANT_LOOKUPS} agents"
                            )));
                        }
                        let g = self.grant_of(info.agent_id).await?;
                        grants.insert(info.agent_id, g.clone());
                        g
                    }
                };
                let held = self.read_session().await?;
                let u = held.as_ref();
                let proposal = u.proposal(&request, grant.as_ref());
                u.proposal_rows(&request, &proposal)
            }
            (None, _) => {
                let held = self.read_session().await?;
                let u = held.as_ref();
                let proposal = u.proposal(&request, None);
                let mut rows = u.proposal_rows(&request, &proposal);
                for row in &mut rows {
                    row.missing = false;
                }
                rows
            }
        };
        Ok(TaskCard {
            id: info.id,
            status: info.status,
            agent_id: info.agent_id,
            agent: info.agent_name.clone(),
            task: request.task,
            reason: request.reason,
            offered: info.request.as_bytes().is_empty(),
            duration_secs: request.duration_secs,
            created_at: info.created_at,
            decide_by: info.decide_by,
            decided_at: info.decided_at,
            revision: info.revision,
            expires_at: info.expires_at,
            ended_at: info.ended_at,
            ended_by: info.ended_by,
            rows,
            request_digest: agent::request_digest(info.request.as_bytes()),
        })
    }

    pub(crate) async fn task_info(&self, id: TaskId) -> ClientResult<TaskInfo> {
        let info = self.get(&format!("/v1/tasks/{id}")).await?;
        self.read_session()
            .await?
            .as_ref()
            .remember_task_agent(&info);
        Ok(info)
    }

    /// The account's tasks, newest first: pending and running ones, or all
    /// recent ones. The session is borrowed only between requests, so a
    /// decision never waits for this list (ADR 0066 §1).
    pub async fn tasks(&self, all: bool) -> ClientResult<Vec<TaskCard>> {
        let list: TaskList = self.get("/v1/tasks").await?;
        let shown: Vec<&TaskInfo> = list
            .tasks
            .iter()
            .filter(|t| all || matches!(t.status, TaskStatus::Pending | TaskStatus::Approved))
            .collect();
        let mut grants = HashMap::new();
        let mut cards = Vec::new();
        for info in shown {
            cards.push(self.card_with(info, &mut grants).await?);
        }
        Ok(cards)
    }

    async fn exact_card(&self, id: TaskId) -> ClientResult<TaskCard> {
        let hinted_agent = self
            .read_session()
            .await?
            .as_ref()
            .pending_task_agent_hint(id);
        let task_read = async move {
            match self.task_info(id).await {
                Err(ClientError::Api { status: 404, .. }) => {
                    Err(ClientError::NotFound(format!("task {:?}", id.to_string())))
                }
                other => other,
            }
        };
        let grant_read = async move {
            match hinted_agent {
                Some(agent) => Some(self.grant_of(agent).await),
                None => None,
            }
        };
        let (info, hinted_grant) = tokio::join!(task_read, grant_read);
        let info = info?;
        if info.id != id {
            return Err(ClientError::Security(format!(
                "the server answered with another task than {id}"
            )));
        }
        let mut grants = HashMap::new();
        if info.status == TaskStatus::Pending {
            let grant = match hinted_grant {
                Some(result) if hinted_agent == Some(info.agent_id) => result?,
                _ => self.grant_of(info.agent_id).await?,
            };
            grants.insert(info.agent_id, grant);
        }
        self.card_with(&info, &mut grants).await
    }

    /// One task, by ID or a unique ID prefix (6+ characters).
    async fn task(&self, wanted: &str) -> ClientResult<TaskCard> {
        if let Ok(id) = wanted.trim().parse::<TaskId>() {
            return self.exact_card(id).await;
        }
        let cards = self.tasks(true).await?;
        find_task(&cards, wanted).cloned()
    }
}

impl Unlocked {
    /// The proposal for pending task `id` with the person's changes.
    fn chosen(
        &self,
        request: &TaskRequest,
        grant: Option<&GrantView>,
        choice: &TaskChoice,
    ) -> ClientResult<Proposal> {
        let mut proposal = self.proposal(request, grant);
        for (item, permission) in &choice.with {
            let row = proposal
                .row_mut(*item)
                .ok_or_else(|| ClientError::NotFound(format!("item {item} in the task")))?;
            if row.missing {
                return Err(ClientError::Invalid(format!(
                    "item {item} is not in the vault or not in the agent's grant"
                )));
            }
            if row.domain_mismatch {
                return Err(ClientError::Denied(format!(
                    "the site the agent gave does not match item {item}: it cannot be approved"
                )));
            }
            if let Some(p) = permission
                && row
                    .permissions
                    .iter()
                    .any(|x| x.permission == *p && x.no_site)
            {
                return Err(ClientError::Denied(format!(
                    "item {item} has no site: `{p}` cannot go in a task without one"
                )));
            }
            if let Some(p) = permission
                && !row.permissions.iter().any(|x| x.permission == *p)
            {
                return Err(ClientError::Invalid(format!(
                    "`{p}` is not on the card for item {item}"
                )));
            }
            if let Some(p) = permission
                && row
                    .permissions
                    .iter()
                    .any(|x| x.permission == *p && x.always_asks)
            {
                return Err(ClientError::Denied(format!(
                    "`{p}` on item {item} always asks for approval (a protected environment or an item it uses): it cannot go in a task"
                )));
            }
            if let Some(p) = permission
                && row
                    .permissions
                    .iter()
                    .any(|x| x.permission == *p && x.denied_by_policy)
            {
                return Err(ClientError::Denied(format!(
                    "your policy denies `{p}` on item {item}: a task never widens a deny rule"
                )));
            }
            row.set(*permission, true);
        }
        for (item, permission) in &choice.without {
            let row = proposal
                .row_mut(*item)
                .ok_or_else(|| ClientError::NotFound(format!("item {item} in the task")))?;
            if let Some(p) = permission
                && !row.permissions.iter().any(|x| x.permission == *p)
            {
                return Err(ClientError::Invalid(format!(
                    "`{p}` is not on the card for item {item}"
                )));
            }
            row.set(*permission, false);
        }
        Ok(proposal)
    }

    /// Approves (with the person's changes) or denies pending task `id`,
    /// and signs the decision (spec §13.8). `shown` is the
    /// [`TaskCard::request_digest`] of the card the person decided on: if
    /// the request the server returns now is another, nothing is signed
    /// (ADR 0030 §5).
    pub async fn decide_task(
        &mut self,
        id: TaskId,
        approve: bool,
        choice: &TaskChoice,
        shown: &str,
    ) -> ClientResult<TaskCard> {
        let hinted_agent = if approve {
            self.pending_task_agent_hint(id)
        } else {
            None
        };
        let this = &*self;
        let grant_read = async move {
            match hinted_agent {
                Some(agent) => Some(this.grant_of(agent).await),
                None => None,
            }
        };
        let (info, hinted_grant) = tokio::join!(this.task_info(id), grant_read);
        let info = info?;
        if info.id != id {
            return Err(ClientError::Security(format!(
                "the server answered with another task than {id}"
            )));
        }
        check_shown("task", info.request.as_bytes(), shown)?;
        if info.status != TaskStatus::Pending {
            return Err(ClientError::Invalid(format!(
                "task {id} is {}, not pending",
                info.status.as_str()
            )));
        }
        let request = parse_request(&info)?;
        let decided_at = now_ms();
        let decided_at_ms = u64::try_from(decided_at).unwrap_or(0);
        let decision = if approve {
            if choice
                .for_secs
                .is_some_and(|s| s < task::MIN_TASK_DURATION_SECS)
            {
                return Err(ClientError::Invalid(
                    "a task lasts at least 5 minutes".into(),
                ));
            }
            let grant = (match hinted_grant {
                Some(result) if hinted_agent == Some(info.agent_id) => result?,
                _ => self.grant_of(info.agent_id).await?,
            })
            .ok_or_else(|| {
                ClientError::Denied(format!("agent {} has no grant", info.agent_name))
            })?;
            let proposal = self.chosen(&request, Some(&grant), choice)?;
            if !proposal.any_checked() {
                return Err(ClientError::Invalid(
                    "nothing left to approve: deny the task instead".into(),
                ));
            }
            let expires = task::expiry(decided_at_ms, request.duration_secs, choice.for_secs);
            let decision = proposal.decision(id, info.agent_id, expires);
            decision
                .check_first(&request, decided_at_ms)
                .map_err(|e| ClientError::Invalid(e.to_string()))?;
            decision
        } else {
            task::denial(id, info.agent_id)
        };
        let bytes = serde_json::to_vec(&decision)
            .map_err(|e| ClientError::Invalid(format!("decision: {e}")))?;
        let signature = agent::sign_task_decision(
            &self.identity,
            &TaskDecisionToSign {
                task: id,
                agent: info.agent_id,
                request: info.request.as_bytes(),
                decision: &bytes,
                approve,
                decided_at_ms,
            },
        );
        let decided: TaskInfo = self
            .send_json(
                Method::POST,
                &format!("/v1/tasks/{id}/decide"),
                &DecideTask {
                    approve,
                    decision: Blob::new(bytes),
                    decided_at,
                    signature: Blob::new(signature.to_bytes().to_vec()),
                },
            )
            .await?;
        self.card(&decided).await
    }

    /// The audit summary of a task (ID or unique prefix), `klav log --task`.
    /// A log that does not check out ([`ClientError::Security`]) leaves the
    /// card the server lists, with no events and
    /// [`TaskLog::log_warning`] saying why.
    pub async fn task_log(&self, wanted: &str) -> ClientResult<TaskLog> {
        self.audit_read(self).task_log(wanted).await
    }
}

impl<S: SessionRead> AuditRead<'_, S> {
    /// Audit events and the task card, including the fallback when the log fails.
    pub async fn task_log(&self, wanted: &str) -> ClientResult<TaskLog> {
        let mut events = match self
            .audit_log(&LogFilter {
                task: Some(wanted.to_owned()),
                ..LogFilter::default()
            })
            .await
        {
            Ok(events) => events,
            Err(e @ ClientError::Security(_)) => return self.task_log_without_log(wanted, e).await,
            Err(e) => return Err(e),
        };
        events.reverse();
        let task_id = events
            .iter()
            .find_map(|l| l.task_id)
            .ok_or_else(|| ClientError::NotFound(format!("task {wanted:?} in the audit log")))?;
        let (card, decision) = match self.task_info(task_id).await.ok() {
            Some(info) => (
                Some(self.card(&info).await?),
                self.read_session()
                    .await?
                    .as_ref()
                    .verified_decision(&info)?,
            ),
            None => (None, None),
        };
        let sites =
            self.read_session()
                .await?
                .as_ref()
                .sites_of(card.as_ref(), decision.as_ref(), &events);
        let agent = events.iter().find_map(|l| l.agent_id);
        let started = events
            .iter()
            .find(|l| l.action == "task.decided")
            .map(|l| l.at);
        let ended = events
            .iter()
            .rev()
            .find(|l| l.action == "task.ended")
            .map(|l| l.at);
        let mut log_warning = None;
        let outside = match (agent, started) {
            (Some(agent), Some(since)) => {
                match self
                    .audit_log(&LogFilter {
                        agent: Some(agent.to_string()),
                        since: Some(since),
                        until: ended,
                        ..LogFilter::default()
                    })
                    .await
                {
                    Ok(mut lines) => {
                        lines.retain(|l| {
                            l.task_id.is_none()
                                && l.approval_id.is_some()
                                && l.action.starts_with("agent.")
                        });
                        lines.reverse();
                        lines
                    }
                    Err(e @ ClientError::Security(_)) => {
                        log_warning = Some(log_unreadable(
                            "The task's events are shown, but not what it asked for outside it,",
                            &e,
                        ));
                        Vec::new()
                    }
                    Err(e) => return Err(e),
                }
            }
            _ => Vec::new(),
        };
        Ok(TaskLog {
            task_id,
            card,
            events,
            outside,
            sites,
            log_warning,
        })
    }

    /// [`Self::task_log`] when the log does not check out (`why`): the
    /// card of the task the server lists, and no events. A task the server
    /// does not list either fails with `why`.
    async fn task_log_without_log(&self, wanted: &str, why: ClientError) -> ClientResult<TaskLog> {
        let Ok(card) = self.task(wanted).await else {
            return Err(why);
        };
        Ok(TaskLog {
            task_id: card.id,
            card: Some(card),
            events: Vec::new(),
            outside: Vec::new(),
            sites: Vec::new(),
            log_warning: Some(log_unreadable("The task is shown", &why)),
        })
    }
}

impl Unlocked {
    /// The account's running tasks, newest first, with their decisions
    /// verified.
    pub(crate) async fn live_tasks(&self) -> ClientResult<Vec<LiveTask>> {
        self.audit_read(self).live_tasks().await
    }
}

impl<S: SessionRead> AuditRead<'_, S> {
    /// The account's running tasks, newest first, with their decisions
    /// verified.
    pub(crate) async fn live_tasks(&self) -> ClientResult<Vec<LiveTask>> {
        let list: TaskList = self.get("/v1/tasks").await?;
        let held = self.read_session().await?;
        let u = held.as_ref();
        let now = now_ms();
        let mut live = Vec::new();
        for info in list.tasks {
            if info.status != TaskStatus::Approved || info.expires_at.is_none_or(|e| e <= now) {
                continue;
            }
            if let Some(decision) = u.verified_decision(&info)? {
                let request = request_of(&info, Some(&decision))?;
                live.push(LiveTask {
                    title: request.task,
                    decision,
                    info,
                });
            }
        }
        Ok(live)
    }
}

impl Unlocked {
    /// Whether `request` can be added to `task` (ADR 0021 §2, §6).
    fn addable(&self, request: &ApprovalRequest) -> bool {
        let Some(item) = request.item_id else {
            return false;
        };
        if !matches!(
            request.permission,
            Permission::Fill | Permission::Totp | Permission::Inject | Permission::Update
        ) {
            return false;
        }
        if !request.permission.checks_domain() {
            return true;
        }
        let Ok(summary) = self.item_summary(ItemLocation {
            vault: request.vault_id,
            project: request.project_id,
            item,
        }) else {
            return false;
        };
        // ADR 0030 §6: never without a site. A card or an identity is tied
        // to the host the agent named; anything else must have it among
        // its own hosts.
        let hosts = hosts_of(&summary.confirmed_urls);
        match request.claims.domain.as_deref() {
            None => false,
            Some(_) if hosts.is_empty() => is_siteless(summary.kind),
            Some(domain) => klav_core::site::host_matches(domain, &summary.confirmed_urls),
        }
    }

    /// Whether the item has no URL by nature (a card, an identity).
    fn siteless_item(&self, vault: VaultId, project: ProjectId, item: ItemId) -> bool {
        self.item_summary(ItemLocation {
            vault,
            project,
            item,
        })
        .is_ok_and(|s| is_siteless(s.kind))
    }

    /// The newest running task of the agent that asked, for «Outside the
    /// task».
    pub(crate) fn outside_task(
        &self,
        live: &[LiveTask],
        request: &ApprovalRequest,
    ) -> Option<OutsideTask> {
        let task = live.iter().find(|t| t.info.agent_id == request.agent_id)?;
        Some(OutsideTask {
            id: task.info.id,
            task: task.title.clone(),
            expires_at: task.info.expires_at.unwrap_or(0),
            can_add: self.addable(request),
        })
    }

    /// «Add to the task» (ADR 0021 §6): signs the next revision of the
    /// agent's running task with this request's item, permission and site
    /// (same expiry), then approves the request once so the agent's
    /// waiting `approval wait` wakes and its retry goes through. `shown` is
    /// the [`ApprovalView::request_digest`] of the card the person decided
    /// on (ADR 0030 §5).
    pub async fn add_to_task(
        &mut self,
        approval: ApprovalId,
        shown: &str,
    ) -> ClientResult<TaskCard> {
        let res = self
            .authed(
                Method::GET,
                &format!("/v1/approvals/{approval}"),
                &Body::Empty,
            )
            .await?;
        let info: ApprovalInfo = crate::api::json(res).await?;
        if info.id != approval {
            return Err(ClientError::Security(format!(
                "the server answered with another approval than {approval}"
            )));
        }
        check_shown("request", info.request.as_bytes(), shown)?;
        if info.status != ApprovalStatus::Pending {
            return Err(ClientError::Invalid(format!(
                "request {approval} is {}, not pending",
                info.status.as_str()
            )));
        }
        let (view, request) = self.approval_view(&info)?;
        crate::agents::refuse_security_card(&view)?;
        // A task covers what a lease would (ADR 0052 §13 #11).
        crate::pg_approval::check_decision(view.pg.as_ref(), true, true)?;
        // An «ask every time» target never goes into a task (ADR 0032 §4.2),
        // whatever the server sent.
        if view.always_asks {
            return Err(ClientError::Invalid(format!(
                "{} always asks for approval: it cannot go in a task; approve it once or deny it",
                view.target_name.as_deref().unwrap_or(&view.target)
            )));
        }
        let live = self.live_tasks().await?;
        let outside = self.outside_task(&live, &request).ok_or_else(|| {
            ClientError::Invalid(format!(
                "{} has no running task to add this to: approve it once instead",
                request.agent_name
            ))
        })?;
        if !outside.can_add {
            return Err(ClientError::Invalid(format!(
                "`{}` cannot go in a task here: approve it once or deny it",
                request.permission
            )));
        }
        let task = live
            .into_iter()
            .find(|t| t.info.id == outside.id)
            .ok_or_else(|| ClientError::NotFound(format!("task {}", outside.id)))?;
        let item = request
            .item_id
            .ok_or_else(|| ClientError::Invalid("the request has no item".into()))?;
        let previous = task.decision;
        let mut next = previous.clone();
        next.revision = previous.revision + 1;
        let domain = request
            .claims
            .domain
            .as_deref()
            .and_then(policy::normalize_host);
        match next.access.iter_mut().find(|a| a.item_id == item) {
            Some(row) => {
                if row.vault_id != request.vault_id || row.project_id != request.project_id {
                    return Err(ClientError::Security(
                        "the request names the item in another project than the task".into(),
                    ));
                }
                if !row.permissions.contains(&request.permission) {
                    row.permissions.push(request.permission);
                }
                if let Some(host) = &domain
                    && !row.allows(request.permission, Some(host))
                {
                    row.domains.push(host.clone());
                }
            }
            None => {
                let summary = self.item_summary(ItemLocation {
                    vault: request.vault_id,
                    project: request.project_id,
                    item,
                })?;
                let mut domains = hosts_of(&summary.confirmed_urls);
                if let Some(host) = &domain
                    && request.permission.checks_domain()
                    && domains.is_empty()
                    && is_siteless(summary.kind)
                {
                    domains.push(host.clone());
                }
                next.access.push(TaskAccessDecision {
                    vault_id: request.vault_id,
                    project_id: request.project_id,
                    item_id: item,
                    permissions: vec![request.permission],
                    domains,
                    added_by_klav: Vec::new(),
                });
            }
        }
        next.validate(true)
            .and_then(|()| next.check_extends(&previous))
            .map_err(|e| ClientError::Invalid(e.to_string()))?;
        let bytes = serde_json::to_vec(&next)
            .map_err(|e| ClientError::Invalid(format!("decision: {e}")))?;
        let decided_at = now_ms();
        let signature = agent::sign_task_decision(
            &self.identity,
            &TaskDecisionToSign {
                task: task.info.id,
                agent: task.info.agent_id,
                request: task.info.request.as_bytes(),
                decision: &bytes,
                approve: true,
                decided_at_ms: u64::try_from(decided_at).unwrap_or(0),
            },
        );
        let revised: TaskInfo = self
            .send_json(
                Method::POST,
                &format!("/v1/tasks/{}/decide", task.info.id),
                &DecideTask {
                    approve: true,
                    decision: Blob::new(bytes),
                    decided_at,
                    signature: Blob::new(signature.to_bytes().to_vec()),
                },
            )
            .await?;
        // Approved once so the agent's waiter exits, bound to the task: it
        // never serves after the task ends.
        let _: ApprovalView = self
            .decide_approval_in(approval, true, None, shown, Some(task.info.id))
            .await?;
        self.card(&revised).await
    }

    /// Ends running task `id` («End task»), signed with `task-end`.
    pub async fn end_task(&mut self, id: TaskId) -> ClientResult<TaskCard> {
        let info = self.task_info(id).await?;
        if info.status != TaskStatus::Approved {
            return Err(ClientError::Invalid(format!(
                "task {id} is {}, not running",
                info.status.as_str()
            )));
        }
        let ended_at = now_ms();
        let signature = agent::sign_task_end(
            &self.identity,
            self.account.account_id,
            id,
            info.agent_id,
            u64::try_from(ended_at).unwrap_or(0),
        );
        let ended: TaskInfo = self
            .send_json(
                Method::POST,
                &format!("/v1/tasks/{id}/end"),
                &EndTask {
                    ended_at,
                    signature: Blob::new(signature.to_bytes().to_vec()),
                },
            )
            .await?;
        self.card(&ended).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent::sign_task_decision as agent_sign;
    use axum::extract::{Path, State};
    use axum::http::{HeaderMap, StatusCode as HttpStatus};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use klav_core::crypto::context::{ItemContext, ProjectContext, VaultContext};
    use klav_core::crypto::identity::IdentityKeyPair;
    use klav_core::crypto::keys::{ItemKey, LocalKey, ProjectKey, VaultKey};
    use klav_core::crypto::share::{share_project_key, share_vault_key, sign_vault_key};
    use klav_core::crypto::wrap::{wrap_item_key, wrap_project_key};
    use klav_core::ids::{AccountId, DeviceId, ItemId, ProjectId, VaultId};
    use klav_core::model::item::Item as CoreItem;
    use klav_core::model::meta::Meta;
    use klav_core::model::{seal_item, seal_project_meta, seal_vault_meta};
    use klav_core::policy::Policy;
    use klav_core::task::{TASK_FORMAT_VERSION as V, TaskAccessDecision, TaskOffer};
    use klav_proto::agent::{
        AgentInfo, AgentStatus, GRANT_PAYLOAD_VERSION, GrantLabels, GrantPayload, GrantedProject,
        SignedGrant,
    };
    use klav_proto::vault::{Item as WireItem, Project, Role, Vault};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    use zeroize::Zeroizing;

    use crate::api::Api;
    use crate::home::Home;
    use crate::state::{AccountFile, Cache, CachedVault, Tokens};
    use crate::url::ServerUrl;

    const NOW: i64 = 1_800_000_000_000;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum FixturePhase {
        Start,
        End,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct FixtureEvent {
        phase: FixturePhase,
        op: &'static str,
        at_ms: u128,
    }

    struct HttpFixtureState {
        latency: Duration,
        started: Instant,
        events: Mutex<Vec<FixtureEvent>>,
        task: Mutex<TaskInfo>,
        agent: AgentInfo,
        account_public: klav_core::crypto::identity::PublicIdentity,
        access_token: &'static str,
    }

    impl HttpFixtureState {
        fn log(&self, phase: FixturePhase, op: &'static str) {
            self.events
                .lock()
                .expect("fixture events")
                .push(FixtureEvent {
                    phase,
                    op,
                    at_ms: self.started.elapsed().as_millis(),
                });
        }

        fn authorized(&self, headers: &HeaderMap) -> bool {
            let expected = format!("Bearer {}", self.access_token);
            headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                == Some(expected.as_str())
        }
    }

    async fn begin_request(state: &HttpFixtureState, op: &'static str) {
        state.log(FixturePhase::Start, op);
        tokio::time::sleep(state.latency).await;
    }

    fn end_request(state: &HttpFixtureState, op: &'static str) {
        state.log(FixturePhase::End, op);
    }

    struct HttpFixture {
        url: String,
        state: Arc<HttpFixtureState>,
        server: tokio::task::JoinHandle<()>,
    }

    impl HttpFixture {
        async fn start(state: Arc<HttpFixtureState>) -> Self {
            let app = Router::new()
                .route("/v1/tasks", get(fixture_tasks))
                .route("/v1/tasks/{id}", get(fixture_task))
                .route("/v1/tasks/{id}/decide", post(fixture_decide_task))
                .route("/v1/agents/{id}", get(fixture_agent))
                .with_state(state.clone());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("fixture listener");
            let addr = listener.local_addr().expect("fixture listener");
            let server = tokio::spawn(async move {
                axum::serve(listener, app).await.expect("fixture server");
            });
            Self {
                url: format!("http://{addr}"),
                state,
                server,
            }
        }

        fn clear_events(&self) {
            self.state.events.lock().expect("fixture events").clear();
        }

        fn events(&self) -> Vec<FixtureEvent> {
            self.state.events.lock().expect("fixture events").clone()
        }
    }

    impl Drop for HttpFixture {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    async fn fixture_tasks(
        State(state): State<Arc<HttpFixtureState>>,
        headers: HeaderMap,
    ) -> Result<Json<TaskList>, HttpStatus> {
        begin_request(&state, "GET /v1/tasks").await;
        if !state.authorized(&headers) {
            return Err(HttpStatus::UNAUTHORIZED);
        }
        let task = state.task.lock().expect("fixture task").clone();
        end_request(&state, "GET /v1/tasks");
        Ok(Json(TaskList { tasks: vec![task] }))
    }

    async fn fixture_task(
        State(state): State<Arc<HttpFixtureState>>,
        Path(id): Path<TaskId>,
        headers: HeaderMap,
    ) -> Result<Json<TaskInfo>, HttpStatus> {
        begin_request(&state, "GET /v1/tasks/{id}").await;
        if !state.authorized(&headers) {
            return Err(HttpStatus::UNAUTHORIZED);
        }
        let task = state.task.lock().expect("fixture task").clone();
        end_request(&state, "GET /v1/tasks/{id}");
        if task.id == id {
            Ok(Json(task))
        } else {
            Err(HttpStatus::NOT_FOUND)
        }
    }

    async fn fixture_agent(
        State(state): State<Arc<HttpFixtureState>>,
        Path(id): Path<AgentId>,
        headers: HeaderMap,
    ) -> Result<Json<AgentInfo>, HttpStatus> {
        begin_request(&state, "GET /v1/agents/{id}").await;
        if !state.authorized(&headers) {
            return Err(HttpStatus::UNAUTHORIZED);
        }
        end_request(&state, "GET /v1/agents/{id}");
        if state.agent.id == id {
            Ok(Json(state.agent.clone()))
        } else {
            Err(HttpStatus::NOT_FOUND)
        }
    }

    async fn fixture_decide_task(
        State(state): State<Arc<HttpFixtureState>>,
        Path(id): Path<TaskId>,
        headers: HeaderMap,
        Json(body): Json<DecideTask>,
    ) -> Result<Json<TaskInfo>, HttpStatus> {
        begin_request(&state, "POST /v1/tasks/{id}/decide").await;
        if !state.authorized(&headers) {
            return Err(HttpStatus::UNAUTHORIZED);
        }
        let mut task = state.task.lock().expect("fixture task");
        if task.id != id {
            return Err(HttpStatus::NOT_FOUND);
        }
        if task.status != TaskStatus::Pending {
            return Err(HttpStatus::CONFLICT);
        }
        let decision: TaskDecision = serde_json::from_slice(body.decision.as_bytes())
            .map_err(|_| HttpStatus::BAD_REQUEST)?;
        let signature_bytes: [u8; SIGNATURE_LEN] = body
            .signature
            .as_bytes()
            .try_into()
            .map_err(|_| HttpStatus::BAD_REQUEST)?;
        let request: TaskRequest = serde_json::from_slice(task.request.as_bytes())
            .map_err(|_| HttpStatus::INTERNAL_SERVER_ERROR)?;
        let decided_at_ms = u64::try_from(body.decided_at).map_err(|_| HttpStatus::BAD_REQUEST)?;
        agent::verify_task_decision(
            &state.account_public,
            &TaskDecisionToSign {
                task: id,
                agent: task.agent_id,
                request: task.request.as_bytes(),
                decision: body.decision.as_bytes(),
                approve: body.approve,
                decided_at_ms,
            },
            &Signature::from_bytes(signature_bytes),
        )
        .map_err(|_| HttpStatus::BAD_REQUEST)?;
        if body.approve {
            decision
                .check_first(&request, decided_at_ms)
                .map_err(|_| HttpStatus::BAD_REQUEST)?;
        }
        task.status = if body.approve {
            TaskStatus::Approved
        } else {
            TaskStatus::Denied
        };
        task.decided_at = Some(body.decided_at);
        task.decision = Some(body.decision.clone());
        task.signature = Some(body.signature.clone());
        task.revision = decision.revision;
        task.expires_at = body
            .approve
            .then(|| i64::try_from(decision.expires_at_ms).unwrap_or(i64::MAX));
        let answer = task.clone();
        drop(task);
        end_request(&state, "POST /v1/tasks/{id}/decide");
        Ok(Json(answer))
    }

    fn fixture_login(title: &str, url: &str) -> CoreItem {
        let mut item = CoreItem::from_template(ItemKind::Login, title).expect("test item");
        item.field_mut("username")
            .expect("test item")
            .set_value("ana")
            .expect("test item");
        item.field_mut("password")
            .expect("test item")
            .set_value("correct horse battery staple")
            .expect("test item");
        item.add_url(url).expect("test item");
        item
    }

    fn encrypted_cache(
        identity: &IdentityKeyPair,
        account: AccountId,
        vault: VaultId,
        project: ProjectId,
        vault_key: &VaultKey,
        project_key: &ProjectKey,
        items: &[CoreItem],
    ) -> Cache {
        let vctx = VaultContext { account, vault };
        let pctx = ProjectContext {
            account,
            vault,
            project,
        };
        let shared = share_vault_key(identity.public(), &vctx, vault_key).expect("test vault");
        let signature = sign_vault_key(identity, &vctx, &shared).expect("test vault");
        let mut cached = CachedVault {
            revision: 2 + u64::try_from(items.len()).unwrap_or(0),
            ..CachedVault::default()
        };
        cached.vault = Some(Vault {
            id: vault,
            owner_account_id: account,
            role: Role::Owner,
            revision: 1,
            version: 1,
            meta: Blob::new(seal_vault_meta(
                vault_key,
                &vctx,
                1,
                &Meta::new("Personal", None).expect("test vault"),
            )),
            shared_key: Blob::new(shared),
            shared_key_signature: Some(Blob::new(signature.to_bytes().to_vec())),
            shared_key_generation: None,
            owner_wrap: None,
            created_at: 0,
            updated_at: 0,
            deleted_at: None,
        });
        cached.projects.insert(
            project,
            Project {
                id: project,
                vault_id: vault,
                version: 1,
                revision: 2,
                wrapped_key: Some(Blob::new(wrap_project_key(vault_key, &pctx, project_key))),
                meta: Some(Blob::new(seal_project_meta(
                    project_key,
                    &pctx,
                    1,
                    &Meta::new("General", None).expect("test project"),
                ))),
                created_at: 0,
                updated_at: 0,
                deleted_at: None,
            },
        );
        for (index, item) in items.iter().enumerate() {
            let key = ItemKey::generate();
            let ictx = ItemContext {
                account,
                vault,
                project,
                item: item.id(),
            };
            let sealed = seal_item(&key, &ictx, 1, item).expect("test item");
            cached.items.insert(
                item.id(),
                WireItem {
                    id: item.id(),
                    vault_id: vault,
                    project_id: project,
                    version: 1,
                    revision: 3 + index as u64,
                    wrapped_key: Some(Blob::new(wrap_item_key(project_key, &ictx, &key))),
                    overview: Some(Blob::new(sealed.overview)),
                    details: Some(Blob::new(sealed.details)),
                    expires_at: item.expires_at_ms(),
                    created_at: 0,
                    updated_at: 0,
                    trashed_at: None,
                    purged_at: None,
                    author_agent_id: None,
                },
            );
        }
        let mut cache = Cache::empty();
        cache.vaults.insert(vault, cached);
        cache
    }

    fn signed_fixture_grant(
        account_keys: &IdentityKeyPair,
        account: AccountId,
        vault: VaultId,
        project: ProjectId,
        agent_keys: &IdentityKeyPair,
        agent: AgentId,
        project_key: &ProjectKey,
    ) -> SignedGrant {
        let pctx = ProjectContext {
            account,
            vault,
            project,
        };
        let labels = serde_json::to_vec(&GrantLabels {
            vault: "Personal".into(),
            project: "General".into(),
        })
        .expect("test grant");
        let payload = GrantPayload {
            v: GRANT_PAYLOAD_VERSION,
            account_id: account,
            agent_id: agent,
            version: 1,
            issued_at: now_ms(),
            policy: Policy::default(),
            projects: vec![GrantedProject {
                vault_id: vault,
                owner_account_id: account,
                project_id: project,
                shared_key: Blob::new(
                    share_project_key(agent_keys.public(), &pctx, project_key).expect("test grant"),
                ),
                labels: Blob::new(agent::seal_grant_labels(project_key, &pctx, agent, &labels)),
            }],
            items: Vec::new(),
            profiles: Vec::new(),
            issuers: Vec::new(),
            sandbox: None,
            local_clients: Vec::new(),
            bridges: Vec::new(),
            callers: Vec::new(),
            bridge: None,
            released: Vec::new(),
        };
        let bytes = serde_json::to_vec(&payload).expect("test grant");
        let signature = agent::sign_grant(
            account_keys,
            &agent::GrantToSign {
                account,
                agent,
                agent_public: agent_keys.public(),
                payload: &bytes,
            },
        );
        SignedGrant {
            payload: Blob::new(bytes),
            signature: Blob::new(signature.to_bytes().to_vec()),
        }
    }

    struct ApprovalFixture {
        _tempdir: tempfile::TempDir,
        http: HttpFixture,
        unlocked: Unlocked,
        task: TaskId,
    }

    async fn approval_fixture(latency: Duration) -> ApprovalFixture {
        let account_keys = IdentityKeyPair::generate();
        let agent_keys = IdentityKeyPair::generate();
        let account = AccountId::generate();
        let vault = VaultId::generate();
        let project = ProjectId::generate();
        let agent = AgentId::generate();
        let task = TaskId::generate();
        let vault_key = VaultKey::generate();
        let project_key = ProjectKey::generate();
        let items = vec![
            fixture_login("Invoices", "https://invoices.example.com/login"),
            fixture_login("Bank", "https://bank.example.com/login"),
        ];
        let request = TaskRequest {
            v: V,
            task: "Deploy the release".into(),
            reason: "Fill the two release service logins".into(),
            duration_secs: 3600,
            access: items
                .iter()
                .map(|item| TaskAccessRequest {
                    vault_id: vault,
                    project_id: project,
                    item_id: item.id(),
                    permissions: vec![Permission::Fill],
                    domain: None,
                })
                .collect(),
        };
        let request_bytes = serde_json::to_vec(&request).expect("test task");
        let cache = encrypted_cache(
            &account_keys,
            account,
            vault,
            project,
            &vault_key,
            &project_key,
            &items,
        );
        let grant = signed_fixture_grant(
            &account_keys,
            account,
            vault,
            project,
            &agent_keys,
            agent,
            &project_key,
        );
        let now = now_ms();
        let info = TaskInfo {
            id: task,
            agent_id: agent,
            agent_name: "release-bot".into(),
            status: TaskStatus::Pending,
            request: Blob::new(request_bytes),
            created_at: now,
            decide_by: now + klav_proto::task::TASK_DECIDE_TTL_MS,
            decided_at: None,
            decision: None,
            signature: None,
            revision: 0,
            expires_at: None,
            ended_at: None,
            ended_by: None,
        };
        let state = Arc::new(HttpFixtureState {
            latency,
            started: Instant::now(),
            events: Mutex::new(Vec::new()),
            task: Mutex::new(info),
            agent: AgentInfo {
                id: agent,
                name: "release-bot".into(),
                note: None,
                public_identity: Blob::new(agent_keys.public().encode().to_vec()),
                status: AgentStatus::Active,
                created_at: now,
                expires_at: 0,
                approved_at: Some(now),
                revoked_at: None,
                last_seen_at: Some(now),
                grant: Some(grant),
                paused: None,
                public_identity_v2: None,
                public_identity_v2_signature: None,
            },
            account_public: account_keys.public().clone(),
            access_token: "fixture-access",
        });
        let http = HttpFixture::start(state).await;
        let tempdir = tempfile::tempdir().expect("test home");
        let device = DeviceId::generate();
        let account_file = AccountFile {
            v: 1,
            server: http.url.clone(),
            email: "ana@example.com".into(),
            account_id: account,
            device_id: device,
            device_name: "fixture".into(),
            kdf_params: Blob::new(Vec::new()),
            public_identity: Blob::new(account_keys.public().encode().to_vec()),
            sealed_identity: Blob::new(Vec::new()),
            local_identity: Blob::new(Vec::new()),
        };
        let api = Api::new(ServerUrl::parse(&http.url).expect("fixture URL")).expect("fixture API");
        let tokens = Tokens {
            access: Zeroizing::new("fixture-access".to_owned()),
            access_expires_at: i64::MAX,
            refresh: Zeroizing::new("fixture-refresh".to_owned()),
            refresh_expires_at: i64::MAX,
        };
        let unlocked = Unlocked::assemble(
            Home::at(tempdir.path()),
            account_file,
            LocalKey::generate(),
            account_keys,
            api,
            tokens,
            cache,
        );
        assert!(unlocked.warnings().is_empty(), "{:?}", unlocked.warnings());
        ApprovalFixture {
            _tempdir: tempdir,
            http,
            unlocked,
            task,
        }
    }

    fn event_positions(
        events: &[FixtureEvent],
        phase: FixturePhase,
        op: &'static str,
    ) -> Vec<usize> {
        events
            .iter()
            .enumerate()
            .filter_map(|(index, event)| (event.phase == phase && event.op == op).then_some(index))
            .collect()
    }

    #[tokio::test]
    async fn an_exact_task_lookup_avoids_the_listing_and_prefixes_still_use_it() {
        let latency = Duration::from_millis(250);
        let fixture = approval_fixture(latency).await;
        let cards = fixture
            .unlocked
            .tasks(false)
            .await
            .expect("list the task card");
        assert_eq!(cards.len(), 1);
        fixture.http.clear_events();

        let text = fixture.task.to_string();
        let card = fixture
            .unlocked
            .task(&text)
            .await
            .expect("read the exact task");
        assert_eq!(card.id, fixture.task);
        let events = fixture.http.events();
        assert_eq!(
            event_positions(&events, FixturePhase::Start, "GET /v1/tasks").len(),
            0,
            "{events:?}"
        );
        assert_eq!(
            event_positions(&events, FixturePhase::Start, "GET /v1/tasks/{id}").len(),
            1,
            "{events:?}"
        );
        assert_eq!(
            event_positions(&events, FixturePhase::Start, "GET /v1/agents/{id}").len(),
            1,
            "{events:?}"
        );
        let get_starts = [
            event_positions(&events, FixturePhase::Start, "GET /v1/tasks/{id}")[0],
            event_positions(&events, FixturePhase::Start, "GET /v1/agents/{id}")[0],
        ];
        let first_get_end = [
            event_positions(&events, FixturePhase::End, "GET /v1/tasks/{id}")[0],
            event_positions(&events, FixturePhase::End, "GET /v1/agents/{id}")[0],
        ]
        .into_iter()
        .min()
        .expect("GET end");
        assert!(
            get_starts.iter().all(|start| *start < first_get_end),
            "the exact task and grant fetches did not overlap: {events:?}"
        );

        fixture.http.clear_events();
        let prefix = fixture
            .unlocked
            .task(&text[..8])
            .await
            .expect("read the task by prefix");
        assert_eq!(prefix.id, fixture.task);
        let events = fixture.http.events();
        assert_eq!(
            event_positions(&events, FixturePhase::Start, "GET /v1/tasks").len(),
            1,
            "{events:?}"
        );
        assert_eq!(
            event_positions(&events, FixturePhase::Start, "GET /v1/tasks/{id}").len(),
            0,
            "{events:?}"
        );
    }

    #[tokio::test]
    async fn an_exact_unknown_task_is_not_found_without_the_listing() {
        let fixture = approval_fixture(Duration::ZERO).await;
        fixture.http.clear_events();
        let missing = TaskId::generate();
        let err = fixture
            .unlocked
            .task(&missing.to_string())
            .await
            .expect_err("the exact task does not exist");
        assert!(
            matches!(err, ClientError::NotFound(_)),
            "wrong error: {err}"
        );
        let events = fixture.http.events();
        assert_eq!(
            event_positions(&events, FixturePhase::Start, "GET /v1/tasks").len(),
            0,
            "{events:?}"
        );
        assert_eq!(
            event_positions(&events, FixturePhase::Start, "GET /v1/tasks/{id}").len(),
            1,
            "{events:?}"
        );
    }

    #[tokio::test]
    async fn a_changed_request_is_not_signed_with_parallel_reads() {
        let mut fixture = approval_fixture(Duration::from_millis(50)).await;
        let cards = fixture
            .unlocked
            .tasks(false)
            .await
            .expect("list the task card");
        let shown = cards[0].request_digest.clone();
        {
            let mut task = fixture.http.state.task.lock().expect("fixture task");
            let mut changed = task.request.as_bytes().to_vec();
            changed.push(b' ');
            task.request = Blob::new(changed);
        }
        fixture.http.clear_events();

        let err = fixture
            .unlocked
            .decide_task(fixture.task, true, &TaskChoice::default(), &shown)
            .await
            .expect_err("the changed request is refused");
        assert!(matches!(err, ClientError::Security(_)), "{err}");
        let events = fixture.http.events();
        assert_eq!(
            event_positions(&events, FixturePhase::Start, "POST /v1/tasks/{id}/decide").len(),
            0,
            "{events:?}"
        );
    }

    #[tokio::test]
    async fn without_a_hint_the_grant_follows_the_fresh_task() {
        let mut fixture = approval_fixture(Duration::from_millis(20)).await;
        let shown = {
            let task = fixture.http.state.task.lock().expect("fixture task");
            agent::request_digest(task.request.as_bytes())
        };
        fixture.http.clear_events();

        let decided = fixture
            .unlocked
            .decide_task(fixture.task, true, &TaskChoice::default(), &shown)
            .await
            .expect("approve without a routing hint");
        assert_eq!(decided.status, TaskStatus::Approved);
        let events = fixture.http.events();
        for (op, count) in [
            ("GET /v1/tasks/{id}", 1),
            ("GET /v1/agents/{id}", 1),
            ("POST /v1/tasks/{id}/decide", 1),
        ] {
            assert_eq!(
                event_positions(&events, FixturePhase::Start, op).len(),
                count,
                "{events:?}"
            );
        }
        let task_end = event_positions(&events, FixturePhase::End, "GET /v1/tasks/{id}")[0];
        let grant_start = event_positions(&events, FixturePhase::Start, "GET /v1/agents/{id}")[0];
        assert!(
            task_end < grant_start,
            "without a hint the grant fetch must wait for the fresh task: {events:?}"
        );
    }

    #[tokio::test]
    async fn a_denial_does_not_fetch_a_grant() {
        let mut fixture = approval_fixture(Duration::from_millis(20)).await;
        let shown = {
            let task = fixture.http.state.task.lock().expect("fixture task");
            agent::request_digest(task.request.as_bytes())
        };
        fixture.http.clear_events();

        let decided = fixture
            .unlocked
            .decide_task(fixture.task, false, &TaskChoice::default(), &shown)
            .await
            .expect("deny the task");
        assert_eq!(decided.status, TaskStatus::Denied);
        let events = fixture.http.events();
        assert_eq!(
            event_positions(&events, FixturePhase::Start, "GET /v1/tasks/{id}").len(),
            1,
            "{events:?}"
        );
        assert_eq!(
            event_positions(&events, FixturePhase::Start, "GET /v1/agents/{id}").len(),
            0,
            "{events:?}"
        );
        assert_eq!(
            event_positions(&events, FixturePhase::Start, "POST /v1/tasks/{id}/decide").len(),
            1,
            "{events:?}"
        );
    }

    #[tokio::test]
    async fn a_stale_agent_hint_is_not_trusted() {
        let mut fixture = approval_fixture(Duration::from_millis(20)).await;
        let cards = fixture
            .unlocked
            .tasks(false)
            .await
            .expect("list the task card");
        let shown = cards[0].request_digest.clone();
        fixture
            .unlocked
            .task_agents
            .lock()
            .expect("task hints")
            .insert(fixture.task, (AgentId::generate(), true));
        fixture.http.clear_events();

        let decided = fixture
            .unlocked
            .decide_task(fixture.task, true, &TaskChoice::default(), &shown)
            .await
            .expect("approve with a stale routing hint");
        assert_eq!(decided.status, TaskStatus::Approved);
        let events = fixture.http.events();
        assert_eq!(
            event_positions(&events, FixturePhase::Start, "GET /v1/agents/{id}").len(),
            2,
            "the wrong hinted grant must be discarded and the fresh task's agent fetched: {events:?}"
        );
        assert_eq!(
            event_positions(&events, FixturePhase::Start, "POST /v1/tasks/{id}/decide").len(),
            1,
            "{events:?}"
        );
    }

    #[tokio::test]
    async fn the_exact_mac_approval_path_has_three_latency_rounds() {
        let latency = Duration::from_millis(250);
        let mut fixture = approval_fixture(latency).await;
        let cards = fixture
            .unlocked
            .tasks(false)
            .await
            .expect("list the task card");
        assert_eq!(cards.len(), 1);
        fixture.http.clear_events();

        let text = fixture.task.to_string();
        let prompt_card = fixture
            .unlocked
            .task(&text)
            .await
            .expect("read the exact task before presence");
        assert_eq!(prompt_card.approved_items(&TaskChoice::default()), 2);
        let decided = fixture
            .unlocked
            .decide_task(
                fixture.task,
                true,
                &TaskChoice::default(),
                &prompt_card.request_digest,
            )
            .await
            .expect("approve after presence");
        assert_eq!(decided.status, TaskStatus::Approved);

        let events = fixture.http.events();
        assert_eq!(
            event_positions(&events, FixturePhase::Start, "GET /v1/tasks").len(),
            0,
            "{events:?}"
        );
        assert_eq!(
            event_positions(&events, FixturePhase::Start, "GET /v1/tasks/{id}").len(),
            2,
            "{events:?}"
        );
        assert_eq!(
            event_positions(&events, FixturePhase::Start, "GET /v1/agents/{id}").len(),
            2,
            "{events:?}"
        );
        assert_eq!(
            event_positions(&events, FixturePhase::Start, "POST /v1/tasks/{id}/decide").len(),
            1,
            "{events:?}"
        );
        let first_start = events
            .iter()
            .find(|event| event.phase == FixturePhase::Start)
            .map(|event| event.at_ms)
            .expect("first request");
        let post_end = events
            [event_positions(&events, FixturePhase::End, "POST /v1/tasks/{id}/decide")[0]]
            .at_ms;
        assert!(
            post_end - first_start < 4 * latency.as_millis(),
            "the exact approval path kept five serial latencies: {events:?}"
        );
    }

    #[tokio::test]
    async fn an_exact_decision_fetches_the_fresh_task_and_grant_in_parallel() {
        let latency = Duration::from_millis(250);
        let mut fixture = approval_fixture(latency).await;
        let cards = fixture
            .unlocked
            .tasks(false)
            .await
            .expect("list the task card");
        assert_eq!(cards.len(), 1);
        assert_eq!(cards[0].rows.len(), 2);
        let shown = cards[0].request_digest.clone();
        fixture.http.clear_events();

        let card = fixture
            .unlocked
            .decide_task(fixture.task, true, &TaskChoice::default(), &shown)
            .await
            .expect("approve the task");
        assert_eq!(card.status, TaskStatus::Approved);
        assert_eq!(card.rows.len(), 2);

        let events = fixture.http.events();
        assert_eq!(
            event_positions(&events, FixturePhase::Start, "GET /v1/tasks/{id}").len(),
            1,
            "{events:?}"
        );
        assert_eq!(
            event_positions(&events, FixturePhase::Start, "GET /v1/agents/{id}").len(),
            1,
            "{events:?}"
        );
        assert_eq!(
            event_positions(&events, FixturePhase::Start, "POST /v1/tasks/{id}/decide").len(),
            1,
            "{events:?}"
        );
        let get_starts = [
            event_positions(&events, FixturePhase::Start, "GET /v1/tasks/{id}")[0],
            event_positions(&events, FixturePhase::Start, "GET /v1/agents/{id}")[0],
        ];
        let first_get_end = [
            event_positions(&events, FixturePhase::End, "GET /v1/tasks/{id}")[0],
            event_positions(&events, FixturePhase::End, "GET /v1/agents/{id}")[0],
        ]
        .into_iter()
        .min()
        .expect("GET end");
        assert!(
            get_starts.iter().all(|start| *start < first_get_end),
            "the fresh task and grant fetches did not overlap: {events:?}"
        );
        let first_get_start_at = get_starts
            .iter()
            .map(|index| events[*index].at_ms)
            .min()
            .expect("GET start");
        let last_get_end_at = [
            event_positions(&events, FixturePhase::End, "GET /v1/tasks/{id}")[0],
            event_positions(&events, FixturePhase::End, "GET /v1/agents/{id}")[0],
        ]
        .into_iter()
        .map(|index| events[index].at_ms)
        .max()
        .expect("GET end");
        assert!(
            last_get_end_at - first_get_start_at < 2 * latency.as_millis(),
            "the fresh reads took two serial latencies: {events:?}"
        );
    }

    fn offered(agent: AgentId) -> TaskDecision {
        TaskDecision {
            v: V,
            task_id: TaskId::generate(),
            agent_id: agent,
            revision: 1,
            expires_at_ms: u64::try_from(NOW + 3_600_000).unwrap(),
            access: vec![TaskAccessDecision {
                vault_id: VaultId::generate(),
                project_id: ProjectId::generate(),
                item_id: ItemId::generate(),
                permissions: vec![Permission::Rotate],
                domains: vec!["bank.example".into()],
                added_by_klav: Vec::new(),
            }],
            offer: Some(TaskOffer {
                task: "Fix my reused passwords".into(),
                reason: "One password per site".into(),
            }),
        }
    }

    /// `decision`, signed by `account` over `request`, as the server
    /// returns it.
    fn info(account: &IdentityKeyPair, decision: &TaskDecision, request: &[u8]) -> TaskInfo {
        let bytes = serde_json::to_vec(decision).unwrap();
        let signature = agent_sign(
            account,
            &TaskDecisionToSign {
                task: decision.task_id,
                agent: decision.agent_id,
                request,
                decision: &bytes,
                approve: true,
                decided_at_ms: u64::try_from(NOW).unwrap(),
            },
        );
        TaskInfo {
            id: decision.task_id,
            agent_id: decision.agent_id,
            agent_name: "bot".into(),
            status: TaskStatus::Approved,
            request: Blob::new(request.to_vec()),
            created_at: NOW,
            decide_by: NOW,
            decided_at: Some(NOW),
            decision: Some(Blob::new(bytes)),
            signature: Some(Blob::new(signature.to_bytes().to_vec())),
            revision: decision.revision,
            expires_at: Some(i64::try_from(decision.expires_at_ms).unwrap()),
            ended_at: None,
            ended_by: None,
        }
    }

    fn row(permissions: &[(Permission, bool)]) -> TaskCardRow {
        TaskCardRow {
            vault_id: VaultId::generate(),
            project_id: ProjectId::generate(),
            item_id: ItemId::generate(),
            reference: "klav://Personal/General/GitHub".into(),
            title: Some("GitHub".into()),
            username: None,
            missing: false,
            asked_domain: None,
            domain_mismatch: false,
            no_site: false,
            domain_claimed: false,
            domains: vec!["github.com".into()],
            permissions: permissions
                .iter()
                .map(|&(permission, checked)| TaskCardPermission {
                    permission,
                    checked,
                    asked: true,
                    added_by_klav: false,
                    denied_by_policy: false,
                    no_site: false,
                    always_asks: false,
                })
                .collect(),
        }
    }

    #[test]
    fn the_prompt_counts_the_items_left_checked() {
        let fill = row(&[(Permission::Fill, true), (Permission::Totp, true)]);
        let inject = row(&[(Permission::Inject, true)]);
        let mut gone = row(&[(Permission::Fill, true)]);
        gone.missing = true;
        let mut other_site = row(&[(Permission::Fill, false)]);
        other_site.domain_mismatch = true;
        let passkey = row(&[(Permission::Passkey, false)]);
        let card = TaskCard {
            id: TaskId::generate(),
            status: TaskStatus::Pending,
            agent_id: AgentId::generate(),
            agent: "bot".into(),
            task: "Deploy".into(),
            reason: "Release".into(),
            offered: false,
            duration_secs: 3600,
            created_at: NOW,
            decide_by: NOW,
            decided_at: None,
            revision: 0,
            expires_at: None,
            ended_at: None,
            ended_by: None,
            rows: vec![
                fill.clone(),
                inject.clone(),
                gone.clone(),
                other_site.clone(),
                passkey.clone(),
            ],
            request_digest: String::new(),
        };
        // As proposed: `fill` and `inject` (a missing item never counts).
        assert_eq!(card.approved_items(&TaskChoice::default()), 2);
        // One permission off keeps the item; all of them drop it.
        let mut choice = TaskChoice {
            without: vec![(fill.item_id, Some(Permission::Totp))],
            ..TaskChoice::default()
        };
        assert_eq!(card.approved_items(&choice), 2);
        choice.without.push((inject.item_id, None));
        assert_eq!(card.approved_items(&choice), 1);
        // Checking what Klav offered unchecked adds it; a site that does
        // not match or a missing item stays out, as when deciding (T92).
        choice.with = vec![
            (passkey.item_id, Some(Permission::Passkey)),
            (other_site.item_id, None),
            (gone.item_id, None),
            (ItemId::generate(), None),
        ];
        assert_eq!(card.approved_items(&choice), 2);
    }

    #[test]
    fn an_offered_task_shows_the_persons_title() {
        let account = IdentityKeyPair::generate();
        let decision = offered(AgentId::generate());
        let task = info(&account, &decision, &[]);
        let verified = verify_decision(account.public(), &task)
            .unwrap()
            .expect("decided");
        assert_eq!(verified, decision);
        let request = request_of(&task, Some(&verified)).unwrap();
        assert_eq!(request.task, "Fix my reused passwords");
        assert_eq!(request.reason, "One password per site");
        assert_eq!(request.duration_secs, 3600);
        assert!(request.access.is_empty());
        // Without the verified decision there is nothing to show.
        assert!(request_of(&task, None).is_err());

        // «Add to the task» keeps the offer: revision 2 verifies too.
        let mut added = decision.clone();
        added.revision = 2;
        added.access[0].domains.push("www.bank.example".into());
        assert!(verify_decision(account.public(), &info(&account, &added, &[])).is_ok());
    }

    #[test]
    fn an_empty_request_needs_a_signed_offer() {
        let account = IdentityKeyPair::generate();
        let agent = AgentId::generate();
        // A decision on a request, replayed by the server with the request
        // removed: the signature covers the request, so it fails.
        let mut answered = offered(agent);
        answered.offer = None;
        let mut tampered = info(&account, &answered, b"{}");
        tampered.request = Blob::new(Vec::new());
        assert!(matches!(
            verify_decision(account.public(), &tampered),
            Err(ClientError::Security(_))
        ));
        // Signed over an empty request but without an offer: not an
        // offered task either.
        assert!(matches!(
            verify_decision(account.public(), &info(&account, &answered, &[])),
            Err(ClientError::Security(_))
        ));
        // An offer longer than a day.
        let mut long = offered(agent);
        long.expires_at_ms = u64::try_from(NOW + 25 * 3_600_000).unwrap();
        assert!(verify_decision(account.public(), &info(&account, &long, &[])).is_err());
        // Signed by another account.
        let other = IdentityKeyPair::generate();
        assert!(verify_decision(account.public(), &info(&other, &offered(agent), &[])).is_err());
    }
}
