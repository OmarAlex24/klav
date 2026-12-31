//! An agent's request for more access, for the apps' cards (ADR 0067).
//!
//! It travels as a secret request, so it arrives inside a
//! [`SecretRequestItem`]: with `permissions`, the card shows what the agent
//! would get instead of a hidden field. Every line comes from this device's
//! vault and the agent's verified grant; only what it asked for is its word.
//!
//! The iPhone approves through `KlavCore` (the app checks Face ID first) and
//! the Mac through `klavd`, which asks for Touch ID itself.

use std::str::FromStr;

use klav_client::grant_change::ChangeLine;
use klav_client::permission_requests::{
    ApprovePermissions, ApprovePermissionsResult, AskState, PermissionsCard, ProjectChoice,
};
use klav_core::ids::ProjectId;
use klav_core::permission_request::WantedPermission;
use klav_core::policy::DomainPattern;

use crate::grants::{
    ChangeLineInfo, PermissionSettingInput, ReadOnlyKind, TimeWindowInfo, change_line, effect,
    effect_name, read_only_kind, windows,
};
use crate::types::SecretRequestItem;
use crate::{KlavError, KlavResult, permission, secret_request_item};

/// Where one thing the agent asked for stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PermissionAskState {
    /// Approving it changes what the agent may do.
    Changes,
    /// It has it already.
    Already,
    /// The person has no project with that name (projects only).
    Missing,
    /// Several projects have that name (projects only).
    Ambiguous,
    /// This grant can't take it from a card: its rules were written by hand.
    Unavailable,
}

impl From<AskState> for PermissionAskState {
    fn from(s: AskState) -> Self {
        match s {
            AskState::Changes => Self::Changes,
            AskState::Already => Self::Already,
            AskState::Missing => Self::Missing,
            AskState::Ambiguous => Self::Ambiguous,
            AskState::Unavailable => Self::Unavailable,
        }
    }
}

/// A project of the person's, to share.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PermissionProjectChoice {
    pub id: String,
    /// `Vault/Project`.
    pub name: String,
}

impl From<ProjectChoice> for PermissionProjectChoice {
    fn from(p: ProjectChoice) -> Self {
        Self {
            id: p.id.to_string(),
            name: p.name,
        }
    }
}

/// One project the agent asked for.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PermissionProjectAsk {
    /// As the agent wrote it (cleaned).
    pub wanted: String,
    pub state: PermissionAskState,
    /// The person's project with that name (`Changes` and `Already`).
    pub project: Option<PermissionProjectChoice>,
    /// With `Missing`: the vault it would be created in.
    pub vault_id: Option<String>,
    /// With `Missing`: the name to create it with.
    pub name: String,
}

/// One permission the agent asked for.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PermissionAskItem {
    pub permission: String,
    /// `allow` or `ask`.
    pub wanted: String,
    /// What it has now: `allow`, `ask` or `deny`.
    pub before: String,
    pub state: PermissionAskState,
    /// Worth a second look: the card starts with it unchecked.
    pub sensitive: bool,
}

/// The sites the agent asked to fill.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PermissionSitesAsk {
    pub wanted: Vec<String>,
    /// The ones it may fill now; empty: wherever `fill`'s effect says.
    pub before: Vec<String>,
    pub state: PermissionAskState,
}

/// Its weekly hours, which it asked to drop.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PermissionHoursAsk {
    pub before: Vec<TimeWindowInfo>,
    pub state: PermissionAskState,
}

/// The end of its access, which it asked to move.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PermissionEndAsk {
    pub days: u32,
    /// Unix seconds; none: never.
    pub before_secs: Option<u64>,
    /// Unix seconds; the approval sends it back.
    pub after_secs: Option<u64>,
    pub state: PermissionAskState,
}

/// What an agent asks to be allowed, against what it has.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PermissionRequestInfo {
    /// The version of the grant the card was built from; the approval sends
    /// it back.
    pub grant_version: u64,
    /// Nothing can be approved from a card, and why.
    pub blocked: Option<ReadOnlyKind>,
    /// Approving can change something: a line, or a project to choose.
    pub can_approve: bool,
    /// It has everything it asked for already: approving with nothing
    /// chosen only lets it know.
    pub has_it_all: bool,
    /// `Vault/Project` of what it has now. All of it stays.
    pub current_projects: Vec<String>,
    pub projects: Vec<PermissionProjectAsk>,
    /// The person's other projects, for a name that is missing or
    /// ambiguous.
    pub choices: Vec<PermissionProjectChoice>,
    pub permissions: Vec<PermissionAskItem>,
    pub sites: Option<PermissionSitesAsk>,
    pub hours: Option<PermissionHoursAsk>,
    pub end: Option<PermissionEndAsk>,
}

pub(crate) fn permission_request_info(card: PermissionsCard) -> PermissionRequestInfo {
    PermissionRequestInfo {
        can_approve: card.can_approve(),
        has_it_all: card.has_it_all(),
        grant_version: card.grant_version,
        blocked: card.blocked.map(read_only_kind),
        current_projects: card.current_projects,
        projects: card
            .projects
            .into_iter()
            .map(|p| PermissionProjectAsk {
                // The agent's own words (T136); the proposal's own check
                // already refused hidden characters.
                wanted: klav_core::text::shown(&p.wanted, crate::MAX_AGENT_TEXT),
                state: p.state.into(),
                project: p.project.map(Into::into),
                vault_id: p.vault_id.map(|v| v.to_string()),
                name: p.name,
            })
            .collect(),
        choices: card.choices.into_iter().map(Into::into).collect(),
        permissions: card
            .policy
            .permissions
            .into_iter()
            .map(|p| PermissionAskItem {
                permission: p.permission.as_str().to_owned(),
                wanted: effect_name(p.wanted),
                before: effect_name(p.before),
                state: p.state.into(),
                sensitive: p.sensitive,
            })
            .collect(),
        sites: card.policy.sites.map(|s| PermissionSitesAsk {
            wanted: s.wanted,
            before: s.before,
            state: s.state.into(),
        }),
        hours: card.policy.hours.map(|h| PermissionHoursAsk {
            before: windows(&h.before),
            state: h.state.into(),
        }),
        end: card.policy.end.map(|e| PermissionEndAsk {
            days: e.days,
            before_secs: e.before,
            after_secs: e.after,
            state: e.state.into(),
        }),
    }
}

/// What the person left checked on the card.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PermissionApprovalInput {
    /// The card's `proposal_digest`.
    pub digest: String,
    /// The card's `grant_version`.
    pub grant_version: u64,
    /// Projects to share, by ID.
    pub project_ids: Vec<String>,
    /// Permissions to give, each as asked for or stricter.
    pub permissions: Vec<PermissionSettingInput>,
    /// Sites to add, from the ones asked for.
    pub fill_sites: Vec<String>,
    /// Drop its weekly hours.
    pub any_hour: bool,
    /// The card's `after_secs`; none leaves its end as it is.
    pub expires_at_secs: Option<u64>,
}

pub(crate) fn permission_approval(
    input: &PermissionApprovalInput,
) -> KlavResult<ApprovePermissions> {
    Ok(ApprovePermissions {
        digest: input.digest.clone(),
        grant_version: input.grant_version,
        projects: input
            .project_ids
            .iter()
            .map(|p| {
                ProjectId::from_str(p.trim())
                    .map_err(|_| KlavError::invalid(format!("not a project ID: {p}")))
            })
            .collect::<KlavResult<Vec<_>>>()?,
        permissions: input
            .permissions
            .iter()
            // One with no effect is one the person left out.
            .filter_map(|p| p.effect.as_deref().map(|e| (p, e)))
            .map(|(p, e)| {
                Ok(WantedPermission {
                    permission: permission(&p.permission)?,
                    effect: effect(e)?,
                })
            })
            .collect::<KlavResult<Vec<_>>>()?,
        fill_sites: input
            .fill_sites
            .iter()
            .map(|s| {
                DomainPattern::parse(s.trim())
                    .map_err(|e| KlavError::invalid(format!("not a site: {e}")))
            })
            .collect::<KlavResult<Vec<_>>>()?,
        any_hour: input.any_hour,
        expires_at: input.expires_at_secs,
    })
}

/// What approving a request did.
#[derive(Debug, Clone, uniffi::Record)]
pub struct PermissionApprovalReport {
    /// The decided request.
    pub card: SecretRequestItem,
    /// What the agent got, one per line. Empty when it had it all already.
    pub lines: Vec<ChangeLineInfo>,
}

pub(crate) fn permission_approval_report(
    result: ApprovePermissionsResult,
) -> PermissionApprovalReport {
    let lines: &[ChangeLine] = &result.lines;
    PermissionApprovalReport {
        lines: lines.iter().map(change_line).collect(),
        card: secret_request_item(result.card),
    }
}

#[cfg(test)]
mod tests {
    use klav_client::permission_requests::{PolicyAsk, ProjectAsk};
    use klav_core::permission_request::PermissionRequestProposal;
    use klav_core::policy::Policy;

    use super::*;

    fn card() -> PermissionsCard {
        let proposal = PermissionRequestProposal::from_plaintext(
            br#"{"v":1,"mode":"permissions","projects":[{"project":"Atlas"}],
                "permissions":[{"permission":"reveal","effect":"allow"},
                               {"permission":"create","effect":"ask"}],
                "fill_sites":["github.com"],"extend_days":30}"#,
        )
        .expect("a valid proposal");
        PermissionsCard {
            grant_version: 3,
            blocked: None,
            current_projects: vec!["Personal/General".into()],
            projects: vec![ProjectAsk {
                wanted: "Atlas".into(),
                state: AskState::Missing,
                project: None,
                vault_id: None,
                name: "Atlas".into(),
            }],
            choices: vec![ProjectChoice {
                id: ProjectId::generate(),
                name: "Personal/Release".into(),
            }],
            policy: PolicyAsk::new(&Policy::default(), &proposal, 1_800_000_000, false),
        }
    }

    #[test]
    fn the_card_says_what_would_change_in_words_the_apps_know() {
        let info = permission_request_info(card());
        assert_eq!(info.grant_version, 3);
        assert!(info.can_approve);
        assert_eq!(info.projects[0].state, PermissionAskState::Missing);
        assert_eq!(info.choices[0].name, "Personal/Release");
        let reveal = &info.permissions[0];
        assert_eq!(
            (reveal.permission.as_str(), reveal.wanted.as_str()),
            ("reveal", "allow")
        );
        assert!(reveal.sensitive, "it starts unchecked");
        assert_eq!(info.sites.expect("sites").wanted, ["github.com"]);
        assert_eq!(info.end.expect("an end").days, 30);
    }

    #[test]
    fn a_request_the_agent_already_has_covered_only_needs_an_answer() {
        let mut all = card();
        all.policy = PolicyAsk {
            permissions: Vec::new(),
            sites: None,
            hours: None,
            end: None,
        };
        assert!(!permission_request_info(all.clone()).has_it_all);
        all.projects[0].state = AskState::Already;
        let info = permission_request_info(all.clone());
        assert!(info.has_it_all && !info.can_approve);
        // Not when nothing can be signed for this agent.
        all.blocked = Some(klav_client::grant_change::ReadOnlyReason::NotActive);
        assert!(!permission_request_info(all).has_it_all);
    }

    #[test]
    fn an_approval_carries_only_what_the_person_left_checked() {
        let project = ProjectId::generate();
        let input = PermissionApprovalInput {
            digest: "ab".into(),
            grant_version: 3,
            project_ids: vec![format!(" {project} ")],
            permissions: vec![
                PermissionSettingInput {
                    permission: "create".into(),
                    effect: Some("ask".into()),
                },
                PermissionSettingInput {
                    permission: "reveal".into(),
                    effect: None,
                },
            ],
            fill_sites: vec!["github.com".into()],
            any_hour: false,
            expires_at_secs: Some(1_800_000_000),
        };
        let approval = permission_approval(&input).expect("a valid approval");
        assert_eq!(approval.projects, [project]);
        assert_eq!(approval.permissions.len(), 1);
        assert_eq!(approval.permissions[0].permission.as_str(), "create");
        assert_eq!(approval.fill_sites.len(), 1);
        assert_eq!(approval.expires_at, Some(1_800_000_000));

        for bad in [
            PermissionApprovalInput {
                project_ids: vec!["Personal/General".into()],
                ..input.clone()
            },
            PermissionApprovalInput {
                fill_sites: vec!["not a site".into()],
                ..input.clone()
            },
        ] {
            permission_approval(&bad).expect_err("refused before anything is sent");
        }
    }
}
