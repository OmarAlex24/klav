//! Agent permission requests, agent side (ADR 0067): an agent asks the
//! person for projects, permissions, sites, hours or time its grant doesn't
//! give it, and the person decides on their phone, their computer or a
//! terminal.
//!
//! It travels as a secret request ([`crate::secret_requests`]): sealed to
//! the pinned account identity, and with a signed decision. The decision
//! only says that the person answered. What the agent got is in its signed
//! grant, which [`Session::refresh`] reads again: [`AgentAccess`] always
//! comes from there, never from what was asked for.

use std::collections::BTreeMap;
use std::time::Duration;

use klav_client::grant_change::{EDITABLE, EditorPolicy};
use klav_client::permission_requests::{AskState, PolicyAsk, chosen_rules};
use klav_client::{ClientError, ClientResult};
use klav_core::ids::SecretRequestId;
use klav_core::permission_request::PermissionRequestProposal;
use klav_core::policy::{Effect, Permission};
use klav_core::secret_request::SecretRequestMode;
use klav_proto::secret_request::{SecretRequestInfo, SecretRequestState};
use serde::{Deserialize, Serialize};

use crate::session::Session;

/// What an agent asks for.
#[derive(Debug, Clone)]
pub struct PermissionRequestSpec {
    /// Why, for the person (1–500 characters, plain text).
    pub reason: String,
    /// What.
    pub wanted: PermissionRequestProposal,
    /// How long to wait before returning `Pending`.
    pub wait: Duration,
}

/// What this agent may do now, from its signed grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentAccess {
    /// Version of the grant: it goes up each time the person changes it.
    pub grant_version: u64,
    /// The projects shared with it (`Vault/Project`).
    pub projects: Vec<String>,
    /// What each permission does. Absent when the person wrote its rules by
    /// hand: they can't be said in one word each.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub permissions: BTreeMap<Permission, Effect>,
    /// The only sites it may fill, if limited.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fill_sites: Vec<String>,
    /// Whether it works only at certain hours.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub limited_hours: bool,
    /// When its grant ends (Unix seconds), if it does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

/// Where a permission request stands. Nothing here is a secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PermissionRequestOutcome {
    /// The agent has all of it already: the person was not asked.
    AlreadyGranted {
        /// What it may do.
        access: AgentAccess,
    },
    /// Waiting for the person.
    Pending {
        /// The request.
        request_id: SecretRequestId,
        /// When it lapses (Unix ms).
        expires_at: i64,
    },
    /// The person approved it, all or part of it: `access` says what the
    /// agent may do now.
    Approved {
        /// The request.
        request_id: SecretRequestId,
        /// What it may do now.
        access: AgentAccess,
    },
    /// The person said no.
    Denied {
        /// The request.
        request_id: SecretRequestId,
    },
    /// Nobody decided in time.
    Expired {
        /// The request.
        request_id: SecretRequestId,
    },
}

impl Session {
    /// What this agent may do, from the grant this session holds.
    #[must_use]
    pub fn access_now(&self) -> AgentAccess {
        let payload = &self.grant.payload;
        let model = EditorPolicy::from_policy(&chosen_rules(&payload.policy));
        AgentAccess {
            grant_version: payload.version,
            projects: self.granted_projects(),
            permissions: model
                .as_ref()
                .map(|m| EDITABLE.iter().map(|p| (*p, m.effective(*p))).collect())
                .unwrap_or_default(),
            fill_sites: model
                .as_ref()
                .map(|m| m.fill_sites.iter().map(ToString::to_string).collect())
                .unwrap_or_default(),
            limited_hours: model.is_some_and(|m| !m.hours.is_empty()),
            expires_at: payload.policy.expires_at,
        }
    }

    /// Asks the person for more than this agent's grant gives it. What it
    /// has already is left out, and if nothing is left the person isn't
    /// bothered at all.
    ///
    /// # Errors
    ///
    /// [`ClientError::Invalid`] when the request isn't valid or its grant
    /// can't be widened that way, and whatever the server answers.
    pub async fn request_permissions(
        &mut self,
        spec: &PermissionRequestSpec,
    ) -> ClientResult<PermissionRequestOutcome> {
        spec.wanted
            .validate()
            .map_err(|e| ClientError::Invalid(e.to_string()))?;
        // The person may have changed the grant since this session opened.
        self.refresh().await?;
        let Some(wanted) = self.still_missing(&spec.wanted)? else {
            return Ok(PermissionRequestOutcome::AlreadyGranted {
                access: self.access_now(),
            });
        };
        let (pending, digest) = self
            .agent()
            .post_request(&spec.reason, SecretRequestMode::Create, None, &wanted)
            .await?;
        if spec.wait.is_zero() {
            return Ok(PermissionRequestOutcome::Pending {
                request_id: pending.request_id,
                expires_at: pending.expires_at,
            });
        }
        let info = self
            .agent()
            .wait_secret_request(pending.request_id, spec.wait)
            .await?;
        self.finish_permission_request(&info, Some(&digest)).await
    }

    /// Waits for the person's answer to request `id`, up to `timeout`.
    ///
    /// # Errors
    ///
    /// [`ClientError::Security`] when the decision isn't the account's.
    pub async fn wait_permission_request(
        &mut self,
        id: SecretRequestId,
        timeout: Duration,
    ) -> ClientResult<PermissionRequestOutcome> {
        let info = self.agent().wait_secret_request(id, timeout).await?;
        self.finish_permission_request(&info, None).await
    }

    async fn finish_permission_request(
        &mut self,
        info: &SecretRequestInfo,
        expected_digest: Option<&[u8; 32]>,
    ) -> ClientResult<PermissionRequestOutcome> {
        // The signature (T237): a server can't say the person answered.
        self.agent().verify_secret_request(info, expected_digest)?;
        let request_id = info.id;
        Ok(match info.status {
            SecretRequestState::Pending => PermissionRequestOutcome::Pending {
                request_id,
                expires_at: info.expires_at,
            },
            SecretRequestState::Expired => PermissionRequestOutcome::Expired { request_id },
            SecretRequestState::Denied => PermissionRequestOutcome::Denied { request_id },
            SecretRequestState::Fulfilled => {
                self.refresh().await?;
                PermissionRequestOutcome::Approved {
                    request_id,
                    access: self.access_now(),
                }
            }
        })
    }

    /// `wanted` without what this agent's grant gives it already, or `None`
    /// when nothing is left.
    fn still_missing(
        &self,
        wanted: &PermissionRequestProposal,
    ) -> ClientResult<Option<PermissionRequestProposal>> {
        let payload = &self.grant.payload;
        let shared = self.granted_projects();
        let mut left = wanted.clone();
        left.projects.retain(|p| {
            let name = p.to_string();
            !shared.iter().any(|s| {
                s.eq_ignore_ascii_case(&name)
                    || (p.vault.is_none()
                        && s.rsplit_once('/')
                            .is_some_and(|(_, project)| project.eq_ignore_ascii_case(&name)))
            })
        });
        let now = u64::try_from(crate::agent::now_ms() / 1000).unwrap_or(0);
        let ask = PolicyAsk::new(&payload.policy, wanted, now, payload.sandbox.is_some());
        if ask.states().any(|s| s == AskState::Unavailable) {
            return Err(ClientError::Invalid(
                if EditorPolicy::from_policy(&chosen_rules(&payload.policy)).is_none() {
                    "the person wrote this agent's rules by hand: ask here only for `projects`, and tell the person what else you need".into()
                } else {
                    "this agent's `fill` can't change that way: ask for `fill` as `allow` (every site), or keep asking site by site".to_owned()
                },
            ));
        }
        let missing = |s: AskState| s == AskState::Changes;
        left.permissions.retain(|p| {
            ask.permissions
                .iter()
                .any(|a| a.permission == p.permission && missing(a.state))
        });
        match &ask.sites {
            Some(s) if missing(s.state) => left
                .fill_sites
                .retain(|site| s.wanted.contains(&site.to_string())),
            _ => left.fill_sites.clear(),
        }
        left.any_hour &= ask.hours.as_ref().is_some_and(|h| missing(h.state));
        if !ask.end.as_ref().is_some_and(|e| missing(e.state)) {
            left.extend_days = None;
        }
        Ok(left.validate().is_ok().then_some(left))
    }
}
