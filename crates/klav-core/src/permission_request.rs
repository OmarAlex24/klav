//! Agent permission requests (ADR 0067): an agent asks the person for more
//! than its grant gives it (projects, permissions, sites, hours, time), and
//! the person decides on a card, on any of their devices.
//!
//! The request travels as a secret request (ADR 0046): the same HPKE
//! envelope (kind `0x25`, spec §13.14), the same routes and the same signed
//! decision. Only the sealed JSON differs: its `mode` is `"permissions"`,
//! which no [`SecretRequestProposal`](crate::secret_request::SecretRequestProposal)
//! has, so a device that does not know this format refuses the proposal
//! instead of misreading it. The server sees a `create` request and never
//! what it asks for.
//!
//! What this module does *not* do is grant anything. A proposal is the
//! agent's words. The person's device compares it with the grant in force,
//! shows the differences and signs a new grant (spec §13.4); the agent
//! learns what it got from that signed grant, never from the decision.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::policy::{DomainPattern, Effect, Permission};
use crate::text::is_hidden;

/// Format version of [`PermissionRequestProposal`].
pub const PERMISSION_REQUEST_FORMAT_VERSION: u32 = 1;
/// Most projects in one request.
pub const MAX_WANTED_PROJECTS: usize = 10;
/// Longest vault or project name in a request (characters).
pub const MAX_WANTED_NAME: usize = 128;
/// Most sites in one request.
pub const MAX_WANTED_SITES: usize = 20;
/// Longest extension of the grant's end, in days.
pub const MAX_EXTEND_DAYS: u32 = 365;
/// The `field` of a fulfilled decision on a permission request. The
/// decision format is the secret request's, which requires one; it says
/// what kind of request was decided and nothing about what was granted.
pub const PERMISSIONS_DECISION_FIELD: &str = "permissions";

/// The permissions an agent may ask for: every one a grant can hold but
/// `proxy`, which only the credential proxy's grant uses (ADR 0036 §2).
/// `passkey` and `rotate` live only inside a task (ADR 0021 §5).
pub const REQUESTABLE: [Permission; 8] = [
    Permission::List,
    Permission::Fill,
    Permission::Inject,
    Permission::Totp,
    Permission::Reveal,
    Permission::Create,
    Permission::Update,
    Permission::Delete,
];

/// Why a permission request is not valid.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PermissionRequestError {
    /// Unknown format version.
    #[error("unsupported permission request format version {0}")]
    Version(u32),
    /// It asks for nothing.
    #[error("ask for something: projects, permissions, fill_sites, any_hour or extend_days")]
    Empty,
    /// A vault or project name is empty, too long or has hidden characters.
    #[error(
        "a vault or project name must have 1 to {MAX_WANTED_NAME} characters, written as plain text"
    )]
    Name,
    /// Too many projects.
    #[error("at most {MAX_WANTED_PROJECTS} projects in one request")]
    TooManyProjects,
    /// Too many sites.
    #[error("at most {MAX_WANTED_SITES} sites in one request")]
    TooManySites,
    /// `*` as a site.
    #[error("`*` is not a site: ask for the `fill` permission instead")]
    AnySite,
    /// The same project, permission or site twice.
    #[error("the same {0} is asked for twice")]
    Twice(&'static str),
    /// A permission no agent can ask for this way.
    #[error("`{0}` can't be asked for: {1}")]
    Permission(Permission, &'static str),
    /// `deny` as the wanted effect.
    #[error("`{0}` can be asked for as `allow` or `ask`")]
    Deny(Permission),
    /// `fill` and `fill_sites` together.
    #[error("ask for `fill` (every site) or for `fill_sites`, not both")]
    FillTwice,
    /// Days out of range.
    #[error("extend_days must be between 1 and {MAX_EXTEND_DAYS}")]
    Days,
}

/// The `mode` that tells a permission request from a secret request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PermissionRequestMode {
    /// The only one.
    #[serde(rename = "permissions")]
    Permissions,
}

/// A project the agent wants, by the name it knows. The agent can't tell a
/// project that is not shared with it from one that does not exist: the
/// person's device looks the name up in their own vault.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WantedProject {
    /// Vault name, when the agent knows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<String>,
    /// Project name.
    pub project: String,
}

impl WantedProject {
    /// `Vault/Project`, or a project name alone.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        match text.trim().split_once('/') {
            Some((vault, project)) => Self {
                vault: Some(vault.trim().to_owned()),
                project: project.trim().to_owned(),
            },
            None => Self {
                vault: None,
                project: text.trim().to_owned(),
            },
        }
    }
}

impl std::fmt::Display for WantedProject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.vault {
            Some(vault) => write!(f, "{vault}/{}", self.project),
            None => f.write_str(&self.project),
        }
    }
}

/// A permission the agent wants, and how: without asking (`allow`) or with
/// the person's approval each time (`ask`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WantedPermission {
    /// The permission.
    pub permission: Permission,
    /// `allow` or `ask`.
    pub effect: Effect,
}

/// The sealed JSON of a permission request (kind `0x25`, spec §13.14).
/// Names, permissions and sites: there is no field for a value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionRequestProposal {
    /// Format version ([`PERMISSION_REQUEST_FORMAT_VERSION`]).
    pub v: u32,
    /// Always `"permissions"`.
    pub mode: PermissionRequestMode,
    /// Projects to share with the agent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub projects: Vec<WantedProject>,
    /// Permissions to widen.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<WantedPermission>,
    /// Sites to add to the ones it may fill.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fill_sites: Vec<DomainPattern>,
    /// Drop the weekly hours of its grant.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub any_hour: bool,
    /// Move the end of its grant to this many days from the decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extend_days: Option<u32>,
}

impl Default for PermissionRequestProposal {
    fn default() -> Self {
        Self {
            v: PERMISSION_REQUEST_FORMAT_VERSION,
            mode: PermissionRequestMode::Permissions,
            projects: Vec::new(),
            permissions: Vec::new(),
            fill_sites: Vec::new(),
            any_hour: false,
            extend_days: None,
        }
    }
}

fn name_ok(name: &str) -> bool {
    !name.trim().is_empty()
        && name.chars().count() <= MAX_WANTED_NAME
        && !name.chars().any(is_hidden)
}

fn unique<T: Ord>(items: impl IntoIterator<Item = T>) -> bool {
    let mut seen = BTreeSet::new();
    items.into_iter().all(|i| seen.insert(i))
}

impl PermissionRequestProposal {
    /// Whether `plaintext`, an opened `0x25` proposal, is a permission
    /// request. Anything else (also what is not JSON) is left to the secret
    /// request parser, which refuses it in its own words.
    #[must_use]
    pub fn is(plaintext: &[u8]) -> bool {
        #[derive(Deserialize)]
        struct Peek {
            mode: String,
        }
        serde_json::from_slice::<Peek>(plaintext).is_ok_and(|p| p.mode == "permissions")
    }

    /// Checks the whole proposal, on both sides: before the agent seals it
    /// and after the person's device opens it.
    ///
    /// # Errors
    ///
    /// [`PermissionRequestError`] with the first problem.
    pub fn validate(&self) -> Result<(), PermissionRequestError> {
        use PermissionRequestError as E;
        if self.v != PERMISSION_REQUEST_FORMAT_VERSION {
            return Err(E::Version(self.v));
        }
        if self.projects.is_empty()
            && self.permissions.is_empty()
            && self.fill_sites.is_empty()
            && !self.any_hour
            && self.extend_days.is_none()
        {
            return Err(E::Empty);
        }
        if self.projects.len() > MAX_WANTED_PROJECTS {
            return Err(E::TooManyProjects);
        }
        if self.fill_sites.len() > MAX_WANTED_SITES {
            return Err(E::TooManySites);
        }
        if !self
            .projects
            .iter()
            .all(|p| name_ok(&p.project) && p.vault.as_deref().is_none_or(name_ok))
        {
            return Err(E::Name);
        }
        if !unique(&self.projects) {
            return Err(E::Twice("project"));
        }
        for wanted in &self.permissions {
            if !REQUESTABLE.contains(&wanted.permission) {
                return Err(E::Permission(
                    wanted.permission,
                    if wanted.permission.requires_task() {
                        "it only works inside a task (request_task)"
                    } else {
                        "only the credential proxy has it"
                    },
                ));
            }
            if wanted.effect == Effect::Deny {
                return Err(E::Deny(wanted.permission));
            }
        }
        if !unique(self.permissions.iter().map(|p| p.permission)) {
            return Err(E::Twice("permission"));
        }
        if self.fill_sites.iter().any(DomainPattern::is_any) {
            return Err(E::AnySite);
        }
        if !unique(self.fill_sites.iter().map(ToString::to_string)) {
            return Err(E::Twice("site"));
        }
        if !self.fill_sites.is_empty() && self.wanted(Permission::Fill).is_some() {
            return Err(E::FillTwice);
        }
        if self
            .extend_days
            .is_some_and(|d| d == 0 || d > MAX_EXTEND_DAYS)
        {
            return Err(E::Days);
        }
        Ok(())
    }

    /// The effect wanted for `permission`, if the request asks for it.
    #[must_use]
    pub fn wanted(&self, permission: Permission) -> Option<Effect> {
        self.permissions
            .iter()
            .find(|p| p.permission == permission)
            .map(|p| p.effect)
    }

    /// Opens the sealed JSON and checks it.
    ///
    /// # Errors
    ///
    /// Text saying what is wrong: this device then shows no card.
    pub fn from_plaintext(plaintext: &[u8]) -> Result<Self, String> {
        let proposal: Self = serde_json::from_slice(plaintext)
            .map_err(|e| format!("proposal JSON is invalid: {e}"))?;
        proposal
            .validate()
            .map_err(|e| format!("proposal failed validation: {e}"))?;
        Ok(proposal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret_request::SecretRequestProposal;

    fn sample() -> PermissionRequestProposal {
        PermissionRequestProposal {
            projects: vec![WantedProject::parse("Personal/Atlas")],
            permissions: vec![WantedPermission {
                permission: Permission::Reveal,
                effect: Effect::Ask,
            }],
            ..PermissionRequestProposal::default()
        }
    }

    #[test]
    fn the_wire_form_is_pinned() {
        assert_eq!(
            serde_json::to_string(&sample()).unwrap(),
            r#"{"v":1,"mode":"permissions","projects":[{"vault":"Personal","project":"Atlas"}],"permissions":[{"permission":"reveal","effect":"ask"}]}"#
        );
        let all = PermissionRequestProposal {
            projects: vec![WantedProject::parse("Atlas")],
            fill_sites: vec!["*.github.com".parse().unwrap()],
            any_hour: true,
            extend_days: Some(30),
            ..PermissionRequestProposal::default()
        };
        let text = serde_json::to_string(&all).unwrap();
        assert_eq!(
            text,
            r#"{"v":1,"mode":"permissions","projects":[{"project":"Atlas"}],"fill_sites":["*.github.com"],"any_hour":true,"extend_days":30}"#
        );
        assert_eq!(
            PermissionRequestProposal::from_plaintext(text.as_bytes()).unwrap(),
            all
        );
    }

    /// A device that only knows secret requests refuses it, and this
    /// format refuses a secret request: neither can pass for the other.
    #[test]
    fn neither_kind_of_request_reads_as_the_other() {
        let bytes = serde_json::to_vec(&sample()).unwrap();
        assert!(PermissionRequestProposal::is(&bytes));
        assert!(serde_json::from_slice::<SecretRequestProposal>(&bytes).is_err());
        let secret =
            br#"{"v":1,"mode":"create","kind":"api_key","title":"Stripe","field":"api_key"}"#;
        assert!(!PermissionRequestProposal::is(secret));
        assert!(PermissionRequestProposal::from_plaintext(secret).is_err());
        assert!(!PermissionRequestProposal::is(b"not json"));
    }

    #[test]
    fn a_value_can_not_travel_in_it() {
        let with_value = br#"{"v":1,"mode":"permissions","any_hour":true,"value":"hunter2"}"#;
        let why = PermissionRequestProposal::from_plaintext(with_value).unwrap_err();
        assert!(why.contains("unknown field"), "{why}");
    }

    #[test]
    fn what_it_refuses() {
        use PermissionRequestError as E;
        let check = |change: &dyn Fn(&mut PermissionRequestProposal)| {
            let mut p = sample();
            change(&mut p);
            p.validate()
        };
        assert_eq!(check(&|_| {}), Ok(()));
        assert_eq!(check(&|p| p.v = 2), Err(E::Version(2)));
        assert_eq!(
            PermissionRequestProposal::default().validate(),
            Err(E::Empty)
        );
        assert_eq!(
            check(&|p| p.projects[0].project = "Zu\u{202e}mith".into()),
            Err(E::Name)
        );
        assert_eq!(check(&|p| p.projects[0].project = " ".into()), Err(E::Name));
        assert_eq!(
            check(&|p| p.projects[0].vault = Some(String::new())),
            Err(E::Name)
        );
        assert_eq!(
            check(&|p| p.projects.push(WantedProject::parse("Personal/Atlas"))),
            Err(E::Twice("project"))
        );
        assert_eq!(
            check(&|p| p.projects = (0..11)
                .map(|i| WantedProject::parse(&i.to_string()))
                .collect()),
            Err(E::TooManyProjects)
        );
        assert_eq!(
            check(&|p| p.permissions[0].effect = Effect::Deny),
            Err(E::Deny(Permission::Reveal))
        );
        for p in [Permission::Proxy, Permission::Passkey, Permission::Rotate] {
            assert!(matches!(
                check(&|r| r.permissions[0].permission = p),
                Err(E::Permission(q, _)) if q == p
            ));
        }
        assert_eq!(
            check(&|p| p.permissions.push(WantedPermission {
                permission: Permission::Reveal,
                effect: Effect::Allow,
            })),
            Err(E::Twice("permission"))
        );
        assert_eq!(
            check(&|p| p.fill_sites = vec!["*".parse().unwrap()]),
            Err(E::AnySite)
        );
        assert_eq!(
            check(&|p| {
                p.fill_sites = vec!["github.com".parse().unwrap()];
                p.permissions[0].permission = Permission::Fill;
            }),
            Err(E::FillTwice)
        );
        for days in [0, 366] {
            assert_eq!(check(&|p| p.extend_days = Some(days)), Err(E::Days));
        }
    }
}
