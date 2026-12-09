//! ADR 0057 stage B: the person's post-quantum cutover, and the inventory
//! of what to rotate at the providers afterwards (§5, §7, layer 11).
//!
//! Nothing here runs by itself. [`Unlocked::pqc_status`] only reads (and
//! forgets, in [`CUTOVER_FILE`], vaults the server purged);
//! [`Unlocked::pqc_cutover`] runs when the person asks for it (the CLI and
//! `klavd` ask for presence first) and refuses to start while any active
//! device or agent cannot read version 2. It is resumable: what is done is
//! read back from the server (a vault whose key is already an owner wrap
//! alone) and from [`CUTOVER_FILE`] (projects and items still to rotate,
//! grants still to issue again), written before each step, so a crash or a
//! lost network in between never strands a project under a key the old
//! `0x20` opened, and running it again finishes the rest.
//!
//! The steps, in ADR 0057 §5's order:
//!
//! 1. and 2. every vault of this account that still has a `0x20` gets a
//!    fresh vault key whose only key is its owner wrap (`0x09`) at the next
//!    generation, signed with `klav/v2/sig/vault-key`; the vault metadata
//!    (`0x12`), every project key (`0x02`) and every item holding a
//!    passkey key (`0x15`) or a password record (`0x16`) are sealed again
//!    with it, all in one compare-and-swap on the server, which deletes the
//!    `0x20`;
//! 3. every project of those vaults gets a new project key, and every item
//!    an active agent holds on its own (a per-item grant, `0x23`) a new item
//!    key;
//! 4. and 5. every active agent and the credential proxy (Sentinel) holding
//!    them is granted again with version-2 keys only, and no active grant
//!    keeps a version-1 key;
//! 6. the account's format version floor goes to 2.

use std::collections::{BTreeMap, BTreeSet};

use klav_core::crypto::context::{ItemContext, VaultContext};
use klav_core::crypto::encoding::{FORMAT_VERSION_V1, Kind, peek_header};
use klav_core::crypto::identity::PublicIdentity;
use klav_core::crypto::keys::{AccountWrapKey, VaultKey};
use klav_core::crypto::local::{open_local_data, seal_local_data};
use klav_core::crypto::wrap::{sign_owner_vault_key, wrap_owner_vault_key, wrap_project_key};
use klav_core::ids::{ItemId, ProjectId, VaultId};
use klav_core::model::item::ItemKind;
use klav_core::model::{seal_item, seal_vault_meta};
use klav_proto::Blob;
use klav_proto::agent::{AgentList, AgentStatus};
use klav_proto::auth::{DEVICE_FORMAT_V2, FormatFloor, FormatFloorState};
use klav_proto::vault::{ResealedItem, RewrappedProjectKey, RotateVaultKey, Vault};
use reqwest::Method;
use serde::{Deserialize, Serialize};

use crate::agents::share_recipient;
use crate::api::Body;
use crate::error::{ClientError, ClientResult};
use crate::item_grants::sealed_versions;
use crate::session::{ItemLocation, Unlocked};
use crate::vault_key::{self, KeyTrust};

/// `$KLAV_HOME/pqc-cutover.bin`: what this device still owes of a cutover
/// it started (spec §12.2): projects to rotate per rotated vault, items to
/// give a new key, and grants to issue again. Sealed with the local key
/// (purpose `pqc-cutover`); removed when nothing is owed.
pub const CUTOVER_FILE: &str = "pqc-cutover.bin";
const PURPOSE_CUTOVER: &str = "pqc-cutover";
const CUTOVER_VERSION: u32 = 1;

/// [`CUTOVER_FILE`]'s contents.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Progress {
    v: u32,
    /// Vaults this device rotated (or is rotating), with their projects
    /// still to rotate.
    #[serde(default)]
    vaults: BTreeMap<VaultId, VaultProgress>,
    /// Items still to give a new key; `None` until step 3 lists them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    items: Option<BTreeSet<ItemId>>,
    /// Projects rotated whose holders still need a new grant.
    #[serde(default)]
    regrant_projects: BTreeSet<ProjectId>,
    /// Items given a new key whose holders still need a new grant.
    #[serde(default)]
    regrant_items: BTreeSet<ItemId>,
}

/// One vault's rotation and what it still owes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultProgress {
    /// The generation it rotates to.
    generation: u32,
    /// Its owner wrap (`0x09`): a vault whose key is another one (another
    /// device's rotation won) is not this entry's, and its projects are
    /// listed again from the server.
    shared_key: Blob,
    /// Projects still to rotate, by the wrap of their key (`0x02`) under
    /// that vault key. Only a rotation of the project's key changes it (an
    /// edit of the project's metadata sends it back byte for byte, and
    /// bumps the project's version all the same), so a project whose
    /// stored wrap is another got its new key.
    #[serde(default)]
    projects: BTreeMap<ProjectId, Blob>,
}

impl Progress {
    fn is_empty(&self) -> bool {
        self.vaults.values().all(|v| v.projects.is_empty())
            && self.items.as_ref().is_none_or(BTreeSet::is_empty)
            && self.regrant_projects.is_empty()
            && self.regrant_items.is_empty()
    }
}

/// Where the account stands on ADR 0057's cutover (`klav pqc status`).
/// Names and counts only: never a key or a value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqcStatus {
    /// Whether the server tracks formats at all (layer 06 or later); with
    /// an older one nothing else here means anything.
    pub server_tracks_formats: bool,
    /// The account's format version floor: 1, or 2 once the cutover ended.
    pub format_version_floor: u32,
    /// When the floor went to 2 (Unix ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cutover_at: Option<i64>,
    /// The format version this build reads.
    pub this_device_format_version: u32,
    /// Active devices that still read only version 1, by name.
    #[serde(default)]
    pub devices_to_update: Vec<String>,
    /// Active agents (Sentinel included) without a verified version-2
    /// identity, by name, with why: they block the cutover until they
    /// update or the person revokes them.
    #[serde(default)]
    pub agents_to_update: Vec<String>,
    /// Active agents whose grant still holds version-1 keys: the cutover
    /// grants them again in version 2.
    #[serde(default)]
    pub agents_with_v1_keys: Vec<String>,
    /// Vaults of this account whose key is still an HPKE share (`0x20`).
    #[serde(default)]
    pub vaults_to_rotate: Vec<String>,
    /// Projects whose key the cutover still has to rotate (as this device
    /// knows), as `vault/project`.
    #[serde(default)]
    pub projects_to_rotate: Vec<String>,
    /// Items an agent holds on its own still to get a new key.
    #[serde(default)]
    pub items_to_rekey: usize,
    /// Passkeys registered without network on this device and not uploaded
    /// yet: their keys are sealed with the vault key the cutover replaces.
    #[serde(default)]
    pub passkeys_queued: usize,
    /// Why the cutover cannot start now, in words.
    #[serde(default)]
    pub blockers: Vec<String>,
    /// Whether `klav pqc cutover` can start (or finish) now.
    pub ready_for_cutover: bool,
    /// Whether the cutover is done: the floor is 2 and nothing is left.
    pub complete: bool,
}

/// What [`Unlocked::pqc_cutover`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CutoverReport {
    /// Vaults whose key was rotated to an owner wrap alone, by name.
    #[serde(default)]
    pub vaults_rotated: Vec<String>,
    /// Items sealed again because they hold a passkey or a password record.
    pub items_resealed: usize,
    /// Projects whose key was rotated.
    pub projects_rotated: usize,
    /// Items an agent holds on their own that got a new key.
    pub items_rekeyed: usize,
    /// Agents granted again with version-2 keys, by name.
    #[serde(default)]
    pub agents_regranted: Vec<String>,
    /// The account's floor now.
    pub format_version_floor: u32,
    /// When it went to 2 (Unix ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cutover_at: Option<i64>,
    /// What is left for a later run (a deleted vault's projects), in words.
    #[serde(default)]
    pub left: Vec<String>,
}

/// One item of the provider-rotation inventory: what it is and where, never
/// a value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryItem {
    /// Item ID.
    pub id: ItemId,
    /// `vault/project`.
    pub place: String,
    /// Title.
    pub title: String,
    /// Kind (`login`, `api_key`, …).
    pub kind: ItemKind,
    /// The sites it is for, from its URLs (logins).
    #[serde(default)]
    pub hosts: Vec<String>,
    /// Whether it holds a passkey (register a new one at the site).
    #[serde(default)]
    pub passkey: bool,
    /// When its current version was written (Unix ms).
    pub updated_at: i64,
}

/// A group of the inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryGroup {
    /// `passwords`, `passkeys`, `api_keys`, `databases`, `ssh_keys`,
    /// `cards`, `one_time_codes`, `environments` or `other`.
    pub category: String,
    /// The group's name, for a person.
    pub label: String,
    /// What to do at the provider.
    pub advice: String,
    /// Its items, oldest first.
    pub items: Vec<InventoryItem>,
}

/// The provider-rotation inventory (`klav pqc inventory`): the items whose
/// current version was written before the cutover (or every item, before
/// it), grouped by what to rotate where.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderInventory {
    /// When the cutover ended; `None` before it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cutover_at: Option<i64>,
    /// What the inventory means, in words.
    pub note: String,
    /// The groups, in a fixed order, empty ones left out.
    pub groups: Vec<InventoryGroup>,
    /// Items listed.
    pub total: usize,
}

/// The inventory's note: what the cutover cannot do.
pub const INVENTORY_NOTE: &str = "The post-quantum cutover protects what Klav stores from now on. It cannot protect copies of the old ciphertexts that someone may already hold (harvest now, decrypt later): for a secret that still matters, change it at its provider and update it in Klav.";

fn group_of(kind: ItemKind, passkey: bool) -> Option<(&'static str, &'static str, &'static str)> {
    Some(match kind {
        ItemKind::Login if passkey => (
            "passkeys",
            "Passkeys",
            "Register a new passkey at the site and delete the old one there.",
        ),
        ItemKind::Login => (
            "passwords",
            "Passwords",
            "Change the password at the site, then save the new one in Klav.",
        ),
        ItemKind::ApiKey | ItemKind::OAuth => (
            "api_keys",
            "API keys and tokens",
            "Create a new key or token at the provider, save it in Klav, then revoke the old one.",
        ),
        ItemKind::Database => (
            "databases",
            "Database credentials",
            "Rotate the database user's password or connection URL, then update it in Klav.",
        ),
        ItemKind::SshKey => (
            "ssh_keys",
            "SSH and signing keys",
            "Generate a new key, install its public half where the old one was, then remove the old one.",
        ),
        ItemKind::Environment => (
            "environments",
            "Environment variables",
            "Rotate each secret variable at its provider, then update the environment in Klav.",
        ),
        ItemKind::Card => (
            "cards",
            "Payment cards",
            "Ask the bank for a new card number if the card is still in use.",
        ),
        ItemKind::Totp => (
            "one_time_codes",
            "One-time code seeds",
            "Set up two-factor authentication again at the site to get a new seed.",
        ),
        ItemKind::Note | ItemKind::Identity | ItemKind::File => (
            "other",
            "Notes, identities and files",
            "Review them: rotate any secret they hold at its provider.",
        ),
        ItemKind::GeneratorHistory | ItemKind::Preferences | ItemKind::AgentLabels => return None,
    })
}

const GROUP_ORDER: [&str; 9] = [
    "passwords",
    "passkeys",
    "api_keys",
    "databases",
    "ssh_keys",
    "environments",
    "cards",
    "one_time_codes",
    "other",
];

/// Whether a vault record's key is the owner's wrap alone (stage B's
/// layout): a `0x01 ‖ 0x09` `shared_key` and nothing beside it.
fn owner_wrap_only(vault: &Vault) -> bool {
    vault.owner_wrap.is_none()
        && matches!(
            peek_header(vault.shared_key.as_bytes()),
            Ok((FORMAT_VERSION_V1, kind)) if kind == Kind::VaultKeyWrap as u8
        )
}

impl Unlocked {
    fn load_cutover(&self) -> ClientResult<Progress> {
        let blob = match std::fs::read(self.home.file(CUTOVER_FILE)) {
            Ok(blob) => blob,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Progress {
                    v: CUTOVER_VERSION,
                    ..Progress::default()
                });
            }
            Err(e) => return Err(e.into()),
        };
        let json = open_local_data(&self.local_key, &self.ctx, PURPOSE_CUTOVER, &blob)
            .map_err(|_| ClientError::Corrupt(format!("{CUTOVER_FILE} does not open")))?;
        #[derive(Deserialize)]
        struct Format {
            v: u32,
        }
        match serde_json::from_slice::<Format>(&json) {
            Ok(f) if f.v > CUTOVER_VERSION => {
                return Err(ClientError::NewerFormat(CUTOVER_FILE.into()));
            }
            Ok(f) if f.v == CUTOVER_VERSION => {}
            _ => return Err(ClientError::Corrupt(format!("{CUTOVER_FILE} is damaged"))),
        }
        serde_json::from_slice(&json)
            .map_err(|_| ClientError::Corrupt(format!("{CUTOVER_FILE} is damaged")))
    }

    fn save_cutover(&self, progress: &Progress) -> ClientResult<()> {
        let path = self.home.file(CUTOVER_FILE);
        if progress.is_empty() && progress.vaults.is_empty() {
            match std::fs::remove_file(&path) {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(e.into()),
            }
        }
        let json = serde_json::to_vec(progress)
            .map_err(|e| ClientError::Invalid(format!("cutover progress: {e}")))?;
        let blob = seal_local_data(&self.local_key, &self.ctx, PURPOSE_CUTOVER, &json)?;
        crate::home::write_private(&path, &blob)
    }

    /// The vaults of this account in this device's cache, with their
    /// records: deleted ones (waiting for their purge) too, never one the
    /// server stopped listing.
    fn own_vaults(&self) -> Vec<(VaultId, Vault)> {
        self.cache
            .vaults
            .iter()
            .filter(|(_, c)| !c.unlisted)
            .filter_map(|(id, c)| c.vault.clone().map(|v| (*id, v)))
            .filter(|(_, v)| v.owner_account_id == self.account.account_id)
            .collect()
    }

    fn project_place(&self, project: ProjectId) -> String {
        self.projects.get(&project).map_or_else(
            || project.to_string(),
            |p| {
                let vault = self
                    .vaults
                    .get(&p.vault)
                    .map_or_else(|| p.vault.to_string(), |v| v.meta.name().to_owned());
                format!("{vault}/{}", p.meta.name())
            },
        )
    }

    fn vault_name(&self, vault: VaultId) -> String {
        self.vaults
            .get(&vault)
            .map_or_else(|| vault.to_string(), |v| v.meta.name().to_owned())
    }

    /// The live projects of `vault` in the cache, at their versions, with
    /// the wrap of their key.
    fn live_projects(&self, vault: VaultId) -> BTreeMap<ProjectId, (u64, Blob)> {
        self.cache
            .vaults
            .get(&vault)
            .map_or_else(BTreeMap::new, |c| {
                c.projects
                    .iter()
                    .filter(|(_, p)| p.deleted_at.is_none())
                    .filter_map(|(id, p)| Some((*id, (p.version, p.wrapped_key.clone()?))))
                    .collect()
            })
    }

    /// The projects still to rotate: those `progress` recorded whose wrap
    /// has not changed since. Before the floor is 2, a vault already an
    /// owner wrap alone that `progress` does not know (another device
    /// rotated it, or the file was lost) has every live project to rotate:
    /// rotating one twice costs a version, never leaving one is the point.
    fn pending_projects(&self, progress: &mut Progress, floor: u32) {
        self.forget_purged(progress);
        for (vault, record) in self.own_vaults() {
            if !owner_wrap_only(&record) {
                continue;
            }
            let generation = record.shared_key_generation.unwrap_or_default();
            let live: BTreeMap<ProjectId, Blob> = self
                .live_projects(vault)
                .into_iter()
                .map(|(p, (_, wrap))| (p, wrap))
                .collect();
            let entry = progress.vaults.get(&vault);
            if entry.is_none_or(|e| e.generation != generation || e.shared_key != record.shared_key)
            {
                if floor >= DEVICE_FORMAT_V2 {
                    continue;
                }
                progress.vaults.insert(
                    vault,
                    VaultProgress {
                        generation,
                        shared_key: record.shared_key.clone(),
                        projects: live.clone(),
                    },
                );
            }
            if let Some(entry) = progress.vaults.get_mut(&vault) {
                // Its key rotated since (another wrap), or gone: done.
                entry.projects.retain(|p, wrap| live.get(p) == Some(wrap));
            }
        }
    }

    /// Drops from `progress` the vaults the server no longer lists (purged,
    /// or gone from this device's copy) and the projects to grant again
    /// that went with them: nothing is left to rotate there, and their
    /// entries would keep the cutover from ever being complete. Whether
    /// anything went.
    fn forget_purged(&self, progress: &mut Progress) -> bool {
        let listed: BTreeSet<VaultId> = self.own_vaults().into_iter().map(|(id, _)| id).collect();
        let before = (progress.vaults.len(), progress.regrant_projects.len());
        progress.vaults.retain(|vault, _| listed.contains(vault));
        progress.regrant_projects.retain(|project| {
            listed.iter().any(|vault| {
                self.cache
                    .vaults
                    .get(vault)
                    .is_some_and(|c| c.projects.contains_key(project))
            })
        });
        before != (progress.vaults.len(), progress.regrant_projects.len())
    }

    /// The active agents of the account, from the server.
    async fn agent_list(&self) -> ClientResult<AgentList> {
        let res = self.authed(Method::GET, "/v1/agents", &Body::Empty).await?;
        crate::api::json(res).await
    }

    /// Where the account stands on the cutover. Syncs first; changes
    /// nothing on the server. A vault the server purged since is dropped
    /// from [`CUTOVER_FILE`]: nothing is owed there any more.
    pub async fn pqc_status(&mut self) -> ClientResult<PqcStatus> {
        self.sync().await?;
        let mut progress = self.load_cutover()?;
        if self.forget_purged(&mut progress) {
            self.save_cutover(&progress)?;
        }
        self.status_with(progress).await
    }

    async fn status_with(&mut self, mut progress: Progress) -> ClientResult<PqcStatus> {
        let mut status = PqcStatus {
            this_device_format_version: crate::CLIENT_FORMAT_VERSION,
            format_version_floor: 1,
            ..PqcStatus::default()
        };
        let Some(formats) = self.formats().cloned() else {
            status.blockers.push(
                "this Klav server does not track post-quantum formats: update the server first"
                    .into(),
            );
            return Ok(status);
        };
        status.server_tracks_formats = true;
        status.format_version_floor = formats.format_version_floor;
        status.cutover_at = formats.cutover_at;
        let devices = self.devices().await?;
        status.devices_to_update = devices
            .devices
            .iter()
            .filter(|d| d.revoked_at.is_none() && d.format_version < DEVICE_FORMAT_V2)
            .map(|d| d.name.clone())
            .collect();
        for info in self.agent_list().await?.agents {
            if info.status != AgentStatus::Active || self.cache.revocations.contains_key(&info.id) {
                continue;
            }
            let public = PublicIdentity::decode(info.public_identity.as_bytes())?;
            let payload = match info
                .grant
                .as_ref()
                .map(|g| self.open_grant(info.id, &public, g))
            {
                Some(Ok(payload)) => Some(payload),
                Some(Err(e)) => {
                    status.agents_to_update.push(format!(
                        "{} (its grant does not verify on this device: {e})",
                        info.name
                    ));
                    None
                }
                None => None,
            };
            // A private bridge (ADR 0058) holds no key: its own grant is
            // keyless, and the bridge never talks to the server, so it
            // never publishes a version-2 identity. Nothing is sealed to
            // it, in either version.
            if payload.as_ref().is_some_and(|p| p.bridge.is_some()) {
                continue;
            }
            match share_recipient(&info, &public) {
                Ok(r) if r.version() >= 2 => {}
                Ok(_) => status.agents_to_update.push(format!(
                    "{} (no version-2 identity yet: update it)",
                    info.name
                )),
                Err(_) => status.agents_to_update.push(format!(
                    "{} (its listed version-2 identity does not verify)",
                    info.name
                )),
            }
            if payload
                .as_ref()
                .is_some_and(|p| sealed_versions(p).contains(&FORMAT_VERSION_V1))
            {
                status.agents_with_v1_keys.push(info.name.clone());
            }
        }
        status.vaults_to_rotate = self
            .own_vaults()
            .into_iter()
            .filter(|(_, v)| !owner_wrap_only(v))
            .map(|(id, v)| {
                let name = self.vault_name(id);
                if v.deleted_at.is_some() {
                    format!("{name} (deleted)")
                } else {
                    name
                }
            })
            .collect();
        self.pending_projects(&mut progress, status.format_version_floor);
        status.projects_to_rotate = progress
            .vaults
            .values()
            .flat_map(|v| v.projects.keys())
            .chain(progress.regrant_projects.iter())
            .map(|p| self.project_place(*p))
            .collect();
        status.items_to_rekey = progress.items.as_ref().map_or(0, BTreeSet::len);
        status.passkeys_queued = self.queued.len();

        let mut blockers = Vec::new();
        if crate::CLIENT_FORMAT_VERSION < DEVICE_FORMAT_V2 {
            blockers.push("this device runs a Klav that cannot read version 2".to_owned());
        }
        if !status.devices_to_update.is_empty() {
            blockers.push(format!(
                "{} active device(s) still read only version 1: update Klav on {} (or remove them)",
                status.devices_to_update.len(),
                status.devices_to_update.join(", ")
            ));
        }
        if !status.agents_to_update.is_empty() {
            blockers.push(format!(
                "{} active agent(s) cannot get version-2 keys: {}. Update them (or revoke them) first",
                status.agents_to_update.len(),
                status.agents_to_update.join("; ")
            ));
        }
        if status.passkeys_queued > 0 {
            blockers.push(format!(
                "{} passkey(s) registered without network wait to upload on this device: open Klav online first",
                status.passkeys_queued
            ));
        }
        let floor_done = status.format_version_floor >= DEVICE_FORMAT_V2;
        status.complete = floor_done
            && status.vaults_to_rotate.is_empty()
            && status.projects_to_rotate.is_empty()
            && status.items_to_rekey == 0;
        status.ready_for_cutover = blockers.is_empty() && !status.complete;
        status.blockers = blockers;
        Ok(status)
    }

    /// Runs (or finishes) the cutover. The caller has asked the person for
    /// presence. Refuses to start while [`PqcStatus::blockers`] is not
    /// empty: an active device or agent that cannot read version 2 is never
    /// skipped or left behind.
    pub async fn pqc_cutover(&mut self) -> ClientResult<CutoverReport> {
        self.pqc_cutover_until(false).await
    }

    /// [`Self::pqc_cutover`], stopping after step 2 when `stop_after_vaults`
    /// is set (tests of a cutover cut short).
    #[doc(hidden)]
    pub async fn pqc_cutover_until(
        &mut self,
        stop_after_vaults: bool,
    ) -> ClientResult<CutoverReport> {
        self.sync().await?;
        let mut progress = self.load_cutover()?;
        if self.forget_purged(&mut progress) {
            self.save_cutover(&progress)?;
        }
        let status = self.status_with(progress.clone()).await?;
        let mut report = CutoverReport {
            format_version_floor: status.format_version_floor,
            cutover_at: status.cutover_at,
            ..CutoverReport::default()
        };
        if status.complete {
            return Ok(report);
        }
        if !status.blockers.is_empty() {
            return Err(ClientError::Invalid(format!(
                "the post-quantum cutover cannot start: {}",
                status.blockers.join("; ")
            )));
        }
        let floor = status.format_version_floor;

        // Steps 1 and 2: every vault still holding a `0x20`.
        let to_rotate: Vec<VaultId> = self
            .own_vaults()
            .into_iter()
            .filter(|(_, v)| !owner_wrap_only(v))
            .map(|(id, _)| id)
            .collect();
        for vault in to_rotate {
            let resealed = self.rotate_vault_key(vault, &mut progress).await?;
            report.vaults_rotated.push(self.vault_name(vault));
            report.items_resealed += resealed;
        }
        if stop_after_vaults {
            return Ok(report);
        }

        // Step 3: the projects of the rotated vaults, then the items held
        // on their own.
        self.pending_projects(&mut progress, floor);
        self.save_cutover(&progress)?;
        let pending: Vec<(VaultId, ProjectId)> = progress
            .vaults
            .iter()
            .flat_map(|(v, e)| e.projects.keys().map(move |p| (*v, *p)))
            .collect();
        for (vault, project) in pending {
            if self.vaults.get(&vault).is_none_or(|v| v.deleted) {
                report.left.push(format!(
                    "{}: its vault is deleted; if it is restored, run the cutover again to rotate its key",
                    self.project_place(project)
                ));
                continue;
            }
            self.rotate_project_key(project).await.map_err(|e| {
                ClientError::Invalid(format!(
                    "rotating the key of {}: {e}; run the cutover again to finish",
                    self.project_place(project)
                ))
            })?;
            if let Some(entry) = progress.vaults.get_mut(&vault) {
                entry.projects.remove(&project);
            }
            progress.regrant_projects.insert(project);
            self.save_cutover(&progress)?;
            report.projects_rotated += 1;
        }
        // Listed once, before the floor: after it, every item an agent
        // holds already got its new key (or this device's record of them
        // is still here).
        if progress.items.is_none() && floor < DEVICE_FORMAT_V2 {
            progress.items = Some(self.items_held_alone().await?);
            self.save_cutover(&progress)?;
        }
        let items: Vec<ItemId> = progress
            .items
            .as_ref()
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default();
        if !items.is_empty() {
            let rekeys = self.rekey_items(&items).await;
            let changed: Vec<ItemId> = rekeys
                .done
                .iter()
                .chain(rekeys.unconfirmed.iter())
                .copied()
                .collect();
            report.items_rekeyed += changed.len();
            if let Some(set) = progress.items.as_mut() {
                for item in changed.iter().chain(rekeys.gone.iter()) {
                    set.remove(item);
                }
            }
            progress.regrant_items.extend(changed);
            self.save_cutover(&progress)?;
            if let Some(why) = rekeys.failed {
                return Err(ClientError::Invalid(format!(
                    "{why}; run the cutover again to finish"
                )));
            }
        }

        // Steps 4 and 5: the holders of what changed, then any grant left
        // with a version-1 key.
        if !progress.regrant_projects.is_empty() || !progress.regrant_items.is_empty() {
            let projects: Vec<ProjectId> = progress.regrant_projects.iter().copied().collect();
            let items: Vec<ItemId> = progress.regrant_items.iter().copied().collect();
            let regrants = self.regrant_agents(&projects, &items, None).await?;
            report
                .agents_regranted
                .extend(regrants.done.iter().cloned());
            if let Some(why) = regrants.failure() {
                return Err(ClientError::Invalid(format!(
                    "{why}; run the cutover again to finish"
                )));
            }
            progress.regrant_projects.clear();
            progress.regrant_items.clear();
            self.save_cutover(&progress)?;
        }
        let upgrades = self.upgrade_agent_grants(None).await?;
        report.agents_regranted.extend(upgrades.upgraded);
        if !upgrades.waiting.is_empty() || !upgrades.failed.is_empty() {
            return Err(ClientError::Invalid(format!(
                "some agents still hold version-1 keys ({}); nothing else changed: update or revoke them and run the cutover again",
                upgrades
                    .waiting
                    .iter()
                    .chain(upgrades.failed.iter())
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("; ")
            )));
        }
        let left = self.agents_with_v1_keys().await?;
        if !left.is_empty() {
            return Err(ClientError::Security(format!(
                "the server still lists version-1 keys for {} after granting them again; the floor was not raised",
                left.join(", ")
            )));
        }
        report.agents_regranted.sort();
        report.agents_regranted.dedup();

        // Step 6: the floor. The server checks everything again.
        if floor < DEVICE_FORMAT_V2 {
            let state: FormatFloorState = self
                .send_json(
                    Method::PUT,
                    "/v1/account/format-floor",
                    &FormatFloor {
                        format_version_floor: DEVICE_FORMAT_V2,
                    },
                )
                .await?;
            report.format_version_floor = state.format_version_floor;
            report.cutover_at = state.cutover_at;
        }
        // What is left (a deleted vault's projects) stays written down.
        progress.items = Some(BTreeSet::new());
        progress.vaults.retain(|_, e| !e.projects.is_empty());
        self.save_cutover(&progress)?;
        if let Err(e) = self.sync().await {
            self.warnings.push(format!(
                "the cutover finished, but syncing afterwards failed ({e}): sync again"
            ));
        }
        Ok(report)
    }

    /// Active agents whose grant (as the server lists it now) holds a
    /// version-1 key.
    async fn agents_with_v1_keys(&mut self) -> ClientResult<Vec<String>> {
        let mut left = Vec::new();
        for info in self.agent_list().await?.agents {
            if info.status != AgentStatus::Active || self.cache.revocations.contains_key(&info.id) {
                continue;
            }
            let Some(grant) = &info.grant else { continue };
            let public = PublicIdentity::decode(info.public_identity.as_bytes())?;
            let payload = self.open_grant(info.id, &public, grant)?;
            if sealed_versions(&payload).contains(&FORMAT_VERSION_V1) {
                left.push(info.name.clone());
            }
        }
        Ok(left)
    }

    /// Items an active agent holds on its own (a per-item grant): their
    /// item key was sealed to it, perhaps in version 1, so it changes too
    /// (ADR 0057 §5 step 3). Only those this device still sees.
    async fn items_held_alone(&mut self) -> ClientResult<BTreeSet<ItemId>> {
        let mut items = BTreeSet::new();
        let list = self.agent_list().await?;
        for info in &list.agents {
            if info.status != AgentStatus::Active || self.cache.revocations.contains_key(&info.id) {
                continue;
            }
            let Some(grant) = &info.grant else { continue };
            let public = PublicIdentity::decode(info.public_identity.as_bytes())?;
            let payload = self.open_grant(info.id, &public, grant)?;
            items.extend(payload.items.iter().map(|i| i.item_id).filter(|id| {
                self.locate_item(*id)
                    .is_some_and(|loc| self.vaults.get(&loc.vault).is_some_and(|v| !v.deleted))
            }));
        }
        Ok(items)
    }

    /// Steps 1 and 2 for one vault: a fresh key, its owner wrap at the next
    /// generation, and everything the old key sealed directly sealed again,
    /// in one compare-and-swap. `progress` is written before the request,
    /// so a crash after the server took it still rotates every project.
    /// Returns how many items were sealed again.
    async fn rotate_vault_key(
        &mut self,
        vault_id: VaultId,
        progress: &mut Progress,
    ) -> ClientResult<usize> {
        let mut retried = false;
        loop {
            let (body, resealed) = self.prepare_vault_rotation(vault_id)?;
            // Written down first: if the server takes it and this device
            // stops before the next line, the next run still rotates every
            // project of the vault.
            progress.vaults.insert(
                vault_id,
                VaultProgress {
                    generation: body.generation,
                    shared_key: body.shared_key.clone(),
                    projects: body
                        .projects
                        .iter()
                        .map(|p| (p.project_id, p.wrapped_key.clone()))
                        .collect(),
                },
            );
            self.save_cutover(progress)?;
            let sent: ClientResult<Vault> = self
                .send_json(
                    Method::POST,
                    &format!("/v1/vaults/{vault_id}/rotate-key"),
                    &body,
                )
                .await;
            let rotated = match sent {
                Ok(rotated) => rotated,
                // The vault moved since this device's sync (its own
                // stage A write, another device's change, or a rotation
                // that won the compare-and-swap): sync and prepare again,
                // once.
                Err(ClientError::Api { status: 409, .. } | ClientError::Conflict(_))
                    if !retried =>
                {
                    retried = true;
                    self.sync().await?;
                    let record = self
                        .cache
                        .vaults
                        .get(&vault_id)
                        .and_then(|c| c.vault.as_ref());
                    if record.is_some_and(owner_wrap_only) {
                        // Another device rotated it: done here.
                        return Ok(0);
                    }
                    continue;
                }
                Err(e) => return Err(e),
            };
            if rotated.shared_key.as_bytes() != body.shared_key.as_bytes()
                || rotated.shared_key_generation != Some(body.generation)
                || rotated.owner_wrap.is_some()
            {
                return Err(ClientError::Security(format!(
                    "vault {vault_id}: the server answered the rotation with another key"
                )));
            }
            self.sync().await?;
            // The sync must have taken the new wrap, and pinned it.
            if self.vault_key_generations.get(vault_id) != Some(body.generation)
                || !self.vaults.contains_key(&vault_id)
            {
                return Err(ClientError::Security(format!(
                    "vault {vault_id}: after its rotation the server lists another key"
                )));
            }
            return Ok(resealed);
        }
    }

    /// The body of one vault's rotation, from this device's cache, and how
    /// many items it seals again.
    fn prepare_vault_rotation(&self, vault_id: VaultId) -> ClientResult<(RotateVaultKey, usize)> {
        let account = self.account.account_id;
        let ctx = VaultContext {
            account,
            vault: vault_id,
        };
        let cached = self
            .cache
            .vaults
            .get(&vault_id)
            .ok_or_else(|| ClientError::NotFound(format!("vault {vault_id}")))?;
        let record = cached
            .vault
            .clone()
            .ok_or_else(|| ClientError::NotFound(format!("vault {vault_id}")))?;
        let expected_revision = cached.revision;
        let trust = vault_key::check(
            self.identity.public(),
            account,
            vault_id,
            &record,
            &self.cache.marks,
            &self.vault_key_generations,
        )
        .map_err(|why| ClientError::Security(format!("vault {vault_id}: {why}")))?;
        let expected = match trust {
            KeyTrust::Wrapped(g) => Some(g),
            KeyTrust::Signed | KeyTrust::Unsigned => None,
        };
        let generation = expected
            .map_or(Some(1), |g| g.checked_add(1))
            .ok_or_else(|| {
                ClientError::Invalid(format!(
                    "vault {vault_id}: no generation after {expected:?}"
                ))
            })?;
        let old = &self
            .vaults
            .get(&vault_id)
            .ok_or_else(|| ClientError::NotFound(format!("vault {vault_id}")))?;
        let new_key = VaultKey::generate();
        let blob = wrap_owner_vault_key(
            &AccountWrapKey::derive(&self.identity, account),
            &ctx,
            generation,
            &new_key,
        );
        let signature = sign_owner_vault_key(&self.identity, &ctx, generation, &blob)?;
        let version = record.version + 1;
        let meta = seal_vault_meta(&new_key, &ctx, version, &old.meta);
        let mut projects = Vec::new();
        for (project, (version, _)) in self.live_projects(vault_id) {
            let entry = self.projects.get(&project).ok_or_else(|| {
                ClientError::Invalid(format!(
                    "project {project} of vault {vault_id} does not open on this device; its vault key was not rotated"
                ))
            })?;
            projects.push(RewrappedProjectKey {
                project_id: project,
                version,
                wrapped_key: Blob::new(wrap_project_key(
                    &new_key,
                    &klav_core::crypto::context::ProjectContext {
                        account,
                        vault: vault_id,
                        project,
                    },
                    &entry.key,
                )),
            });
        }
        let mut items = Vec::new();
        let ids: Vec<(ItemId, ProjectId)> = cached
            .items
            .iter()
            .filter(|(_, w)| w.purged_at.is_none())
            .map(|(id, w)| (*id, w.project_id))
            .collect();
        for (item, project) in ids {
            let loc = ItemLocation {
                vault: vault_id,
                project,
                item,
            };
            // Every item is opened: one that does not cannot be shown to
            // hold no `0x15` or `0x16`, so the rotation stops.
            let mut opened = self.open_item_for_edit(loc).map_err(|e| {
                ClientError::Invalid(format!(
                    "item {item} of vault {vault_id} does not open on this device ({e}); its vault key was not rotated"
                ))
            })?;
            if !opened.reseal_vault_sealed(&old.key, &new_key, &ctx)? {
                continue;
            }
            let (ictx, item_key, wire): (ItemContext, _, _) = self.item_parts(loc)?;
            let next = wire.version + 1;
            let sealed = seal_item(&item_key, &ictx, next, &opened)?;
            items.push(ResealedItem {
                item_id: item,
                version: next,
                overview: Blob::new(sealed.overview),
                details: Blob::new(sealed.details),
            });
        }
        let resealed = items.len();
        Ok((
            RotateVaultKey {
                expected_generation: expected,
                expected_revision,
                shared_key: Blob::new(blob),
                generation,
                signature: Blob::new(signature.to_bytes().to_vec()),
                version,
                meta: Blob::new(meta),
                projects,
                items,
            },
            resealed,
        ))
    }

    /// The provider-rotation inventory: every item this device sees whose
    /// current version was written before the cutover (every item before
    /// it), grouped by what to rotate at the provider. Titles, places and
    /// hosts only: never a value. Klav's own items are left out.
    pub async fn pqc_inventory(&mut self) -> ClientResult<ProviderInventory> {
        self.sync().await?;
        let cutover_at = self.formats().and_then(|f| f.cutover_at);
        let mut groups: BTreeMap<&'static str, InventoryGroup> = BTreeMap::new();
        let mut total = 0;
        for summary in self.list_all_items() {
            if summary.trashed {
                continue;
            }
            let Some(wire) = self.wire(summary.vault, summary.id) else {
                continue;
            };
            if cutover_at.is_some_and(|at| wire.updated_at > at) {
                continue;
            }
            let Some((category, label, advice)) = group_of(summary.kind, summary.passkey) else {
                continue;
            };
            let group = groups.entry(category).or_insert_with(|| InventoryGroup {
                category: category.to_owned(),
                label: label.to_owned(),
                advice: advice.to_owned(),
                items: Vec::new(),
            });
            group.items.push(InventoryItem {
                id: summary.id,
                place: self.project_place(summary.project),
                title: summary.title.clone(),
                kind: summary.kind,
                hosts: summary.hosts.clone(),
                passkey: summary.passkey,
                updated_at: wire.updated_at,
            });
            total += 1;
        }
        let mut ordered = Vec::new();
        for category in GROUP_ORDER {
            if let Some(mut group) = groups.remove(category) {
                group.items.sort_by(|a, b| {
                    a.updated_at
                        .cmp(&b.updated_at)
                        .then_with(|| a.title.cmp(&b.title))
                });
                ordered.push(group);
            }
        }
        Ok(ProviderInventory {
            cutover_at,
            note: INVENTORY_NOTE.to_owned(),
            groups: ordered,
            total,
        })
    }
}

/// What the inventory needs of one item.
pub(crate) struct InventorySummary {
    pub(crate) id: ItemId,
    pub(crate) vault: VaultId,
    pub(crate) project: ProjectId,
    pub(crate) title: String,
    pub(crate) kind: ItemKind,
    pub(crate) hosts: Vec<String>,
    pub(crate) passkey: bool,
    pub(crate) trashed: bool,
}
