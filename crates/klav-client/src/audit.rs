//! The audit log as the person reads and checks it (design §6, spec §13.7).
//!
//! `verify` recomputes the hash chain from the stored event bytes, checks
//! every signature an event carries (the agent's signed request, the
//! account's grants and decisions) and every head signed by a device, and
//! compares the chain with the last head this device signed. Then it signs
//! the new head, so later rewrites of anything before it are detected.
//!
//! Nothing the server writes about an event is taken on trust when a
//! signature can back it (ADR 0030 §4): a closed table says, per action,
//! who acts and what proves it; the fields of an event must come from the
//! bytes that were signed; and an agent's key counts only once a grant in
//! the chain, signed by the account, vouches for it.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use klav_core::crypto::agent::{
    self, ApprovalToSign, GrantToSign, PauseScope, PauseToSign, SecretRequestDecisionToSign,
    SignedRequest, TaskDecisionToSign,
};
use klav_core::crypto::audit::{GENESIS, chain_hash, sign_head, verify_head};
use klav_core::crypto::identity::PublicIdentity;
use klav_core::crypto::local::{open_local_data, seal_local_data};
use klav_core::crypto::sandbox::{RevokeScope, RevokeToSign, verify_revoke};
use klav_core::crypto::sign::{SIGNATURE_LEN, Signature};
use klav_core::ids::{AccountId, AgentId, ApprovalId, ItemId, SandboxId, SecretRequestId, TaskId};
use klav_core::policy::{Permission, normalize_host};
use klav_core::secret_request::SecretRequestDecision;
use klav_core::task::TaskRequest;
use klav_proto::Blob;
use klav_proto::agent::{
    AccessRequest, AgentAsk, AgentCreateItem, AgentTrashItem, AgentUpdateItem, ApprovalRequest,
    BridgeGrant, GrantPayload, OAuthCommitRequest, OAuthReauthRequiredRequest,
};
use klav_proto::audit::{
    ActorKind, AgentProof, AgentRoute, AuditEntry, AuditEvent, AuditHeads, AuditPage, SignHead,
    path_id, signed_near,
};
use klav_proto::bridge::{BridgeAttachedRequest, BridgeConflictRequest};
use klav_proto::rotate::{AgentRotateFinish, AgentRotateStart};
// The route rule is in the shared table (`AgentRoute::matches`); the
// tests sign events on it.
#[cfg(test)]
use klav_proto::sandbox::PATH_STORE_RESET;
use klav_proto::sandbox::{
    CHANNEL_KEY_DIGEST_LEN, SandboxClaimed, SandboxEnd, SandboxIssue, SandboxRevoked,
    SandboxStoreReset, all_covers, is_json_object,
};
use klav_proto::secret_request::CreateSecretRequest;
use klav_proto::task::AgentEndTask;
use reqwest::Method;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::api::Body;
use crate::error::{ClientError, ClientResult};
use crate::session::{Authenticated, SessionRead, Unlocked};

/// Local file with the last head this device verified and signed.
const PIN_FILE: &str = "audit-head.json";

/// How far the time an agent signed may be from the time the server logged
/// its request (T25: the server refuses requests outside this window).
pub const CLOCK_SKEW_MS: i64 = klav_proto::audit::CLOCK_SKEW_MS;

/// One stored event, parsed.
#[derive(Debug, Clone)]
pub struct Entry {
    /// Position.
    pub seq: u64,
    /// The exact bytes the hash covers.
    pub bytes: Vec<u8>,
    /// The hash the server stored.
    pub hash: [u8; 32],
    /// Parsed event.
    pub event: AuditEvent,
}

/// A head to check the chain against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pin {
    /// Position.
    pub seq: u64,
    /// Hash at that position.
    #[serde(with = "hex32")]
    pub hash: [u8; 32],
}

/// `audit-head.json`: the last head this device verified, and whose chain
/// it is (ADR 0030 §4.8). Files written before the account was recorded
/// have no `account_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct PinFile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    account_id: Option<AccountId>,
    seq: u64,
    #[serde(with = "hex32")]
    hash: [u8; 32],
}

mod hex32 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&v.iter().map(|b| format!("{b:02x}")).collect::<String>())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let text = String::deserialize(d)?;
        let bytes: Vec<u8> = (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(text.get(i..i + 2).unwrap_or("zz"), 16))
            .collect::<Result<_, _>>()
            .map_err(serde::de::Error::custom)?;
        bytes
            .try_into()
            .map_err(|_| serde::de::Error::custom("expected 32 bytes"))
    }
}

/// What `verify` checked.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VerifyReport {
    /// Events in the chain.
    pub events: u64,
    /// Agent signatures checked.
    pub agent_signatures: u64,
    /// Account signatures checked (grants, decisions).
    pub account_signatures: u64,
    /// Heads signed by devices that matched.
    pub heads: u64,
    /// The head this device has signed: now, or in an earlier verification
    /// if the log has not grown since (a device does not sign the same head
    /// twice).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_head: Option<u64>,
    /// What could not be checked, without being a sign of tampering: an
    /// agent the server no longer lists, no head pinned on this device, or
    /// an agent action allowed while the agent was paused (ADR 0033 §7.6).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// Why this device had no head of its own to hold the chain against,
    /// if it had none. Also in `warnings`, as [`Unpinned::warning`]: this
    /// is the same warning as a code, for the apps to say it in their own
    /// language (ADR 0033 §9).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unpinned: Option<Unpinned>,
    /// The store epoch of each credential proxy's last `sandbox.store_reset`
    /// in the chain (ADR 0036 E3.3, spec §13.12), for proxies whose
    /// signature was checked: a heartbeat counts only under this epoch.
    /// A proxy with no reset in the chain is not here, and none of its
    /// heartbeats count.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub store_epochs: Vec<StoreEpoch>,
    /// Each agent's current signed egress pin, in the order of its latest
    /// `agent.egress_pinned` (ADR 0044 §2.1, spec §13.13). A pin removed
    /// with an empty list is not here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub egress_pins: Vec<AgentEgressPin>,
    /// Every sandbox issued in the chain by a proxy whose signature was
    /// checked, and where its life stands, in the order they were issued
    /// (ADR 0036 E3.3). For the person's list
    /// ([`crate::sandboxes`]); never serialized, so the report `klavd`
    /// sends and `klav log verify --json` prints do not change.
    #[serde(skip)]
    pub sandboxes: Vec<SandboxRecord>,
}

/// A sandbox as the verified chain shows it (ADR 0036 E3.3). Only the
/// chain decides whether a sandbox is live, ended or revoked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxRecord {
    /// The sandbox.
    pub sandbox_id: SandboxId,
    /// The proxy that issued it.
    pub proxy: AgentId,
    /// The issuer it was issued for, as the proxy signed it.
    pub issuer: AgentId,
    /// The issuer's label, as the proxy signed it (shown "per the issuer").
    pub label: String,
    /// The profiles it may use.
    pub profiles: Vec<String>,
    /// When the server logged its `sandbox.issued` (server clock, ms).
    pub issued_at: i64,
    /// When it expires, as the proxy signed it (ms).
    pub expires_at: i64,
    /// When the server logged its `sandbox.claimed`, if it was claimed.
    pub claimed_at: Option<i64>,
    /// Its `sandbox.revoked`: why, and when the server logged it.
    pub end: Option<(SandboxEnd, i64)>,
    /// The signed `at` of the person's last revocation that covered it.
    pub revoked_by_person_at: Option<i64>,
    /// When the server logged the `agent.revoked` of its proxy, signed by
    /// the account, if the chain has one before the sandbox's issue: that
    /// proxy can never log its end. One issued after it (an older server
    /// logging a request in flight, with the verifier's warning) is not
    /// marked: it stays as it would be without the revocation.
    pub proxy_revoked_at: Option<i64>,
    /// Profiles the person attached to it from a secret request's card,
    /// signed in their decision (`attach_sandbox`, ADR 0053 §5): shown
    /// "added by you for this sandbox", apart from the issued `profiles`.
    pub attached: Vec<AttachedProfile>,
}

/// A profile the person attached to a live sandbox in their signed decision
/// on that sandbox's secret request (ADR 0053 §5, Q6 (a)).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachedProfile {
    /// The proxy profile, as the decision signed it.
    pub profile: String,
    /// The secret request whose decision attached it.
    pub request_id: SecretRequestId,
}

/// A proxy's current store epoch, as the chain shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreEpoch {
    /// The credential proxy.
    pub proxy: AgentId,
    /// The epoch of its last `sandbox.store_reset` (16 bytes).
    pub store_epoch: Blob,
    /// The position of that reset in the chain.
    pub seq: u64,
}

/// An agent's current egress pin, as the chain shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentEgressPin {
    /// The agent.
    pub agent: AgentId,
    /// Its pinned networks in canonical text form.
    pub networks: Vec<String>,
    /// When the person signed this pin (Unix ms).
    pub at: i64,
    /// The position of that decision in the chain.
    pub seq: u64,
}

/// Why this device had no pinned head to hold the chain against
/// (ADR 0030 §4.8): the events up to now are trusted as the server sent
/// them, checked only against heads signed by other devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unpinned {
    /// None yet: the first verification on this device.
    Missing,
    /// The pinned head could not be read.
    Unreadable,
    /// The pinned head belongs to another account.
    OtherAccount,
}

impl Unpinned {
    /// The warning in `VerifyReport::warnings`, in English, as `klav log
    /// verify` prints it. `klav-ffi` drops exactly this text from the
    /// warnings it hands the apps, which say it from `unpinned` instead.
    pub fn warning(self) -> String {
        let first = "this device had not verified the log before: the events up to now are \
                     trusted as the server sent them, checked only against heads signed by \
                     other devices";
        match self {
            Self::Missing => first.to_owned(),
            Self::Unreadable => format!("the head pinned on this device is unreadable; {first}"),
            Self::OtherAccount => {
                format!("the head pinned on this device belongs to another account; {first}")
            }
        }
    }
}

/// How every error of a log that does not verify starts, in the words the
/// CLI prints.
const TAMPERED: &str = "audit log: ";

/// A failure of the log's verification, told apart by its type: the
/// sandbox list names it as its own check ([`crate::sandboxes::ListCheck::Log`])
/// without reading the words. Outside this module it is the
/// [`ClientError::Security`] it always was.
#[derive(Debug)]
pub(crate) enum AuditError {
    /// The chain, a head or the copy on this device does not verify.
    Tampered(String),
    /// Anything else (the network, the session).
    Client(ClientError),
}

pub(crate) type AuditResult<T> = Result<T, AuditError>;

impl From<ClientError> for AuditError {
    fn from(e: ClientError) -> Self {
        Self::Client(e)
    }
}

impl From<AuditError> for ClientError {
    fn from(e: AuditError) -> Self {
        match e {
            AuditError::Tampered(message) => Self::Security(format!("{TAMPERED}{message}")),
            AuditError::Client(e) => e,
        }
    }
}

/// The words of the [`ClientError`] it becomes.
impl std::fmt::Display for AuditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tampered(message) => ClientError::Security(format!("{TAMPERED}{message}")).fmt(f),
            Self::Client(e) => e.fmt(f),
        }
    }
}

pub(crate) fn tampered(message: String) -> AuditError {
    AuditError::Tampered(message)
}

fn sig(blob: &Blob) -> Option<Signature> {
    let bytes: [u8; SIGNATURE_LEN] = blob.as_bytes().try_into().ok()?;
    Some(Signature::from_bytes(bytes))
}

// ------------------------------------------------------------- the table --

/// What backs an event (ADR 0030 §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Backing {
    /// Attested by the server only (residual risk 10).
    Server,
    /// Signed by the account (spec §13.4–§13.6, §13.8).
    Account,
    /// The agent's signed request (spec §13.3).
    Agent(AgentRoute),
    /// The person settled an agent's password change from the item's card
    /// (ADR 0022 §5): attested by the server, like the person's other
    /// changes, but its agent, task, item and host must be those of a
    /// `rotate.started` the agent signed earlier in the chain.
    PersonRotation,
}

/// Who acts and what backs each action the server writes. An action not in
/// the table is an error.
fn rule(e: &AuditEvent) -> Option<(ActorKind, Backing)> {
    use ActorKind::{Agent, Person};
    // An agent's signed request backs it (the table is shared with the
    // server, which checks it before logging).
    if let Some(route) = AgentRoute::of(e) {
        return Some((Agent, Backing::Agent(route)));
    }
    Some(match e.action.as_str() {
        "agent.registered" => (Agent, Backing::Server),
        "agent.granted"
        | "agent.revoked"
        | "approval.decided"
        | "task.decided"
        | "secret_request.decided" => (Person, Backing::Account),
        // Pauses of agents (ADR 0033 §7, spec §13.9).
        "agents.paused" | "agents.resumed" => (Person, Backing::Account),
        // A signed egress pin of one agent (ADR 0044 §2.1, spec §13.13).
        "agent.egress_pinned" => (Person, Backing::Account),
        "agent.denied" | "item.created" | "item.updated" | "item.trashed" | "item.restored"
        | "item.purged" | "project.rotated" => (Person, Backing::Server),
        // ADR 0057 stage B: a vault key rotated to an owner wrap alone, and
        // the account's format version floor raised. The server attests
        // them; the wrap itself is signed by the account and checked on
        // every sync (spec §8.3).
        "vault.key_rotated" | "account.format_floor_raised" => (Person, Backing::Server),
        // A device of the person logs a sign-in with a passkey (ADR 0020
        // §10, `POST /v1/audit/person`): only the server attests it, and it
        // never carries a host.
        "passkey.used" => (Person, Backing::Server),
        // A sandbox's life and the proxy's new stores, as the credential
        // proxy signed them (ADR 0036 §9, E3.3, spec §13.12), are in the
        // shared table above; the person's revocation is signed by the
        // account (spec §13.11).
        "sandbox.revoke_requested" => (Person, Backing::Account),
        // The agent's own step is in the shared table above.
        "rotate.confirmed" | "rotate.cancelled" if e.actor == Person => {
            (Person, Backing::PersonRotation)
        }
        "task.ended" => match e.outcome.as_deref()? {
            "person" => (Person, Backing::Account),
            // "agent": in the shared table above.
            // Nobody acted: the server attests the expiry (ADR 0021 §9)
            // and the end a revocation caused (the revocation is signed).
            "expiry" => (Agent, Backing::Server),
            "revocation" => (Person, Backing::Server),
            _ => return None,
        },
        _ => return None,
    })
}

// ---------------------------------------------------------- the verifier --

/// A sandbox issued earlier in the chain (ADR 0036 E3.3).
struct SandboxSeen {
    proxy: AgentId,
    issuer: AgentId,
    /// When it expires, as the proxy signed it (Unix ms).
    expires_at: i64,
    claimed: bool,
    ended: bool,
    /// The `at` of every revocation by the person that covered it so far.
    revoked_at: Vec<i64>,
    /// Whether the proxy's signature on its issue was checked: only those
    /// reach the report.
    checked: bool,
    /// Its position in the chain, for the report's order.
    issued_seq: u64,
    label: String,
    profiles: Vec<String>,
    issued_at: i64,
    claimed_at: Option<i64>,
    end: Option<(SandboxEnd, i64)>,
    /// Profiles the person attached by signature (ADR 0053 §5).
    attached: Vec<AttachedProfile>,
}

/// The state of one pass over the chain.
struct Verifier<'a> {
    account_id: AccountId,
    account: &'a PublicIdentity,
    /// Agent identities as the server lists them (`GET /v1/agents`).
    listed: &'a HashMap<AgentId, PublicIdentity>,
    /// Agents whose listed identity a verified `agent.granted` vouches for.
    vouched: HashSet<AgentId>,
    /// `(agent, nonce)` pairs seen so far.
    nonces: HashSet<(AgentId, [u8; 16])>,
    /// Agents already warned about.
    warned: HashSet<AgentId>,
    /// `(agent, task, item, host)` of every allowed `rotate.started` so
    /// far: a later step of a change must name one of them.
    rotations: HashSet<(AgentId, TaskId, ItemId, String)>,
    /// The last pause or resume of each scope (`None`: every agent), as
    /// signed: each new one must be later (spec §13.9).
    pause_clock: HashMap<Option<AgentId>, i64>,
    /// Every sandbox issued so far, and where its life stands.
    sandboxes: HashMap<SandboxId, SandboxSeen>,
    /// Every secret request a credential proxy raised on behalf of one of
    /// its sandboxes so far (ADR 0053 §3.2): the sandbox and the proxy.
    sandbox_requests: HashMap<SecretRequestId, (SandboxId, AgentId)>,
    /// The last revocation by the person of each proxy and scope (`None`:
    /// `all`), as signed: each new one must be later (spec §13.11).
    revoke_clock: HashMap<(AgentId, Option<SandboxId>), i64>,
    /// The last egress pin of each agent, as signed: each new one must be
    /// later (spec §13.13).
    egress_clock: HashMap<AgentId, i64>,
    /// Every `(proxy, store epoch)` a `sandbox.store_reset` named so far:
    /// a proxy never starts the same epoch twice.
    store_epochs: HashSet<(AgentId, Vec<u8>)>,
    /// Pauses signed so far and not resumed, by scope: when each one ends
    /// (`0`: until a resume).
    paused: HashMap<Option<AgentId>, i64>,
    /// Agents whose `agent.revoked`, signed by the account, came earlier in
    /// the chain, with the position and the time the server logged the
    /// first one.
    revoked: HashMap<AgentId, (u64, i64)>,
    /// Approvals the account signed for an environment and its protected
    /// items (ADR 0032 §3.1), earlier in the chain: the agent, the
    /// permission, the environment and the other items it lists.
    bundles: HashMap<ApprovalId, (AgentId, Permission, Option<ItemId>, Vec<ItemId>)>,
    /// The private bridges of each credential proxy's latest grant the
    /// account's signature vouches for (ADR 0058 §2.1): the identities a
    /// `bridge.connected` is checked with.
    bridges_of: HashMap<AgentId, Vec<BridgeGrant>>,
    /// The proxy profiles of each agent's latest verified grant (ADR 0059):
    /// OAuth refresh and OAuth state events are checked against these signed
    /// bytes, never against metadata the server chose.
    profiles_of: HashMap<AgentId, Vec<klav_proto::agent::ProxyProfile>>,
    /// The orchestrator callers of each proxy's latest verified grant.
    callers_of: HashMap<AgentId, Vec<klav_proto::agent::ProxyCaller>>,
    /// `(bridge, attach nonce)` of every `bridge.connected` so far: one
    /// attach, one event (ADR 0058 §2.3).
    attach_nonces: HashSet<(AgentId, Vec<u8>)>,
    report: VerifyReport,
}

impl Verifier<'_> {
    fn unlisted(&mut self, agent: AgentId) {
        if self.warned.insert(agent) {
            self.report.warnings.push(format!(
                "agent {agent} is not in the server's list of agents: its signatures \
                 could not be checked"
            ));
        }
    }

    fn event(&mut self, entry: &Entry) -> AuditResult<()> {
        let e = &entry.event;
        let seq = entry.seq;
        let (actor, backing) = rule(e).ok_or_else(|| {
            tampered(format!(
                "event {seq} has an unknown action ({}{})",
                e.action,
                e.outcome
                    .as_deref()
                    .map(|o| format!(", {o}"))
                    .unwrap_or_default()
            ))
        })?;
        if e.actor != actor {
            return Err(tampered(format!(
                "event {seq} ({}) names the wrong actor",
                e.action
            )));
        }
        // Only a pause has an end, and its signature covers it.
        if e.until.is_some() && e.action != "agents.paused" {
            return Err(tampered(format!(
                "event {seq} ({}) claims an end nobody signed",
                e.action
            )));
        }
        // Only an egress pin carries networks; its account signature
        // covers them.
        if e.action != "agent.egress_pinned" && e.networks.is_some() {
            return Err(tampered(format!(
                "event {seq} ({}) carries networks nobody signed",
                e.action
            )));
        }
        // Only the person's revocation names sandboxes this way: the
        // account signs the one, and the chain backs the list. A proxy's
        // secret request names the one sandbox it asks for (ADR 0053 §3.2,
        // checked in `secret_request_created`).
        let names_its_sandbox = e.action == "secret_request.created" && e.sandbox_ids.is_empty();
        if e.action != "sandbox.revoke_requested"
            && !names_its_sandbox
            && (e.sandbox_id.is_some() || !e.sandbox_ids.is_empty())
        {
            return Err(tampered(format!(
                "event {seq} ({}) names a sandbox nobody signed",
                e.action
            )));
        }
        // Only secret request events carry a secret request ID or proposal digest.
        if !matches!(
            e.action.as_str(),
            "secret_request.created" | "secret_request.decided"
        ) && (e.secret_request_id.is_some() || e.proposal_digest.is_some())
        {
            return Err(tampered(format!(
                "event {seq} ({}) names a secret request nobody signed",
                e.action
            )));
        }
        // Only a private bridge's events name one (ADR 0058 §7): the
        // proxy's reports, and an access without an item, whose signed
        // claims back it (`check_body`).
        if !matches!(
            e.action.as_str(),
            "agent.access" | "bridge.connected" | "bridge.conflict"
        ) && (e.bridge_id.is_some() || e.bridge_target.is_some())
        {
            return Err(tampered(format!(
                "event {seq} ({}) names a bridge nobody signed",
                e.action
            )));
        }
        if e.agent_proof.is_some() && !matches!(backing, Backing::Agent(_)) {
            return Err(tampered(format!(
                "event {seq} ({}) carries an agent request it does not take",
                e.action
            )));
        }
        if backing != Backing::Account
            && (e.account_signature.is_some() || e.signed.is_some() || e.task_request.is_some())
        {
            return Err(tampered(format!(
                "event {seq} ({}) carries a signature it does not take",
                e.action
            )));
        }
        let checked = match backing {
            Backing::Server => {
                // Nothing signed backs a permission, a reason or a host.
                if e.permission.is_some()
                    || e.reason.is_some()
                    || e.domain.is_some()
                    || e.method.is_some()
                    || e.path.is_some()
                {
                    return Err(tampered(format!(
                        "event {seq} ({}) claims what nobody signed",
                        e.action
                    )));
                }
                Ok(())
            }
            Backing::PersonRotation => {
                if e.permission.is_some() || e.reason.is_some() {
                    return Err(tampered(format!(
                        "event {seq} ({}) claims what nobody signed",
                        e.action
                    )));
                }
                self.started_change(entry)
            }
            Backing::Account => self.account_signature(entry),
            Backing::Agent(route) => {
                self.agent_proof(entry, route)?;
                match route {
                    AgentRoute::RotateStart => self.change_started(entry),
                    AgentRoute::RotateFinish => self.started_change(entry),
                    AgentRoute::SecretRequestCreate => self.secret_request_created(entry),
                    r if r.is_sandbox() => self.sandbox_step(entry, r),
                    r if r.is_bridge() => self.bridge_step(entry, r),
                    _ => Ok(()),
                }
            }
        };
        checked?;
        // The agent's own steps of a password change count too, a cancel
        // included: the server refuses every signed request of a paused
        // agent (ADR 0033 §7.4). The person's step is not the agent's.
        if let Backing::Agent(
            AgentRoute::Access
            | AgentRoute::Create
            | AgentRoute::Update
            | AgentRoute::Trash
            | AgentRoute::RotateStart
            | AgentRoute::RotateFinish,
        ) = backing
        {
            self.used_while_paused(entry);
        }
        if backing == Backing::Agent(AgentRoute::Access) {
            self.used_after_revocation(entry);
            self.bundle_use(entry)?;
        }
        if let Backing::Agent(_) = backing {
            self.after_agent_revoked(entry);
        }
        Ok(())
    }

    /// An allowed access under an environment's approval (ADR 0032 §3.1)
    /// must be by that agent, with that permission, on the environment or
    /// one of the items the account signed in its request: an item it does
    /// not list never rides on it.
    fn bundle_use(&self, entry: &Entry) -> AuditResult<()> {
        let e = &entry.event;
        if e.outcome.as_deref() != Some("allow") {
            return Ok(());
        }
        let Some(approval) = e.approval_id else {
            return Ok(());
        };
        let Some((agent, permission, item, items)) = self.bundles.get(&approval) else {
            return Ok(());
        };
        let listed = e
            .item_id
            .is_some_and(|i| Some(i) == *item || items.contains(&i));
        if e.agent_id != Some(*agent) || e.permission != Some(*permission) || !listed {
            return Err(tampered(format!(
                "event {} ({}): it used approval {approval}, which the account signed for other items",
                entry.seq, e.action
            )));
        }
        Ok(())
    }

    /// Warns of an event the agent signed after the account revoked that
    /// agent, whatever its outcome: after it in the chain, whatever the
    /// times the server wrote. A server that checks, under the account's
    /// lock (the one the revocation takes), that the agent is still active
    /// as it logs the event never logs one; an older server, or an older
    /// instance during a deploy, could log a request in flight when the
    /// revocation came. That is honest, so it is a warning, never a
    /// failure.
    fn after_agent_revoked(&mut self, entry: &Entry) {
        let e = &entry.event;
        let Some(agent) = e.agent_id else {
            return;
        };
        if self.revoked.contains_key(&agent) {
            self.report.warnings.push(format!(
                "event {} ({}): agent {agent} acted after its revocation (an older server \
                 could log a request already in flight, so this is a warning, not a failure)",
                entry.seq, e.action
            ));
        }
    }

    /// A credential proxy's secret request on behalf of one of its sandboxes
    /// (ADR 0053 §3.2): the server names the sandbox on the event, since it
    /// never keeps the signed body (layer 3), and only for a sandbox that
    /// proxy issued earlier in the chain. A request for an ended sandbox is
    /// a warning, never a failure: the server checks the sandbox is live
    /// under the account's lock, with its own clock.
    fn secret_request_created(&mut self, entry: &Entry) -> AuditResult<()> {
        let e = &entry.event;
        let Some(sandbox) = e.sandbox_id else {
            return Ok(());
        };
        let seq = entry.seq;
        let fail = |what: &str| tampered(format!("event {seq} ({}) {what}", e.action));
        let proxy = e.agent_id.ok_or_else(|| fail("names no agent"))?;
        let request = e
            .secret_request_id
            .ok_or_else(|| fail("names no secret request"))?;
        let seen = self
            .sandboxes
            .get(&sandbox)
            .filter(|s| s.proxy == proxy)
            .ok_or_else(|| fail("names a sandbox that proxy did not issue earlier in the log"))?;
        if seen.ended {
            self.report.warnings.push(format!(
                "event {seq} ({}): sandbox {sandbox} asked for a secret after its end",
                e.action
            ));
        }
        match self.sandbox_requests.insert(request, (sandbox, proxy)) {
            Some(before) if before != (sandbox, proxy) => Err(fail(
                "names another sandbox for a secret request seen before",
            )),
            _ => Ok(()),
        }
    }

    /// Warns of an allowed call for a sandbox after the person's revocation
    /// of it (ADR 0036 E3.3), as of an access during a pause: the server
    /// checks the revocation in the transaction that logs the call, so an
    /// honest chain never has one.
    fn used_after_revocation(&mut self, entry: &Entry) {
        let e = &entry.event;
        if e.outcome.as_deref() != Some("allow") {
            return;
        }
        let Some(sandbox) = e
            .agent_proof
            .as_ref()
            .and_then(|p| p.body.as_ref())
            .and_then(|b| serde_json::from_slice::<AccessRequest>(b.as_bytes()).ok())
            .and_then(|req| req.sandbox)
        else {
            return;
        };
        if self
            .sandboxes
            .get(&sandbox)
            .is_some_and(|s| !s.revoked_at.is_empty())
        {
            self.report.warnings.push(format!(
                "event {} ({}): a call for sandbox {sandbox} was allowed after the person \
                 revoked it",
                entry.seq, e.action
            ));
        }
    }

    /// The person's revocation of sandboxes (spec §13.11): the account's
    /// signature over the proxy, the scope and the time, a time later than
    /// the last revocation of the same proxy and scope, a sandbox that proxy
    /// issued earlier in the chain or, with `all`, exactly the list of its
    /// sandboxes the chain issued before, not ended and not expired.
    fn revoke_signature(&mut self, entry: &Entry, signature: &Signature) -> AuditResult<()> {
        let e = &entry.event;
        let seq = entry.seq;
        let differs = |what: &str| {
            tampered(format!(
                "event {seq} ({}): the {what} differs from what the account signed",
                e.action
            ))
        };
        let fail = |what: &str| tampered(format!("event {seq} ({}) {what}", e.action));
        if e.item_id.is_some()
            || e.permission.is_some()
            || e.domain.is_some()
            || e.method.is_some()
            || e.path.is_some()
            || e.vault_id.is_some()
            || e.project_id.is_some()
            || !e.attachments.is_empty()
        {
            return Err(differs("target"));
        }
        if e.reason.is_some()
            || e.signed.is_some()
            || e.task_request.is_some()
            || e.outcome.is_some()
            || e.task_id.is_some()
            || e.approval_id.is_some()
            || e.lease_until.is_some()
        {
            return Err(differs("data"));
        }
        let proxy = e.agent_id.ok_or_else(|| fail("names no proxy"))?;
        let at = e.decided_at.ok_or_else(|| fail("has no time"))?;
        // The signed time decides which sandboxes an `all` covers
        // ([`all_covers`]); the event's own time, which nobody signs, must
        // still be within the clock window of it, as the server checks it
        // against the same clock reading it logs the event with (spec
        // §13.11).
        if e.at.abs_diff(at) > CLOCK_SKEW_MS.unsigned_abs() {
            return Err(fail("was logged too far from when the person signed it"));
        }
        if e.sandbox_id.is_some() && !e.sandbox_ids.is_empty() {
            return Err(differs("sandboxes"));
        }
        let ok = verify_revoke(
            self.account,
            &RevokeToSign {
                account: self.account_id,
                proxy,
                scope: e.sandbox_id.map_or(RevokeScope::All, RevokeScope::Sandbox),
                at_ms: u64::try_from(at).map_err(|_| differs("time"))?,
            },
            signature,
        )
        .is_ok();
        if !ok {
            return Err(tampered(format!(
                "event {seq} ({}): the account's signature does not verify",
                e.action
            )));
        }
        let scope = (proxy, e.sandbox_id);
        if self
            .revoke_clock
            .get(&scope)
            .is_some_and(|&last| at <= last)
        {
            return Err(fail(
                "is not later than the last revocation of the same sandboxes: a revocation \
                 was replayed",
            ));
        }
        let covered = match e.sandbox_id {
            Some(id) => {
                if !self.sandboxes.get(&id).is_some_and(|s| s.proxy == proxy) {
                    return Err(fail(
                        "names no sandbox that proxy issued earlier in the log",
                    ));
                }
                vec![id]
            }
            None => {
                let mut live: Vec<SandboxId> = self
                    .sandboxes
                    .iter()
                    .filter(|(_, s)| s.proxy == proxy && !s.ended && all_covers(s.expires_at, at))
                    .map(|(id, _)| *id)
                    .collect();
                live.sort();
                if e.sandbox_ids != live {
                    return Err(fail(
                        "lists other sandboxes than that proxy's live ones earlier in the log",
                    ));
                }
                live
            }
        };
        self.revoke_clock.insert(scope, at);
        for id in covered {
            if let Some(seen) = self.sandboxes.get_mut(&id) {
                seen.revoked_at.push(at);
            }
        }
        self.report.account_signatures += 1;
        Ok(())
    }

    /// Warns of an agent action allowed while the agent was paused: after
    /// a signed pause of its scope (or of every agent) and before the
    /// signed resume of that scope or the pause's end (ADR 0033 §7.6). A
    /// warning and not an error: the server orders the chain, and a request
    /// it evaluated before the pause may land right after it.
    fn used_while_paused(&mut self, entry: &Entry) {
        let e = &entry.event;
        let Some(agent) = e.agent_id else {
            return;
        };
        if e.outcome.as_deref() != Some("allow") {
            return;
        }
        // A credential-less call's bridge too (ADR 0058 §2.3): the server
        // refuses a call through a paused bridge.
        let held = [None, Some(agent)]
            .into_iter()
            .chain(e.bridge_id.map(Some))
            .any(|scope| {
                self.paused
                    .get(&scope)
                    .is_some_and(|&until| until == 0 || e.at < until)
            });
        if held {
            self.report.warnings.push(format!(
                "event {} ({}): agent {agent} was allowed while it was paused",
                entry.seq, e.action
            ));
        }
    }

    /// A pause or a resume (spec §13.9): the account's signature over the
    /// scope, the state, the time and the end the event says, a time later
    /// than the last decision on the same scope, and nothing else claimed.
    fn pause_signature(&mut self, entry: &Entry, signature: &Signature) -> AuditResult<()> {
        let e = &entry.event;
        let seq = entry.seq;
        let differs = |what: &str| {
            tampered(format!(
                "event {seq} ({}): the {what} differs from what the account signed",
                e.action
            ))
        };
        if e.item_id.is_some()
            || e.permission.is_some()
            || e.domain.is_some()
            || e.method.is_some()
            || e.path.is_some()
            || e.vault_id.is_some()
            || e.project_id.is_some()
        {
            return Err(differs("target"));
        }
        if e.reason.is_some() || e.signed.is_some() || e.task_request.is_some() {
            return Err(differs("data"));
        }
        let pause = e.action == "agents.paused";
        // A pause without an end has no `until` at all: `Some(0)` would
        // sign the same bytes as `None`, so only one of them is canonical.
        if (!pause && e.until.is_some()) || e.until == Some(0) {
            return Err(differs("end"));
        }
        let at = e
            .decided_at
            .ok_or_else(|| tampered(format!("event {seq} ({}): no time", e.action)))?;
        let until = e.until.unwrap_or(0);
        let ok = agent::verify_pause(
            self.account,
            &PauseToSign {
                account: self.account_id,
                scope: e.agent_id.map_or(PauseScope::All, PauseScope::Agent),
                pause,
                at_ms: u64::try_from(at).map_err(|_| differs("time"))?,
                until_ms: u64::try_from(until).map_err(|_| differs("end"))?,
            },
            signature,
        )
        .is_ok();
        if !ok {
            return Err(tampered(format!(
                "event {seq} ({}): the account's signature does not verify",
                e.action
            )));
        }
        if self
            .pause_clock
            .get(&e.agent_id)
            .is_some_and(|&last| at <= last)
        {
            return Err(tampered(format!(
                "event {seq} ({}) is not later than the last pause or resume of the same agents: \
                 a decision was replayed",
                e.action
            )));
        }
        self.pause_clock.insert(e.agent_id, at);
        if pause {
            self.paused.insert(e.agent_id, until);
        } else {
            self.paused.remove(&e.agent_id);
        }
        self.report.account_signatures += 1;
        Ok(())
    }

    /// An egress pin (spec §13.13): the account's signature over the
    /// agent, the time and the canonical networks the event says, a time
    /// later than the last pin of the same agent, and nothing else
    /// claimed.
    fn egress_signature(&mut self, entry: &Entry, signature: &Signature) -> AuditResult<()> {
        let e = &entry.event;
        let seq = entry.seq;
        let differs = |what: &str| {
            tampered(format!(
                "event {seq} ({}): the {what} differs from what the account signed",
                e.action
            ))
        };
        if e.item_id.is_some()
            || e.permission.is_some()
            || e.domain.is_some()
            || e.method.is_some()
            || e.path.is_some()
            || e.vault_id.is_some()
            || e.project_id.is_some()
            || !e.attachments.is_empty()
        {
            return Err(differs("target"));
        }
        if e.reason.is_some()
            || e.signed.is_some()
            || e.task_request.is_some()
            || e.outcome.is_some()
            || e.task_id.is_some()
            || e.approval_id.is_some()
            || e.lease_until.is_some()
            || e.until.is_some()
        {
            return Err(differs("data"));
        }
        let agent_id = e.agent_id.ok_or_else(|| differs("agent"))?;
        let at = e.decided_at.ok_or_else(|| differs("time"))?;
        let network_texts = e.networks.as_ref().ok_or_else(|| differs("networks"))?;
        if network_texts.len() > agent::MAX_EGRESS_NETWORKS {
            return Err(differs("networks"));
        }
        let networks: Vec<agent::EgressNetwork> = network_texts
            .iter()
            .map(|network| network.parse())
            .collect::<Result<_, _>>()
            .map_err(|_| differs("networks"))?;
        agent::validate_egress_networks(&networks).map_err(|_| differs("networks"))?;
        let ok = agent::verify_egress(
            self.account,
            self.account_id,
            agent_id,
            u64::try_from(at).map_err(|_| differs("time"))?,
            &networks,
            signature,
        )
        .is_ok();
        if !ok {
            return Err(tampered(format!(
                "event {seq} ({}): the account's signature does not verify",
                e.action
            )));
        }
        if self
            .egress_clock
            .get(&agent_id)
            .is_some_and(|&last| at <= last)
        {
            return Err(tampered(format!(
                "event {seq} ({}) is not later than the last egress pin of the same agent: a decision was replayed",
                e.action
            )));
        }
        self.egress_clock.insert(agent_id, at);
        self.report.egress_pins.retain(|pin| pin.agent != agent_id);
        if !networks.is_empty() {
            self.report.egress_pins.push(AgentEgressPin {
                agent: agent_id,
                networks: networks.iter().map(ToString::to_string).collect(),
                at,
                seq,
            });
        }
        self.report.account_signatures += 1;
        Ok(())
    }

    /// A step of a sandbox's life (ADR 0036 E3.3), its body already
    /// checked: an issue of a new sandbox; a claim or an end only of a
    /// sandbox the same proxy issued earlier in the chain, each once, and
    /// `theft` or `released` only after its claim. An issue or a claim
    /// while the proxy or the issuer was paused is a warning, like an
    /// allowed access.
    fn sandbox_step(&mut self, entry: &Entry, route: AgentRoute) -> AuditResult<()> {
        let e = &entry.event;
        let seq = entry.seq;
        let fail = |what: &str| tampered(format!("event {seq} ({}) {what}", e.action));
        let proof = e
            .agent_proof
            .as_ref()
            .ok_or_else(|| fail("lacks the proxy's signed request"))?;
        let proxy = e.agent_id.ok_or_else(|| fail("names no proxy"))?;
        let body = proof
            .body
            .as_ref()
            .ok_or_else(|| fail("lacks the body the proxy signed"))?;
        let issuer = match route {
            AgentRoute::SandboxStoreReset => {
                return self.store_reset(entry, proxy, body.as_bytes());
            }
            AgentRoute::SandboxIssue => {
                let req: SandboxIssue = parse_body(entry, body.as_bytes())?;
                if self.sandboxes.contains_key(&req.sandbox_id) {
                    return Err(fail("issues a sandbox already issued"));
                }
                self.sandboxes.insert(
                    req.sandbox_id,
                    SandboxSeen {
                        proxy,
                        issuer: req.issuer_id,
                        expires_at: req.expires_at,
                        claimed: false,
                        ended: false,
                        revoked_at: Vec::new(),
                        checked: self.vouched.contains(&proxy),
                        issued_seq: seq,
                        label: req.label,
                        profiles: req.profiles,
                        issued_at: e.at,
                        claimed_at: None,
                        end: None,
                        attached: Vec::new(),
                    },
                );
                req.issuer_id
            }
            _ => {
                let suffix = if route == AgentRoute::SandboxClaim {
                    "/claimed"
                } else {
                    "/revoked"
                };
                let id: SandboxId = path_id(&proof.path, "/v1/agent/sandboxes/", suffix)
                    .ok_or_else(|| fail("names no sandbox"))?;
                let seen = self
                    .sandboxes
                    .get_mut(&id)
                    .filter(|s| s.proxy == proxy)
                    .ok_or_else(|| fail("names no sandbox that proxy issued earlier in the log"))?;
                if seen.ended {
                    return Err(fail("comes after the sandbox's end"));
                }
                if route == AgentRoute::SandboxClaim {
                    if seen.claimed {
                        return Err(fail("claims a sandbox claimed before"));
                    }
                    seen.claimed = true;
                    seen.claimed_at = Some(e.at);
                    if !seen.revoked_at.is_empty() {
                        let issuer = seen.issuer;
                        self.report.warnings.push(format!(
                            "event {seq} ({}): sandbox {id} was claimed after the person \
                             revoked it",
                            e.action
                        ));
                        return self.held_step(entry, proxy, issuer);
                    }
                } else {
                    let req = parse_end(entry, body.as_bytes())?;
                    if req.reason.needs_claim() && !seen.claimed {
                        return Err(fail("ends with a reason only a claimed sandbox has"));
                    }
                    // `person` answers a revocation of this sandbox by the
                    // person, earlier in the chain, with its `at`.
                    if let (SandboxEnd::Person, Some(at)) = (req.reason, req.at)
                        && !seen.revoked_at.contains(&at)
                    {
                        return Err(fail(
                            "answers no revocation by the person of that sandbox earlier in \
                             the log",
                        ));
                    }
                    seen.ended = true;
                    seen.end = Some((req.reason, e.at));
                    return Ok(());
                }
                seen.issuer
            }
        };
        self.held_step(entry, proxy, issuer)
    }

    /// A proxy's new store (spec §13.12): an epoch that proxy never named
    /// before in the chain, which becomes its current one. Only a proxy
    /// whose signature was checked gets a current epoch in the report:
    /// the device checks heartbeats with the key a grant vouched for.
    fn store_reset(&mut self, entry: &Entry, proxy: AgentId, body: &[u8]) -> AuditResult<()> {
        let req: SandboxStoreReset = parse_body(entry, body)?;
        let epoch = req.store_epoch.as_bytes().to_vec();
        if !self.store_epochs.insert((proxy, epoch)) {
            return Err(tampered(format!(
                "event {} ({}) starts a store epoch that proxy started before",
                entry.seq, entry.event.action
            )));
        }
        // The server refuses every signed request of a paused proxy but
        // `me` (ADR 0033 §7.4), so an honest chain has no reset then.
        let at = entry.event.at;
        let held = [None, Some(proxy)].into_iter().any(|scope| {
            self.paused
                .get(&scope)
                .is_some_and(|&until| until == 0 || at < until)
        });
        if held {
            self.report.warnings.push(format!(
                "event {} ({}): proxy {proxy} was paused",
                entry.seq, entry.event.action
            ));
        }
        let current = &mut self.report.store_epochs;
        current.retain(|s| s.proxy != proxy);
        if self.vouched.contains(&proxy) {
            current.push(StoreEpoch {
                proxy,
                store_epoch: req.store_epoch,
                seq: entry.seq,
            });
        }
        Ok(())
    }

    /// Warns of a sandbox's issue or claim while the proxy or the issuer
    /// was paused.
    fn held_step(&mut self, entry: &Entry, proxy: AgentId, issuer: AgentId) -> AuditResult<()> {
        let e = &entry.event;
        let held = [None, Some(proxy), Some(issuer)].into_iter().any(|scope| {
            self.paused
                .get(&scope)
                .is_some_and(|&until| until == 0 || e.at < until)
        });
        if held {
            self.report.warnings.push(format!(
                "event {} ({}): the proxy or the issuer {issuer} was paused",
                entry.seq, e.action
            ));
        }
        Ok(())
    }

    /// A private bridge's attach or conflict, as the proxy reported it (ADR
    /// 0058 §2.3, §7), its body already checked against the event: the
    /// bridge must be one of the proxy's grant in force (the latest one the
    /// account's signature vouches for). An attach must also carry the
    /// bridge's own signature, by the identity that grant names, for this
    /// account and proxy, close to when it was logged, for targets the grant
    /// lists, and with a nonce no earlier attach of that bridge used. A step
    /// while the proxy or the bridge was paused, or after the bridge's
    /// revocation, is a warning: the server refuses both.
    fn bridge_step(&mut self, entry: &Entry, route: AgentRoute) -> AuditResult<()> {
        let e = &entry.event;
        let seq = entry.seq;
        let fail = |what: &str| tampered(format!("event {seq} ({}) {what}", e.action));
        let proxy = e.agent_id.ok_or_else(|| fail("names no proxy"))?;
        let bridge = e.bridge_id.ok_or_else(|| fail("names no bridge"))?;
        let body = e
            .agent_proof
            .as_ref()
            .and_then(|p| p.body.as_ref())
            .ok_or_else(|| fail("lacks the body the proxy signed"))?;
        let attach = if route == AgentRoute::BridgeConnected {
            let req: BridgeAttachedRequest = parse_body(entry, body.as_bytes())?;
            let at = u64::try_from(e.at).unwrap_or(0);
            if !req.attach.fresh_at(at) {
                return Err(fail(
                    "was logged more than 5 minutes from when the bridge signed its attach",
                ));
            }
            if !self
                .attach_nonces
                .insert((bridge, req.attach.nonce.as_bytes().to_vec()))
            {
                return Err(fail("reports an attach an earlier event already reported"));
            }
            Some(req)
        } else {
            None
        };
        // An unlisted proxy was warned about: nothing it signed, its grant
        // included, can be checked.
        if !self.vouched.contains(&proxy) {
            return Ok(());
        }
        let listed = self
            .bridges_of
            .get(&proxy)
            .and_then(|bridges| bridges.iter().find(|b| b.agent_id == bridge))
            .ok_or_else(|| fail("names a bridge that proxy's grant does not list"))?;
        if let Some(req) = attach {
            let identity = PublicIdentity::decode(listed.public_identity.as_bytes())
                .map_err(|_| fail("names a bridge whose identity in the grant is unreadable"))?;
            req.verify(&identity, self.account_id, proxy)
                .map_err(|_| fail("carries an attach the bridge did not sign for this proxy"))?;
            // At least one the grant lists (ADR 0058 §2.3 step 3): the
            // proxy serves only those.
            if !listed.serves_any(&req.attach.targets) {
                return Err(fail(
                    "names no target that proxy's grant lists for the bridge",
                ));
            }
            self.report.agent_signatures += 1;
        }
        let held = [None, Some(proxy), Some(bridge)].into_iter().any(|scope| {
            self.paused
                .get(&scope)
                .is_some_and(|&until| until == 0 || e.at < until)
        });
        if held && route == AgentRoute::BridgeConnected {
            self.report.warnings.push(format!(
                "event {seq} ({}): the proxy or the bridge {bridge} was paused",
                e.action
            ));
        }
        if route == AgentRoute::BridgeConnected && self.revoked.contains_key(&bridge) {
            self.report.warnings.push(format!(
                "event {seq} ({}): bridge {bridge} attached after its revocation",
                e.action
            ));
        }
        Ok(())
    }

    /// Remembers an allowed `rotate.started` (its body already checked).
    fn change_started(&mut self, entry: &Entry) -> AuditResult<()> {
        let e = &entry.event;
        if e.outcome.as_deref() != Some("allow") {
            return Ok(());
        }
        // `rotate` only passes inside a task (ADR 0021 §5).
        match (e.agent_id, e.task_id, e.item_id, e.domain.clone()) {
            (Some(agent), Some(task), Some(item), Some(host)) => {
                self.rotations.insert((agent, task, item, host));
                Ok(())
            }
            _ => Err(tampered(format!(
                "event {} ({}) lets a change start without its task, item or host",
                entry.seq, e.action
            ))),
        }
    }

    /// A step of a change (the agent's confirm or cancel, or the person's
    /// decision): its agent, item and host, and its task when it names
    /// one, must be those of an allowed `rotate.started` before it. The
    /// host is not in what the agent signs for these steps; this is what
    /// backs it.
    fn started_change(&self, entry: &Entry) -> AuditResult<()> {
        let e = &entry.event;
        let found = match (e.agent_id, e.item_id, e.domain.as_deref()) {
            (Some(agent), Some(item), Some(host)) => match e.task_id {
                Some(task) => self
                    .rotations
                    .contains(&(agent, task, item, host.to_owned())),
                // An agent's step the gate refused may name no task.
                None => {
                    e.actor == ActorKind::Agent
                        && e.outcome.as_deref() != Some("allow")
                        && self
                            .rotations
                            .iter()
                            .any(|(a, _, i, h)| *a == agent && *i == item && h == host)
                }
            },
            _ => false,
        };
        if found {
            Ok(())
        } else {
            Err(tampered(format!(
                "event {} ({}) names no change started earlier in the log by that agent, task, item and host",
                entry.seq, e.action
            )))
        }
    }

    /// Whether a pause of `scope` (or of every agent) was in force at the
    /// event's server time in this pass over the chain.
    fn paused_at(&self, scope: Option<AgentId>, at: i64) -> bool {
        [None, scope].into_iter().any(|scope| {
            self.paused
                .get(&scope)
                .is_some_and(|&until| until == 0 || at < until)
        })
    }

    /// ADR 0059 §4–§5: an access's caller and OAuth-refresh claim are not
    /// metadata the server may invent. They must be backed by the proxy's
    /// latest signed grant in the chain, and an allowed caller access inside
    /// that caller's pause is impossible on a server that enforced the lock.
    fn access_grant_rules(&self, entry: &Entry, req: &AccessRequest) -> AuditResult<()> {
        let e = &entry.event;
        let seq = entry.seq;
        let fail = |what: &str| tampered(format!("event {seq} ({}) {what}", e.action));
        let agent = e.agent_id.ok_or_else(|| fail("names no agent"))?;
        if !self.vouched.contains(&agent) {
            return Ok(());
        }
        let profiles = self
            .profiles_of
            .get(&agent)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        if let Some(caller_id) = req.caller {
            let callers = self
                .callers_of
                .get(&agent)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let caller = callers
                .iter()
                .find(|c| c.agent_id == caller_id)
                .ok_or_else(|| fail("names a caller the proxy's signed grant does not list"))?;
            let item = req
                .item_id
                .ok_or_else(|| fail("names a caller without an item"))?;
            let may_use = profiles
                .iter()
                .filter(|p| p.item_id == Some(item))
                .any(|p| caller.profiles.contains(&p.name));
            if !may_use {
                return Err(fail(
                    "names a caller whose signed grant does not cover this profile",
                ));
            }
            if e.outcome.as_deref() == Some("allow") && self.paused_at(Some(caller_id), e.at) {
                return Err(fail("allowed a caller access after that caller was paused"));
            }
        }
        if req.claims.oauth_refresh {
            let item = req
                .item_id
                .ok_or_else(|| fail("refreshes without an item"))?;
            let oauth = profiles
                .iter()
                .find(|p| p.item_id == Some(item))
                .and_then(|p| p.oauth.as_ref())
                .ok_or_else(|| fail("refreshes an item its proxy's grant does not cover"))?;
            let endpoint = klav_core::model::oauth::parse_oauth_token_url(&oauth.token_url)
                .ok_or_else(|| fail("has an unreadable signed OAuth token_url"))?;
            let klav_core::model::oauth::OAuthTokenUrl::Https { host, port, path } = endpoint
            else {
                return Err(fail("refreshes a bridge OAuth token endpoint directly"));
            };
            let domain = req
                .claims
                .domain
                .as_deref()
                .ok_or_else(|| fail("refresh names no host"))?;
            let claimed = klav_proto::agent::oauth_refresh_host_port(domain);
            if req.permission != Permission::Proxy
                || req.claims.method.as_deref() != Some("POST")
                || claimed != Some((host, port))
                || req.claims.path.as_deref() != Some(path.as_str())
            {
                return Err(fail("does not match the signed OAuth token_url"));
            }
        }
        Ok(())
    }

    /// ADR 0059 §3.3: OAuth state writes must come from the proxy whose
    /// signed grant covers that item with an OAuth profile, never inside the
    /// proxy's pause.
    fn oauth_state_grant_rules(&self, entry: &Entry, route: AgentRoute) -> AuditResult<()> {
        if !matches!(route, AgentRoute::OAuthCommit | AgentRoute::OAuthReauth) {
            return Ok(());
        }
        let e = &entry.event;
        let seq = entry.seq;
        let fail = |what: &str| tampered(format!("event {seq} ({}) {what}", e.action));
        let agent = e.agent_id.ok_or_else(|| fail("names no agent"))?;
        if !self.vouched.contains(&agent) {
            return Ok(());
        }
        let item = e.item_id.ok_or_else(|| fail("names no item"))?;
        let covered = self.profiles_of.get(&agent).is_some_and(|profiles| {
            profiles
                .iter()
                .any(|p| p.item_id == Some(item) && p.oauth.is_some())
        });
        if !covered {
            return Err(fail(
                "comes from an agent whose signed grant has no OAuth profile for the item",
            ));
        }
        if self.paused_at(Some(agent), e.at) {
            return Err(fail("was logged after its proxy was paused"));
        }
        Ok(())
    }

    /// Checks that an agent's signed request backs the event.
    fn agent_proof(&mut self, entry: &Entry, route: AgentRoute) -> AuditResult<()> {
        let e = &entry.event;
        let seq = entry.seq;
        let proof = e.agent_proof.as_ref().ok_or_else(|| {
            tampered(format!(
                "event {seq} ({}) lacks the agent's signed request",
                e.action
            ))
        })?;
        let agent = e
            .agent_id
            .ok_or_else(|| tampered(format!("event {seq} has a proof but no agent")))?;
        check_route(entry, proof, route)?;
        let digest: [u8; 32] = proof
            .body_digest
            .as_bytes()
            .try_into()
            .map_err(|_| tampered(format!("event {seq}: bad body digest")))?;
        let nonce: [u8; 16] = proof
            .nonce
            .as_bytes()
            .try_into()
            .map_err(|_| tampered(format!("event {seq}: bad nonce")))?;
        let signature =
            sig(&proof.signature).ok_or_else(|| tampered(format!("event {seq}: bad signature")))?;
        match &proof.body {
            Some(body) => {
                if agent::body_digest(body.as_bytes()) != digest {
                    return Err(tampered(format!("event {seq}: body and digest differ")));
                }
                check_body(entry, route, body.as_bytes())?;
            }
            None if route.needs_body() => {
                return Err(tampered(format!(
                    "event {seq} ({}) lacks the body the agent signed",
                    e.action
                )));
            }
            None => check_fields_without_body(entry, route)?,
        }
        // T25: one request, one event; signed close to when it was logged.
        if !self.nonces.insert((agent, nonce)) {
            return Err(tampered(format!(
                "event {seq}: the agent's request was already used by an earlier event"
            )));
        }
        if !signed_near(proof.timestamp, e.at) {
            return Err(tampered(format!(
                "event {seq}: the agent signed its request too far from when it was logged"
            )));
        }
        if !self.vouched.contains(&agent) {
            if self.listed.contains_key(&agent) {
                return Err(tampered(format!(
                    "event {seq}: no grant in the chain vouches for agent {agent}'s key"
                )));
            }
            self.unlisted(agent);
            return Ok(());
        }
        let public = self
            .listed
            .get(&agent)
            .ok_or_else(|| tampered(format!("event {seq}: unknown agent {agent}")))?;
        agent::verify_request(
            public,
            &SignedRequest {
                agent,
                method: &proof.method,
                path: &proof.path,
                timestamp_ms: u64::try_from(proof.timestamp).unwrap_or(0),
                nonce: &nonce,
                body_digest: &digest,
            },
            &signature,
        )
        .map_err(|_| {
            tampered(format!(
                "event {seq}: the agent's signature does not verify"
            ))
        })?;
        if route == AgentRoute::Access
            && let Some(body) = &proof.body
        {
            let req: AccessRequest = parse_body(entry, body.as_bytes())?;
            self.access_grant_rules(entry, &req)?;
        }
        self.oauth_state_grant_rules(entry, route)?;
        self.report.agent_signatures += 1;
        Ok(())
    }

    /// Checks the account signature an event must carry, and that what the
    /// event says comes from the signed bytes.
    fn account_signature(&mut self, entry: &Entry) -> AuditResult<()> {
        let e = &entry.event;
        let seq = entry.seq;
        let signature = e.account_signature.as_ref().ok_or_else(|| {
            tampered(format!(
                "event {seq} ({}) lacks the account's signature",
                e.action
            ))
        })?;
        let signature =
            sig(signature).ok_or_else(|| tampered(format!("event {seq}: bad signature")))?;
        if matches!(e.action.as_str(), "agents.paused" | "agents.resumed") {
            return self.pause_signature(entry, &signature);
        }
        if e.action == "agent.egress_pinned" {
            return self.egress_signature(entry, &signature);
        }
        if e.action == "sandbox.revoke_requested" {
            return self.revoke_signature(entry, &signature);
        }
        if e.action == "secret_request.decided" {
            return self.secret_request_decision_signature(entry, &signature);
        }
        let agent_id = e
            .agent_id
            .ok_or_else(|| tampered(format!("event {seq}: no agent")))?;
        let differs = |what: &str| {
            tampered(format!(
                "event {seq} ({}): the {what} differs from what the account signed",
                e.action
            ))
        };
        let signed = || {
            e.signed
                .as_ref()
                .ok_or_else(|| tampered(format!("event {seq}: signature without data")))
        };
        let decided_at = || u64::try_from(e.decided_at.unwrap_or(0)).unwrap_or(0);
        if e.action != "approval.decided"
            && (e.item_id.is_some()
                || e.permission.is_some()
                || e.domain.is_some()
                || e.method.is_some()
                || e.path.is_some())
        {
            return Err(differs("target"));
        }
        if e.reason.is_some() && e.action != "approval.decided" {
            return Err(differs("reason"));
        }
        if e.action != "task.decided" && e.task_request.is_some() {
            return Err(differs("task request"));
        }
        if matches!(e.action.as_str(), "agent.revoked" | "task.ended") && e.signed.is_some() {
            return Err(differs("data"));
        }
        let ok = match e.action.as_str() {
            "agent.granted" => {
                let signed = signed()?;
                let payload: GrantPayload = serde_json::from_slice(signed.as_bytes())
                    .map_err(|_| tampered(format!("event {seq}: the grant is not readable")))?;
                if payload.account_id != self.account_id || payload.agent_id != agent_id {
                    return Err(differs("agent"));
                }
                let Some(public) = self.listed.get(&agent_id) else {
                    // The grant's signature covers the agent's key; without
                    // it nothing can be checked, and nothing is vouched.
                    self.unlisted(agent_id);
                    return Ok(());
                };
                let ok = agent::verify_grant(
                    self.account,
                    &GrantToSign {
                        account: self.account_id,
                        agent: agent_id,
                        agent_public: public,
                        payload: signed.as_bytes(),
                    },
                    &signature,
                )
                .is_ok();
                if ok {
                    self.vouched.insert(agent_id);
                    self.bridges_of.insert(agent_id, payload.bridges);
                    self.profiles_of.insert(agent_id, payload.profiles);
                    self.callers_of.insert(agent_id, payload.callers);
                }
                ok
            }
            "approval.decided" => {
                let approval = e
                    .approval_id
                    .ok_or_else(|| tampered(format!("event {seq}: no approval")))?;
                let signed = signed()?;
                let request: ApprovalRequest =
                    serde_json::from_slice(signed.as_bytes()).map_err(|_| {
                        tampered(format!("event {seq}: the approval request is not readable"))
                    })?;
                if request.approval_id != approval || request.agent_id != agent_id {
                    return Err(differs("approval"));
                }
                if e.vault_id != Some(request.vault_id)
                    || e.project_id != Some(request.project_id)
                    || e.item_id != request.item_id
                {
                    return Err(differs("item"));
                }
                if e.permission != Some(request.permission) {
                    return Err(differs("permission"));
                }
                if e.reason.as_ref().is_some_and(|r| *r != request.reason) {
                    return Err(differs("reason"));
                }
                if e.domain.is_some() && e.domain != request.claims.domain {
                    return Err(differs("host"));
                }
                if e.method.is_some() && e.method != request.claims.method {
                    return Err(differs("method"));
                }
                if e.path.is_some() && e.path != request.claims.path {
                    return Err(differs("path"));
                }
                // ADR 0049 §5.4 (T260): the server refuses a tool or a
                // caller outside its grammar before it stores the request.
                if !crate::agents::approval_mcp_ok(&request) {
                    return Err(tampered(format!(
                        "event {seq}: the approval request names an MCP tool or caller the server never accepts"
                    )));
                }
                // ADR 0052 §3: a handshake only in its grammar.
                if !crate::agents::upgrade_fields_ok(
                    request.permission,
                    &request.claims,
                    request
                        .caller
                        .as_ref()
                        .and_then(|c| c.local_client.as_deref()),
                ) {
                    return Err(tampered(format!(
                        "event {seq}: the approval request names a protocol upgrade the server never accepts"
                    )));
                }
                // ADR 0052 §9.6: Postgres claims only in their grammar,
                // never for a local client, and a lease never on a class
                // that always asks (`admin`, `unknown`, §13 #11).
                if !crate::agents::pg_fields_ok(
                    request.permission,
                    &request.claims,
                    request
                        .caller
                        .as_ref()
                        .and_then(|c| c.local_client.as_deref()),
                ) {
                    return Err(tampered(format!(
                        "event {seq}: the approval request names Postgres claims the server never accepts"
                    )));
                }
                let approve = e.outcome.as_deref() == Some("approve");
                if approve
                    && e.lease_until.unwrap_or(0) != 0
                    && matches!(
                        request.claims.pg_class,
                        Some(
                            klav_core::policy::SqlClass::Admin
                                | klav_core::policy::SqlClass::Unknown
                        )
                    )
                {
                    return Err(tampered(format!(
                        "event {seq}: a lease on a Postgres statement of a class that always asks"
                    )));
                }
                let ok = agent::verify_approval(
                    self.account,
                    &ApprovalToSign {
                        approval,
                        agent: agent_id,
                        request: signed.as_bytes(),
                        approve,
                        lease_until_ms: u64::try_from(e.lease_until.unwrap_or(0)).unwrap_or(0),
                        decided_at_ms: decided_at(),
                    },
                    &signature,
                )
                .is_ok();
                if ok && approve && !request.items.is_empty() {
                    self.bundles.insert(
                        approval,
                        (agent_id, request.permission, request.item_id, request.items),
                    );
                }
                ok
            }
            "task.decided" => {
                let task = e
                    .task_id
                    .ok_or_else(|| tampered(format!("event {seq}: no task")))?;
                let request = e
                    .task_request
                    .as_ref()
                    .ok_or_else(|| tampered(format!("event {seq}: no task request")))?;
                agent::verify_task_decision(
                    self.account,
                    &TaskDecisionToSign {
                        task,
                        agent: agent_id,
                        request: request.as_bytes(),
                        decision: signed()?.as_bytes(),
                        approve: e.outcome.as_deref() == Some("approve"),
                        decided_at_ms: decided_at(),
                    },
                    &signature,
                )
                .is_ok()
            }
            "task.ended" => {
                let task = e
                    .task_id
                    .ok_or_else(|| tampered(format!("event {seq}: no task")))?;
                agent::verify_task_end(
                    self.account,
                    self.account_id,
                    task,
                    agent_id,
                    decided_at(),
                    &signature,
                )
                .is_ok()
            }
            "agent.revoked" => agent::verify_revocation(
                self.account,
                self.account_id,
                agent_id,
                decided_at(),
                &signature,
            )
            .is_ok(),
            other => {
                return Err(tampered(format!(
                    "event {seq}: no rule for the account's signature on {other}"
                )));
            }
        };
        if !ok {
            return Err(tampered(format!(
                "event {seq} ({}): the account's signature does not verify",
                e.action
            )));
        }
        if e.action == "agent.revoked" {
            self.revoked.entry(agent_id).or_insert((seq, e.at));
        }
        self.report.account_signatures += 1;
        Ok(())
    }

    /// A person's decision on a secret request (ADR 0046, spec §13.14): the
    /// account's signature over `(account_id, request_id, agent_id,
    /// proposal_digest, decision, decided_at_ms)` and event fields matching the
    /// signed [`SecretRequestDecision`].
    fn secret_request_decision_signature(
        &mut self,
        entry: &Entry,
        signature: &Signature,
    ) -> AuditResult<()> {
        let e = &entry.event;
        let seq = entry.seq;
        let differs = |what: &str| {
            tampered(format!(
                "event {seq} ({}): the {what} differs from what the account signed",
                e.action
            ))
        };
        if e.permission.is_some()
            || e.domain.is_some()
            || e.method.is_some()
            || e.path.is_some()
            || e.reason.is_some()
            || e.task_id.is_some()
            || e.approval_id.is_some()
            || e.lease_until.is_some()
            || e.task_request.is_some()
            || !e.attachments.is_empty()
        {
            return Err(differs("data"));
        }
        let request = e
            .secret_request_id
            .ok_or_else(|| tampered(format!("event {seq}: no secret request")))?;
        let agent = e
            .agent_id
            .ok_or_else(|| tampered(format!("event {seq}: no agent")))?;
        let digest: [u8; 32] = e
            .proposal_digest
            .as_ref()
            .and_then(|d| d.as_bytes().try_into().ok())
            .ok_or_else(|| tampered(format!("event {seq}: bad proposal digest")))?;
        let signed = e
            .signed
            .as_ref()
            .ok_or_else(|| tampered(format!("event {seq}: signature without data")))?;
        let decided_at = e
            .decided_at
            .and_then(|t| u64::try_from(t).ok())
            .ok_or_else(|| tampered(format!("event {seq}: no decided_at")))?;
        let decision: SecretRequestDecision =
            serde_json::from_slice(signed.as_bytes()).map_err(|_| {
                tampered(format!(
                    "event {seq}: the secret request decision is not readable"
                ))
            })?;
        // A sandbox's request (ADR 0053 §3.2, §5): `in_grant: false`, and
        // `attach_sandbox` only equal to the sandbox its created event
        // named. A decision whose request names no sandbox in the chain
        // can't attach one.
        let sandbox = self.sandbox_requests.get(&request).copied();
        decision
            .validate_for(sandbox.map(|(s, _)| s))
            .map_err(|_| differs("decision"))?;
        if decision.request_id != request
            || decision.agent_id != agent
            || sandbox.is_some_and(|(_, proxy)| proxy != agent)
        {
            return Err(differs("secret request"));
        }
        if e.outcome.as_deref() != Some(decision.status.as_str()) {
            return Err(differs("outcome"));
        }
        if e.vault_id != decision.vault_id
            || e.project_id != decision.project_id
            || e.item_id != decision.item_id
        {
            return Err(differs("target"));
        }
        let ok = agent::verify_secret_request_decision(
            self.account,
            &SecretRequestDecisionToSign {
                request,
                agent,
                proposal_digest: &digest,
                decision: signed.as_bytes(),
                decided_at_ms: decided_at,
            },
            signature,
        )
        .is_ok();
        if !ok {
            return Err(tampered(format!(
                "event {seq} ({}): the account's signature does not verify",
                e.action
            )));
        }
        if let (Some(attach), Some(profile)) = (decision.attach_sandbox, decision.proxy_profile)
            && let Some(seen) = self.sandboxes.get_mut(&attach)
        {
            if seen.ended {
                self.report.warnings.push(format!(
                    "event {seq} ({}): a profile was attached to sandbox {attach} after its end",
                    e.action
                ));
            }
            seen.attached.push(AttachedProfile {
                profile,
                request_id: request,
            });
        }
        self.report.account_signatures += 1;
        Ok(())
    }
}

/// The signed method and route must be the action's (ADR 0030 §4.3); the
/// item or task in the route must be the event's.
fn check_route(entry: &Entry, proof: &AgentProof, route: AgentRoute) -> AuditResult<()> {
    let e = &entry.event;
    let ok = route.matches(e, proof);
    if ok {
        Ok(())
    } else {
        Err(tampered(format!(
            "event {} ({}): the agent signed `{} {}`, not this action",
            entry.seq, e.action, proof.method, proof.path
        )))
    }
}

fn parse_body<T: DeserializeOwned>(entry: &Entry, body: &[u8]) -> AuditResult<T> {
    serde_json::from_slice(body).map_err(|_| {
        tampered(format!(
            "event {} ({}): the signed body is not the action's request",
            entry.seq, entry.event.action
        ))
    })
}

/// The body of a `sandbox.revoked`: `at` with `person`, and only with it
/// (anything else is not a request of this action).
fn parse_end(entry: &Entry, body: &[u8]) -> AuditResult<SandboxRevoked> {
    let req: SandboxRevoked = parse_body(entry, body)?;
    // The person's reasons only as an object: the server refuses the array
    // form serde also reads (older reasons keep what earlier verifiers took).
    let person = matches!(req.reason, SandboxEnd::Person | SandboxEnd::PersonLocal);
    if req.check_format().is_err() || (person && !is_json_object(body)) {
        return parse_body::<SandboxRevoked>(entry, b"");
    }
    Ok(req)
}

/// The permission each item-writing action implies.
fn route_permission(route: AgentRoute) -> Option<Permission> {
    match route {
        AgentRoute::Create => Some(Permission::Create),
        AgentRoute::Update => Some(Permission::Update),
        AgentRoute::Trash => Some(Permission::Delete),
        AgentRoute::RotateStart | AgentRoute::RotateFinish => Some(Permission::Rotate),
        AgentRoute::Access
        | AgentRoute::TaskRequest
        | AgentRoute::TaskEnd
        | AgentRoute::Ask
        | AgentRoute::SandboxIssue
        | AgentRoute::SandboxClaim
        | AgentRoute::SandboxRevoke
        | AgentRoute::SandboxStoreReset
        | AgentRoute::SecretRequestCreate
        | AgentRoute::BridgeConnected
        | AgentRoute::BridgeConflict
        | AgentRoute::OAuthCommit
        | AgentRoute::OAuthReauth => None,
    }
}

/// A bridge report says nothing but its proxy and its bridge; the rest of
/// what the proxy signed (and, in an attach, what the bridge signed) stays
/// in the body, which must be in its format (ADR 0058 §2.3).
fn check_bridge_body(entry: &Entry, route: AgentRoute, body: &[u8]) -> AuditResult<()> {
    let e = &entry.event;
    let differs = |what: &str| {
        tampered(format!(
            "event {} ({}): the {what} differs from what the proxy signed",
            entry.seq, e.action
        ))
    };
    if e.item_id.is_some()
        || e.vault_id.is_some()
        || e.project_id.is_some()
        || e.permission.is_some()
        || e.domain.is_some()
        || e.method.is_some()
        || e.path.is_some()
        || e.bridge_target.is_some()
        || !e.attachments.is_empty()
    {
        return Err(differs("target"));
    }
    if e.reason.is_some()
        || e.outcome.is_some()
        || e.task_id.is_some()
        || e.approval_id.is_some()
        || e.lease_until.is_some()
        || e.decided_at.is_some()
    {
        return Err(differs("data"));
    }
    // Only as an object: serde also reads a struct from an array, which is
    // not the body the server takes.
    let body = if is_json_object(body) { body } else { b"" };
    let bridge = if route == AgentRoute::BridgeConnected {
        let req: BridgeAttachedRequest = parse_body(entry, body)?;
        req.check_format().map_err(|_| differs("attach"))?;
        req.attach.bridge_agent_id
    } else {
        let req: BridgeConflictRequest = parse_body(entry, body)?;
        req.check_format().map_err(|_| differs("conflict"))?;
        req.bridge_agent_id
    };
    if e.bridge_id != Some(bridge) {
        return Err(differs("bridge"));
    }
    Ok(())
}

/// A sandbox event says nothing but its proxy and, in an end, the reason
/// it signed; the rest of what the proxy signed stays in the body.
fn check_sandbox_body(entry: &Entry, route: AgentRoute, body: &[u8]) -> AuditResult<()> {
    let e = &entry.event;
    let differs = |what: &str| {
        tampered(format!(
            "event {} ({}): the {what} differs from what the proxy signed",
            entry.seq, e.action
        ))
    };
    if e.item_id.is_some()
        || e.vault_id.is_some()
        || e.project_id.is_some()
        || e.permission.is_some()
        || e.domain.is_some()
        || e.method.is_some()
        || e.path.is_some()
        || !e.attachments.is_empty()
    {
        return Err(differs("target"));
    }
    if e.reason.is_some()
        || e.task_id.is_some()
        || e.approval_id.is_some()
        || e.lease_until.is_some()
        || e.decided_at.is_some()
    {
        return Err(differs("data"));
    }
    let outcome = match route {
        AgentRoute::SandboxIssue => {
            let req: SandboxIssue = parse_body(entry, body)?;
            let proxy = e.agent_id.ok_or_else(|| differs("proxy"))?;
            req.check_format(proxy).map_err(|_| differs("sandbox"))?;
            None
        }
        AgentRoute::SandboxClaim => {
            let req: SandboxClaimed = parse_body(entry, body)?;
            if req.channel_key_sha256.as_bytes().len() != CHANNEL_KEY_DIGEST_LEN {
                return Err(differs("channel key"));
            }
            None
        }
        AgentRoute::SandboxStoreReset => {
            // Only as an object (spec §13.12): serde also reads the struct
            // from an array, which is not the body `{store_epoch}`.
            let body = if is_json_object(body) { body } else { b"" };
            let req: SandboxStoreReset = parse_body(entry, body)?;
            req.check_format().map_err(|_| differs("store epoch"))?;
            None
        }
        _ => Some(parse_end(entry, body)?.reason.as_str()),
    };
    if e.outcome.as_deref() != outcome {
        return Err(differs("reason"));
    }
    Ok(())
}

/// An event whose signed body carries MCP fields the server refuses before
/// it logs anything (ADR 0049 §5.4).
fn mcp_refused(entry: &Entry) -> AuditError {
    tampered(format!(
        "event {} ({}): the signed body names an MCP tool or caller the server never accepts",
        entry.seq, entry.event.action
    ))
}

/// ADR 0052 §9.6: the server refuses `pg_*` claims out of their grammar
/// (and on every route but `access`) before it logs.
fn pg_refused(entry: &Entry) -> AuditError {
    tampered(format!(
        "event {} ({}): the signed body names Postgres claims the server never accepts",
        entry.seq, entry.event.action
    ))
}

fn upgrade_refused(entry: &Entry) -> AuditError {
    tampered(format!(
        "event {} ({}): the signed body names a protocol upgrade the server never accepts",
        entry.seq, entry.event.action
    ))
}

/// Claims on a route that is not `access`: the server refuses MCP claims
/// and a protocol upgrade (ADR 0052 §3) on every one of them
/// (`check_claims`).
fn no_mcp_claims(entry: &Entry, claims: &klav_proto::agent::Claims) -> AuditResult<()> {
    if claims.mcp_tool.is_some() || claims.mcp_args.is_some() {
        return Err(mcp_refused(entry));
    }
    if claims.upgrade.is_some() {
        return Err(upgrade_refused(entry));
    }
    if claims.uses_pg() {
        return Err(pg_refused(entry));
    }
    // Bridge claims only on a credential-less `access` (ADR 0058 §3.3),
    // which the server refuses on every route before it logs.
    if claims.uses_bridge() {
        return Err(tampered(format!(
            "event {} ({}): bridge claims on a route that never takes them",
            entry.seq, entry.event.action
        )));
    }
    Ok(())
}

/// OAuth state events name only their item's place. Everything else the
/// proxy signed stays in the body, which must be in its format (ADR 0059
/// §3.3); the server never sees the token inside the sealed blob.
fn check_oauth_body(entry: &Entry, route: AgentRoute, body: &[u8]) -> AuditResult<()> {
    let e = &entry.event;
    let differs = |what: &str| {
        tampered(format!(
            "event {} ({}): the {what} differs from what the proxy signed",
            entry.seq, e.action
        ))
    };
    if e.item_id.is_none() || e.vault_id.is_none() || e.project_id.is_none() {
        return Err(differs("target"));
    }
    if e.permission.is_some()
        || e.reason.is_some()
        || e.outcome.is_some()
        || e.domain.is_some()
        || e.method.is_some()
        || e.path.is_some()
        || !e.attachments.is_empty()
        || e.task_id.is_some()
        || e.approval_id.is_some()
        || e.lease_until.is_some()
        || e.decided_at.is_some()
    {
        return Err(differs("data"));
    }
    // Only as an object: the server takes JSON objects on these routes.
    let body = if is_json_object(body) { body } else { b"" };
    if route == AgentRoute::OAuthCommit {
        let req: OAuthCommitRequest = parse_body(entry, body)?;
        let blob = req.blob.as_bytes();
        let header = klav_core::crypto::encoding::Kind::OAuthTokenState.header();
        if blob.len() <= klav_core::crypto::oauth::TOKEN_STATE_BLOB_OVERHEAD
            || blob.len()
                > klav_core::crypto::oauth::TOKEN_STATE_BLOB_OVERHEAD
                    + klav_core::crypto::oauth::MAX_TOKEN_STATE
            || !blob.starts_with(&header)
        {
            return Err(differs("token state blob"));
        }
    } else {
        let _: OAuthReauthRequiredRequest = parse_body(entry, body)?;
    }
    Ok(())
}

/// What the event says must be what the agent signed (ADR 0030 §4.4).
fn check_body(entry: &Entry, route: AgentRoute, body: &[u8]) -> AuditResult<()> {
    if route.is_sandbox() {
        return check_sandbox_body(entry, route, body);
    }
    if route.is_bridge() {
        return check_bridge_body(entry, route, body);
    }
    let e = &entry.event;
    let differs = |what: &str| {
        tampered(format!(
            "event {} ({}): the {what} differs from what the agent signed",
            entry.seq, e.action
        ))
    };
    // The HTTP target of a `proxy` access (ADR 0036 §2), as signed; no
    // other route carries one.
    let mut http: (Option<String>, Option<String>) = (None, None);
    // (item, permission, reason, host) as signed.
    let (item, permission, reason, domain): (Option<ItemId>, _, String, Option<String>) =
        match route {
            AgentRoute::Access => {
                let req: AccessRequest = parse_body(entry, body)?;
                // The MCP gateway's fields (ADR 0049 §5.4, T260): the
                // server refuses them out of their grammars before it logs.
                if !crate::agents::mcp_fields_ok(
                    req.permission,
                    &req.claims,
                    req.local_client.as_deref(),
                    req.sandbox,
                ) {
                    return Err(mcp_refused(entry));
                }
                // A WebSocket tunnel's handshake (ADR 0052 §3): the
                // server refuses it out of its grammar before it logs.
                if !crate::agents::upgrade_fields_ok(
                    req.permission,
                    &req.claims,
                    req.local_client.as_deref(),
                ) {
                    return Err(upgrade_refused(entry));
                }
                // The Postgres proxy's claims (ADR 0052 §9.6): the server
                // refuses them out of their grammar before it logs.
                if !crate::agents::pg_fields_ok(
                    req.permission,
                    &req.claims,
                    req.local_client.as_deref(),
                ) {
                    return Err(pg_refused(entry));
                }
                // The server refuses a sandbox on anything but `proxy`
                // before it logs (ADR 0036 E3.3).
                if req.sandbox.is_some() && req.permission != Permission::Proxy {
                    return Err(tampered(format!(
                        "event {} ({}): a sandbox on an access that is not proxy",
                        entry.seq, e.action
                    )));
                }
                // ADR 0058 §3.3: an item and no bridge claims, or no item
                // and a private bridge's credential-less `proxy` call that
                // names its bridge and target (`target_shape_ok`); the
                // server refuses every other shape before it logs.
                if !req.target_shape_ok() {
                    return Err(tampered(format!(
                        "event {} ({}): an access without an item that is not a credential-less bridge call, or with an item and bridge claims, which the server never logs",
                        entry.seq, e.action
                    )));
                }
                if e.bridge_id != req.claims.bridge_id
                    || e.bridge_target != req.claims.bridge_target
                {
                    return Err(differs("bridge"));
                }
                // No item, so no vault, project, attachment, approval or
                // task either.
                if req.item_id.is_none()
                    && (e.vault_id.is_some()
                        || e.project_id.is_some()
                        || !e.attachments.is_empty()
                        || e.approval_id.is_some()
                        || e.task_id.is_some())
                {
                    return Err(differs("target"));
                }
                http = (req.claims.method, req.claims.path);
                (
                    req.item_id,
                    Some(req.permission),
                    req.reason,
                    req.claims.domain,
                )
            }
            AgentRoute::Create => {
                let req: AgentCreateItem = parse_body(entry, body)?;
                no_mcp_claims(entry, &req.claims)?;
                if e.vault_id != Some(req.vault_id) || e.project_id != Some(req.item.project_id) {
                    return Err(differs("project"));
                }
                // The new item's ID is the agent's; the event may name it.
                let item = e.item_id.and(Some(req.item.id));
                (item, route_permission(route), req.reason, req.claims.domain)
            }
            AgentRoute::Update => {
                let req: AgentUpdateItem = parse_body(entry, body)?;
                no_mcp_claims(entry, &req.claims)?;
                (
                    e.item_id,
                    route_permission(route),
                    req.reason,
                    req.claims.domain,
                )
            }
            AgentRoute::Trash => {
                let req: AgentTrashItem = parse_body(entry, body)?;
                no_mcp_claims(entry, &req.claims)?;
                (
                    e.item_id,
                    route_permission(route),
                    req.reason,
                    req.claims.domain,
                )
            }
            AgentRoute::TaskRequest => {
                let req: TaskRequest = parse_body(entry, body)?;
                (None, None, req.reason, None)
            }
            AgentRoute::TaskEnd => {
                let req: AgentEndTask = parse_body(entry, body)?;
                (None, None, req.reason, None)
            }
            AgentRoute::RotateStart => {
                let req: AgentRotateStart = parse_body(entry, body)?;
                no_mcp_claims(entry, &req.claims)?;
                if req.task_id.is_some() && e.task_id.is_some() && req.task_id != e.task_id {
                    return Err(differs("task"));
                }
                (
                    Some(req.item_id),
                    route_permission(route),
                    req.reason,
                    // The server logs the host normalized.
                    req.claims.domain.as_deref().and_then(normalize_host),
                )
            }
            AgentRoute::RotateFinish => {
                let req: AgentRotateFinish = parse_body(entry, body)?;
                // The host is not signed here: `started_change` backs it.
                (
                    Some(req.item_id),
                    route_permission(route),
                    req.reason,
                    e.domain.clone(),
                )
            }
            AgentRoute::Ask => {
                let req: AgentAsk = parse_body(entry, body)?;
                no_mcp_claims(entry, &req.claims)?;
                if !matches!(
                    req.permission,
                    Permission::Create | Permission::Update | Permission::Delete
                ) {
                    return Err(differs("permission"));
                }
                if e.vault_id != Some(req.vault_id) || e.project_id != Some(req.project_id) {
                    return Err(differs("project"));
                }
                (
                    req.item_id,
                    Some(req.permission),
                    req.reason,
                    req.claims.domain,
                )
            }
            AgentRoute::SandboxIssue
            | AgentRoute::SandboxClaim
            | AgentRoute::SandboxRevoke
            | AgentRoute::SandboxStoreReset => {
                return check_sandbox_body(entry, route, body);
            }
            AgentRoute::BridgeConnected | AgentRoute::BridgeConflict => {
                return check_bridge_body(entry, route, body);
            }
            AgentRoute::OAuthCommit | AgentRoute::OAuthReauth => {
                return check_oauth_body(entry, route, body);
            }
            AgentRoute::SecretRequestCreate => {
                let req: CreateSecretRequest = parse_body(entry, body)?;
                // A request for a sandbox (ADR 0053 §3.2): the event names
                // the sandbox the proxy signed, and only that one.
                if req.sandbox != e.sandbox_id {
                    return Err(differs("sandbox"));
                }
                if e.secret_request_id != Some(req.id)
                    || e.proposal_digest.as_ref() != Some(&req.proposal_digest)
                {
                    return Err(differs("secret request"));
                }
                (req.target_item_id, None, req.reason, None)
            }
        };
    if e.item_id != item {
        return Err(differs("item"));
    }
    if e.permission != permission {
        return Err(differs("permission"));
    }
    if e.reason.as_deref() != Some(reason.trim()) {
        return Err(differs("reason"));
    }
    if e.domain != domain {
        return Err(differs("host"));
    }
    if e.method != http.0 {
        return Err(differs("method"));
    }
    if e.path != http.1 {
        return Err(differs("path"));
    }
    Ok(())
}

/// An item write whose body was too large to keep: the route still fixes
/// the item and the permission; the reason and host stay unchecked.
fn check_fields_without_body(entry: &Entry, route: AgentRoute) -> AuditResult<()> {
    let e = &entry.event;
    if matches!(route, AgentRoute::OAuthCommit | AgentRoute::OAuthReauth) {
        if e.item_id.is_none()
            || e.vault_id.is_none()
            || e.project_id.is_none()
            || e.permission.is_some()
            || e.reason.is_some()
            || e.outcome.is_some()
            || e.domain.is_some()
            || e.method.is_some()
            || e.path.is_some()
            || !e.attachments.is_empty()
        {
            return Err(tampered(format!(
                "event {} ({}): invalid OAuth state metadata",
                entry.seq, e.action
            )));
        }
        return Ok(());
    }
    if route == AgentRoute::SecretRequestCreate {
        let digest_ok = e
            .proposal_digest
            .as_ref()
            .is_some_and(|d| d.as_bytes().len() == 32);
        if e.secret_request_id.is_none()
            || !digest_ok
            || e.permission.is_some()
            || e.method.is_some()
            || e.path.is_some()
        {
            return Err(tampered(format!(
                "event {} ({}): invalid secret request metadata",
                entry.seq, e.action
            )));
        }
        return Ok(());
    }
    let item_ok = match route {
        AgentRoute::Create => true,
        // `check_route` tied the item to the signed route.
        _ => e.item_id.is_some(),
    };
    if !item_ok || e.permission != route_permission(route) || e.method.is_some() || e.path.is_some()
    {
        return Err(tampered(format!(
            "event {} ({}): the permission differs from what the agent signed",
            entry.seq, e.action
        )));
    }
    Ok(())
}

/// Verifies the chain, its signatures and the heads. Pure: no I/O.
///
/// `agents` are the identities the server lists; one is used only after a
/// grant in the chain vouches for it. A chain event of an agent the server
/// does not list is a warning in the report, not an error.
pub fn verify(
    account_id: AccountId,
    account: &PublicIdentity,
    agents: &HashMap<AgentId, PublicIdentity>,
    entries: &[Entry],
    heads: &[(Pin, Signature)],
    pin: Option<Pin>,
) -> ClientResult<VerifyReport> {
    verify_chain(account_id, account, agents, entries, heads, pin).map_err(ClientError::from)
}

/// [`verify`], telling a chain that does not verify by its type.
fn verify_chain(
    account_id: AccountId,
    account: &PublicIdentity,
    agents: &HashMap<AgentId, PublicIdentity>,
    entries: &[Entry],
    heads: &[(Pin, Signature)],
    pin: Option<Pin>,
) -> AuditResult<VerifyReport> {
    let mut v = Verifier {
        account_id,
        account,
        listed: agents,
        vouched: HashSet::new(),
        nonces: HashSet::new(),
        warned: HashSet::new(),
        rotations: HashSet::new(),
        pause_clock: HashMap::new(),
        egress_clock: HashMap::new(),
        sandboxes: HashMap::new(),
        sandbox_requests: HashMap::new(),
        revoke_clock: HashMap::new(),
        store_epochs: HashSet::new(),
        paused: HashMap::new(),
        revoked: HashMap::new(),
        bundles: HashMap::new(),
        bridges_of: HashMap::new(),
        profiles_of: HashMap::new(),
        callers_of: HashMap::new(),
        attach_nonces: HashSet::new(),
        report: VerifyReport::default(),
    };
    let mut previous = GENESIS;
    let mut hashes = Vec::with_capacity(entries.len());
    for (i, entry) in entries.iter().enumerate() {
        let expected = u64::try_from(i + 1).unwrap_or(u64::MAX);
        if entry.seq != expected || entry.event.seq != expected {
            return Err(tampered(format!(
                "events are missing or out of order at {expected}"
            )));
        }
        let hash = chain_hash(entry.seq, &previous, &entry.bytes);
        if hash != entry.hash {
            return Err(tampered(format!(
                "event {} does not match its hash: it was altered",
                entry.seq
            )));
        }
        v.event(entry)?;
        previous = hash;
        hashes.push(hash);
    }
    let mut report = v.report;
    report.events = u64::try_from(entries.len()).unwrap_or(0);
    let mut seen: Vec<(SandboxId, SandboxSeen)> =
        v.sandboxes.into_iter().filter(|(_, s)| s.checked).collect();
    seen.sort_by_key(|(_, s)| s.issued_seq);
    let revoked = v.revoked;
    report.sandboxes = seen
        .into_iter()
        .map(|(sandbox_id, s)| SandboxRecord {
            proxy_revoked_at: revoked
                .get(&s.proxy)
                .filter(|(seq, _)| *seq > s.issued_seq)
                .map(|(_, at)| *at),
            sandbox_id,
            proxy: s.proxy,
            issuer: s.issuer,
            label: s.label,
            profiles: s.profiles,
            issued_at: s.issued_at,
            expires_at: s.expires_at,
            claimed_at: s.claimed_at,
            end: s.end,
            revoked_by_person_at: s.revoked_at.iter().copied().max(),
            attached: s.attached,
        })
        .collect();
    let at = |seq: u64| -> Option<[u8; 32]> {
        usize::try_from(seq)
            .ok()
            .and_then(|s| s.checked_sub(1))
            .and_then(|i| hashes.get(i).copied())
    };
    for (head, signature) in heads {
        verify_head(account, account_id, head.seq, &head.hash, signature).map_err(|_| {
            tampered(format!(
                "the head at {} is not signed by the account",
                head.seq
            ))
        })?;
        match at(head.seq) {
            Some(h) if h == head.hash => report.heads += 1,
            Some(_) => {
                return Err(tampered(format!(
                    "the chain was rewritten before position {} (a signed head no longer matches)",
                    head.seq
                )));
            }
            None => {
                return Err(tampered(format!(
                    "the chain was truncated: a signed head is at {} but it ends at {}",
                    head.seq, report.events
                )));
            }
        }
    }
    if let Some(pin) = pin {
        match at(pin.seq) {
            Some(h) if h == pin.hash => {}
            Some(_) => {
                return Err(tampered(format!(
                    "the chain changed before position {}, which this device verified",
                    pin.seq
                )));
            }
            None => {
                return Err(tampered(format!(
                    "the chain is shorter ({}) than when this device verified it ({})",
                    report.events, pin.seq
                )));
            }
        }
    }
    Ok(report)
}

/// Takes one page of `GET /v1/audit?after=`: it must start at `after + 1`
/// and have no gaps (ADR 0030 §4.7). Returns the entries and whether the
/// chain is complete; a page that stops short of `head_seq` without any
/// entry is an error, never a reason to ask again.
fn accept_page(after: u64, page: AuditPage) -> AuditResult<(Vec<Entry>, bool)> {
    if page.entries.is_empty() {
        if page.head_seq > after {
            return Err(tampered(format!(
                "the server stopped at {after} but says the chain goes to {}",
                page.head_seq
            )));
        }
        return Ok((Vec::new(), true));
    }
    let mut last = after;
    let mut entries = Vec::with_capacity(page.entries.len());
    for entry in page.entries {
        let expected = last
            .checked_add(1)
            .ok_or_else(|| tampered("bad position".into()))?;
        if entry.seq != expected {
            return Err(tampered(format!(
                "the server sent event {} where {expected} was due",
                entry.seq
            )));
        }
        last = entry.seq;
        entries.push(parse_entry(entry)?);
    }
    if last > page.head_seq {
        return Err(tampered(format!(
            "event {last} is past the advertised head {}",
            page.head_seq
        )));
    }
    Ok((entries, last == page.head_seq))
}

/// One stored event as the server (or this device's copy) holds it.
fn parse_entry(entry: AuditEntry) -> AuditResult<Entry> {
    let hash: [u8; 32] = entry
        .hash
        .as_bytes()
        .try_into()
        .map_err(|_| tampered(format!("event {}: bad hash", entry.seq)))?;
    let event: AuditEvent = serde_json::from_slice(entry.event.as_bytes())
        .map_err(|e| tampered(format!("event {}: {e}", entry.seq)))?;
    Ok(Entry {
        seq: entry.seq,
        bytes: entry.event.into_bytes(),
        hash,
        event,
    })
}

/// Adds one page of `GET /v1/audit?after=` to `chain`, this device's copy
/// (ADR 0033 §8.4). Returns whether the chain is complete.
///
/// The copy holds the server to what it already sent, as a pinned head
/// does: an event this device has must come back as it was (the first
/// request overlaps the copy by one event, and each hash covers every event
/// before it, so a rewrite of anything earlier shows there), a new one must
/// follow the copy's last hash, and the server's chain cannot end before
/// the copy does.
fn extend_chain(chain: &mut Arc<Vec<Entry>>, after: u64, page: AuditPage) -> AuditResult<bool> {
    let head = page.head_seq;
    let (entries, done) = accept_page(after, page)?;
    let have = chain.last().map_or(0, |e| e.seq);
    if head < have {
        return Err(tampered(format!(
            "the server's chain ends at {head}, but this device already downloaded {have} events: it was truncated"
        )));
    }
    for entry in entries {
        if entry.seq <= have {
            let mine = usize::try_from(entry.seq)
                .ok()
                .and_then(|s| s.checked_sub(1))
                .and_then(|i| chain.get(i));
            if mine.is_none_or(|m| m.hash != entry.hash || m.bytes != entry.bytes) {
                return Err(tampered(format!(
                    "event {} is not what the server sent this device before: the chain was rewritten",
                    entry.seq
                )));
            }
            continue;
        }
        let previous = chain.last().map_or(GENESIS, |e| e.hash);
        if chain_hash(entry.seq, &previous, &entry.bytes) != entry.hash {
            return Err(tampered(format!(
                "event {} does not follow the chain this device downloaded: it was rewritten or altered",
                entry.seq
            )));
        }
        Arc::make_mut(chain).push(entry);
    }
    Ok(done)
}

/// Whether `chain` still reaches the head this device verified: a chain
/// rebuilt from the server (no copy here, or one that did not open) must
/// be as long and have the same hash there, or the views would mark the
/// server's new events as verified (ADR 0033 §8.4).
fn reaches_pin(chain: &[Entry], pin: Option<Pin>) -> AuditResult<()> {
    let Some(pin) = pin.filter(|p| p.seq > 0) else {
        return Ok(());
    };
    let at = usize::try_from(pin.seq - 1).ok().and_then(|i| chain.get(i));
    match at {
        None => Err(tampered(format!(
            "the server's chain ends at {}, but this device verified it up to {}: it was truncated",
            chain.last().map_or(0, |e| e.seq),
            pin.seq
        ))),
        Some(e) if e.seq != pin.seq || e.hash != pin.hash => Err(tampered(format!(
            "event {} is not the one this device verified: the chain was rewritten",
            pin.seq
        ))),
        Some(_) => Ok(()),
    }
}

/// `$KLAV_HOME/audit-chain.bin`: the chain this device downloaded (ADR
/// 0033 §8.4), so the views ask only for what is new. Sealed with the
/// local key (spec §12.2, purpose `audit`); removed with the account.
pub(crate) const CHAIN_FILE: &str = "audit-chain.bin";
/// The purpose of [`CHAIN_FILE`]'s sealing (spec §12.2).
const PURPOSE_CHAIN: &str = "audit";
/// Format of [`CHAIN_FILE`]'s contents.
const CHAIN_VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
struct ChainFile {
    v: u32,
    account_id: AccountId,
    entries: Vec<AuditEntry>,
}

/// Where this device stands on the audit log (ADR 0033 §8.1: «Verified
/// up to event #1234»).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainStatus {
    /// The last event this device downloaded (0: none yet).
    pub events: u64,
    /// The last event this device verified (`klav log verify`), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified: Option<u64>,
}

impl ChainStatus {
    /// Downloaded events after the last verified one.
    #[must_use]
    pub fn unverified(&self) -> u64 {
        self.events.saturating_sub(self.verified.unwrap_or(0))
    }
}

/// Whether `server`, a whole chain just downloaded, still has every event
/// of this device's copy `mine` as it was: none rewritten, and not shorter.
fn holds_copy(mine: &[Entry], server: &[Entry]) -> AuditResult<()> {
    if let Some(last) = mine.last()
        && server.len() < mine.len()
    {
        return Err(tampered(format!(
            "the server's chain ends at {}, but this device already downloaded {} events: it was truncated",
            server.len(),
            last.seq
        )));
    }
    match mine
        .iter()
        .zip(server)
        .find(|(m, s)| m.seq != s.seq || m.hash != s.hash)
    {
        Some((m, _)) => Err(tampered(format!(
            "event {} is not what the server sent this device before: the chain was rewritten",
            m.seq
        ))),
        None => Ok(()),
    }
}

/// What a report says when the audit log could not be read (`why`): a
/// server whose chain no longer matches this device's copy, say. `what`
/// is what the report still shows, which does not depend on the log
/// (the revocation, the grant's projects, a task's card).
pub(crate) fn log_unreadable(what: &str, why: &ClientError) -> String {
    let fix = match why {
        ClientError::Security(_) => {
            " It may be tampering: check the server. If it was restored from a backup you trust, \
             `klav log reset` makes this device accept the chain it has now."
        }
        _ => "",
    };
    format!("{what} without the audit log: {why}.{fix}")
}

/// `klav log reset` (ADR 0033 §8.4): removes this device's copy of the
/// audit log ([`CHAIN_FILE`]) and the head it verified ([`PIN_FILE`]) from
/// `home`, and says which were there. Needs no network and no unlocked
/// account. It is a decision of trust, for a server restored from a backup
/// the person trusts: from then on this device takes the chain the server
/// has as the good one, the views download it again, and the next `klav
/// log verify` starts over from it, saying so. An unlocked session also
/// keeps the copy in memory: forget it there with
/// [`Unlocked::forget_audit_copy`] (`klavd` does).
pub fn forget_audit_copy(home: &crate::Home) -> ClientResult<Vec<&'static str>> {
    let mut removed = Vec::new();
    for name in [CHAIN_FILE, PIN_FILE] {
        match std::fs::remove_file(home.file(name)) {
            Ok(()) => removed.push(name),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(removed)
}

/// What `audit-head.json` holds on this device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StoredPin {
    Missing,
    Unreadable,
    File(PinFile),
}

/// The head this device pinned for `account`, and why there is none to
/// hold the chain against when there are events (ADR 0030 §4.8). A file
/// without an account comes from before the account was recorded and is
/// taken as this account's (it is rewritten with it); one of another
/// account is ignored.
fn choose_pin(
    account: AccountId,
    stored: StoredPin,
    events: bool,
) -> (Option<Pin>, Option<Unpinned>) {
    match stored {
        StoredPin::File(p) if p.account_id.is_none_or(|a| a == account) => (
            Some(Pin {
                seq: p.seq,
                hash: p.hash,
            }),
            None,
        ),
        StoredPin::File(_) => (None, events.then_some(Unpinned::OtherAccount)),
        StoredPin::Unreadable => (None, events.then_some(Unpinned::Unreadable)),
        StoredPin::Missing => (None, events.then_some(Unpinned::Missing)),
    }
}

/// An event ready to show.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogLine {
    /// Position.
    pub seq: u64,
    /// Time (Unix ms).
    pub at: i64,
    /// `you`, or the agent's name. Tell them apart by [`Self::by_agent`],
    /// never by this text: an agent may be called `you`.
    pub actor: String,
    /// An agent wrote the event (its actor kind is `agent`), not the
    /// person. Absent from an older `klavd`'s answers: `false`.
    #[serde(default)]
    pub by_agent: bool,
    /// The agent involved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<AgentId>,
    /// The name of the agent in `agent_id`, as the server lists it: who an
    /// action of the person, such as an `agent.granted`, was for. Absent
    /// when the server no longer lists it, and from an older `klavd`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_name: Option<String>,
    /// What happened.
    pub action: String,
    /// Permission used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission: Option<String>,
    /// Policy outcome or decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    /// Item reference (`klav://…`), if known on this device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item: Option<String>,
    /// Item ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_id: Option<ItemId>,
    /// Vault name, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<String>,
    /// The agent's reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Claimed host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Attachments delivered to the agent with this event (ADR 0016).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<klav_core::ids::AttachmentId>,
    /// The task this event belongs to (ADR 0021 §9).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<TaskId>,
    /// The approval used or decided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<klav_core::ids::ApprovalId>,
    /// In `agents.paused`: when the pause ends by itself (Unix ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<i64>,
    /// Alerts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alerts: Vec<String>,
    /// At or before the last event this device verified (`klav log
    /// verify`); a later one shows «not verified yet» (ADR 0033 §8.1).
    #[serde(default)]
    pub verified: bool,
    /// The MCP tool a proxied call named, according to the MCP server, as
    /// the proxy signed it (ADR 0049 §6). Only in its grammar.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_tool: Option<String>,
    /// The local client a proxied call was for, according to the proxy,
    /// as it signed it (ADR 0049 §6). Only in its grammar.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_client: Option<String>,
    /// The sandbox a proxied call was for, according to the proxy, as it
    /// signed it (ADR 0049 §6): who called, where a local client is not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<klav_core::ids::SandboxId>,
    /// The WebSocket tunnel a proxied call opened (ADR 0052 §3), as the
    /// proxy signed it: only when its claims keep their rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<crate::agents::TunnelClaim>,
    /// The Postgres session or statement a proxied call named (ADR 0052
    /// §9.6), as the proxy signed it: database, class and verbs, never SQL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pg: Option<crate::pg_approval::PgClaim>,
}

/// The Postgres claims an `agent.access` event's signed body names (ADR
/// 0052 §9.6).
fn pg_of(e: &AuditEvent) -> Option<crate::pg_approval::PgClaim> {
    let body = e
        .agent_proof
        .as_ref()
        .filter(|_| e.action == "agent.access")
        .and_then(|p| p.body.as_ref())?;
    let req = serde_json::from_slice::<AccessRequest>(body.as_bytes()).ok()?;
    crate::pg_approval::pg_claim(req.permission, &req.claims, req.local_client.as_deref())
}

/// The tunnel an `agent.access` event's signed body names (ADR 0052 §3).
fn tunnel_of(e: &AuditEvent) -> Option<crate::agents::TunnelClaim> {
    let body = e
        .agent_proof
        .as_ref()
        .filter(|_| e.action == "agent.access")
        .and_then(|p| p.body.as_ref())?;
    let req = serde_json::from_slice::<AccessRequest>(body.as_bytes()).ok()?;
    crate::agents::tunnel_claim(req.permission, &req.claims, req.local_client.as_deref())
}

/// The sandbox an `agent.access` event's signed body names, when its MCP
/// fields keep their grammars (as [`mcp_of`]).
fn sandbox_of(e: &AuditEvent) -> Option<klav_core::ids::SandboxId> {
    let body = e
        .agent_proof
        .as_ref()
        .filter(|_| e.action == "agent.access")
        .and_then(|p| p.body.as_ref())?;
    serde_json::from_slice::<AccessRequest>(body.as_bytes())
        .ok()
        .filter(|req| {
            crate::agents::mcp_fields_ok(
                req.permission,
                &req.claims,
                req.local_client.as_deref(),
                req.sandbox,
            )
        })
        .and_then(|req| req.sandbox)
}

/// The MCP tool and local client an `agent.access` event's signed body
/// names (ADR 0049 §6), when both keep their grammars; nothing otherwise.
fn mcp_of(e: &AuditEvent) -> (Option<String>, Option<String>) {
    let Some(body) = e
        .agent_proof
        .as_ref()
        .filter(|_| e.action == "agent.access")
        .and_then(|p| p.body.as_ref())
    else {
        return (None, None);
    };
    match serde_json::from_slice::<AccessRequest>(body.as_bytes()) {
        Ok(req)
            if crate::agents::mcp_fields_ok(
                req.permission,
                &req.claims,
                req.local_client.as_deref(),
                req.sandbox,
            ) =>
        {
            (req.claims.mcp_tool, req.local_client)
        }
        _ => (None, None),
    }
}

/// Filters for [`Unlocked::audit_log`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LogFilter {
    /// An item (reference or query, resolved on this device).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item: Option<String>,
    /// An agent (name or ID).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// A vault (name or ID).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<String>,
    /// From this time (Unix ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<i64>,
    /// Until this time (Unix ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<i64>,
    /// Only events with alerts.
    #[serde(default)]
    pub alerts: bool,
    /// A task (ID, or a unique prefix of 6+ characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<String>,
    /// Only events with one of these permissions (ADR 0033 §8.1).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<Permission>,
    /// Only events with one of these outcomes: `allow`, `ask` and `deny`
    /// from the policy, `approve` and `deny` from a decision.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outcomes: Vec<String>,
    /// Only events whose item (its reference, with the title, resolved on
    /// this device), agent, reason or site contain this text, ignoring
    /// case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// At most this many events, the newest that pass the other filters.
    /// An older `klavd` ignores it: the caller cuts what it answers again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

impl LogFilter {
    /// Whether `line` passes the filters a [`LogLine`] carries
    /// (permission, outcome and text; not `limit`). The CLI applies them
    /// again to what an older `klavd`, which ignores them, answers.
    ///
    /// The text looks in the agent's name, not in the person's `you`: an
    /// event the person wrote does not match `you`. A line of an older
    /// `klavd` has no [`LogLine::by_agent`]; there, an actor other than
    /// `you` is an agent's name.
    #[must_use]
    pub fn keeps(&self, line: &LogLine) -> bool {
        let agent_name = (line.by_agent || line.actor != "you").then_some(line.actor.as_str());
        let permission_ok = self.permissions.is_empty()
            || line
                .permission
                .as_deref()
                .is_some_and(|p| self.permissions.iter().any(|w| permission_name(*w) == p));
        let outcome_ok = self.outcomes.is_empty()
            || line
                .outcome
                .as_deref()
                .is_some_and(|o| self.outcomes.iter().any(|w| w.eq_ignore_ascii_case(o)));
        let text_ok = self.text.as_deref().map(str::trim).is_none_or(|t| {
            let t = t.to_lowercase();
            t.is_empty()
                || [
                    agent_name,
                    line.item.as_deref(),
                    line.reason.as_deref(),
                    line.domain.as_deref(),
                ]
                .into_iter()
                .flatten()
                .any(|s| s.to_lowercase().contains(&t))
        });
        permission_ok && outcome_ok && text_ok
    }
}

/// `fill`, as the log writes a permission.
pub(crate) fn permission_name(p: Permission) -> String {
    serde_json::to_value(p)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// The task IDs in `entries` that `wanted` names: the ID itself or a
/// unique prefix of 6+ characters.
pub(crate) fn find_task_in(entries: &[Entry], wanted: &str) -> ClientResult<TaskId> {
    let wanted = wanted.trim();
    if let Ok(id) = wanted.parse::<TaskId>() {
        return Ok(id);
    }
    let mut found: Vec<TaskId> = entries
        .iter()
        .filter_map(|e| e.event.task_id)
        .filter(|id| wanted.len() >= 6 && id.to_string().starts_with(wanted))
        .collect();
    found.sort_unstable_by_key(|id| id.to_string());
    found.dedup();
    match found.as_slice() {
        [one] => Ok(*one),
        [] => Err(ClientError::NotFound(format!(
            "task {wanted:?} in the audit log"
        ))),
        _ => Err(ClientError::Ambiguous(format!(
            "several tasks start with {wanted:?}; use more of the ID"
        ))),
    }
}

/// A read tied to one session and one audit reset generation. Only a
/// handle to the session is borrowed. No guard or vault key travels with
/// a download (ADR 0066).
pub struct AuditRead<'a, S> {
    source: &'a S,
    pub(crate) verification: Arc<tokio::sync::Mutex<()>>,
}

impl<S: SessionRead> SessionRead for AuditRead<'_, S> {
    async fn read_session(&self) -> ClientResult<impl AsRef<Unlocked>> {
        let held = self.source.read_session().await?;
        if !Arc::ptr_eq(&self.verification, &held.as_ref().audit_verify) {
            return Err(ClientError::Invalid(
                "the audit log was reset during the request".into(),
            ));
        }
        Ok(held)
    }
}

impl<S: SessionRead> AuditRead<'_, S> {
    pub(crate) async fn get<T: DeserializeOwned>(&self, path: &str) -> ClientResult<T> {
        let res = self.request(Method::GET, path, &Body::Empty).await?;
        crate::api::json(res).await
    }

    /// The first page overlaps by one, even when nothing has changed.
    /// A later page may announce more events, never fewer.
    async fn download(
        &self,
        mut chain: Arc<Vec<Entry>>,
        mut after: u64,
    ) -> AuditResult<Arc<Vec<Entry>>> {
        let mut head = 0;
        loop {
            let page: AuditPage = self.get(&format!("/v1/audit?after={after}")).await?;
            if page.head_seq < head {
                return Err(tampered(format!(
                    "the chain was truncated while reading it (was {head}, now {})",
                    page.head_seq
                )));
            }
            head = page.head_seq;
            let next = page.entries.last().map_or(after, |e| e.seq);
            if extend_chain(&mut chain, after, page)? {
                return Ok(chain);
            }
            after = next;
        }
    }

    async fn entries(&self, mode: Download) -> AuditResult<Arc<Vec<Entry>>> {
        let (copy, pin) = {
            let held = self.read_session().await?;
            let u = held.as_ref();
            (
                u.cached_chain(),
                choose_pin(u.account.account_id, u.load_pin(), false).0,
            )
        };
        // The first verification needs the whole log, even if a view
        // already downloaded it. A restored copy can also lag its pin.
        if matches!(mode, Download::Full)
            || (matches!(mode, Download::Sandbox) && pin.is_none())
            || copy.is_empty()
            || reaches_pin(&copy, pin).is_err()
        {
            return self.download(Arc::default(), 0).await;
        }
        // A view can be ahead of the pin. Re-request all those events
        // too, comparing each one with the copy as its page comes in.
        let overlap = match mode {
            Download::Sandbox => pin.map_or(0, |p| p.seq),
            _ => copy.last().map_or(0, |e| e.seq),
        };
        let after = overlap.saturating_sub(1);
        match self.download(Arc::clone(&copy), after).await {
            Err(why @ AuditError::Tampered(_))
                if matches!(mode, Download::Sandbox) && after > 0 =>
            {
                // Check the full response against the original prefix. A
                // server that changes its story on retry still fails.
                if let Ok(full) = self.download(Arc::default(), 0).await {
                    holds_copy(&copy, &full)?;
                }
                Err(why)
            }
            result => result,
        }
    }

    pub(crate) async fn audit_entries(&self) -> ClientResult<Arc<Vec<Entry>>> {
        let chain = self.entries(Download::View).await?;
        self.read_session()
            .await?
            .as_ref()
            .keep_chain(&chain, Download::View)?;
        Ok(chain)
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Download {
    View,
    Sandbox,
    Full,
}

impl Unlocked {
    /// Bind an audit read to the session that admitted it. Reacquire
    /// through `source` only for local work and token renewal.
    pub fn audit_read<'a, S: SessionRead>(&self, source: &'a S) -> AuditRead<'a, S> {
        AuditRead {
            source,
            verification: Arc::clone(&self.audit_verify),
        }
    }

    /// Every event in order. Checks continuity and the pin (ADR 0033
    /// §8.4). Only verification and sandbox lists check signatures.
    pub async fn audit_entries(&self) -> ClientResult<Vec<Entry>> {
        self.audit_read(self)
            .audit_entries()
            .await
            .map(Arc::unwrap_or_clone)
    }

    fn warn_later(&self, warning: String) {
        self.delayed_warnings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(warning);
    }

    fn chain_path(&self) -> std::path::PathBuf {
        self.home.file(CHAIN_FILE)
    }

    /// This device's copy of the chain: in memory, or else from
    /// [`CHAIN_FILE`]. A copy of another account is none; one that does
    /// not open is none too, with a warning, and the chain is downloaded
    /// again (the pinned head still holds it to what was verified).
    fn cached_chain(&self) -> Arc<Vec<Entry>> {
        self.load_chain();
        self.audit_chain
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .unwrap_or_default()
    }

    /// Reads [`CHAIN_FILE`] into memory, unless the copy is there already.
    /// A file that is missing or does not open leaves none in memory (see
    /// [`Self::cached_chain`]), so the next view reads it again.
    fn load_chain(&self) {
        if self
            .audit_chain
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
        {
            return;
        }
        let blob = match std::fs::read(self.chain_path()) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(e) => {
                self.warn_later(format!(
                    "{CHAIN_FILE} cannot be read ({e}); downloading the audit log again"
                ));
                return;
            }
        };
        let read = open_local_data(&self.local_key, &self.ctx, PURPOSE_CHAIN, &blob)
            .map_err(|_| "it does not open".to_owned())
            .and_then(|json| serde_json::from_slice::<ChainFile>(&json).map_err(|e| e.to_string()))
            .and_then(|f| {
                if f.v != CHAIN_VERSION {
                    return Err(format!("version {}", f.v));
                }
                if f.account_id != self.account.account_id {
                    return Ok(Vec::new());
                }
                f.entries
                    .into_iter()
                    .map(|e| parse_entry(e).map_err(|e| ClientError::from(e).to_string()))
                    .collect()
            });
        match read {
            Ok(chain) => {
                // A view running beside this one may have kept a longer
                // copy since the check above: that one stays.
                self.audit_chain
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get_or_insert_with(|| Arc::new(chain));
            }
            Err(why) => self.warn_later(format!(
                "{CHAIN_FILE}: {why}; downloading the audit log again"
            )),
        }
    }

    /// Keeps `chain` as this device's copy, in memory and sealed on disk.
    /// A failed write is a warning: the views still work, downloading more.
    ///
    /// Each view loaded its starting copy before the download. Check
    /// against any newer copy and pin before committing to memory and
    /// disk together. An unchanged overlap needs no copy or disk write.
    fn keep_chain(&self, chain: &Arc<Vec<Entry>>, mode: Download) -> AuditResult<()> {
        let mut kept = self
            .audit_chain
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reaches_pin(
            chain,
            choose_pin(self.account.account_id, self.load_pin(), false).0,
        )?;
        if let Some(copy) = &*kept {
            if Arc::ptr_eq(copy, chain) {
                return Ok(());
            }
            // The download already had to reach its starting copy.
            // A concurrent view can have added more since then. Keep
            // that extension if both agree on the entire overlap.
            // A verifier about to sign must still reach the latest copy.
            if matches!(mode, Download::View) && copy.len() > chain.len() {
                return holds_copy(chain, copy);
            }
            holds_copy(copy, chain)?;
            if copy.len() == chain.len() {
                return Ok(());
            }
        }
        *kept = Some(Arc::clone(chain));
        let file = ChainFile {
            v: CHAIN_VERSION,
            account_id: self.account.account_id,
            entries: chain
                .iter()
                .map(|e| AuditEntry {
                    seq: e.seq,
                    event: Blob::new(e.bytes.clone()),
                    hash: Blob::new(e.hash.to_vec()),
                })
                .collect(),
        };
        let saved = serde_json::to_vec(&file)
            .map_err(|e| ClientError::Invalid(format!("audit chain: {e}")))
            .and_then(|json| {
                Ok(seal_local_data(
                    &self.local_key,
                    &self.ctx,
                    PURPOSE_CHAIN,
                    &json,
                )?)
            })
            .and_then(|blob| crate::home::write_private(&self.chain_path(), &blob));
        drop(kept);
        if let Err(e) = saved {
            self.warn_later(format!("cannot save {CHAIN_FILE}: {e}"));
        }
        Ok(())
    }

    /// The last event this device verified, if it pinned one for this
    /// account.
    fn verified_seq(&self) -> Option<u64> {
        choose_pin(self.account.account_id, self.load_pin(), false)
            .0
            .map(|p| p.seq)
    }

    /// [`forget_audit_copy`] for this session: also the copy in memory, so
    /// the next view downloads the chain again instead of holding the
    /// server to it.
    pub fn forget_audit_copy(&mut self) -> ClientResult<Vec<&'static str>> {
        self.audit_verify = Arc::default();
        *self
            .audit_chain
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        forget_audit_copy(&self.home)
    }

    /// How far this device downloaded and verified the log, without asking
    /// the server (ADR 0033 §8.1).
    pub fn audit_status(&self) -> ChainStatus {
        self.load_chain();
        let events = self
            .audit_chain
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(|c| c.last())
            .map_or(0, |e| e.seq);
        ChainStatus {
            events,
            verified: self.verified_seq(),
        }
    }

    fn pin_path(&self) -> std::path::PathBuf {
        self.home.file(PIN_FILE)
    }

    fn load_pin(&self) -> StoredPin {
        match std::fs::read(self.pin_path()) {
            Ok(text) => {
                serde_json::from_slice(&text).map_or(StoredPin::Unreadable, StoredPin::File)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => StoredPin::Missing,
            Err(_) => StoredPin::Unreadable,
        }
    }

    /// Whether this device already posted the head at `seq` with `hash`:
    /// its pinned head, which is written only once the server took the
    /// post. Posting an unchanged head on every verification (each sandbox
    /// list does one) matters to an older server: it stores every post and
    /// lists only the latest 100 heads of all the account's devices
    /// together (`GET /v1/audit/heads`), so the repeats would push the
    /// other devices' heads out of that window. A current server stores a
    /// head the device already posted only once, and lists each device's
    /// latest head besides the latest 100.
    fn posted_head(&self, seq: u64, hash: &[u8; 32]) -> bool {
        matches!(
            self.load_pin(),
            StoredPin::File(p)
                if p.account_id == Some(self.account.account_id) && p.seq == seq && p.hash == *hash
        )
    }

    /// Verifies the whole log (`klav log verify`) and signs its head.
    ///
    /// It downloads the whole chain again, as the server serves it now,
    /// and checks it from the first event with the rules of ADR 0030 §4.
    /// Then it holds it to this device's copy too ([`CHAIN_FILE`], which
    /// may go past the last verified head) and keeps it as the new copy.
    pub async fn verify_audit(&self) -> ClientResult<VerifyReport> {
        self.audit_read(self).verify_audit().await
    }

    /// The log, filtered and with names resolved on this device, newest first.
    pub async fn audit_log(&self, filter: &LogFilter) -> ClientResult<Vec<LogLine>> {
        self.audit_read(self).audit_log(filter).await
    }
}

impl<S: SessionRead> AuditRead<'_, S> {
    async fn agent_identities(&self) -> ClientResult<HashMap<AgentId, (String, PublicIdentity)>> {
        let list: klav_proto::agent::AgentList = self.get("/v1/agents").await?;
        list.agents
            .into_iter()
            .map(|a| {
                Ok((
                    a.id,
                    (
                        a.name,
                        PublicIdentity::decode(a.public_identity.as_bytes())?,
                    ),
                ))
            })
            .collect()
    }

    /// Re-download and verify the whole chain for an explicit check.
    pub async fn verify_audit(&self) -> ClientResult<VerifyReport> {
        let _one = self.verification.lock().await;
        Ok(self.verify_log(Download::Full, true).await?.0)
    }

    /// Replay every event even on a cache hit. The returned identities
    /// are the only ones the sandbox heartbeat may be checked against.
    pub(crate) async fn verify_log(
        &self,
        mode: Download,
        post: bool,
    ) -> AuditResult<(VerifyReport, HashMap<AgentId, (String, PublicIdentity)>)> {
        let entries = self.entries(mode).await?;
        let listed = self.agent_identities().await?;
        let agents: HashMap<AgentId, PublicIdentity> =
            listed.iter().map(|(id, (_, p))| (*id, p.clone())).collect();
        let heads: AuditHeads = self.get("/v1/audit/heads").await?;
        let heads: Vec<(Pin, Signature)> = heads
            .heads
            .iter()
            .map(|h| {
                Ok((
                    Pin {
                        seq: h.seq,
                        hash: h
                            .hash
                            .as_bytes()
                            .try_into()
                            .map_err(|_| tampered("bad head hash".into()))?,
                    },
                    sig(&h.signature).ok_or_else(|| tampered("bad head signature".into()))?,
                ))
            })
            .collect::<AuditResult<_>>()?;
        let (account, public, stored) = {
            let held = self.read_session().await?;
            let u = held.as_ref();
            (
                u.account.account_id,
                u.identity.public().clone(),
                u.load_pin(),
            )
        };
        let (pin, unpinned) = choose_pin(account, stored, !entries.is_empty());
        let mut report = verify_chain(account, &public, &agents, &entries, &heads, pin)?;
        report.warnings.extend(unpinned.map(Unpinned::warning));
        report.unpinned = unpinned;
        let signed = {
            let held = self.read_session().await?;
            let u = held.as_ref();
            u.keep_chain(&entries, mode)?;
            entries
                .last()
                .filter(|e| post && !u.posted_head(e.seq, &e.hash))
                .map(|last| {
                    let signature = sign_head(&u.identity, account, last.seq, &last.hash);
                    (
                        SignHead {
                            seq: last.seq,
                            hash: Blob::new(last.hash.to_vec()),
                            signature: Blob::new(signature.to_bytes().to_vec()),
                        },
                        PinFile {
                            account_id: Some(account),
                            seq: last.seq,
                            hash: last.hash,
                        },
                    )
                })
        };
        if let Some((head, pin)) = signed {
            let res = self
                .request(Method::POST, "/v1/audit/heads", &Body::json(&head)?)
                .await?;
            crate::api::empty(res).await?;
            let held = self.read_session().await?;
            let u = held.as_ref();
            reaches_pin(&entries, choose_pin(account, u.load_pin(), false).0)?;
            let json = serde_json::to_vec(&pin)
                .map_err(|e| ClientError::Invalid(format!("audit pin: {e}")))?;
            crate::home::write_private(&u.pin_path(), &json)?;
        }
        if post {
            report.signed_head = entries.last().map(|last| last.seq);
        }
        Ok((report, listed))
    }

    /// A filtered view, resolving names after the network reads.
    pub async fn audit_log(&self, filter: &LogFilter) -> ClientResult<Vec<LogLine>> {
        let entries = self.audit_entries().await?;
        let agents = self.agent_names().await?;
        self.read_session()
            .await?
            .as_ref()
            .log_lines(&entries, &agents, filter)
    }

    /// The agents the server lists, by ID, with their names.
    pub(crate) async fn agent_names(&self) -> ClientResult<HashMap<AgentId, String>> {
        Ok(self
            .agent_identities()
            .await?
            .into_iter()
            .map(|(id, (name, _))| (id, name))
            .collect())
    }
}

impl Unlocked {
    /// [`Self::audit_log`] over `entries`, already downloaded.
    pub(crate) fn log_lines(
        &self,
        entries: &[Entry],
        agents: &HashMap<AgentId, String>,
        filter: &LogFilter,
    ) -> ClientResult<Vec<LogLine>> {
        let verified = self.verified_seq().unwrap_or(0);
        let agent = match &filter.agent {
            Some(wanted) => {
                let found: Vec<AgentId> = agents
                    .iter()
                    .filter(|(id, name)| {
                        id.to_string() == *wanted || name.eq_ignore_ascii_case(wanted)
                    })
                    .map(|(id, _)| *id)
                    .collect();
                if found.is_empty() {
                    return Err(ClientError::NotFound(format!("agent {wanted:?}")));
                }
                Some(found)
            }
            None => None,
        };
        let item = filter
            .item
            .as_deref()
            .map(|i| {
                if let Ok(id) = i.parse::<ItemId>() {
                    Ok(id)
                } else {
                    self.find_item(i).map(|l| l.item)
                }
            })
            .transpose()?;
        let vault = filter
            .vault
            .as_deref()
            .map(|v| self.find_vault(v))
            .transpose()?;
        let task = filter
            .task
            .as_deref()
            .map(|t| find_task_in(entries, t))
            .transpose()?;
        let mut out = Vec::new();
        for entry in entries.iter().rev() {
            if filter.limit.is_some_and(|n| out.len() >= n) {
                break;
            }
            let e = &entry.event;
            // A pause of every agent is part of each agent's story.
            let every_agent = e.agent_id.is_none() && e.action.starts_with("agents.");
            if agent
                .as_ref()
                .is_some_and(|a| !every_agent && !e.agent_id.is_some_and(|id| a.contains(&id)))
                || item.is_some_and(|i| e.item_id != Some(i))
                || vault.is_some_and(|v| e.vault_id != Some(v))
                || task.is_some_and(|t| e.task_id != Some(t))
                || filter.since.is_some_and(|t| e.at < t)
                || filter.until.is_some_and(|t| e.at > t)
                || (filter.alerts && e.alerts.is_empty())
                || (!filter.permissions.is_empty()
                    && !e
                        .permission
                        .is_some_and(|p| filter.permissions.contains(&p)))
            {
                continue;
            }
            let actor = match (e.actor, e.agent_id) {
                (klav_proto::audit::ActorKind::Agent, Some(id)) => agents
                    .get(&id)
                    .cloned()
                    .unwrap_or_else(|| format!("agent {id}")),
                _ => "you".to_owned(),
            };
            let item_ref = match (e.vault_id, e.project_id, e.item_id) {
                (Some(vault), Some(project), Some(item)) => self
                    .item_summary(crate::ItemLocation {
                        vault,
                        project,
                        item,
                    })
                    .ok()
                    .map(|s| s.reference),
                _ => None,
            };
            let (mcp_tool, local_client) = mcp_of(e);
            let line = LogLine {
                seq: entry.seq,
                at: e.at,
                actor,
                by_agent: e.actor == klav_proto::audit::ActorKind::Agent,
                agent_id: e.agent_id,
                agent_name: e.agent_id.and_then(|id| agents.get(&id).cloned()),
                action: e.action.clone(),
                permission: e.permission.map(permission_name),
                outcome: e.outcome.clone(),
                item: item_ref,
                item_id: e.item_id,
                vault: e.vault_id.and_then(|v| {
                    self.vaults()
                        .into_iter()
                        .find(|s| s.id == v)
                        .map(|s| s.name)
                }),
                reason: e.reason.clone(),
                domain: e.domain.clone(),
                attachments: e.attachments.clone(),
                task_id: e.task_id,
                approval_id: e.approval_id,
                until: e.until,
                alerts: e.alerts.clone(),
                verified: entry.seq <= verified,
                mcp_tool,
                local_client,
                sandbox: sandbox_of(e),
                tunnel: tunnel_of(e),
                pg: pg_of(e),
            };
            if filter.keeps(&line) {
                out.push(line);
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    mod download;
    use klav_core::crypto::identity::IdentityKeyPair;
    use klav_proto::audit::ActorKind;

    use klav_core::ids::RotationId;

    use super::*;

    fn chain(n: u64) -> Vec<Entry> {
        let mut previous = GENESIS;
        (1..=n)
            .map(|seq| {
                let mut event = AuditEvent::new(ActorKind::Person, "item.created");
                event.seq = seq;
                event.at = i64::try_from(seq).unwrap_or(0);
                let bytes = serde_json::to_vec(&event).unwrap();
                let hash = chain_hash(seq, &previous, &bytes);
                previous = hash;
                Entry {
                    seq,
                    bytes,
                    hash,
                    event,
                }
            })
            .collect()
    }

    /// A page of `GET /v1/audit` with `entries`, the chain ending at `head`.
    fn chain_of(entries: &[Entry], head: u64) -> AuditPage {
        AuditPage {
            entries: entries
                .iter()
                .map(|e| AuditEntry {
                    seq: e.seq,
                    event: Blob::new(e.bytes.clone()),
                    hash: Blob::new(e.hash.to_vec()),
                })
                .collect(),
            head_seq: head,
        }
    }

    #[test]
    fn a_chain_rebuilt_without_the_copy_must_reach_the_pinned_head() {
        let full = chain(6);
        let pin = |seq: u64, hash: [u8; 32]| Some(Pin { seq, hash });
        assert!(reaches_pin(&full, None).is_ok());
        assert!(reaches_pin(&full, pin(4, full[3].hash)).is_ok());
        assert!(reaches_pin(&full, pin(6, full[5].hash)).is_ok());
        // Shorter than what this device verified.
        let why = match reaches_pin(&full[..3], pin(4, full[3].hash)) {
            Err(AuditError::Tampered(m)) => m,
            other => panic!("expected truncated, got {other:?}"),
        };
        assert!(why.contains("truncated"), "{why}");
        // Rewritten from the start, hashes recomputed: another hash there.
        let mut forked = chain(6);
        forked[0].event.action = "item.updated".into();
        forked[0].bytes = serde_json::to_vec(&forked[0].event).unwrap();
        let mut previous = GENESIS;
        for e in &mut forked {
            e.hash = chain_hash(e.seq, &previous, &e.bytes);
            previous = e.hash;
        }
        let why = match reaches_pin(&forked, pin(4, full[3].hash)) {
            Err(AuditError::Tampered(m)) => m,
            other => panic!("expected rewritten, got {other:?}"),
        };
        assert!(why.contains("rewritten"), "{why}");
    }

    fn security(r: AuditResult<bool>) -> String {
        match r {
            Err(AuditError::Tampered(m)) => m,
            other => panic!("expected a security error, got {other:?}"),
        }
    }

    #[test]
    fn the_copy_on_this_device_holds_the_server_to_what_it_sent() {
        let full = chain(6);
        // Nothing on this device: the whole chain comes in.
        let mut mine = Arc::default();
        assert!(extend_chain(&mut mine, 0, chain_of(&full[..4], 4)).expect("first"));
        assert_eq!(mine.len(), 4);
        // Later, one event of overlap and the new ones.
        assert!(extend_chain(&mut mine, 3, chain_of(&full[3..], 6)).expect("more"));
        assert_eq!(mine.len(), 6);
        // Nothing new: the overlap alone.
        assert!(extend_chain(&mut mine, 5, chain_of(&full[5..], 6)).expect("same"));
        assert_eq!(mine.len(), 6);

        // Truncated: the server's chain ends before this device's copy.
        let mut copy = Arc::new(full.clone());
        let why = security(extend_chain(&mut copy, 5, chain_of(&[], 5)));
        assert!(why.contains("truncated"), "{why}");
        let why = security(extend_chain(&mut copy, 5, chain_of(&[], 2)));
        assert!(why.contains("truncated"), "{why}");

        // Rewritten before the copy's end, hashes recomputed: the last
        // event the device has comes back with another hash.
        let mut forked = chain(6);
        forked[1].event.action = "item.updated".into();
        forked[1].bytes = serde_json::to_vec(&forked[1].event).unwrap();
        let mut previous = forked[0].hash;
        for e in forked.iter_mut().skip(1) {
            e.hash = chain_hash(e.seq, &previous, &e.bytes);
            previous = e.hash;
        }
        let mut copy = Arc::new(full[..4].to_vec());
        let why = security(extend_chain(&mut copy, 3, chain_of(&forked[3..], 6)));
        assert!(why.contains("event 4 is not what the server sent"), "{why}");

        // A new event that does not follow the copy's last hash.
        let mut copy = Arc::new(full[..4].to_vec());
        let why = security(extend_chain(&mut copy, 4, chain_of(&forked[4..], 6)));
        assert!(why.contains("event 5 does not follow"), "{why}");
        assert_eq!(copy.len(), 4, "nothing taken from a refused page");
        // An altered event (its hash left as it was).
        let mut altered = full.clone();
        altered[4].bytes = b"{}".to_vec();
        let mut copy = Arc::new(full[..4].to_vec());
        security(extend_chain(&mut copy, 4, chain_of(&altered[4..], 6)));
    }

    #[test]
    fn verify_holds_the_whole_download_to_the_copy_too() {
        let full = chain(6);
        assert!(holds_copy(&[], &full).is_ok());
        assert!(holds_copy(&full[..4], &full).is_ok());
        assert!(holds_copy(&full, &full).is_ok());
        let err = holds_copy(&full, &full[..5]).expect_err("shorter");
        assert!(err.to_string().contains("truncated"), "{err}");
        let mut other = chain(6);
        other[2].hash = [9; 32];
        let err = holds_copy(&full, &other).expect_err("rewritten");
        assert!(err.to_string().contains("event 3"), "{err}");
    }

    #[test]
    fn the_filters_of_a_line_and_the_status() {
        let mut line = LogLine {
            pg: None,
            tunnel: None,
            seq: 3,
            at: 1,
            actor: "cursor".into(),
            by_agent: true,
            agent_id: None,
            agent_name: None,
            action: "agent.access".into(),
            permission: Some("fill".into()),
            outcome: Some("allow".into()),
            item: Some("klav://Personal/General/GitHub".into()),
            item_id: None,
            vault: None,
            reason: Some("Log in to deploy".into()),
            domain: Some("github.com".into()),
            attachments: Vec::new(),
            task_id: None,
            approval_id: None,
            until: None,
            alerts: Vec::new(),
            verified: false,
            mcp_tool: None,
            local_client: None,
            sandbox: None,
        };
        let filter =
            |permissions: Vec<Permission>, outcomes: &[&str], text: Option<&str>| LogFilter {
                permissions,
                outcomes: outcomes.iter().map(|o| (*o).to_owned()).collect(),
                text: text.map(str::to_owned),
                ..LogFilter::default()
            };
        assert!(filter(vec![], &[], None).keeps(&line));
        assert!(filter(vec![Permission::Fill, Permission::Totp], &[], None).keeps(&line));
        assert!(!filter(vec![Permission::Reveal], &[], None).keeps(&line));
        assert!(filter(vec![], &["deny", "ALLOW"], None).keeps(&line));
        assert!(!filter(vec![], &["deny"], None).keeps(&line));
        for found in ["github", "DEPLOY", "Cursor", "github.com"] {
            assert!(filter(vec![], &[], Some(found)).keeps(&line), "{found}");
        }
        assert!(!filter(vec![], &[], Some("gitlab")).keeps(&line));
        assert!(filter(vec![], &[], Some("  ")).keeps(&line));
        line.permission = None;
        assert!(!filter(vec![Permission::Fill], &[], None).keeps(&line));
        // `you` finds an agent called so, never the person's events.
        line.actor = "you".into();
        assert!(filter(vec![], &[], Some("YOU")).keeps(&line));
        line.by_agent = false;
        assert!(!filter(vec![], &[], Some("you")).keeps(&line));
        // A line of an older klavd (no `by_agent`): an actor other than
        // `you` is an agent's name.
        line.actor = "cursor".into();
        assert!(filter(vec![], &[], Some("cursor")).keeps(&line));

        let status = ChainStatus {
            events: 10,
            verified: Some(7),
        };
        assert_eq!(status.unverified(), 3);
        assert_eq!(ChainStatus::default().unverified(), 0);
    }

    #[test]
    fn detects_tampering() {
        let keys = IdentityKeyPair::generate();
        let account = AccountId::generate();
        let agents = HashMap::new();
        let entries = chain(5);
        let check = |entries: &[Entry], heads: &[(Pin, Signature)], pin| {
            verify(account, keys.public(), &agents, entries, heads, pin)
        };
        assert_eq!(check(&entries, &[], None).unwrap().events, 5);

        // An edited event (even with its hash recomputed by the server).
        let mut edited = entries.clone();
        edited[1].bytes = b"{}".to_vec();
        assert!(check(&edited, &[], None).is_err());
        let mut rehashed = entries.clone();
        rehashed[1].event.action = "item.updated".into();
        rehashed[1].bytes = serde_json::to_vec(&rehashed[1].event).unwrap();
        let mut previous = rehashed[0].hash;
        for e in rehashed.iter_mut().skip(1) {
            e.hash = chain_hash(e.seq, &previous, &e.bytes);
            previous = e.hash;
        }
        // Internally consistent, but not with what the device saw.
        assert!(check(&rehashed, &[], None).is_ok());
        let pin = Pin {
            seq: 3,
            hash: entries[2].hash,
        };
        assert!(check(&rehashed, &[], Some(pin)).is_err());
        let head = (pin, sign_head(&keys, account, pin.seq, &pin.hash));
        assert!(check(&rehashed, &[head], None).is_err());
        assert_eq!(check(&entries, &[head], Some(pin)).unwrap().heads, 1);

        // Dropped events: gaps and truncation.
        let mut gap = entries.clone();
        gap.remove(2);
        assert!(check(&gap, &[], None).is_err());
        assert!(check(&entries[..2], &[head], None).is_err());
        assert!(check(&entries[..2], &[], Some(pin)).is_err());

        // A head signed by someone else.
        let other = IdentityKeyPair::generate();
        let forged = (pin, sign_head(&other, account, pin.seq, &pin.hash));
        assert!(check(&entries, &[forged], None).is_err());
    }

    fn entries_of(events: Vec<AuditEvent>) -> Vec<Entry> {
        let mut previous = GENESIS;
        events
            .into_iter()
            .zip(1u64..)
            .map(|(mut event, seq)| {
                event.seq = seq;
                let bytes = serde_json::to_vec(&event).unwrap();
                let hash = chain_hash(seq, &previous, &bytes);
                previous = hash;
                Entry {
                    seq,
                    bytes,
                    hash,
                    event,
                }
            })
            .collect()
    }

    #[test]
    fn task_events_carry_the_account_signature() {
        use klav_core::ids::TaskId;

        let keys = IdentityKeyPair::generate();
        let account = AccountId::generate();
        let agents = HashMap::new();
        let agent_id = AgentId::generate();
        let task = TaskId::generate();
        let request = b"{\"v\":1}".to_vec();
        let decision = b"{\"revision\":1}".to_vec();
        let decided = agent::sign_task_decision(
            &keys,
            &TaskDecisionToSign {
                task,
                agent: agent_id,
                request: &request,
                decision: &decision,
                approve: true,
                decided_at_ms: 10,
            },
        );
        let mut decided_event = AuditEvent::new(ActorKind::Person, "task.decided");
        decided_event.agent_id = Some(agent_id);
        decided_event.task_id = Some(task);
        decided_event.outcome = Some("approve".into());
        decided_event.decided_at = Some(10);
        decided_event.signed = Some(Blob::new(decision.clone()));
        decided_event.task_request = Some(Blob::new(request.clone()));
        decided_event.account_signature = Some(Blob::new(decided.to_bytes().to_vec()));
        let mut ended = AuditEvent::new(ActorKind::Person, "task.ended");
        ended.agent_id = Some(agent_id);
        ended.task_id = Some(task);
        ended.outcome = Some("person".into());
        ended.decided_at = Some(20);
        ended.account_signature = Some(Blob::new(
            agent::sign_task_end(&keys, account, task, agent_id, 20)
                .to_bytes()
                .to_vec(),
        ));
        let mut expired = AuditEvent::new(ActorKind::Agent, "task.ended");
        expired.agent_id = Some(agent_id);
        expired.task_id = Some(task);
        expired.outcome = Some("expiry".into());
        let check = |events: Vec<AuditEvent>| {
            verify(
                account,
                keys.public(),
                &agents,
                &entries_of(events),
                &[],
                None,
            )
        };
        let report = check(vec![decided_event.clone(), ended.clone(), expired.clone()]).unwrap();
        assert_eq!(report.account_signatures, 2);

        // A decision the server changed, or without its signature.
        let mut forged = decided_event.clone();
        forged.signed = Some(Blob::new(b"{\"revision\":2}".to_vec()));
        assert!(check(vec![forged]).is_err());
        let mut unsigned = decided_event.clone();
        unsigned.account_signature = None;
        assert!(check(vec![unsigned]).is_err());
        let mut moved = ended.clone();
        moved.decided_at = Some(21);
        assert!(check(vec![moved]).is_err());
        let mut unsigned_end = ended;
        unsigned_end.account_signature = None;
        assert!(check(vec![unsigned_end]).is_err());
        // An agent event other than the expiry still needs a proof.
        let mut by_agent = expired;
        by_agent.outcome = Some("agent".into());
        assert!(check(vec![by_agent]).is_err());
    }

    // ------------------------------------------- the strict rules (G5) --

    use std::cell::Cell;

    use klav_core::ids::{ApprovalId, ProjectId, VaultId};
    use klav_proto::agent::{ApprovalRequest, Claims, GrantPayload};

    const AT: i64 = 1_800_000_000_000;

    /// An account and an agent it granted, with honest events.
    struct World {
        account: AccountId,
        keys: IdentityKeyPair,
        agent: AgentId,
        agent_keys: IdentityKeyPair,
        item: ItemId,
        nonce: Cell<u8>,
    }

    impl World {
        fn new() -> Self {
            Self {
                account: AccountId::generate(),
                keys: IdentityKeyPair::generate(),
                agent: AgentId::generate(),
                agent_keys: IdentityKeyPair::generate(),
                item: ItemId::generate(),
                nonce: Cell::new(0),
            }
        }

        fn listed(&self) -> HashMap<AgentId, PublicIdentity> {
            HashMap::from([(self.agent, self.agent_keys.public().clone())])
        }

        fn check(
            &self,
            events: Vec<AuditEvent>,
            listed: &HashMap<AgentId, PublicIdentity>,
        ) -> ClientResult<VerifyReport> {
            verify(
                self.account,
                self.keys.public(),
                listed,
                &entries_of(events),
                &[],
                None,
            )
        }

        fn granted_for(&self, agent: AgentId, payload_agent: AgentId) -> AuditEvent {
            let payload = serde_json::to_vec(&GrantPayload {
                v: 1,
                account_id: self.account,
                agent_id: payload_agent,
                version: 1,
                issued_at: AT,
                policy: klav_core::policy::Policy::default(),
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
            })
            .unwrap();
            let signature = agent::sign_grant(
                &self.keys,
                &GrantToSign {
                    account: self.account,
                    agent,
                    agent_public: self.agent_keys.public(),
                    payload: &payload,
                },
            );
            let mut e = AuditEvent::new(ActorKind::Person, "agent.granted");
            e.at = AT;
            e.agent_id = Some(agent);
            e.signed = Some(Blob::new(payload));
            e.account_signature = Some(Blob::new(signature.to_bytes().to_vec()));
            e
        }

        fn granted(&self) -> AuditEvent {
            self.granted_for(self.agent, self.agent)
        }

        /// A v8 item grant with one OAuth profile on `self.item`, signed by
        /// the account exactly as `agent.granted` carries it.
        fn granted_oauth(
            &self,
            token_url: &str,
            callers: Vec<klav_proto::agent::ProxyCaller>,
        ) -> AuditEvent {
            let profile = klav_proto::agent::ProxyProfile {
                name: "boat".into(),
                item_id: Some(self.item),
                field: None,
                header: "authorization".into(),
                prefix: "Bearer ".into(),
                upstream: "https://api.example.com".into(),
                rate_per_minute: None,
                mcp: None,
                tunnel: None,
                pg: None,
                bridge: None,
                auth_none: false,
                oauth: Some(klav_proto::agent::OAuthProfile {
                    grant_type: klav_core::model::oauth::OAuthGrantType::RefreshToken,
                    token_url: token_url.into(),
                    token_bridge: None,
                    token_auth_method:
                        klav_core::model::oauth::OAuthTokenAuthMethod::ClientSecretBasic,
                    rotating_refresh: true,
                    extra_params: Default::default(),
                    min_ttl_secs: 60,
                    max_ttl_secs: 3600,
                }),
                caller_only: false,
                request_timeout_secs: None,
            };
            let payload = serde_json::to_vec(&GrantPayload {
                v: klav_proto::agent::GRANT_PAYLOAD_VERSION_OAUTH_CALLERS,
                account_id: self.account,
                agent_id: self.agent,
                version: 1,
                issued_at: AT,
                policy: klav_core::policy::Policy::default(),
                projects: Vec::new(),
                items: Vec::new(),
                profiles: vec![profile],
                issuers: Vec::new(),
                sandbox: None,
                local_clients: Vec::new(),
                released: Vec::new(),
                bridges: Vec::new(),
                callers,
                bridge: None,
            })
            .unwrap();
            let signature = agent::sign_grant(
                &self.keys,
                &GrantToSign {
                    account: self.account,
                    agent: self.agent,
                    agent_public: self.agent_keys.public(),
                    payload: &payload,
                },
            );
            let mut e = AuditEvent::new(ActorKind::Person, "agent.granted");
            e.at = AT;
            e.agent_id = Some(self.agent);
            e.signed = Some(Blob::new(payload));
            e.account_signature = Some(Blob::new(signature.to_bytes().to_vec()));
            e
        }

        /// An egress pin the account really signed.
        fn egress(&self, networks: &[&str], at: i64) -> AuditEvent {
            let parsed: Vec<agent::EgressNetwork> = networks
                .iter()
                .map(|network| network.parse().expect("canonical test network"))
                .collect();
            let signature = agent::sign_egress(
                &self.keys,
                self.account,
                self.agent,
                u64::try_from(at).expect("positive time"),
                &parsed,
            )
            .expect("canonical test networks");
            let mut e = AuditEvent::new(ActorKind::Person, "agent.egress_pinned");
            e.at = at;
            e.agent_id = Some(self.agent);
            e.decided_at = Some(at);
            e.networks = Some(
                networks
                    .iter()
                    .map(|network| (*network).to_owned())
                    .collect(),
            );
            e.account_signature = Some(Blob::new(signature.to_bytes().to_vec()));
            e
        }

        /// An agent event backed by a request the agent really signed.
        fn signed(
            &self,
            action: &str,
            method: &str,
            path: &str,
            body: Option<&[u8]>,
            timestamp: i64,
        ) -> AuditEvent {
            let n = self.nonce.get() + 1;
            self.nonce.set(n);
            let nonce = [n; 16];
            let digest = agent::body_digest(body.unwrap_or_default());
            let signature = agent::sign_request(
                &self.agent_keys,
                &SignedRequest {
                    agent: self.agent,
                    method,
                    path,
                    timestamp_ms: u64::try_from(timestamp).unwrap(),
                    nonce: &nonce,
                    body_digest: &digest,
                },
            );
            let mut e = AuditEvent::new(ActorKind::Agent, action);
            e.at = AT;
            e.agent_id = Some(self.agent);
            e.agent_proof = Some(AgentProof {
                method: method.into(),
                path: path.into(),
                timestamp,
                nonce: Blob::new(nonce.to_vec()),
                body_digest: Blob::new(digest.to_vec()),
                body: body.map(|b| Blob::new(b.to_vec())),
                signature: Blob::new(signature.to_bytes().to_vec()),
            });
            e
        }

        fn access_body(&self) -> Vec<u8> {
            serde_json::to_vec(&serde_json::json!({
                "item_id": self.item,
                "permission": "fill",
                "reason": " log in ",
                "claims": {"domain": "example.com"},
            }))
            .unwrap()
        }

        /// `agent.access` as the server writes it.
        fn access(&self) -> AuditEvent {
            let body = self.access_body();
            let mut e = self.signed("agent.access", "POST", "/v1/agent/access", Some(&body), AT);
            e.item_id = Some(self.item);
            e.permission = Some(Permission::Fill);
            e.reason = Some("log in".into());
            e.domain = Some("example.com".into());
            e.outcome = Some("allow".into());
            e
        }

        fn approval(&self) -> AuditEvent {
            self.approval_for(Permission::Totp, Vec::new())
        }

        /// An `inject` access by the agent on `item`, allowed under
        /// `approval`.
        fn inject_access(&self, item: ItemId, approval: ApprovalId) -> AuditEvent {
            let body = serde_json::to_vec(&serde_json::json!({
                "item_id": item,
                "permission": "inject",
                "reason": "run",
                "approval_id": approval,
            }))
            .unwrap();
            let mut e = self.signed("agent.access", "POST", "/v1/agent/access", Some(&body), AT);
            e.item_id = Some(item);
            e.permission = Some(Permission::Inject);
            e.reason = Some("run".into());
            e.outcome = Some("allow".into());
            e.approval_id = Some(approval);
            e
        }

        fn approval_for(&self, permission: Permission, items: Vec<ItemId>) -> AuditEvent {
            let approval = ApprovalId::generate();
            let request = serde_json::to_vec(&ApprovalRequest {
                v: 1,
                approval_id: approval,
                agent_id: self.agent,
                agent_name: "bot".into(),
                permission,
                vault_id: VaultId::generate(),
                project_id: ProjectId::generate(),
                item_id: Some(self.item),
                reason: "code".into(),
                claims: Claims::default(),
                grant_version: 1,
                requested_at: AT,
                caller: None,
                items,
            })
            .unwrap();
            let parsed: ApprovalRequest = serde_json::from_slice(&request).unwrap();
            let signature = agent::sign_approval(
                &self.keys,
                &ApprovalToSign {
                    approval,
                    agent: self.agent,
                    request: &request,
                    approve: true,
                    lease_until_ms: 0,
                    decided_at_ms: 5,
                },
            );
            let mut e = AuditEvent::new(ActorKind::Person, "approval.decided");
            e.at = AT;
            e.agent_id = Some(self.agent);
            e.approval_id = Some(approval);
            e.vault_id = Some(parsed.vault_id);
            e.project_id = Some(parsed.project_id);
            e.item_id = parsed.item_id;
            e.permission = Some(parsed.permission);
            e.outcome = Some("approve".into());
            e.lease_until = Some(0);
            e.decided_at = Some(5);
            e.signed = Some(Blob::new(request));
            e.account_signature = Some(Blob::new(signature.to_bytes().to_vec()));
            e
        }
    }

    impl World {
        /// `agents.paused` (`pause`) or `agents.resumed` as the server
        /// writes it, signed by `keys`.
        fn pause_by(
            &self,
            keys: &IdentityKeyPair,
            agent: Option<AgentId>,
            pause: bool,
            at: i64,
            until: i64,
        ) -> AuditEvent {
            let signature = agent::sign_pause(
                keys,
                &PauseToSign {
                    account: self.account,
                    scope: agent.map_or(PauseScope::All, PauseScope::Agent),
                    pause,
                    at_ms: u64::try_from(at).unwrap(),
                    until_ms: u64::try_from(until).unwrap(),
                },
            );
            let mut e = AuditEvent::new(
                ActorKind::Person,
                if pause {
                    "agents.paused"
                } else {
                    "agents.resumed"
                },
            );
            e.at = at;
            e.agent_id = agent;
            e.decided_at = Some(at);
            e.until = (until != 0).then_some(until);
            e.account_signature = Some(Blob::new(signature.to_bytes().to_vec()));
            e
        }

        fn pause(&self, agent: Option<AgentId>, pause: bool, at: i64, until: i64) -> AuditEvent {
            self.pause_by(&self.keys, agent, pause, at, until)
        }

        /// An allowed `agent.access` logged at `at`.
        fn access_at(&self, at: i64) -> AuditEvent {
            let mut e = self.access();
            e.at = at;
            e
        }
    }

    impl World {
        /// `agent.revoked` of `agent` as the server writes it, signed by
        /// `keys` at `at`.
        fn revoked_by(&self, keys: &IdentityKeyPair, agent: AgentId, at: i64) -> AuditEvent {
            let signature =
                agent::sign_revocation(keys, self.account, agent, u64::try_from(at).unwrap());
            let mut e = AuditEvent::new(ActorKind::Person, "agent.revoked");
            e.at = at;
            e.agent_id = Some(agent);
            e.decided_at = Some(at);
            e.account_signature = Some(Blob::new(signature.to_bytes().to_vec()));
            e
        }

        fn revoked(&self, at: i64) -> AuditEvent {
            self.revoked_by(&self.keys, self.agent, at)
        }
    }

    /// An event the agent signed after the account revoked it is a
    /// warning, whatever its route and outcome, and never a failure: an
    /// older server could log a request already in flight when the
    /// revocation came. What the agent did before its revocation is quiet,
    /// and so is an event after it that names the agent but that the agent
    /// did not sign. "After" is the place in the chain, not the time: the
    /// server picks `at`, so an event logged after the revocation with
    /// earlier times still warns.
    #[test]
    fn an_agent_event_after_its_revocation_is_a_warning() {
        let w = World::new();
        // Logged after the revocation, with every time before it: its `at`,
        // and the time the agent signed (`AT`), both below the
        // revocation's `at` and `decided_at` (`AT + 1_000`), within the
        // clock window.
        let mut early = w.access();
        early.at = AT + 500;
        // The end of the agent's task the revocation caused: it names the
        // agent, but the server attests it, and the agent signed nothing.
        let mut ended = AuditEvent::new(ActorKind::Person, "task.ended");
        ended.at = AT + 1_000;
        ended.agent_id = Some(w.agent);
        ended.task_id = Some(TaskId::generate());
        ended.outcome = Some("revocation".into());
        let mut denied = w.access_at(AT + 2_000);
        denied.outcome = Some("deny".into());
        // Another route: a write asked for (`agent.ask`).
        let (vault, project) = (VaultId::generate(), ProjectId::generate());
        let body = serde_json::to_vec(&serde_json::json!({
            "permission": "update",
            "vault_id": vault,
            "project_id": project,
            "item_id": w.item,
            "reason": "rename it",
        }))
        .unwrap();
        let mut ask = w.signed(
            "agent.ask",
            "POST",
            "/v1/agent/approvals",
            Some(&body),
            AT + 2_500,
        );
        ask.at = AT + 2_500;
        ask.vault_id = Some(vault);
        ask.project_id = Some(project);
        ask.item_id = Some(w.item);
        ask.permission = Some(Permission::Update);
        ask.reason = Some("rename it".into());
        ask.outcome = Some("ask".into());
        let report = w
            .check(
                vec![
                    w.granted(),
                    w.access_at(AT),
                    w.revoked(AT + 1_000),
                    early,
                    ended,
                    w.access_at(AT + 1_500),
                    denied,
                    ask,
                ],
                &w.listed(),
            )
            .unwrap();
        assert_eq!(report.warnings.len(), 4, "{:?}", report.warnings);
        let expected = [
            (4, "agent.access"),
            (6, "agent.access"),
            (7, "agent.access"),
            (8, "agent.ask"),
        ];
        for (warning, (seq, action)) in report.warnings.iter().zip(expected) {
            assert!(
                warning.starts_with(&format!("event {seq} ({action}): agent {}", w.agent)),
                "{warning}"
            );
            assert!(warning.contains("acted after its revocation"), "{warning}");
            assert!(warning.contains("a warning, not a failure"), "{warning}");
            // The apps show a warning cut at 200 characters.
            assert!(warning.chars().count() <= 200, "{warning}");
        }
        assert_eq!(report.account_signatures, 2);
    }

    /// Only a revocation the account signed counts, and only for the agent
    /// it names: one by someone else fails the check as before, and another
    /// agent's revocation says nothing about this one.
    #[test]
    fn only_this_agents_signed_revocation_counts() {
        let w = World::new();
        let report = w
            .check(
                vec![
                    w.granted(),
                    w.revoked_by(&w.keys, AgentId::generate(), AT + 1_000),
                    w.access_at(AT + 1_500),
                ],
                &w.listed(),
            )
            .unwrap();
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);

        let mallory = IdentityKeyPair::generate();
        assert!(
            w.check(
                vec![
                    w.granted(),
                    w.revoked_by(&mallory, w.agent, AT + 1_000),
                    w.access_at(AT + 1_500),
                ],
                &w.listed(),
            )
            .is_err()
        );
    }

    #[test]
    fn pauses_are_signed_and_accesses_outside_them_are_quiet() {
        let w = World::new();
        let report = w
            .check(
                vec![
                    w.granted(),
                    w.access_at(AT),
                    w.pause(None, true, AT + 1_000, 0),
                    w.pause(None, false, AT + 2_000, 0),
                    w.access_at(AT + 3_000),
                    // A pause with an end: an access after it is fine.
                    w.pause(Some(w.agent), true, AT + 4_000, AT + 5_000),
                    w.access_at(AT + 6_000),
                ],
                &w.listed(),
            )
            .unwrap();
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_eq!(report.account_signatures, 4);
    }

    #[test]
    fn an_access_allowed_during_a_pause_is_a_warning() {
        let w = World::new();
        let mut denied = w.access_at(AT + 1_500);
        denied.outcome = Some("deny".into());
        let report = w
            .check(
                vec![
                    w.granted(),
                    w.pause(None, true, AT + 1_000, 0),
                    w.access_at(AT + 1_500),
                    // A denied one is what a pause should produce: quiet.
                    denied,
                ],
                &w.listed(),
            )
            .unwrap();
        assert_eq!(report.warnings.len(), 1, "{:?}", report.warnings);
        assert!(report.warnings[0].contains("while it was paused"));

        // Resuming every agent does not lift the pause of one agent.
        let report = w
            .check(
                vec![
                    w.granted(),
                    w.pause(Some(w.agent), true, AT + 1_000, 0),
                    w.pause(None, false, AT + 1_100, 0),
                    w.access_at(AT + 1_500),
                ],
                &w.listed(),
            )
            .unwrap();
        assert_eq!(report.warnings.len(), 1, "{:?}", report.warnings);
        // Before the pause's end it still holds.
        let report = w
            .check(
                vec![
                    w.granted(),
                    w.pause(None, true, AT + 1_000, AT + 2_000),
                    w.access_at(AT + 1_999),
                ],
                &w.listed(),
            )
            .unwrap();
        assert_eq!(report.warnings.len(), 1, "{:?}", report.warnings);
    }

    #[test]
    fn a_replayed_or_forged_pause_is_rejected() {
        let w = World::new();
        let resume = w.pause(None, false, AT + 2_000, 0);
        assert_rejected(
            w.check(
                vec![
                    w.pause(None, true, AT + 1_000, 0),
                    resume.clone(),
                    w.pause(None, true, AT + 3_000, 0),
                    resume,
                ],
                &w.listed(),
            ),
            "replayed",
        );
        let mallory = IdentityKeyPair::generate();
        assert_rejected(
            w.check(vec![w.pause_by(&mallory, None, true, AT, 0)], &w.listed()),
            "does not verify",
        );
        // The server changes what was signed: the scope, the end.
        let mut moved = w.pause(None, true, AT, AT + 60_000);
        moved.agent_id = Some(w.agent);
        assert_rejected(w.check(vec![moved], &w.listed()), "does not verify");
        let mut longer = w.pause(None, true, AT, AT + 60_000);
        longer.until = None;
        assert_rejected(w.check(vec![longer], &w.listed()), "does not verify");
        let mut ending = w.pause(None, false, AT, 0);
        ending.until = Some(AT + 60_000);
        assert_rejected(w.check(vec![ending], &w.listed()), "end");
        // No end is no `until`: `Some(0)` signs the same bytes, and is not
        // the canonical form.
        let mut zero = w.pause(None, true, AT, 0);
        zero.until = Some(0);
        assert_rejected(w.check(vec![zero], &w.listed()), "end");
        let mut with_item = w.pause(None, true, AT, 0);
        with_item.item_id = Some(w.item);
        assert_rejected(w.check(vec![with_item], &w.listed()), "target");
        let mut unsigned = w.pause(None, true, AT, 0);
        unsigned.account_signature = None;
        assert_rejected(w.check(vec![unsigned], &w.listed()), "signature");
        // Only a pause has an end.
        let mut access = w.access();
        access.until = Some(AT);
        assert_rejected(
            w.check(vec![w.granted(), access], &w.listed()),
            "claims an end",
        );
        // An action that is not in the table.
        let mut frozen = w.pause(None, true, AT, 0);
        frozen.action = "agents.frozen".into();
        assert_rejected(w.check(vec![frozen], &w.listed()), "unknown action");
    }

    fn assert_rejected(result: ClientResult<VerifyReport>, why: &str) {
        match result {
            Err(ClientError::Security(message)) => {
                assert!(message.contains(why), "expected {why:?}, got {message:?}")
            }
            other => panic!("expected {why:?}, got {other:?}"),
        }
    }

    impl World {
        /// A step of a sandbox's life as the server logs it, signed by the
        /// proxy (`self.agent`).
        fn sandbox(&self, id: SandboxId, step: &str, body: serde_json::Value) -> AuditEvent {
            let body = serde_json::to_vec(&body).unwrap();
            let (action, path) = match step {
                "issued" => ("sandbox.issued", "/v1/agent/sandboxes".to_owned()),
                other => (
                    if other == "claimed" {
                        "sandbox.claimed"
                    } else {
                        "sandbox.revoked"
                    },
                    format!("/v1/agent/sandboxes/{id}/{other}"),
                ),
            };
            let mut e = self.signed(action, "POST", &path, Some(&body), AT);
            if step == "revoked" {
                let reason: serde_json::Value = serde_json::from_slice(&body).unwrap();
                e.outcome = reason["reason"].as_str().map(str::to_owned);
            }
            e
        }

        fn issued(&self, id: SandboxId, issuer: AgentId) -> AuditEvent {
            self.sandbox(
                id,
                "issued",
                serde_json::json!({"sandbox_id": id, "issuer_id": issuer, "label": "chat-123",
                    "profiles": ["railway"], "expires_at": AT + 3_600_000}),
            )
        }

        fn claimed(&self, id: SandboxId) -> AuditEvent {
            self.sandbox(
                id,
                "claimed",
                serde_json::json!({"channel_key_sha256": Blob::new(vec![7; 32])}),
            )
        }

        fn ended(&self, id: SandboxId, reason: &str) -> AuditEvent {
            self.sandbox(id, "revoked", serde_json::json!({ "reason": reason }))
        }
    }

    #[test]
    fn a_sandbox_life_verifies_in_order() {
        let w = World::new();
        let issuer = AgentId::generate();
        let (a, b) = (SandboxId::generate(), SandboxId::generate());
        let report = w
            .check(
                vec![
                    w.granted(),
                    w.issued(a, issuer),
                    w.claimed(a),
                    w.ended(a, "theft"),
                    w.issued(b, issuer),
                    w.ended(b, "ttl"),
                ],
                &w.listed(),
            )
            .unwrap();
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_eq!(report.agent_signatures, 5);
        // The report holds each sandbox's life, in the order issued, for
        // the person's list; an unchecked proxy's would not be there.
        let lives: Vec<_> = report
            .sandboxes
            .iter()
            .map(|s| {
                (
                    s.sandbox_id,
                    s.issuer,
                    s.claimed_at.is_some(),
                    s.end.map(|(reason, _)| reason),
                )
            })
            .collect();
        assert_eq!(
            lives,
            [
                (a, issuer, true, Some(SandboxEnd::Theft)),
                (b, issuer, false, Some(SandboxEnd::Ttl)),
            ]
        );
        assert!(report.sandboxes.iter().all(|s| s.proxy == w.agent));
        // Not in the report's JSON (`klavd`, `klav log verify --json`).
        let json = serde_json::to_value(&report).unwrap();
        assert!(json.get("sandboxes").is_none());
        // An unlisted proxy's signatures are not checked: no record.
        let unchecked = w
            .check(vec![w.granted(), w.issued(a, issuer)], &HashMap::new())
            .unwrap();
        assert!(unchecked.sandboxes.is_empty());
    }

    impl World {
        /// `sandbox.revoke_requested` as the server writes it, signed by
        /// `keys`: one sandbox (`scope`), or `all` with the list `ids`.
        fn revoke_by(
            &self,
            keys: &IdentityKeyPair,
            scope: Option<SandboxId>,
            ids: Vec<SandboxId>,
            at: i64,
        ) -> AuditEvent {
            let signature = klav_core::crypto::sandbox::sign_revoke(
                keys,
                &klav_core::crypto::sandbox::RevokeToSign {
                    account: self.account,
                    proxy: self.agent,
                    scope: scope.map_or(
                        klav_core::crypto::sandbox::RevokeScope::All,
                        klav_core::crypto::sandbox::RevokeScope::Sandbox,
                    ),
                    at_ms: u64::try_from(at).unwrap(),
                },
            );
            let mut e = AuditEvent::new(ActorKind::Person, "sandbox.revoke_requested");
            e.at = at;
            e.agent_id = Some(self.agent);
            e.decided_at = Some(at);
            e.sandbox_id = scope;
            e.sandbox_ids = ids;
            e.account_signature = Some(Blob::new(signature.to_bytes().to_vec()));
            e
        }

        fn revoke(&self, scope: Option<SandboxId>, ids: Vec<SandboxId>, at: i64) -> AuditEvent {
            self.revoke_by(&self.keys, scope, ids, at)
        }

        /// The proxy's `sandbox.revoked` with `person`, answering `at`.
        fn person_end(&self, id: SandboxId, at: i64) -> AuditEvent {
            self.sandbox(
                id,
                "revoked",
                serde_json::json!({"reason": "person", "at": at}),
            )
        }

        /// The proxy's allowed call for `sandbox`.
        fn proxied_for(&self, sandbox: SandboxId) -> AuditEvent {
            let body = serde_json::to_vec(&serde_json::json!({
                "item_id": self.item,
                "permission": "proxy",
                "reason": "deploy",
                "claims": {"domain": "api.example.com", "method": "POST", "path": "/graphql"},
                "sandbox": sandbox,
            }))
            .unwrap();
            let mut e = self.signed("agent.access", "POST", "/v1/agent/access", Some(&body), AT);
            e.item_id = Some(self.item);
            e.permission = Some(Permission::Proxy);
            e.reason = Some("deploy".into());
            e.domain = Some("api.example.com".into());
            e.method = Some("POST".into());
            e.path = Some("/graphql".into());
            e.outcome = Some("allow".into());
            e
        }

        /// A sandbox issued with its own end of life.
        fn issued_until(&self, id: SandboxId, issuer: AgentId, expires_at: i64) -> AuditEvent {
            self.sandbox(
                id,
                "issued",
                serde_json::json!({"sandbox_id": id, "issuer_id": issuer, "label": "chat-123",
                    "profiles": ["railway"], "expires_at": expires_at}),
            )
        }
    }

    fn sorted(mut ids: Vec<SandboxId>) -> Vec<SandboxId> {
        ids.sort();
        ids
    }

    /// The account's signed revocation of a sandbox's proxy, later in the
    /// chain than its issue, is what marks its record, with when the server
    /// logged it, for the person's revoked sandbox and for one never
    /// revoked alike. A sandbox issued after the revocation (a request in
    /// flight an older server logged, under the verifier's warning) is not
    /// marked: nothing hides it from the moment it exists.
    #[test]
    fn a_proxys_signed_revocation_marks_its_sandboxes() {
        let w = World::new();
        let issuer = AgentId::generate();
        let (a, b) = (SandboxId::generate(), SandboxId::generate());
        let report = w
            .check(
                vec![
                    w.granted(),
                    w.issued(a, issuer),
                    w.issued(b, issuer),
                    w.revoke(Some(a), Vec::new(), AT + 10),
                    w.revoked(AT + 1_000),
                ],
                &w.listed(),
            )
            .unwrap();
        let marks: Vec<_> = report
            .sandboxes
            .iter()
            .map(|r| (r.sandbox_id, r.proxy_revoked_at))
            .collect();
        assert_eq!(marks, vec![(a, Some(AT + 1_000)), (b, Some(AT + 1_000))]);

        let later = SandboxId::generate();
        let report = w
            .check(
                vec![
                    w.granted(),
                    w.issued(a, issuer),
                    w.revoked(AT + 1_000),
                    w.issued(later, issuer),
                ],
                &w.listed(),
            )
            .unwrap();
        let marks: Vec<_> = report
            .sandboxes
            .iter()
            .map(|r| (r.sandbox_id, r.proxy_revoked_at))
            .collect();
        assert_eq!(marks, vec![(a, Some(AT + 1_000)), (later, None)]);
        assert_eq!(report.warnings.len(), 1, "{:?}", report.warnings);
        assert!(
            report.warnings[0].starts_with("event 4 (sandbox.issued): agent"),
            "{:?}",
            report.warnings
        );
        assert!(report.warnings[0].contains("acted after its revocation"));
    }

    /// Hostile: nothing but the account's signed `agent.revoked` of that
    /// row's proxy marks a sandbox. The revocation of another agent (its
    /// issuer here) leaves it alone; one signed by any other key fails the
    /// whole verification, so no list comes out of it.
    #[test]
    fn only_the_accounts_revocation_of_its_proxy_marks_a_sandbox() {
        let w = World::new();
        let issuer = AgentId::generate();
        let a = SandboxId::generate();
        let report = w
            .check(
                vec![
                    w.granted(),
                    w.issued(a, issuer),
                    w.revoke(Some(a), Vec::new(), AT + 10),
                    w.revoked_by(&w.keys, issuer, AT + 1_000),
                ],
                &w.listed(),
            )
            .unwrap();
        assert_eq!(report.sandboxes.len(), 1);
        assert_eq!(report.sandboxes[0].proxy_revoked_at, None);

        let mallory = IdentityKeyPair::generate();
        assert!(
            w.check(
                vec![
                    w.granted(),
                    w.issued(a, issuer),
                    w.revoked_by(&mallory, w.agent, AT + 1_000),
                ],
                &w.listed(),
            )
            .is_err()
        );
    }

    /// The person revokes one sandbox, then all of them; the proxy answers
    /// each with `person` and the revocation's `at`, and ends another
    /// through its local socket (`person_local`, no revocation needed).
    #[test]
    fn a_persons_revocation_verifies_and_the_proxy_answers_it() {
        let w = World::new();
        let issuer = AgentId::generate();
        let (a, b, c, d) = (
            SandboxId::generate(),
            SandboxId::generate(),
            SandboxId::generate(),
            SandboxId::generate(),
        );
        let report = w
            .check(
                vec![
                    w.granted(),
                    w.issued(a, issuer),
                    w.issued(b, issuer),
                    w.issued(c, issuer),
                    w.claimed(a),
                    w.revoke(Some(a), Vec::new(), AT + 10),
                    w.person_end(a, AT + 10),
                    // `all` lists the live ones issued before it, sorted.
                    w.revoke(None, sorted(vec![b, c]), AT + 20),
                    w.person_end(b, AT + 20),
                    w.person_end(c, AT + 20),
                    // Issued after it: not covered; its own end is local.
                    w.issued(d, issuer),
                    w.ended(d, "person_local"),
                    // `all` again, with nothing live: an empty list.
                    w.revoke(None, Vec::new(), AT + 30),
                    // One sandbox again, already ended: still the person's.
                    w.revoke(Some(a), Vec::new(), AT + 40),
                ],
                &w.listed(),
            )
            .unwrap();
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_eq!(report.account_signatures, 1 + 4);
        assert_eq!(report.agent_signatures, 9);
    }

    /// `all` lists exactly the proxy's sandboxes the chain issued before
    /// it, not ended and not expired by the signed time, over-inclusive by
    /// the clock window (ADR 0036 E3.3, spec §13.11): the account does not
    /// sign the list, the chain and the signed time back it.
    #[test]
    fn an_all_lists_exactly_the_live_sandboxes_before_it() {
        let w = World::new();
        let issuer = AgentId::generate();
        let signed = AT + 100;
        let (a, b, ended, expired, recent) = (
            SandboxId::generate(),
            SandboxId::generate(),
            SandboxId::generate(),
            SandboxId::generate(),
            SandboxId::generate(),
        );
        let before = || {
            vec![
                w.granted(),
                w.issued(a, issuer),
                w.issued(b, issuer),
                w.issued(ended, issuer),
                w.ended(ended, "stop"),
                // Expired more than the window before the signed time: out.
                w.issued_until(expired, issuer, signed - CLOCK_SKEW_MS),
                // Expired within the window: listed (and barred either way).
                w.issued_until(recent, issuer, signed - CLOCK_SKEW_MS + 1),
            ]
        };
        let with = |ids: Vec<SandboxId>| {
            let mut events = before();
            events.push(w.revoke(None, ids, signed));
            w.check(events, &w.listed())
        };
        assert!(with(sorted(vec![a, b, recent])).is_ok());
        for wrong in [
            vec![a],
            // The list as the event's own time used to decide it.
            sorted(vec![a, b]),
            sorted(vec![a, b, recent, ended]),
            sorted(vec![a, b, recent, expired]),
            sorted(vec![a, b, recent, SandboxId::generate()]),
            {
                let mut v = sorted(vec![a, b, recent]);
                v.reverse();
                v
            },
            vec![a, a, b, recent],
        ] {
            assert_rejected(with(wrong), "lists other sandboxes");
        }
        // Another proxy's sandbox is not this proxy's to list.
        let other = World::new();
        let mut events = before();
        events.push(other.issued(SandboxId::generate(), issuer));
        events.push(w.revoke(None, sorted(vec![a, b, recent]), signed));
        assert!(w.check(events, &w.listed()).is_ok());
    }

    /// The same list, whatever the event's own time within the window: a
    /// device whose clock ran 5 min ahead of the server's or 5 min behind
    /// it signs an `at` that far from the event, and the list the server
    /// built from that `at` verifies.
    #[test]
    fn an_all_does_not_depend_on_the_events_own_time() {
        let w = World::new();
        let issuer = AgentId::generate();
        let signed = AT + 1_000;
        let (soon, later) = (SandboxId::generate(), SandboxId::generate());
        for logged_at in [signed - CLOCK_SKEW_MS, signed, signed + CLOCK_SKEW_MS] {
            let mut r = w.revoke(None, sorted(vec![soon, later]), signed);
            r.at = logged_at;
            let events = vec![
                w.granted(),
                // Expires just after the signed time: before the event when
                // the device ran behind, and still covered.
                w.issued_until(soon, issuer, signed + 1),
                w.issued(later, issuer),
                r,
            ];
            assert!(w.check(events, &w.listed()).is_ok(), "{logged_at}");
        }
    }

    /// The event's own time, which nobody signs, must be within the clock
    /// window of the time the person signed (review of #341, 2). It no
    /// longer decides which sandboxes an `all` covers (the signed time
    /// does), so this is a sanity check: a chain logged a day late fails.
    #[test]
    fn a_revocation_logged_far_from_when_the_person_signed_it_fails() {
        const HOUR: i64 = 3_600_000;
        let w = World::new();
        let issuer = AgentId::generate();
        let a = SandboxId::generate();
        let run = |logged_at: i64, one: Option<SandboxId>, ids: Vec<SandboxId>| {
            let mut r = w.revoke(one, ids, AT + 10);
            r.at = logged_at;
            w.check(
                vec![w.granted(), w.issued_until(a, issuer, AT + HOUR), r],
                &w.listed(),
            )
        };
        // The reviewer's chain: an `all` logged a day later, leaving out
        // `a`, which lives for an hour.
        assert_rejected(run(AT + 24 * HOUR, None, Vec::new()), "too far from");
        // Honest ones, at the edges of the window.
        for logged_at in [AT + 10, AT + 10 + CLOCK_SKEW_MS, AT + 10 - CLOCK_SKEW_MS] {
            assert!(run(logged_at, None, vec![a]).is_ok(), "{logged_at}");
        }
        for logged_at in [AT + 10 + CLOCK_SKEW_MS + 1, AT + 10 - CLOCK_SKEW_MS - 1] {
            assert_rejected(run(logged_at, None, vec![a]), "too far from");
            assert_rejected(run(logged_at, Some(a), Vec::new()), "too far from");
        }
    }

    #[test]
    fn a_forged_replayed_or_reshaped_revocation_fails() {
        let w = World::new();
        let issuer = AgentId::generate();
        let a = SandboxId::generate();
        let run = |events: Vec<AuditEvent>| {
            let mut all = vec![w.granted(), w.issued(a, issuer)];
            all.extend(events);
            w.check(all, &w.listed())
        };
        let mallory = IdentityKeyPair::generate();
        assert_rejected(
            run(vec![w.revoke_by(&mallory, Some(a), Vec::new(), AT)]),
            "does not verify",
        );
        // The same scope again, or earlier: a replay.
        let once = w.revoke(Some(a), Vec::new(), AT + 10);
        assert_rejected(run(vec![once.clone(), once]), "replayed");
        assert_rejected(
            run(vec![
                w.revoke(None, vec![a], AT + 10),
                w.revoke(None, vec![a], AT + 5),
            ]),
            "replayed",
        );
        // What the account signed, moved: another scope, time or proxy.
        let mut moved = w.revoke(Some(a), Vec::new(), AT);
        moved.sandbox_id = None;
        moved.sandbox_ids = vec![a];
        assert_rejected(run(vec![moved]), "does not verify");
        let mut later = w.revoke(Some(a), Vec::new(), AT);
        later.decided_at = Some(AT + 1);
        assert_rejected(run(vec![later]), "does not verify");
        let mut untimed = w.revoke(Some(a), Vec::new(), AT);
        untimed.decided_at = None;
        assert_rejected(run(vec![untimed]), "no time");
        let mut nobody = w.revoke(Some(a), Vec::new(), AT);
        nobody.agent_id = None;
        assert_rejected(run(vec![nobody]), "no proxy");
        // A sandbox that proxy never issued.
        let stranger = SandboxId::generate();
        assert_rejected(
            run(vec![w.revoke(Some(stranger), Vec::new(), AT)]),
            "no sandbox that proxy issued",
        );
        // One sandbox with a list, or anything else on the event.
        let mut listed = w.revoke(Some(a), Vec::new(), AT);
        listed.sandbox_ids = vec![a];
        assert_rejected(run(vec![listed]), "sandboxes differs");
        let mut with_item = w.revoke(Some(a), Vec::new(), AT);
        with_item.item_id = Some(w.item);
        assert_rejected(run(vec![with_item]), "target");
        let mut with_outcome = w.revoke(Some(a), Vec::new(), AT);
        with_outcome.outcome = Some("allow".into());
        assert_rejected(run(vec![with_outcome]), "data");
        let mut unsigned = w.revoke(Some(a), Vec::new(), AT);
        unsigned.account_signature = None;
        assert_rejected(run(vec![unsigned]), "signature");
        let mut agent = w.revoke(Some(a), Vec::new(), AT);
        agent.actor = ActorKind::Agent;
        assert_rejected(run(vec![agent]), "wrong actor");
        // No other event names sandboxes this way.
        let mut access = w.access();
        access.sandbox_id = Some(a);
        assert_rejected(run(vec![access]), "sandbox nobody signed");
        let mut issued = w.issued(SandboxId::generate(), issuer);
        issued.sandbox_ids = vec![a];
        assert_rejected(run(vec![issued]), "sandbox nobody signed");
    }

    /// `person` answers a revocation of that sandbox by the person, earlier
    /// in the chain, with its `at`; `at` goes with `person` only.
    #[test]
    fn a_person_end_answers_a_revocation_before_it() {
        let w = World::new();
        let issuer = AgentId::generate();
        let (a, b) = (SandboxId::generate(), SandboxId::generate());
        let run = |events: Vec<AuditEvent>| {
            let mut all = vec![w.granted(), w.issued(a, issuer), w.issued(b, issuer)];
            all.extend(events);
            w.check(all, &w.listed())
        };
        assert_rejected(
            run(vec![w.person_end(a, AT)]),
            "answers no revocation by the person",
        );
        assert_rejected(
            run(vec![
                w.revoke(Some(a), Vec::new(), AT + 10),
                w.person_end(a, AT + 11),
            ]),
            "answers no revocation by the person",
        );
        // A revocation of another sandbox is not this one's.
        assert_rejected(
            run(vec![
                w.revoke(Some(b), Vec::new(), AT + 10),
                w.person_end(a, AT + 10),
            ]),
            "answers no revocation by the person",
        );
        // The answer comes after the revocation, not before.
        assert_rejected(
            run(vec![
                w.person_end(a, AT + 10),
                w.revoke(Some(a), Vec::new(), AT + 10),
            ]),
            "answers no revocation by the person",
        );
        // An `all` that covers it is enough.
        assert!(
            run(vec![
                w.revoke(None, sorted(vec![a, b]), AT + 10),
                w.person_end(a, AT + 10),
            ])
            .is_ok()
        );
        for body in [
            serde_json::json!({"reason": "person"}),
            serde_json::json!({"reason": "person", "at": 0}),
            serde_json::json!({"reason": "person_local", "at": AT}),
            serde_json::json!({"reason": "stop", "at": AT}),
            serde_json::json!(["person", AT]),
            serde_json::json!(["person_local"]),
        ] {
            assert_rejected(
                run(vec![
                    w.revoke(Some(a), Vec::new(), AT),
                    w.sandbox(a, "revoked", body),
                ]),
                "not the action's request",
            );
        }
    }

    /// After the person's revocation, an allowed call for that sandbox or
    /// its claim is a warning, as an access during a pause is (ADR 0036
    /// E3.3, ADR 0033 §7.6). Before it, and for another sandbox, quiet.
    #[test]
    fn a_call_or_claim_after_the_persons_revocation_is_a_warning() {
        let w = World::new();
        let issuer = AgentId::generate();
        let (a, b) = (SandboxId::generate(), SandboxId::generate());
        let report = w
            .check(
                vec![
                    w.granted(),
                    w.issued(a, issuer),
                    w.issued(b, issuer),
                    w.proxied_for(a),
                    w.revoke(Some(a), Vec::new(), AT + 10),
                    w.proxied_for(b),
                    w.proxied_for(a),
                    w.claimed(a),
                ],
                &w.listed(),
            )
            .unwrap();
        assert_eq!(report.warnings.len(), 2, "{:?}", report.warnings);
        assert!(report.warnings[0].contains("after the person revoked"));
        assert!(report.warnings[1].contains("after the person revoked"));
        // A refused call is what a revocation should produce: quiet.
        let mut refused = w.proxied_for(a);
        refused.outcome = Some("deny".into());
        let report = w
            .check(
                vec![
                    w.granted(),
                    w.issued(a, issuer),
                    w.revoke(Some(a), Vec::new(), AT + 10),
                    refused,
                ],
                &w.listed(),
            )
            .unwrap();
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    }

    #[test]
    fn a_sandbox_step_out_of_order_or_unsigned_fails() {
        let w = World::new();
        let issuer = AgentId::generate();
        let id = SandboxId::generate();
        let run = |events: Vec<AuditEvent>| {
            let mut all = vec![w.granted()];
            all.extend(events);
            w.check(all, &w.listed())
        };
        assert_rejected(run(vec![w.claimed(id)]), "no sandbox that proxy issued");
        assert_rejected(
            run(vec![w.ended(id, "stop")]),
            "no sandbox that proxy issued",
        );
        assert_rejected(
            run(vec![w.issued(id, issuer), w.issued(id, issuer)]),
            "already issued",
        );
        assert_rejected(
            run(vec![w.issued(id, issuer), w.claimed(id), w.claimed(id)]),
            "claimed before",
        );
        assert_rejected(
            run(vec![
                w.issued(id, issuer),
                w.ended(id, "stop"),
                w.ended(id, "ttl"),
            ]),
            "after the sandbox's end",
        );
        assert_rejected(
            run(vec![
                w.issued(id, issuer),
                w.ended(id, "stop"),
                w.claimed(id),
            ]),
            "after the sandbox's end",
        );
        for reason in ["theft", "released"] {
            assert_rejected(
                run(vec![w.issued(id, issuer), w.ended(id, reason)]),
                "only a claimed sandbox",
            );
        }
        // A reason outside the closed set is not a request of that route.
        assert_rejected(
            run(vec![w.issued(id, issuer), w.ended(id, "person")]),
            "not the action's request",
        );
        // The reason logged must be the one signed.
        let mut lied = w.ended(id, "stop");
        lied.outcome = Some("ttl".into());
        assert_rejected(run(vec![w.issued(id, issuer), lied]), "reason differs");
        let mut silent = w.ended(id, "stop");
        silent.outcome = None;
        assert_rejected(run(vec![w.issued(id, issuer), silent]), "reason differs");
        // Nothing but the proxy and the reason on the event.
        let mut extra = w.issued(id, issuer);
        extra.item_id = Some(w.item);
        assert_rejected(run(vec![extra]), "target differs");
        let mut extra = w.claimed(id);
        extra.reason = Some("why".into());
        assert_rejected(run(vec![w.issued(id, issuer), extra]), "data differs");
        // Without the body the proxy signed.
        let mut bare = w.issued(id, issuer);
        bare.agent_proof.as_mut().unwrap().body = None;
        assert_rejected(run(vec![bare]), "lacks the body");
        // Signed for another route.
        let mut moved = w.claimed(id);
        moved.action = "sandbox.revoked".into();
        assert_rejected(run(vec![w.issued(id, issuer), moved]), "not this action");
        // Another proxy (one the server does not list, so only a warning
        // for its key) cannot claim this proxy's sandbox.
        let other = World::new();
        assert_rejected(
            run(vec![w.issued(id, issuer), other.claimed(id)]),
            "no sandbox that proxy issued",
        );
        // A label nobody may show.
        let bad = w.sandbox(
            id,
            "issued",
            serde_json::json!({"sandbox_id": id, "issuer_id": issuer, "label": "a\u{202e}b",
                "profiles": ["railway"], "expires_at": AT}),
        );
        assert_rejected(run(vec![bad]), "sandbox differs");
    }

    #[test]
    fn a_sandbox_issued_or_claimed_in_a_pause_is_a_warning() {
        let w = World::new();
        let issuer = AgentId::generate();
        let (a, b) = (SandboxId::generate(), SandboxId::generate());
        let mut events = vec![w.granted(), w.pause(Some(issuer), true, AT - 1_000, 0)];
        events.push(w.issued(a, issuer));
        events.push(w.pause(Some(issuer), false, AT - 500, 0));
        events.push(w.issued(b, issuer));
        // An end is never one: it only takes access away.
        events.push(w.pause(None, true, AT - 100, 0));
        events.push(w.ended(b, "stop"));
        let report = w.check(events, &w.listed()).unwrap();
        assert_eq!(report.warnings.len(), 1, "{:?}", report.warnings);
        assert!(report.warnings[0].contains("was paused"));
    }

    impl World {
        /// The proxy's `sandbox.store_reset` with `epoch`.
        fn store_reset(&self, epoch: &[u8]) -> AuditEvent {
            let body = serde_json::to_vec(
                &serde_json::json!({ "store_epoch": Blob::new(epoch.to_vec()) }),
            )
            .unwrap();
            self.signed(
                "sandbox.store_reset",
                "POST",
                PATH_STORE_RESET,
                Some(&body),
                AT,
            )
        }
    }

    /// Each reset names a new epoch, and the last one is the proxy's
    /// current epoch in the report (spec §13.12).
    #[test]
    fn a_store_reset_sets_the_proxys_epoch_once() {
        let w = World::new();
        let (one, two) = ([1u8; 16], [2u8; 16]);
        let report = w
            .check(
                vec![w.granted(), w.store_reset(&one), w.store_reset(&two)],
                &w.listed(),
            )
            .unwrap();
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_eq!(report.agent_signatures, 2);
        assert_eq!(
            report.store_epochs,
            vec![StoreEpoch {
                proxy: w.agent,
                store_epoch: Blob::new(two.to_vec()),
                seq: 3,
            }]
        );
        // The report keeps it across the apps' boundary.
        let back: VerifyReport =
            serde_json::from_str(&serde_json::to_string(&report).unwrap()).unwrap();
        assert_eq!(back.store_epochs, report.store_epochs);
        // A proxy never starts an epoch twice, not even an old one.
        assert_rejected(
            w.check(
                vec![
                    w.granted(),
                    w.store_reset(&one),
                    w.store_reset(&two),
                    w.store_reset(&one),
                ],
                &w.listed(),
            ),
            "started before",
        );
        // Another proxy may happen to name the same bytes: epochs are
        // per proxy.
        let other = World::new();
        let report = w
            .check(
                vec![w.granted(), w.store_reset(&one), other.store_reset(&one)],
                &w.listed(),
            )
            .unwrap();
        // Its key was not checked (the server does not list it), so it
        // has no current epoch: none of its heartbeats would count.
        assert_eq!(report.warnings.len(), 1, "{:?}", report.warnings);
        assert_eq!(report.store_epochs.len(), 1);
        assert_eq!(report.store_epochs[0].proxy, w.agent);
    }

    #[test]
    fn a_store_reset_out_of_shape_fails() {
        let w = World::new();
        let run = |events: Vec<AuditEvent>| {
            let mut all = vec![w.granted()];
            all.extend(events);
            w.check(all, &w.listed())
        };
        assert_rejected(run(vec![w.store_reset(&[1; 15])]), "store epoch differs");
        let extra = w.signed(
            "sandbox.store_reset",
            "POST",
            PATH_STORE_RESET,
            Some(br#"{"store_epoch":"AQEBAQEBAQEBAQEBAQEBAQ","seq":1}"#),
            AT,
        );
        assert_rejected(run(vec![extra]), "not the action's request");
        // Only as an object: serde also reads the struct from an array.
        let listed = w.signed(
            "sandbox.store_reset",
            "POST",
            PATH_STORE_RESET,
            Some(br#"["AQEBAQEBAQEBAQEBAQEBAQ"]"#),
            AT,
        );
        assert_rejected(run(vec![listed]), "not the action's request");
        let mut bare = w.store_reset(&[1; 16]);
        bare.agent_proof.as_mut().unwrap().body = None;
        assert_rejected(run(vec![bare]), "lacks the body");
        // A heartbeat is not a reset, even signed by the same proxy.
        let moved = w.signed(
            "sandbox.store_reset",
            "PUT",
            klav_proto::sandbox::PATH_SANDBOX_STATE,
            Some(br#"{"store_epoch":"AQEBAQEBAQEBAQEBAQEBAQ"}"#),
            AT,
        );
        assert_rejected(run(vec![moved]), "not this action");
        let mut said = w.store_reset(&[1; 16]);
        said.outcome = Some("allow".into());
        assert_rejected(run(vec![said]), "reason differs");
        let mut named = w.store_reset(&[1; 16]);
        named.sandbox_id = Some(SandboxId::generate());
        assert_rejected(run(vec![named]), "names a sandbox nobody signed");
        let mut extra = w.store_reset(&[1; 16]);
        extra.item_id = Some(w.item);
        assert_rejected(run(vec![extra]), "target differs");
        // While the proxy was paused: the server would have refused it.
        let report = run(vec![
            w.pause(Some(w.agent), true, AT - 1_000, 0),
            w.store_reset(&[1; 16]),
        ])
        .unwrap();
        assert_eq!(report.warnings.len(), 1, "{:?}", report.warnings);
        assert!(report.warnings[0].contains("was paused"));
    }

    #[test]
    fn an_honest_agent_chain_verifies() {
        let w = World::new();
        let task = TaskId::generate();
        let request = serde_json::to_vec(&serde_json::json!({
            "v": 1, "task": "facturas", "reason": "descargar", "duration_secs": 600,
            "access": [{"vault_id": VaultId::generate(), "project_id": ProjectId::generate(),
                        "item_id": w.item, "permissions": ["fill"]}],
        }))
        .unwrap();
        let mut requested = w.signed(
            "task.requested",
            "POST",
            "/v1/agent/tasks",
            Some(&request),
            AT,
        );
        requested.task_id = Some(task);
        requested.reason = Some("descargar".into());
        let end = br#"{"reason":"listo"}"#;
        let mut ended = w.signed(
            "task.ended",
            "POST",
            &format!("/v1/agent/tasks/{task}/end"),
            Some(end),
            AT + CLOCK_SKEW_MS,
        );
        ended.task_id = Some(task);
        ended.outcome = Some("agent".into());
        ended.reason = Some("listo".into());
        // An item write too large to keep its body.
        let mut update = w.signed(
            "agent.update",
            "PUT",
            &format!("/v1/agent/items/{}", w.item),
            None,
            AT - CLOCK_SKEW_MS,
        );
        update.item_id = Some(w.item);
        update.permission = Some(Permission::Update);
        update.reason = Some("rotate".into());
        let mut registered = AuditEvent::new(ActorKind::Agent, "agent.registered");
        registered.agent_id = Some(w.agent);
        let report = w
            .check(
                vec![
                    registered,
                    w.granted(),
                    w.access(),
                    w.approval(),
                    requested,
                    ended,
                    update,
                ],
                &w.listed(),
            )
            .unwrap();
        assert_eq!(report.agent_signatures, 4);
        assert_eq!(report.account_signatures, 2);
        assert!(report.warnings.is_empty());
    }

    #[test]
    fn an_access_needs_the_body_the_agent_signed() {
        let w = World::new();
        let mut access = w.access();
        access.agent_proof.as_mut().unwrap().body = None;
        assert_rejected(
            w.check(vec![w.granted(), access], &w.listed()),
            "lacks the body",
        );
        let mut task = w.signed("task.requested", "POST", "/v1/agent/tasks", None, AT);
        task.task_id = Some(TaskId::generate());
        task.reason = Some("x".into());
        assert_rejected(
            w.check(vec![w.granted(), task], &w.listed()),
            "lacks the body",
        );
    }

    /// A `fill` that names a sandbox is something the server refuses
    /// before it logs (ADR 0036 E3.3): in the chain it is tampering.
    #[test]
    fn only_a_proxied_access_names_a_sandbox() {
        let w = World::new();
        let body = serde_json::to_vec(&serde_json::json!({
            "item_id": w.item,
            "permission": "fill",
            "reason": " log in ",
            "claims": {"domain": "example.com"},
            "sandbox": klav_core::ids::SandboxId::generate(),
        }))
        .unwrap();
        let mut e = w.signed("agent.access", "POST", "/v1/agent/access", Some(&body), AT);
        e.item_id = Some(w.item);
        e.permission = Some(Permission::Fill);
        e.reason = Some("log in".into());
        e.domain = Some("example.com".into());
        e.outcome = Some("allow".into());
        assert_rejected(
            w.check(vec![w.granted(), e], &w.listed()),
            "a sandbox on an access that is not proxy",
        );
    }

    #[test]
    fn the_action_not_the_actor_decides_what_is_required() {
        let w = World::new();
        // An agent's item change, written as if the person made it.
        let mut person = AuditEvent::new(ActorKind::Person, "agent.access");
        person.item_id = Some(w.item);
        assert_rejected(w.check(vec![person], &w.listed()), "wrong actor");
        let mut agent_wrote = AuditEvent::new(ActorKind::Agent, "item.updated");
        agent_wrote.item_id = Some(w.item);
        assert_rejected(w.check(vec![agent_wrote], &w.listed()), "wrong actor");
        assert_rejected(
            w.check(
                vec![AuditEvent::new(ActorKind::Person, "agent.export")],
                &w.listed(),
            ),
            "unknown action",
        );
        let mut odd_end = AuditEvent::new(ActorKind::Agent, "task.ended");
        odd_end.outcome = Some("magic".into());
        assert_rejected(w.check(vec![odd_end], &w.listed()), "unknown action");
        // Nothing signed backs a permission on a server-attested event.
        let mut claimed = AuditEvent::new(ActorKind::Person, "item.updated");
        claimed.permission = Some(Permission::Reveal);
        assert_rejected(w.check(vec![claimed], &w.listed()), "nobody signed");
    }

    #[test]
    fn a_passkey_use_is_the_persons_and_names_no_site() {
        // ADR 0020 §10: only the server attests it; with the agent and task
        // when an agent used it in a task, never with a host.
        let w = World::new();
        let mut used = AuditEvent::new(ActorKind::Person, "passkey.used");
        used.item_id = Some(w.item);
        w.check(vec![used.clone()], &w.listed()).expect("verifies");
        let mut as_agent = used.clone();
        as_agent.actor = ActorKind::Agent;
        assert_rejected(w.check(vec![as_agent], &w.listed()), "wrong actor");
        used.domain = Some("shop.example".into());
        assert_rejected(w.check(vec![used], &w.listed()), "nobody signed");
    }

    #[test]
    fn the_signed_route_must_be_the_actions() {
        let w = World::new();
        // A real signature of `GET /v1/agent/me`, passed off as an access.
        let mut me = w.signed("agent.access", "GET", "/v1/agent/me", Some(b""), AT);
        me.item_id = Some(w.item);
        me.permission = Some(Permission::Fill);
        assert_rejected(
            w.check(vec![w.granted(), me], &w.listed()),
            "not this action",
        );
        // An update signed for another item.
        let mut other = w.signed(
            "agent.update",
            "PUT",
            &format!("/v1/agent/items/{}", ItemId::generate()),
            None,
            AT,
        );
        other.item_id = Some(w.item);
        other.permission = Some(Permission::Update);
        assert_rejected(
            w.check(vec![w.granted(), other], &w.listed()),
            "not this action",
        );
    }

    #[test]
    fn the_event_says_what_the_agent_signed() {
        let w = World::new();
        let mut item = w.access();
        item.item_id = Some(ItemId::generate());
        assert_rejected(w.check(vec![w.granted(), item], &w.listed()), "the item");
        let mut permission = w.access();
        permission.permission = Some(Permission::Reveal);
        assert_rejected(
            w.check(vec![w.granted(), permission], &w.listed()),
            "the permission",
        );
        let mut host = w.access();
        host.domain = Some("bank.example".into());
        assert_rejected(w.check(vec![w.granted(), host], &w.listed()), "the host");
        let mut dropped = w.access();
        dropped.domain = None;
        assert_rejected(w.check(vec![w.granted(), dropped], &w.listed()), "the host");
    }

    #[test]
    fn oauth_state_events_verify_and_reject_impossible_shapes() {
        let w = World::new();
        let epoch = klav_proto::agent::OAuthEpoch::parse("0123456789abcdef0123456789abcdef")
            .expect("epoch");
        let mut blob = vec![0x01, 0x17];
        blob.resize(klav_core::crypto::oauth::TOKEN_STATE_BLOB_OVERHEAD + 1, 0);
        let place = |e: &mut AuditEvent| {
            e.vault_id = Some(VaultId::generate());
            e.project_id = Some(ProjectId::generate());
            e.item_id = Some(w.item);
        };
        let commit_body = serde_json::to_vec(&OAuthCommitRequest {
            lease_id: klav_core::ids::OAuthLeaseId::generate(),
            oauth_epoch: epoch.clone(),
            seq: 1,
            blob: Blob::new(blob.clone()),
            access_expires_at: AT + 60_000,
        })
        .unwrap();
        let path = format!("/v1/agent/proxy/oauth-state/{}/commit", w.item);
        let mut commit = w.signed("oauth.committed", "POST", &path, Some(&commit_body), AT);
        place(&mut commit);

        let reauth_body = serde_json::to_vec(&OAuthReauthRequiredRequest {
            oauth_epoch: epoch.clone(),
        })
        .unwrap();
        let path = format!("/v1/agent/proxy/oauth-state/{}/reauth-required", w.item);
        let mut reauth = w.signed(
            "oauth.reauth_required",
            "POST",
            &path,
            Some(&reauth_body),
            AT,
        );
        place(&mut reauth);
        w.check(
            vec![
                w.granted_oauth("https://auth.example.com/oauth/token", Vec::new()),
                commit.clone(),
                reauth,
            ],
            &w.listed(),
        )
        .unwrap();

        // A large commit may omit its proof body (the route still ties the
        // event to its item); reauth is small and must always keep it.
        let path = format!("/v1/agent/proxy/oauth-state/{}/commit", w.item);
        let mut without = w.signed("oauth.committed", "POST", &path, None, AT);
        place(&mut without);
        w.check(
            vec![
                w.granted_oauth("https://auth.example.com/oauth/token", Vec::new()),
                without,
            ],
            &w.listed(),
        )
        .unwrap();
        let path = format!("/v1/agent/proxy/oauth-state/{}/reauth-required", w.item);
        let mut missing = w.signed("oauth.reauth_required", "POST", &path, None, AT);
        place(&mut missing);
        assert_rejected(
            w.check(
                vec![
                    w.granted_oauth("https://auth.example.com/oauth/token", Vec::new()),
                    missing,
                ],
                &w.listed(),
            ),
            "lacks the body",
        );

        // Metadata nobody signed, and a blob that is not a kind-0x17 v1
        // envelope, are tampering even when the signature itself is genuine.
        let mut shaped = commit.clone();
        shaped.outcome = Some("allow".into());
        assert_rejected(
            w.check(
                vec![
                    w.granted_oauth("https://auth.example.com/oauth/token", Vec::new()),
                    shaped,
                ],
                &w.listed(),
            ),
            "differs from what the proxy signed",
        );
        let mut bad_blob = blob;
        bad_blob[1] = 0x11;
        let bad_body = serde_json::to_vec(&OAuthCommitRequest {
            lease_id: klav_core::ids::OAuthLeaseId::generate(),
            oauth_epoch: epoch,
            seq: 1,
            blob: Blob::new(bad_blob),
            access_expires_at: AT + 60_000,
        })
        .unwrap();
        let path = format!("/v1/agent/proxy/oauth-state/{}/commit", w.item);
        let mut bad = w.signed("oauth.committed", "POST", &path, Some(&bad_body), AT);
        place(&mut bad);
        assert_rejected(
            w.check(
                vec![
                    w.granted_oauth("https://auth.example.com/oauth/token", Vec::new()),
                    bad,
                ],
                &w.listed(),
            ),
            "token state blob",
        );
    }

    /// ADR 0059 §3–§5: OAuth refresh/state and orchestrator-caller access
    /// verify against the account-signed v8 grant, not against mutable event
    /// metadata. Every forged or impossible case below fails verification.
    #[test]
    fn oauth_and_caller_accesses_verify_against_the_signed_v8_grant() {
        let w = World::new();
        let token_url = "https://auth.example.com/oauth/token";
        let caller = AgentId::generate();
        let caller_entry = klav_proto::agent::ProxyCaller {
            agent_id: caller,
            public_identity: Blob::new(w.agent_keys.public().encode().to_vec()),
            label: "orchestrator".into(),
            profiles: vec!["boat".into()],
            rate_per_minute: 60,
        };
        let grant = || w.granted_oauth(token_url, vec![caller_entry.clone()]);
        let access = |caller_id: Option<AgentId>, refresh: bool, host: &str| {
            let mut body = serde_json::json!({
                "item_id": w.item,
                "permission": "proxy",
                "reason": "use it",
                "claims": {"domain": host, "method": "POST", "path": "/oauth/token", "oauth_refresh": refresh},
            });
            if let Some(caller_id) = caller_id {
                body["caller"] = caller_id.to_string().into();
            }
            let body = serde_json::to_vec(&body).unwrap();
            let mut e = w.signed("agent.access", "POST", "/v1/agent/access", Some(&body), AT);
            e.item_id = Some(w.item);
            e.permission = Some(Permission::Proxy);
            e.reason = Some("use it".into());
            e.domain = Some(host.into());
            e.method = Some("POST".into());
            e.path = Some("/oauth/token".into());
            e.outcome = Some("allow".into());
            e
        };
        // Honest forms verify: a listed caller on an ordinary call, and the
        // signed token endpoint as a direct refresh (a caller can never be
        // combined with refresh by the wire grammar, so exercise them apart).
        let ordinary = access(Some(caller), false, "api.example.com");
        w.check(vec![grant(), ordinary], &w.listed()).unwrap();
        w.check(
            vec![grant(), access(None, true, "auth.example.com")],
            &w.listed(),
        )
        .unwrap();
        // A non-default port is part of the signed endpoint and uses the
        // authority form in claims.domain.
        w.check(
            vec![
                w.granted_oauth("https://auth.example.com:8443/oauth/token", Vec::new()),
                access(None, true, "auth.example.com:8443"),
            ],
            &w.listed(),
        )
        .unwrap();
        assert_rejected(
            w.check(
                vec![
                    w.granted_oauth("https://auth.example.com:8443/oauth/token", Vec::new()),
                    access(None, true, "auth.example.com"),
                ],
                &w.listed(),
            ),
            "does not match the signed OAuth token_url",
        );

        // 1. A caller not in the signed callers list.
        assert_rejected(
            w.check(
                vec![
                    grant(),
                    access(Some(AgentId::generate()), false, "api.example.com"),
                ],
                &w.listed(),
            ),
            "caller the proxy's signed grant does not list",
        );
        // 2. An allowed access after that caller was paused.
        let paused = w.pause(Some(caller), true, AT - 1, 0);
        assert_rejected(
            w.check(
                vec![
                    grant(),
                    paused,
                    access(Some(caller), false, "api.example.com"),
                ],
                &w.listed(),
            ),
            "after that caller was paused",
        );
        // 3. A refresh that does not match the signed token_url.
        assert_rejected(
            w.check(
                vec![grant(), access(None, true, "evil.example.com")],
                &w.listed(),
            ),
            "does not match the signed OAuth token_url",
        );

        let epoch = klav_proto::agent::OAuthEpoch::parse("0123456789abcdef0123456789abcdef")
            .expect("epoch");
        let mut blob = vec![0x01, 0x17];
        blob.resize(klav_core::crypto::oauth::TOKEN_STATE_BLOB_OVERHEAD + 1, 0);
        let body = serde_json::to_vec(&OAuthCommitRequest {
            lease_id: klav_core::ids::OAuthLeaseId::generate(),
            oauth_epoch: epoch.clone(),
            seq: 1,
            blob: Blob::new(blob),
            access_expires_at: AT + 60_000,
        })
        .unwrap();
        let place = |e: &mut AuditEvent| {
            e.vault_id = Some(VaultId::generate());
            e.project_id = Some(ProjectId::generate());
            e.item_id = Some(w.item);
        };
        let mut commit = w.signed(
            "oauth.committed",
            "POST",
            &format!("/v1/agent/proxy/oauth-state/{}/commit", w.item),
            Some(&body),
            AT,
        );
        place(&mut commit);
        // 4/5. OAuth state events from a grant with no OAuth profile for the item.
        assert_rejected(
            w.check(vec![w.granted(), commit.clone()], &w.listed()),
            "has no OAuth profile for the item",
        );
        let reauth_body =
            serde_json::to_vec(&OAuthReauthRequiredRequest { oauth_epoch: epoch }).unwrap();
        let mut reauth = w.signed(
            "oauth.reauth_required",
            "POST",
            &format!("/v1/agent/proxy/oauth-state/{}/reauth-required", w.item),
            Some(&reauth_body),
            AT,
        );
        place(&mut reauth);
        assert_rejected(
            w.check(vec![w.granted(), reauth], &w.listed()),
            "has no OAuth profile for the item",
        );
        // 6. OAuth state writes after the proxy itself was paused.
        let paused_proxy = w.pause(Some(w.agent), true, AT - 1, 0);
        assert_rejected(
            w.check(vec![grant(), paused_proxy, commit], &w.listed()),
            "after its proxy was paused",
        );
    }

    #[test]
    fn a_proxied_call_says_the_method_and_path_the_agent_signed() {
        let w = World::new();
        let proxied = || {
            let body = serde_json::to_vec(&serde_json::json!({
                "item_id": w.item,
                "permission": "proxy",
                "reason": "deploy",
                "claims": {"domain": "api.example.com", "method": "POST", "path": "/graphql"},
            }))
            .unwrap();
            let mut e = w.signed("agent.access", "POST", "/v1/agent/access", Some(&body), AT);
            e.item_id = Some(w.item);
            e.permission = Some(Permission::Proxy);
            e.reason = Some("deploy".into());
            e.domain = Some("api.example.com".into());
            e.method = Some("POST".into());
            e.path = Some("/graphql".into());
            e.outcome = Some("allow".into());
            e
        };
        let report = w.check(vec![w.granted(), proxied()], &w.listed()).unwrap();
        assert_eq!(report.agent_signatures, 1);

        let mut method = proxied();
        method.method = Some("DELETE".into());
        assert_rejected(
            w.check(vec![w.granted(), method], &w.listed()),
            "the method",
        );
        let mut path = proxied();
        path.path = Some("/admin".into());
        assert_rejected(w.check(vec![w.granted(), path], &w.listed()), "the path");
        let mut dropped = proxied();
        dropped.path = None;
        assert_rejected(w.check(vec![w.granted(), dropped], &w.listed()), "the path");
        // A method or path the agent never signed, on another access…
        let mut fill = w.access();
        fill.method = Some("GET".into());
        assert_rejected(w.check(vec![w.granted(), fill], &w.listed()), "the method");
        // …or on an event nothing signed.
        let mut grant = w.granted();
        grant.path = Some("/".into());
        assert!(w.check(vec![grant], &w.listed()).is_err());
    }

    /// ADR 0049 §5.4 and §6: a proxied MCP call's signed tool, argument
    /// digest and local client verify, show in the log, and anything
    /// outside their grammars (which the server refuses before it logs)
    /// is tampering.
    #[test]
    fn an_mcp_call_verifies_and_out_of_grammar_fields_are_tampering() {
        let w = World::new();
        let args = klav_core::crypto::mcp::digest_text(&[4; 32]);
        let mcp =
            |permission: &str, tool: &str, local: Option<&str>, sandbox: Option<SandboxId>| {
                let mut body = serde_json::json!({
                    "item_id": w.item,
                    "permission": permission,
                    "reason": "look at the logs",
                    "claims": {
                        "domain": "api.maple.dev", "method": "POST", "path": "/mcp",
                        "mcp_tool": tool, "mcp_args": args,
                    },
                });
                if let Some(local) = local {
                    body["local_client"] = local.into();
                }
                if let Some(sandbox) = sandbox {
                    body["sandbox"] = sandbox.to_string().into();
                }
                let body = serde_json::to_vec(&body).unwrap();
                let mut e = w.signed("agent.access", "POST", "/v1/agent/access", Some(&body), AT);
                e.item_id = Some(w.item);
                e.permission = serde_json::from_value(permission.into()).ok();
                e.reason = Some("look at the logs".into());
                e.domain = Some("api.maple.dev".into());
                e.method = Some("POST".into());
                e.path = Some("/mcp".into());
                e.outcome = Some("allow".into());
                e
            };
        let good = mcp("proxy", "query_logs", Some("claude-code"), None);
        let report = w
            .check(vec![w.granted(), good.clone()], &w.listed())
            .unwrap();
        assert_eq!(report.agent_signatures, 1);
        assert_eq!(
            mcp_of(&good),
            (Some("query_logs".into()), Some("claude-code".into()))
        );
        for (bad, why) in [
            (mcp("proxy", "query logs", None, None), "tool"),
            (mcp("proxy", "q\u{202e}l", None, None), "bidi tool"),
            (
                mcp("proxy", "query_logs", Some("Claude Code"), None),
                "client",
            ),
            (
                mcp(
                    "proxy",
                    "query_logs",
                    Some("cursor"),
                    Some(SandboxId::generate()),
                ),
                "two callers",
            ),
        ] {
            assert_eq!(mcp_of(&bad), (None, None), "{why}");
            assert_rejected(
                w.check(
                    vec![
                        w.granted_oauth("https://auth.example.com/oauth/token", Vec::new()),
                        bad,
                    ],
                    &w.listed(),
                ),
                "MCP tool or caller",
            );
        }
        // A tool on anything but `proxy`.
        let mut fill = mcp("fill", "query_logs", None, None);
        fill.method = None;
        fill.path = None;
        assert!(w.check(vec![w.granted(), fill], &w.listed()).is_err());
    }

    /// ADR 0052 §3: a WebSocket handshake's signed access (`upgrade`)
    /// verifies; one outside its grammar (not `proxy`, not `GET`, with a
    /// tool or a local client), which the server refuses before it logs, is
    /// tampering. A log without `upgrade` verifies as it always did.
    #[test]
    fn a_handshake_verifies_and_out_of_grammar_upgrades_are_tampering() {
        let w = World::new();
        let handshake = |permission: &str, method: &str, extra: serde_json::Value| {
            let mut body = serde_json::json!({
                "item_id": w.item,
                "permission": permission,
                "reason": "psql through the tunnel",
                "claims": {
                    "domain": "tunnel.example.com", "method": method,
                    "path": "/tunnel/projects/p", "upgrade": "websocket",
                },
            });
            if let serde_json::Value::Object(extra) = extra {
                for (k, v) in extra {
                    if k == "claims" {
                        body["claims"]
                            .as_object_mut()
                            .unwrap()
                            .extend(v.as_object().unwrap().clone());
                    } else {
                        body[k] = v;
                    }
                }
            }
            let body = serde_json::to_vec(&body).unwrap();
            let mut e = w.signed("agent.access", "POST", "/v1/agent/access", Some(&body), AT);
            e.item_id = Some(w.item);
            e.permission = serde_json::from_value(permission.into()).ok();
            e.reason = Some("psql through the tunnel".into());
            e.domain = Some("tunnel.example.com".into());
            e.method = Some(method.into());
            e.path = Some("/tunnel/projects/p".into());
            e.outcome = Some("allow".into());
            e
        };
        let good = handshake("proxy", "GET", serde_json::json!({}));
        let report = w.check(vec![w.granted(), good], &w.listed()).unwrap();
        assert_eq!(report.agent_signatures, 1);
        let with_sandbox = handshake(
            "proxy",
            "GET",
            serde_json::json!({"sandbox": SandboxId::generate().to_string()}),
        );
        w.check(vec![w.granted(), with_sandbox], &w.listed())
            .unwrap();
        for (bad, why) in [
            (handshake("proxy", "POST", serde_json::json!({})), "POST"),
            (
                handshake(
                    "proxy",
                    "GET",
                    serde_json::json!({"claims": {
                        "mcp_tool": "query_logs",
                        "mcp_args": klav_core::crypto::mcp::digest_text(&[4; 32]),
                    }}),
                ),
                "tool",
            ),
            (
                handshake(
                    "proxy",
                    "GET",
                    serde_json::json!({"local_client": "cursor"}),
                ),
                "local client",
            ),
        ] {
            let err = w
                .check(
                    vec![
                        w.granted_oauth("https://auth.example.com/oauth/token", Vec::new()),
                        bad,
                    ],
                    &w.listed(),
                )
                .expect_err(why);
            assert!(
                format!("{err}").contains("protocol upgrade")
                    || format!("{err}").contains("MCP tool or caller"),
                "{why}: {err}"
            );
        }
        // An upgrade on anything but `proxy`.
        let mut fill = handshake("fill", "GET", serde_json::json!({}));
        fill.method = None;
        fill.path = None;
        assert!(w.check(vec![w.granted(), fill], &w.listed()).is_err());
    }

    /// ADR 0052 §9.6, layer 14: a signed access with the Postgres claims
    /// verifies in their grammar (on `proxy`, a host and a database, and a
    /// statement's class, verbs and digest), and is tampering out of it, on
    /// another permission, or for a local client.
    #[test]
    fn postgres_claims_verify_only_in_grammar() {
        let w = World::new();
        let access = |permission: &str, claims: serde_json::Value, local: bool| {
            let mut body = serde_json::json!({
                "item_id": w.item,
                "permission": permission,
                "reason": "psql",
                "claims": claims,
            });
            if local {
                body["local_client"] = "claude".into();
            }
            let body = serde_json::to_vec(&body).unwrap();
            let mut e = w.signed("agent.access", "POST", "/v1/agent/access", Some(&body), AT);
            e.item_id = Some(w.item);
            e.permission = serde_json::from_value(permission.into()).ok();
            e.reason = Some("psql".into());
            e.domain = Some("db.example.com".into());
            e.outcome = Some("allow".into());
            e
        };
        let digest = klav_core::crypto::mcp::digest_text(&[4; 32]);
        let session = serde_json::json!({"domain": "db.example.com", "pg_database": "app"});
        let statement = serde_json::json!({"domain": "db.example.com", "pg_database": "app",
            "pg_class": "write", "pg_verbs": ["DELETE"], "pg_sql": digest});
        for claims in [&session, &statement] {
            w.check(
                vec![w.granted(), access("proxy", claims.clone(), false)],
                &w.listed(),
            )
            .unwrap();
        }
        for (permission, claims, local) in [
            ("proxy", session.clone(), true),
            (
                "proxy",
                serde_json::json!({"domain": "db.example.com", "pg_class": "write",
                    "pg_verbs": ["DELETE"], "pg_sql": digest}),
                false,
            ),
            (
                "proxy",
                serde_json::json!({"domain": "db.example.com", "pg_database": "app",
                    "pg_class": "read", "pg_verbs": ["SELECT"], "pg_sql": digest}),
                false,
            ),
            (
                "proxy",
                serde_json::json!({"domain": "db.example.com", "method": "GET", "path": "/",
                    "pg_database": "app"}),
                false,
            ),
            ("fill", statement.clone(), false),
            (
                "fill",
                serde_json::json!({"domain": "db.example.com", "pg_class": "ddl"}),
                false,
            ),
        ] {
            let err = w
                .check(
                    vec![w.granted(), access(permission, claims.clone(), local)],
                    &w.listed(),
                )
                .expect_err("tampering");
            assert!(
                format!("{err}").contains("Postgres claims"),
                "{claims}: {err}"
            );
        }
    }

    /// ADR 0052 §9.6, §13 #11: an approval for a Postgres statement
    /// verifies, once or with a lease on `write`; a lease on `admin` or
    /// `unknown`, or claims out of their grammar, are tampering.
    #[test]
    fn an_approval_for_a_postgres_statement_verifies_only_in_grammar() {
        use klav_core::policy::SqlClass;
        let w = World::new();
        let approval_for = |class: SqlClass, database: Option<&str>, lease: i64| {
            let approval = ApprovalId::generate();
            let request = serde_json::to_vec(&ApprovalRequest {
                v: 1,
                approval_id: approval,
                agent_id: w.agent,
                agent_name: "proxy".into(),
                permission: Permission::Proxy,
                vault_id: VaultId::generate(),
                project_id: ProjectId::generate(),
                item_id: Some(w.item),
                reason: "psql".into(),
                claims: Claims {
                    domain: Some("db.example.com".into()),
                    pg_database: database.map(str::to_owned),
                    pg_class: Some(class),
                    pg_verbs: vec!["DELETE".into()],
                    pg_sql: Some(klav_core::crypto::mcp::digest_text(&[4; 32])),
                    ..Claims::default()
                },
                grant_version: 1,
                requested_at: AT,
                caller: Some(klav_proto::agent::ApprovalCaller {
                    sandbox_id: Some(klav_core::ids::SandboxId::generate()),
                    local_client: None,
                    caller: None,
                }),
                items: Vec::new(),
            })
            .unwrap();
            let parsed: ApprovalRequest = serde_json::from_slice(&request).unwrap();
            let lease_until = if lease > 0 { 5 + lease } else { 0 };
            let signature = agent::sign_approval(
                &w.keys,
                &ApprovalToSign {
                    approval,
                    agent: w.agent,
                    request: &request,
                    approve: true,
                    lease_until_ms: u64::try_from(lease_until).unwrap(),
                    decided_at_ms: 5,
                },
            );
            let mut e = AuditEvent::new(ActorKind::Person, "approval.decided");
            e.at = AT;
            e.agent_id = Some(w.agent);
            e.approval_id = Some(approval);
            e.vault_id = Some(parsed.vault_id);
            e.project_id = Some(parsed.project_id);
            e.item_id = parsed.item_id;
            e.permission = Some(parsed.permission);
            e.outcome = Some("approve".into());
            e.lease_until = Some(lease_until);
            e.decided_at = Some(5);
            e.signed = Some(Blob::new(request));
            e.account_signature = Some(Blob::new(signature.to_bytes().to_vec()));
            e
        };
        for (class, lease) in [
            (SqlClass::Write, 0),
            (SqlClass::Write, 60_000),
            (SqlClass::Ddl, 60_000),
            (SqlClass::Admin, 0),
            (SqlClass::Unknown, 0),
        ] {
            w.check(
                vec![w.granted(), approval_for(class, Some("app"), lease)],
                &w.listed(),
            )
            .unwrap();
        }
        for class in [SqlClass::Admin, SqlClass::Unknown] {
            assert_rejected(
                w.check(
                    vec![w.granted(), approval_for(class, Some("app"), 60_000)],
                    &w.listed(),
                ),
                "always asks",
            );
        }
        assert_rejected(
            w.check(
                vec![w.granted(), approval_for(SqlClass::Write, None, 0)],
                &w.listed(),
            ),
            "Postgres claims",
        );
    }

    /// ADR 0052 §10: an approval for a handshake verifies, and one whose
    /// upgrade breaks its grammar is tampering.
    #[test]
    fn an_approval_for_a_handshake_verifies_only_in_grammar() {
        let w = World::new();
        let approval_for = |method: &str| {
            let approval = ApprovalId::generate();
            let request = serde_json::to_vec(&ApprovalRequest {
                v: 1,
                approval_id: approval,
                agent_id: w.agent,
                agent_name: "proxy".into(),
                permission: Permission::Proxy,
                vault_id: VaultId::generate(),
                project_id: ProjectId::generate(),
                item_id: Some(w.item),
                reason: "psql".into(),
                claims: Claims {
                    domain: Some("tunnel.example.com".into()),
                    method: Some(method.into()),
                    path: Some("/tunnel/x".into()),
                    upgrade: Some(klav_core::policy::Upgrade::Websocket),
                    ..Claims::default()
                },
                grant_version: 1,
                requested_at: AT,
                caller: None,
                items: Vec::new(),
            })
            .unwrap();
            let parsed: ApprovalRequest = serde_json::from_slice(&request).unwrap();
            let signature = agent::sign_approval(
                &w.keys,
                &ApprovalToSign {
                    approval,
                    agent: w.agent,
                    request: &request,
                    approve: true,
                    lease_until_ms: 0,
                    decided_at_ms: 5,
                },
            );
            let mut e = AuditEvent::new(ActorKind::Person, "approval.decided");
            e.at = AT;
            e.agent_id = Some(w.agent);
            e.approval_id = Some(approval);
            e.vault_id = Some(parsed.vault_id);
            e.project_id = Some(parsed.project_id);
            e.item_id = parsed.item_id;
            e.permission = Some(parsed.permission);
            e.outcome = Some("approve".into());
            e.lease_until = Some(0);
            e.decided_at = Some(5);
            e.signed = Some(Blob::new(request));
            e.account_signature = Some(Blob::new(signature.to_bytes().to_vec()));
            e
        };
        w.check(vec![w.granted(), approval_for("GET")], &w.listed())
            .unwrap();
        assert_rejected(
            w.check(vec![w.granted(), approval_for("POST")], &w.listed()),
            "protocol upgrade",
        );
    }

    #[test]
    fn an_approval_with_an_mcp_tool_and_caller_verifies_only_in_grammar() {
        let w = World::new();
        let approval_for = |tool: &str, caller: Option<klav_proto::agent::ApprovalCaller>| {
            let approval = ApprovalId::generate();
            let request = serde_json::to_vec(&ApprovalRequest {
                v: 1,
                approval_id: approval,
                agent_id: w.agent,
                agent_name: "proxy".into(),
                permission: Permission::Proxy,
                vault_id: VaultId::generate(),
                project_id: ProjectId::generate(),
                item_id: Some(w.item),
                reason: "deploy".into(),
                claims: Claims {
                    domain: Some("api.maple.dev".into()),
                    method: Some("POST".into()),
                    path: Some("/mcp".into()),
                    mcp_tool: Some(tool.into()),
                    mcp_args: Some(klav_core::crypto::mcp::digest_text(&[1; 32])),
                    ..Claims::default()
                },
                grant_version: 1,
                requested_at: AT,
                caller,
                items: Vec::new(),
            })
            .unwrap();
            let parsed: ApprovalRequest = serde_json::from_slice(&request).unwrap();
            assert_eq!(
                crate::agents::approval_mcp_ok(&parsed),
                tool_name_ok_for_test(tool)
                    && parsed.caller.as_ref().is_none_or(|c| c.is_well_formed())
            );
            let signature = agent::sign_approval(
                &w.keys,
                &ApprovalToSign {
                    approval,
                    agent: w.agent,
                    request: &request,
                    approve: true,
                    lease_until_ms: 0,
                    decided_at_ms: 5,
                },
            );
            let mut e = AuditEvent::new(ActorKind::Person, "approval.decided");
            e.at = AT;
            e.agent_id = Some(w.agent);
            e.approval_id = Some(approval);
            e.vault_id = Some(parsed.vault_id);
            e.project_id = Some(parsed.project_id);
            e.item_id = parsed.item_id;
            e.permission = Some(parsed.permission);
            e.outcome = Some("approve".into());
            e.lease_until = Some(0);
            e.decided_at = Some(5);
            e.signed = Some(Blob::new(request));
            e.account_signature = Some(Blob::new(signature.to_bytes().to_vec()));
            e
        };
        let client = |name: &str| klav_proto::agent::ApprovalCaller {
            sandbox_id: None,
            local_client: Some(name.into()),
            caller: None,
        };
        w.check(
            vec![
                w.granted(),
                approval_for("deploy_worker", Some(client("cursor"))),
            ],
            &w.listed(),
        )
        .unwrap();
        w.check(
            vec![
                w.granted(),
                approval_for(
                    "deploy_worker",
                    Some(klav_proto::agent::ApprovalCaller {
                        sandbox_id: Some(SandboxId::generate()),
                        local_client: None,
                        caller: None,
                    }),
                ),
            ],
            &w.listed(),
        )
        .unwrap();
        // ADR 0059 §5.2: an orchestrator caller is the third well-formed
        // caller variant.
        w.check(
            vec![
                w.granted(),
                approval_for(
                    "deploy_worker",
                    Some(klav_proto::agent::ApprovalCaller {
                        sandbox_id: None,
                        local_client: None,
                        caller: Some(AgentId::generate()),
                    }),
                ),
            ],
            &w.listed(),
        )
        .unwrap();
        for bad in [
            approval_for("deploy worker", None),
            approval_for("deploy_worker", Some(client("Cursor\u{202e}"))),
            approval_for(
                "deploy_worker",
                Some(klav_proto::agent::ApprovalCaller {
                    sandbox_id: None,
                    local_client: None,
                    caller: None,
                }),
            ),
        ] {
            assert_rejected(
                w.check(
                    vec![
                        w.granted_oauth("https://auth.example.com/oauth/token", Vec::new()),
                        bad,
                    ],
                    &w.listed(),
                ),
                "MCP tool or caller",
            );
        }
    }

    fn tool_name_ok_for_test(tool: &str) -> bool {
        klav_core::policy::tool_name_ok(tool)
    }

    #[test]
    fn a_security_card_is_never_decided() {
        let view = |security: Option<String>| crate::agents::ApprovalView {
            pg: None,
            tunnel: None,
            id: ApprovalId::generate(),
            status: klav_proto::agent::ApprovalStatus::Pending,
            agent_id: AgentId::generate(),
            agent: "proxy".into(),
            permission: Permission::Proxy,
            target: "x".into(),
            target_name: None,
            reason: "r".into(),
            domain: None,
            created_at: 0,
            expires_at: 0,
            lease_until: None,
            task: None,
            request_digest: String::new(),
            mcp_tool: None,
            sandbox: None,
            local_client: None,
            security,
            item_id: None,
            items: Vec::new(),
            items_warning: None,
            always_asks: false,
        };
        assert!(crate::agents::refuse_security_card(&view(None)).is_ok());
        let err = crate::agents::refuse_security_card(&view(Some(
            crate::agents::MCP_SECURITY_CARD.into(),
        )))
        .unwrap_err();
        assert!(matches!(err, ClientError::Security(_)));
        // The fixed text, never what the server sent.
        assert!(err.to_string().contains(crate::agents::MCP_SECURITY_CARD));
    }

    #[test]
    fn an_environment_approval_covers_only_the_items_it_lists() {
        // ADR 0032 §3.1: one approval for an environment and its protected
        // items; each access names it, and an item it does not list never
        // rides on it.
        let w = World::new();
        let stripe = ItemId::generate();
        let decided = w.approval_for(Permission::Inject, vec![stripe]);
        let id = decided.approval_id.unwrap();
        let report = w
            .check(
                vec![
                    w.granted(),
                    decided.clone(),
                    w.inject_access(w.item, id),
                    w.inject_access(stripe, id),
                ],
                &w.listed(),
            )
            .unwrap();
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_rejected(
            w.check(
                vec![
                    w.granted(),
                    decided.clone(),
                    w.inject_access(ItemId::generate(), id),
                ],
                &w.listed(),
            ),
            "signed for other items",
        );
        // Another permission under it is refused too.
        let mut reveal = w.inject_access(stripe, id);
        reveal.permission = Some(Permission::Reveal);
        assert!(
            w.check(vec![w.granted(), decided, reveal], &w.listed())
                .is_err()
        );
    }

    #[test]
    fn decisions_and_grants_say_what_the_account_signed() {
        let w = World::new();
        let mut approval = w.approval();
        approval.item_id = Some(ItemId::generate());
        assert_rejected(
            w.check(vec![w.granted(), approval], &w.listed()),
            "the item",
        );
        let mut permission = w.approval();
        permission.permission = Some(Permission::Reveal);
        assert_rejected(
            w.check(vec![w.granted(), permission], &w.listed()),
            "the permission",
        );
        let mut extra = w.approval();
        extra.reason = Some("something else".into());
        assert_rejected(w.check(vec![w.granted(), extra], &w.listed()), "the reason");
        // A grant whose payload names another agent than the one signed.
        let other = w.granted_for(w.agent, AgentId::generate());
        assert_rejected(w.check(vec![other], &w.listed()), "the agent");
    }

    #[test]
    fn only_a_grant_in_the_chain_vouches_for_an_agent_key() {
        let w = World::new();
        // Listed by the server, but no grant in the chain vouches for it.
        assert_rejected(w.check(vec![w.access()], &w.listed()), "vouches");
        // A key the server swapped no longer verifies the grant.
        let mut swapped = HashMap::new();
        swapped.insert(w.agent, IdentityKeyPair::generate().public().clone());
        assert_rejected(
            w.check(vec![w.granted(), w.access()], &swapped),
            "does not verify",
        );
        // An agent the server no longer lists: a warning, not tampering.
        let second = w.access();
        let report = w
            .check(vec![w.granted(), w.access(), second], &HashMap::new())
            .unwrap();
        assert_eq!(report.agent_signatures, 0);
        assert_eq!(report.account_signatures, 0);
        assert_eq!(report.warnings.len(), 1, "{:?}", report.warnings);
        // …but what the event says is still checked.
        let mut moved = w.access();
        moved.item_id = Some(ItemId::generate());
        assert_rejected(
            w.check(vec![w.granted(), moved], &HashMap::new()),
            "the item",
        );
    }

    #[test]
    fn a_request_backs_one_event_close_to_when_it_was_logged() {
        let w = World::new();
        let access = w.access();
        let mut replayed = access.clone();
        replayed.outcome = Some("deny".into());
        assert_rejected(
            w.check(vec![w.granted(), access, replayed], &w.listed()),
            "already used",
        );
        let body = w.access_body();
        let late = |offset: i64| {
            let mut e = w.signed(
                "agent.access",
                "POST",
                "/v1/agent/access",
                Some(&body),
                AT + offset,
            );
            e.item_id = Some(w.item);
            e.permission = Some(Permission::Fill);
            e.reason = Some("log in".into());
            e.domain = Some("example.com".into());
            e
        };
        assert_rejected(
            w.check(vec![w.granted(), late(CLOCK_SKEW_MS + 1)], &w.listed()),
            "too far",
        );
        assert_rejected(
            w.check(vec![w.granted(), late(-CLOCK_SKEW_MS - 1)], &w.listed()),
            "too far",
        );
        assert!(
            w.check(vec![w.granted(), late(CLOCK_SKEW_MS)], &w.listed())
                .is_ok()
        );
    }

    fn page(seqs: &[u64], head_seq: u64) -> AuditPage {
        AuditPage {
            entries: seqs
                .iter()
                .map(|&seq| {
                    let mut event = AuditEvent::new(ActorKind::Person, "item.created");
                    event.seq = seq;
                    klav_proto::audit::AuditEntry {
                        seq,
                        event: Blob::new(serde_json::to_vec(&event).unwrap()),
                        hash: Blob::new(vec![0; 32]),
                    }
                })
                .collect(),
            head_seq,
        }
    }

    #[test]
    fn pages_go_on_without_gaps() {
        let (entries, done) = accept_page(0, page(&[1, 2], 4)).unwrap();
        assert_eq!((entries.len(), done), (2, false));
        assert!(accept_page(2, page(&[3, 4], 4)).unwrap().1);
        assert!(accept_page(4, page(&[], 4)).unwrap().1);
        // A page that skips, repeats or goes back.
        assert!(accept_page(2, page(&[4], 4)).is_err());
        assert!(accept_page(2, page(&[2, 3], 4)).is_err());
        assert!(accept_page(2, page(&[3, 3], 4)).is_err());
        // A server that stops short and asks to be asked again.
        assert!(accept_page(2, page(&[], 4)).is_err());
    }

    #[test]
    fn the_pin_belongs_to_an_account() {
        let me = AccountId::generate();
        let file = |account_id| {
            StoredPin::File(PinFile {
                account_id,
                seq: 3,
                hash: [7; 32],
            })
        };
        let pin = Some(Pin {
            seq: 3,
            hash: [7; 32],
        });
        assert_eq!(choose_pin(me, file(Some(me)), true), (pin, None));
        // Written before the account was recorded: still this device's.
        assert_eq!(choose_pin(me, file(None), true), (pin, None));
        assert_eq!(
            choose_pin(me, file(Some(AccountId::generate())), true),
            (None, Some(Unpinned::OtherAccount))
        );
        // No pin while there are events: first use is said, not silent.
        assert_eq!(
            choose_pin(me, StoredPin::Missing, true),
            (None, Some(Unpinned::Missing))
        );
        assert_eq!(choose_pin(me, StoredPin::Missing, false), (None, None));
        assert_eq!(
            choose_pin(me, StoredPin::Unreadable, true),
            (None, Some(Unpinned::Unreadable))
        );
        // The file round-trips, and an old one without the account reads.
        let json = serde_json::to_string(&PinFile {
            account_id: Some(me),
            seq: 3,
            hash: [7; 32],
        })
        .unwrap();
        assert!(json.contains(&me.to_string()));
        let old: PinFile =
            serde_json::from_str(&format!("{{\"seq\":3,\"hash\":\"{}\"}}", "07".repeat(32)))
                .unwrap();
        assert_eq!(old.account_id, None);
    }

    /// `rotate.*` as the server writes it: the agent's steps with their
    /// signed request, the person's with no signature.
    fn rotation_events(w: &World, task: TaskId) -> Vec<AuditEvent> {
        let rotation = RotationId::generate();
        let start = serde_json::to_vec(&serde_json::json!({
            "item_id": w.item, "reason": "repetida",
            "claims": {"domain": "Banco.Example"}, "task_id": task,
        }))
        .unwrap();
        let mut started = w.signed(
            "rotate.started",
            "POST",
            "/v1/agent/rotations",
            Some(&start),
            AT,
        );
        started.task_id = Some(task);
        started.item_id = Some(w.item);
        started.permission = Some(Permission::Rotate);
        started.reason = Some("repetida".into());
        started.domain = Some("banco.example".into());
        started.outcome = Some("allow".into());
        let finish =
            serde_json::to_vec(&serde_json::json!({"item_id": w.item, "reason": "listo"})).unwrap();
        let mut confirmed = w.signed(
            "rotate.confirmed",
            "POST",
            &format!("/v1/agent/rotations/{rotation}/confirm"),
            Some(&finish),
            AT,
        );
        confirmed.task_id = Some(task);
        confirmed.item_id = Some(w.item);
        confirmed.permission = Some(Permission::Rotate);
        confirmed.reason = Some("listo".into());
        confirmed.domain = Some("banco.example".into());
        confirmed.outcome = Some("allow".into());
        let mut person = AuditEvent::new(ActorKind::Person, "rotate.cancelled");
        person.at = AT;
        person.agent_id = Some(w.agent);
        person.task_id = Some(task);
        person.item_id = Some(w.item);
        person.domain = Some("banco.example".into());
        let mut registered = AuditEvent::new(ActorKind::Agent, "agent.registered");
        registered.agent_id = Some(w.agent);
        vec![registered, w.granted(), started, confirmed, person]
    }

    #[test]
    fn a_password_change_allowed_during_a_pause_is_a_warning() {
        let w = World::new();
        let mut events = rotation_events(&w, TaskId::generate());
        // Paused before the agent's two steps; the person's is quiet.
        events.insert(2, w.pause(None, true, AT - 1_000, 0));
        let report = w.check(events, &w.listed()).unwrap();
        assert_eq!(report.warnings.len(), 2, "{:?}", report.warnings);
        assert!(report.warnings[0].contains("rotate.started"));
        assert!(report.warnings[1].contains("rotate.confirmed"));
        assert!(
            report
                .warnings
                .iter()
                .all(|w| w.contains("while it was paused"))
        );
    }

    #[test]
    fn a_password_change_is_tied_to_the_start_the_agent_signed() {
        let w = World::new();
        let task = TaskId::generate();
        let report = w.check(rotation_events(&w, task), &w.listed()).unwrap();
        assert_eq!(report.agent_signatures, 2);
        assert!(report.warnings.is_empty());

        // The person's decision on a host no change started on.
        let mut events = rotation_events(&w, task);
        events[4].domain = Some("evil.example".into());
        assert_rejected(w.check(events, &w.listed()), "names no change started");
        // …or under another task.
        let mut events = rotation_events(&w, task);
        events[4].task_id = Some(TaskId::generate());
        assert_rejected(w.check(events, &w.listed()), "names no change started");
        // A step with no start before it.
        let mut events = rotation_events(&w, task);
        events.remove(2);
        assert_rejected(w.check(events, &w.listed()), "names no change started");
        // The person's step claims a reason nobody signed.
        let mut events = rotation_events(&w, task);
        events[4].reason = Some("la persona dijo".into());
        assert_rejected(w.check(events, &w.listed()), "claims what nobody signed");
        // A confirm logged from a signed cancel.
        let mut events = rotation_events(&w, task);
        events[3].action = "rotate.cancelled".into();
        assert_rejected(w.check(events, &w.listed()), "not this action");
        // The start's host differs from what the agent signed.
        let mut events = rotation_events(&w, task);
        events[2].domain = Some("otro.example".into());
        assert_rejected(w.check(events, &w.listed()), "host differs");
        // A start let through without its task.
        let mut events = rotation_events(&w, task);
        events[2].task_id = None;
        assert_rejected(w.check(events, &w.listed()), "without its task");
        // The step loses the body the agent signed.
        let mut events = rotation_events(&w, task);
        events[3].agent_proof.as_mut().unwrap().body = None;
        assert_rejected(w.check(events, &w.listed()), "lacks the body");
    }

    #[test]
    fn secret_request_events_verify_and_reject_tampering() {
        use klav_core::crypto::agent::sign_secret_request_decision;
        use klav_core::ids::SecretRequestId;
        use klav_core::secret_request::{SECRET_REQUEST_FORMAT_VERSION, SecretRequestStatus};

        let w = World::new();
        let req_id = SecretRequestId::generate();
        let digest = [0xab_u8; 32];
        let created_body = b"{\"opaque\":true}";

        let mut created = w.signed(
            "secret_request.created",
            "POST",
            "/v1/agent/secret-requests",
            Some(created_body),
            AT,
        );
        // Server omits proof body so proposal_blob is never retained in audit_events.
        created.agent_proof.as_mut().unwrap().body = None;
        created.secret_request_id = Some(req_id);
        created.proposal_digest = Some(Blob::new(digest.to_vec()));
        created.reason = Some("Need Stripe API key".into());

        let vault = VaultId::generate();
        let project = ProjectId::generate();
        let decision = SecretRequestDecision {
            v: SECRET_REQUEST_FORMAT_VERSION,
            request_id: req_id,
            agent_id: w.agent,
            status: SecretRequestStatus::Fulfilled,
            in_grant: true,
            vault_id: Some(vault),
            project_id: Some(project),
            item_id: Some(w.item),
            field: Some("api_key".into()),
            proxy_profile: Some("stripe".into()),
            env_linked: None,
            attach_sandbox: None,
        };
        let decision_bytes = serde_json::to_vec(&decision).unwrap();
        let sig = sign_secret_request_decision(
            &w.keys,
            &SecretRequestDecisionToSign {
                request: req_id,
                agent: w.agent,
                proposal_digest: &digest,
                decision: &decision_bytes,
                decided_at_ms: u64::try_from(AT).unwrap(),
            },
        );
        let mut decided = AuditEvent::new(ActorKind::Person, "secret_request.decided");
        decided.agent_id = Some(w.agent);
        decided.secret_request_id = Some(req_id);
        decided.proposal_digest = Some(Blob::new(digest.to_vec()));
        decided.vault_id = Some(vault);
        decided.project_id = Some(project);
        decided.item_id = Some(w.item);
        decided.outcome = Some("fulfilled".into());
        decided.decided_at = Some(AT);
        decided.signed = Some(Blob::new(decision_bytes));
        decided.account_signature = Some(Blob::new(sig.to_bytes().to_vec()));

        let report = w
            .check(
                vec![w.granted(), created.clone(), decided.clone()],
                &w.listed(),
            )
            .unwrap();
        assert_eq!(report.agent_signatures, 1);
        assert_eq!(report.account_signatures, 2);

        // Tampered item_id on secret_request.decided is rejected.
        let mut bad_item = decided.clone();
        bad_item.item_id = Some(ItemId::generate());
        assert_rejected(
            w.check(vec![w.granted(), created.clone(), bad_item], &w.listed()),
            "target differs",
        );

        // Tampered proposal_digest breaks the account signature.
        let mut bad_digest = decided.clone();
        bad_digest.proposal_digest = Some(Blob::new(vec![0xcd; 32]));
        assert_rejected(
            w.check(vec![w.granted(), created.clone(), bad_digest], &w.listed()),
            "signature does not verify",
        );

        // A created event naming a sandbox the chain never issued (ADR
        // 0053 layer 4): the server can't make one up.
        let mut sandboxed = created.clone();
        sandboxed.sandbox_id = Some(klav_core::ids::SandboxId::generate());
        assert_rejected(
            w.check(vec![w.granted(), sandboxed, decided.clone()], &w.listed()),
            "names a sandbox that proxy did not issue earlier in the log",
        );
        // The decided event never names one.
        let mut decided_sandbox = decided.clone();
        decided_sandbox.sandbox_id = Some(klav_core::ids::SandboxId::generate());
        assert_rejected(
            w.check(
                vec![w.granted(), created.clone(), decided_sandbox],
                &w.listed(),
            ),
            "names a sandbox nobody signed",
        );

        // Tampered outcome is rejected.
        let mut bad_outcome = decided;
        bad_outcome.outcome = Some("denied".into());
        assert_rejected(
            w.check(vec![w.granted(), created, bad_outcome], &w.listed()),
            "outcome differs",
        );
    }

    impl World {
        /// `secret_request.created` as the server writes it for a proxy
        /// (`self.agent`) asking on behalf of `sandbox` (ADR 0053 layer 3):
        /// no body, the sandbox on the event.
        fn sandbox_request(
            &self,
            request: SecretRequestId,
            sandbox: Option<SandboxId>,
            digest: [u8; 32],
        ) -> AuditEvent {
            let mut created = self.signed(
                "secret_request.created",
                "POST",
                "/v1/agent/secret-requests",
                Some(b"{\"opaque\":true}"),
                AT,
            );
            created.agent_proof.as_mut().unwrap().body = None;
            created.secret_request_id = Some(request);
            created.proposal_digest = Some(Blob::new(digest.to_vec()));
            created.reason = Some("the sandbox needs Maple".into());
            created.sandbox_id = sandbox;
            created
        }

        /// The person's signed decision on `request`, as the server logs it.
        fn decided_on(
            &self,
            request: SecretRequestId,
            digest: [u8; 32],
            decision: &SecretRequestDecision,
        ) -> AuditEvent {
            use klav_core::crypto::agent::sign_secret_request_decision;
            let bytes = serde_json::to_vec(decision).unwrap();
            let sig = sign_secret_request_decision(
                &self.keys,
                &SecretRequestDecisionToSign {
                    request,
                    agent: decision.agent_id,
                    proposal_digest: &digest,
                    decision: &bytes,
                    decided_at_ms: u64::try_from(AT).unwrap(),
                },
            );
            let mut decided = AuditEvent::new(ActorKind::Person, "secret_request.decided");
            decided.agent_id = Some(decision.agent_id);
            decided.secret_request_id = Some(request);
            decided.proposal_digest = Some(Blob::new(digest.to_vec()));
            decided.vault_id = decision.vault_id;
            decided.project_id = decision.project_id;
            decided.item_id = decision.item_id;
            decided.outcome = Some(decision.status.as_str().into());
            decided.decided_at = Some(AT);
            decided.signed = Some(Blob::new(bytes));
            decided.account_signature = Some(Blob::new(sig.to_bytes().to_vec()));
            decided
        }
    }

    /// ADR 0053 layer 4: a proxy's request for one of its sandboxes, and the
    /// person's decision attaching the new profile to it, verify; the
    /// sandbox's record shows the attached profile ("added by you for this
    /// sandbox"). An attach to another sandbox, or on a request that named
    /// none, is tampering.
    #[test]
    fn a_sandbox_secret_request_and_its_attach_verify() {
        use klav_core::secret_request::{SECRET_REQUEST_FORMAT_VERSION, SecretRequestStatus};
        let w = World::new();
        let issuer = AgentId::generate();
        let (sandbox, other) = (SandboxId::generate(), SandboxId::generate());
        let request = SecretRequestId::generate();
        let digest = [0x5a_u8; 32];
        let attach = SecretRequestDecision {
            v: SECRET_REQUEST_FORMAT_VERSION,
            request_id: request,
            agent_id: w.agent,
            status: SecretRequestStatus::Fulfilled,
            in_grant: false,
            vault_id: None,
            project_id: None,
            item_id: None,
            field: Some("api_key".into()),
            proxy_profile: Some("maple-2".into()),
            env_linked: None,
            attach_sandbox: Some(sandbox),
        };
        let chain = |created: AuditEvent, decision: &SecretRequestDecision| {
            vec![
                w.granted(),
                w.issued(sandbox, issuer),
                w.issued(other, issuer),
                w.claimed(sandbox),
                created,
                w.decided_on(request, digest, decision),
            ]
        };

        let report = w
            .check(
                chain(w.sandbox_request(request, Some(sandbox), digest), &attach),
                &w.listed(),
            )
            .unwrap();
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        let record = report
            .sandboxes
            .iter()
            .find(|r| r.sandbox_id == sandbox)
            .unwrap();
        assert_eq!(record.profiles, ["railway"]);
        assert_eq!(
            record.attached,
            [AttachedProfile {
                profile: "maple-2".into(),
                request_id: request,
            }]
        );
        assert!(
            report
                .sandboxes
                .iter()
                .find(|r| r.sandbox_id == other)
                .unwrap()
                .attached
                .is_empty()
        );

        // Without attach: verifies, nothing attached.
        let plain = SecretRequestDecision {
            attach_sandbox: None,
            ..attach.clone()
        };
        let report = w
            .check(
                chain(w.sandbox_request(request, Some(sandbox), digest), &plain),
                &w.listed(),
            )
            .unwrap();
        assert!(report.sandboxes.iter().all(|r| r.attached.is_empty()));

        // The attach names another sandbox than the request.
        let elsewhere = SecretRequestDecision {
            attach_sandbox: Some(other),
            ..attach.clone()
        };
        assert_rejected(
            w.check(
                chain(
                    w.sandbox_request(request, Some(sandbox), digest),
                    &elsewhere,
                ),
                &w.listed(),
            ),
            "decision differs",
        );
        // An attach on a request that named no sandbox.
        assert_rejected(
            w.check(
                chain(w.sandbox_request(request, None, digest), &attach),
                &w.listed(),
            ),
            "decision differs",
        );
        // A sandbox's request is never `in_grant`.
        let in_grant = SecretRequestDecision {
            in_grant: true,
            vault_id: Some(VaultId::generate()),
            project_id: Some(ProjectId::generate()),
            item_id: Some(w.item),
            attach_sandbox: None,
            ..attach.clone()
        };
        assert_rejected(
            w.check(
                chain(w.sandbox_request(request, Some(sandbox), digest), &in_grant),
                &w.listed(),
            ),
            "decision differs",
        );
        // The request names a sandbox the chain never issued.
        let foreign = w.sandbox_request(request, Some(SandboxId::generate()), digest);
        assert_rejected(
            w.check(chain(foreign, &plain), &w.listed()),
            "did not issue earlier in the log",
        );
        // A request after the sandbox's end is a warning, never a failure:
        // the server checks liveness with its own clock.
        let report = w
            .check(
                vec![
                    w.granted(),
                    w.issued(sandbox, issuer),
                    w.ended(sandbox, "ttl"),
                    w.sandbox_request(request, Some(sandbox), digest),
                    w.decided_on(request, digest, &plain),
                ],
                &w.listed(),
            )
            .unwrap();
        assert!(
            report.warnings.iter().any(|m| m.contains("after its end")),
            "{:?}",
            report.warnings
        );
    }

    #[test]
    fn egress_pins_verify_and_report_the_current_networks() {
        let w = World::new();
        let pinned = w.egress(&["203.0.113.0/24", "2001:db8::/64"], 10);
        let report = w.check(vec![pinned], &w.listed()).unwrap();
        assert_eq!(report.account_signatures, 1);
        assert_eq!(report.egress_pins.len(), 1);
        assert_eq!(report.egress_pins[0].agent, w.agent);
        assert_eq!(
            report.egress_pins[0].networks,
            vec!["203.0.113.0/24".to_owned(), "2001:db8::/64".to_owned()]
        );
        assert_eq!(report.egress_pins[0].at, 10);
    }

    #[test]
    fn an_empty_egress_list_clears_the_pin() {
        let w = World::new();
        let pinned = w.egress(&["203.0.113.7/32"], 10);
        let cleared = w.egress(&[], 11);
        let report = w.check(vec![pinned, cleared], &w.listed()).unwrap();
        assert_eq!(report.account_signatures, 2);
        assert!(report.egress_pins.is_empty());
    }

    #[test]
    fn a_bad_egress_signature_is_rejected() {
        let w = World::new();
        let mut pinned = w.egress(&["203.0.113.7/32"], 10);
        let mut signature = pinned.account_signature.take().unwrap().as_bytes().to_vec();
        signature[3] ^= 1;
        pinned.account_signature = Some(Blob::new(signature));
        assert_rejected(
            w.check(vec![pinned], &w.listed()),
            "signature does not verify",
        );
    }

    #[test]
    fn non_canonical_egress_networks_are_rejected() {
        let w = World::new();
        for networks in [
            vec!["203.0.113.7/24"],
            vec!["2001:db8::1/64"],
            vec!["203.0.114.0/24", "203.0.113.0/24"],
            vec!["203.0.113.0/24", "203.0.113.0/24"],
        ] {
            let mut pinned = w.egress(&["203.0.113.7/32"], 10);
            pinned.networks = Some(
                networks
                    .iter()
                    .map(|network| (*network).to_owned())
                    .collect(),
            );
            assert_rejected(w.check(vec![pinned], &w.listed()), "networks differs");
        }
        let mut pinned = w.egress(&["203.0.113.7/32"], 10);
        pinned.networks = Some((0..=16).map(|i| format!("10.0.{i}.0/24")).collect());
        assert_rejected(w.check(vec![pinned], &w.listed()), "networks differs");
    }

    #[test]
    fn egress_times_must_grow_for_each_agent() {
        let w = World::new();
        let first = w.egress(&["203.0.113.7/32"], 10);
        let same = w.egress(&["203.0.113.8/32"], 10);
        assert_rejected(
            w.check(vec![first.clone(), same], &w.listed()),
            "a decision was replayed",
        );
        let older = w.egress(&["203.0.113.8/32"], 9);
        assert_rejected(
            w.check(vec![first, older], &w.listed()),
            "a decision was replayed",
        );
    }

    #[test]
    fn networks_on_another_action_are_rejected() {
        let w = World::new();
        let mut access = w.access();
        access.networks = Some(vec!["203.0.113.7/32".into()]);
        assert_rejected(
            w.check(vec![w.granted(), access], &w.listed()),
            "carries networks nobody signed",
        );
    }

    // ------------------------------------- private bridges (ADR 0058) --

    use klav_core::crypto::bridge::sign_bridge_attach;
    use klav_core::ids::BridgeInstanceId;
    use klav_proto::bridge::{ATTACH_VERSION, BridgeAttachRequest, PATH_ATTACHED, PATH_CONFLICT};

    const CHANNEL: &str = "a0202020202020202020202020202020202.proxy.klav.dev";

    /// A private bridge of the proxy (`w.agent`): its keys and ID.
    struct Bridge {
        id: AgentId,
        keys: IdentityKeyPair,
    }

    impl Bridge {
        fn new() -> Self {
            Self {
                id: AgentId::generate(),
                keys: IdentityKeyPair::generate(),
            }
        }

        fn grant(&self, targets: &[&str]) -> BridgeGrant {
            BridgeGrant {
                agent_id: self.id,
                public_identity: Blob::new(self.keys.public().encode().to_vec()),
                label: "home-lan".into(),
                targets: targets.iter().map(|t| (*t).to_owned()).collect(),
                max_streams: None,
            }
        }
    }

    impl World {
        /// The proxy's grant naming `bridges`, as the account signed it.
        fn granted_with(&self, bridges: Vec<BridgeGrant>) -> AuditEvent {
            let payload = serde_json::to_vec(&GrantPayload {
                v: 7,
                account_id: self.account,
                agent_id: self.agent,
                version: 1,
                issued_at: AT,
                policy: klav_core::policy::Policy::default(),
                projects: Vec::new(),
                items: Vec::new(),
                profiles: Vec::new(),
                issuers: Vec::new(),
                sandbox: None,
                local_clients: Vec::new(),
                released: Vec::new(),
                bridges,
                callers: Vec::new(),
                bridge: None,
            })
            .unwrap();
            let signature = agent::sign_grant(
                &self.keys,
                &GrantToSign {
                    account: self.account,
                    agent: self.agent,
                    agent_public: self.agent_keys.public(),
                    payload: &payload,
                },
            );
            let mut e = AuditEvent::new(ActorKind::Person, "agent.granted");
            e.at = AT;
            e.agent_id = Some(self.agent);
            e.signed = Some(Blob::new(payload));
            e.account_signature = Some(Blob::new(signature.to_bytes().to_vec()));
            e
        }

        /// An attach `signer` signed for this account and `proxy`.
        fn attach_by(
            &self,
            bridge: &Bridge,
            signer: &IdentityKeyPair,
            proxy: AgentId,
            at_ms: i64,
            targets: &[&str],
        ) -> BridgeAttachRequest {
            let n = self.nonce.get() + 1;
            self.nonce.set(n);
            let mut attach = BridgeAttachRequest {
                v: ATTACH_VERSION,
                bridge_agent_id: bridge.id,
                instance_id: BridgeInstanceId::generate(),
                conn_seq: 1,
                at_ms: u64::try_from(at_ms).unwrap(),
                nonce: Blob::new(vec![n; 16]),
                targets: targets.iter().map(|t| (*t).to_owned()).collect(),
                signature: Blob::new(vec![0; 64]),
            };
            let to_sign = attach
                .to_sign(self.account, proxy, [4; 32], CHANNEL)
                .unwrap();
            attach.signature = Blob::new(sign_bridge_attach(signer, &to_sign).to_bytes().to_vec());
            attach
        }

        fn attach(&self, bridge: &Bridge) -> BridgeAttachRequest {
            self.attach_by(bridge, &bridge.keys, self.agent, AT, &["qwen4"])
        }

        /// `bridge.connected` as the server logs it, the proxy's request
        /// carrying `attach`.
        fn connected(&self, bridge: &Bridge, attach: &BridgeAttachRequest) -> AuditEvent {
            let body = serde_json::to_vec(&BridgeAttachedRequest {
                attach: attach.clone(),
                channel_name: CHANNEL.into(),
                channel_key_sha256: Blob::new(vec![4; 32]),
            })
            .unwrap();
            let mut e = self.signed("bridge.connected", "POST", PATH_ATTACHED, Some(&body), AT);
            e.bridge_id = Some(bridge.id);
            e
        }

        fn conflict(&self, bridge: &Bridge, body: serde_json::Value) -> AuditEvent {
            let body = serde_json::to_vec(&body).unwrap();
            let mut e = self.signed("bridge.conflict", "POST", PATH_CONFLICT, Some(&body), AT);
            e.bridge_id = Some(bridge.id);
            e
        }

        fn clone_of(&self, bridge: &Bridge) -> AuditEvent {
            self.conflict(
                bridge,
                serde_json::json!({
                    "bridge_agent_id": bridge.id,
                    "live_instance_id": BridgeInstanceId::generate(),
                    "new_instance_id": BridgeInstanceId::generate(),
                }),
            )
        }

        /// A credential-less call through `bridge` (`body` as signed), and
        /// its event as the server logs it.
        fn bridge_access(&self, bridge: &Bridge, body: serde_json::Value) -> AuditEvent {
            let bytes = serde_json::to_vec(&body).unwrap();
            let mut e = self.signed("agent.access", "POST", "/v1/agent/access", Some(&bytes), AT);
            e.permission = Some(Permission::Proxy);
            e.reason = Some("chat".into());
            e.domain = Some("qwen4.lan".into());
            e.method = Some("POST".into());
            e.path = Some("/v1/chat".into());
            e.outcome = Some("allow".into());
            e.bridge_id = Some(bridge.id);
            e.bridge_target = Some("qwen4".into());
            e
        }

        fn chat(&self, bridge: &Bridge) -> serde_json::Value {
            serde_json::json!({
                "permission": "proxy", "reason": "chat",
                "claims": {"domain": "qwen4.lan", "method": "POST", "path": "/v1/chat",
                           "bridge_id": bridge.id, "bridge_target": "qwen4"},
            })
        }

        fn listed_with(&self, bridge: &Bridge) -> HashMap<AgentId, PublicIdentity> {
            let mut listed = self.listed();
            listed.insert(bridge.id, bridge.keys.public().clone());
            listed
        }
    }

    /// ADR 0058 §7 (audit B3): an attach backs its event with two
    /// signatures, the proxy's request and the bridge's attach inside it,
    /// by the identity the proxy's grant names. A conflict and a
    /// credential-less call verify as the proxy signed them.
    #[test]
    fn a_bridges_events_verify_with_both_signatures() {
        let w = World::new();
        let b = Bridge::new();
        let grant = w.granted_with(vec![b.grant(&["qwen4", "internal-api"])]);
        let report = w
            .check(
                vec![
                    grant.clone(),
                    w.connected(&b, &w.attach(&b)),
                    w.clone_of(&b),
                    w.bridge_access(&b, w.chat(&b)),
                ],
                &w.listed_with(&b),
            )
            .unwrap();
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        // Three of the proxy, one of the bridge.
        assert_eq!(report.agent_signatures, 4);
        // A target the grant does not list beside one it does: the proxy
        // serves the one it lists (ADR 0058 §2.3 step 3).
        let wider = w.attach_by(&b, &b.keys, w.agent, AT, &["ollama", "qwen4"]);
        let report = w
            .check(
                vec![grant.clone(), w.connected(&b, &wider)],
                &w.listed_with(&b),
            )
            .unwrap();
        assert_eq!(report.agent_signatures, 2);
        // A proxy the server does not list: nothing it signed, its grant
        // included, can be checked; a warning, not a failure.
        let unchecked = w
            .check(vec![grant, w.connected(&b, &w.attach(&b))], &HashMap::new())
            .unwrap();
        assert_eq!(unchecked.agent_signatures, 0);
        assert!(!unchecked.warnings.is_empty());
    }

    /// A proxy can't forge a bridge's attach, nor log one twice: the inner
    /// signature is checked with the grant's identity, for this account and
    /// proxy, its targets with the grant's, its time with the event's, and
    /// its nonce once.
    #[test]
    fn a_forged_or_replayed_attach_fails() {
        let w = World::new();
        let b = Bridge::new();
        let grant = || w.granted_with(vec![b.grant(&["qwen4"])]);
        let listed = w.listed_with(&b);
        let check = |events: Vec<AuditEvent>| w.check(events, &listed);
        // The bridge's signature broken; the proxy signs the body anyway.
        let mut broken = w.attach(&b);
        let mut sig = broken.signature.as_bytes().to_vec();
        sig[0] ^= 1;
        broken.signature = Blob::new(sig);
        assert_rejected(
            check(vec![grant(), w.connected(&b, &broken)]),
            "carries an attach the bridge did not sign",
        );
        // Signed by another key, or for another proxy.
        let other = IdentityKeyPair::generate();
        for attach in [
            w.attach_by(&b, &other, w.agent, AT, &["qwen4"]),
            w.attach_by(&b, &b.keys, AgentId::generate(), AT, &["qwen4"]),
        ] {
            assert_rejected(
                check(vec![grant(), w.connected(&b, &attach)]),
                "carries an attach the bridge did not sign",
            );
        }
        // No target the grant lists, a bridge it does not name.
        assert_rejected(
            check(vec![
                grant(),
                w.connected(&b, &w.attach_by(&b, &b.keys, w.agent, AT, &["ollama"])),
            ]),
            "names no target that proxy's grant lists",
        );
        assert_rejected(
            check(vec![
                w.granted_with(Vec::new()),
                w.connected(&b, &w.attach(&b)),
            ]),
            "names a bridge that proxy's grant does not list",
        );
        assert_rejected(
            check(vec![w.granted(), w.clone_of(&b)]),
            "names a bridge that proxy's grant does not list",
        );
        // Logged far from when the bridge signed it.
        let stale = w.attach_by(&b, &b.keys, w.agent, AT - 6 * 60 * 1000, &["qwen4"]);
        assert_rejected(
            check(vec![grant(), w.connected(&b, &stale)]),
            "more than 5 minutes",
        );
        // The same attach in two events, each a request the proxy signed.
        let once = w.attach(&b);
        assert_rejected(
            check(vec![
                grant(),
                w.connected(&b, &once),
                w.connected(&b, &once),
            ]),
            "reports an attach an earlier event already reported",
        );
        // The event names another bridge, or none, or a target.
        let attach = w.attach(&b);
        let mut renamed = w.connected(&b, &attach);
        renamed.bridge_id = Some(AgentId::generate());
        assert_rejected(check(vec![grant(), renamed]), "the bridge differs");
        let mut nameless = w.connected(&b, &attach);
        nameless.bridge_id = None;
        assert_rejected(check(vec![grant(), nameless]), "the bridge differs");
        let mut targeted = w.connected(&b, &attach);
        targeted.bridge_target = Some("qwen4".into());
        assert_rejected(check(vec![grant(), targeted]), "the target differs");
        let mut outcome = w.connected(&b, &attach);
        outcome.outcome = Some("allow".into());
        assert_rejected(check(vec![grant(), outcome]), "the data differs");
        // A body that is not an attach report: an array of its fields.
        let body = serde_json::to_vec(&serde_json::json!([
            attach,
            CHANNEL,
            Blob::new(vec![4; 32])
        ]))
        .unwrap();
        let mut array = w.signed("bridge.connected", "POST", PATH_ATTACHED, Some(&body), AT);
        array.bridge_id = Some(b.id);
        assert_rejected(check(vec![grant(), array]), "is not the action's request");
    }

    /// A conflict names two different instances of the bridge it names.
    #[test]
    fn a_conflict_out_of_shape_fails() {
        let w = World::new();
        let b = Bridge::new();
        let grant = || w.granted_with(vec![b.grant(&["qwen4"])]);
        let one = BridgeInstanceId::generate();
        let same = w.conflict(
            &b,
            serde_json::json!({
                "bridge_agent_id": b.id, "live_instance_id": one, "new_instance_id": one,
            }),
        );
        assert_rejected(
            w.check(vec![grant(), same], &w.listed_with(&b)),
            "the conflict differs",
        );
        let other = w.conflict(
            &b,
            serde_json::json!({
                "bridge_agent_id": AgentId::generate(),
                "live_instance_id": one, "new_instance_id": BridgeInstanceId::generate(),
            }),
        );
        assert_rejected(
            w.check(vec![grant(), other], &w.listed_with(&b)),
            "the bridge differs",
        );
    }

    /// ADR 0058 §3.3: an access without an item verifies only as a
    /// credential-less `proxy` call that names its bridge and target, with
    /// the event naming the same and no item, vault or project.
    #[test]
    fn an_access_without_an_item_is_only_a_bridge_call() {
        let w = World::new();
        let b = Bridge::new();
        let grant = || w.granted_with(vec![b.grant(&["qwen4"])]);
        let listed = w.listed_with(&b);
        let check = |e: AuditEvent| w.check(vec![grant(), e], &listed);
        assert!(check(w.bridge_access(&b, w.chat(&b))).is_ok());
        // No bridge claims, or on another permission, or with an item.
        let mut bare = w.chat(&b);
        bare["claims"].as_object_mut().unwrap().remove("bridge_id");
        bare["claims"]
            .as_object_mut()
            .unwrap()
            .remove("bridge_target");
        assert_rejected(
            check(w.bridge_access(&b, bare)),
            "an access without an item",
        );
        let mut fill = w.chat(&b);
        fill["permission"] = "fill".into();
        assert_rejected(
            check(w.bridge_access(&b, fill)),
            "an access without an item",
        );
        let mut with_item = w.chat(&b);
        with_item["item_id"] = serde_json::json!(w.item);
        let mut e = w.bridge_access(&b, with_item);
        e.item_id = Some(w.item);
        assert_rejected(check(e), "with an item and bridge claims");
        // The event says another target, no bridge, or an item, a vault.
        let mut e = w.bridge_access(&b, w.chat(&b));
        e.bridge_target = Some("internal-api".into());
        assert_rejected(check(e), "the bridge differs");
        let mut e = w.bridge_access(&b, w.chat(&b));
        e.bridge_id = None;
        assert_rejected(check(e), "the bridge differs");
        let mut e = w.bridge_access(&b, w.chat(&b));
        e.item_id = Some(w.item);
        assert_rejected(check(e), "the item differs");
        let mut e = w.bridge_access(&b, w.chat(&b));
        e.vault_id = Some(klav_core::ids::VaultId::generate());
        assert_rejected(check(e), "the target differs");
        // A call with an item names no bridge in its event.
        let mut e = w.access();
        e.bridge_id = Some(b.id);
        assert_rejected(check(e), "the bridge differs");
        // And no other action names one.
        let mut granted = grant();
        granted.bridge_id = Some(b.id);
        assert_rejected(
            w.check(vec![granted], &listed),
            "names a bridge nobody signed",
        );
    }

    /// An attach while the bridge was paused, or after its revocation, is a
    /// warning: the server refuses both under the account's lock.
    #[test]
    fn a_paused_or_revoked_bridges_attach_is_a_warning() {
        let w = World::new();
        let b = Bridge::new();
        let grant = w.granted_with(vec![b.grant(&["qwen4"])]);
        let listed = w.listed_with(&b);
        let report = w
            .check(
                vec![
                    grant.clone(),
                    w.pause(Some(b.id), true, AT - 10, 0),
                    w.connected(&b, &w.attach(&b)),
                ],
                &listed,
            )
            .unwrap();
        assert_eq!(report.warnings.len(), 1, "{:?}", report.warnings);
        assert!(report.warnings[0].contains("paused"));
        let report = w
            .check(
                vec![
                    grant,
                    w.revoked_by(&w.keys, b.id, AT - 10),
                    w.connected(&b, &w.attach(&b)),
                ],
                &listed,
            )
            .unwrap();
        assert!(
            report
                .warnings
                .iter()
                .any(|m| m.contains("after its revocation")),
            "{:?}",
            report.warnings
        );
    }
}
