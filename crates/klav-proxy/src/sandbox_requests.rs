//! Secret requests from a sandbox (ADR 0053 §3, §4, §5; layer 7): the
//! channel's `POST /_klav/secret-requests` and `GET
//! /_klav/secret-requests/{id}`, which the credential proxy (self-hosted, or
//! Klav Cloud's enclave, which runs this channel router for each account)
//! serves to the sandbox its connection's key is bound to.
//!
//! - **Whose request.** The sandbox the handshake key is bound to
//!   ([`crate::claims::bound`]), never one the body or the path names: the
//!   body has no sandbox, vault, project or item field at all (a body with
//!   one is refused as malformed), and a request the server says names
//!   another sandbox, or another agent, gets the same `404` as an unknown
//!   one (T299, T302).
//! - **Who seals and signs.** The proxy fills the sandbox in
//!   (`SecretRequestProposal.sandbox_id`), seals the proposal with HPKE to
//!   the account identity it pinned at pairing (`0x25`), and posts it signed
//!   as itself, naming the sandbox (`CreateSecretRequest.sandbox`). The
//!   server may answer with the ID of an identical open request (it folds
//!   them, Q4); the proxy reads that one back and checks it is this
//!   sandbox's, from this proxy, with the same digest, before it says so.
//! - **`update` by profile (Q5).** The sandbox names one of its own
//!   profiles; the proxy maps it to that profile's item. An unknown name,
//!   another sandbox's or the proxy's other profiles, and the server's `404`
//!   all get the same answer, so the sandbox learns no item ID and nothing
//!   of the grant beyond its own profiles.
//! - **Reading a request** is stateless toward the server: each read asks
//!   it, checks the owner, and verifies the account's signature over the
//!   request ID, this proxy's agent ID, the digest and the decision bytes,
//!   `attach_sandbox` included (T306), so a restart or an enclave hand-off
//!   loses nothing a sandbox needs (T311). The digest the proxy sealed is
//!   kept in the [`Ledger`] and checked when it has it.
//! - **Waits** (`?wait=N`, at most [`MAX_WAIT_SECS`]) take none of the
//!   sandbox's 4 call slots: one wait per sandbox at a time, a second one is
//!   `429` (Q10, T304). The session is not held while the server waits
//!   ([`klav_sdk::agent::Detached`]), so a wait never holds up the grant's
//!   refresh or anyone's calls. A foreign or unknown ID is answered before
//!   any wait.
//! - **Attaching (Q6).** A fulfilled decision whose `attach_sandbox` is this
//!   sandbox, verified, with a `proxy_profile` that is a base-URL profile of
//!   the proxy's grant (not MCP, tunnel or Postgres), adds that profile to
//!   this live sandbox in the store ([`Ledger::attached`]), saved before the
//!   answer says `attached: true`. The proxy refreshes its grant for it at
//!   most every [`REFRESH_AT_MOST_EVERY`]. From then on the sandbox calls it
//!   at `/<profile>/…` until it ends (T301, T308).
//! - **Guards.** A web page's request is refused before the sandbox is
//!   looked up (T303). Every route here counts as the sandbox's activity
//!   and toward its own rate of [`CONTROL_RATE_PER_MINUTE`].
//! - **What the sandbox gets back** is fixed text and the verified outcome:
//!   status, field, profile and whether it was attached; never an item,
//!   vault or project ID (a proxy's decision has `in_grant: false`), never
//!   the server's message.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Json;
use axum::body::Body;
use axum::extract::{ConnectInfo, Path as UrlPath, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use klav_client::ClientError;
use klav_core::crypto::identity::PublicIdentity;
use klav_core::ids::{AgentId, ItemId, SandboxId, SecretRequestId};
use klav_core::model::item::ItemKind;
use klav_core::secret_request::{
    ProxyProposal, SECRET_REQUEST_FORMAT_VERSION, SecretRequestMode, SecretRequestProposal,
    SecretRequestStatus,
};
use klav_proto::secret_request::{
    MAX_SANDBOX_SECRET_REQUESTS_PER_HOUR, PendingSecretRequest, SecretRequestInfo,
    SecretRequestState,
};
use klav_proto::{Blob, ErrorCode};
use serde::{Deserialize, Serialize};

use crate::channel::{Peer, fixed};
use crate::claims::{Bound, ChannelError};
use crate::profiles::Profile;
use crate::proxy::ProxyState;

/// Where a sandbox raises a request, and `/{id}` reads one.
pub(crate) const ROUTE: &str = "/_klav/secret-requests";
/// The version of the answers.
pub(crate) const VERSION: u8 = 1;
/// Largest body: the proposal of ADR 0046 is at most a few KiB.
pub(crate) const MAX_BODY: usize = 16 * 1024;
/// How long a body may take to arrive.
const BODY_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest wait one read may ask for (Q10; the server's own is 30).
pub(crate) const MAX_WAIT_SECS: u64 = 25;
/// Requests to these routes one sandbox may make in a minute, apart from
/// its profile calls' rate.
pub(crate) const CONTROL_RATE_PER_MINUTE: u32 = 30;
/// The proxy refreshes its grant to find a newly attached profile at most
/// this often, whoever asks.
pub(crate) const REFRESH_AT_MOST_EVERY: Duration = Duration::from_secs(5);
/// Requests the ledger keeps per sandbox (the newest).
pub(crate) const MAX_KEPT_PER_SANDBOX: usize = 16;
/// The ledger file's extension, next to the store.
pub const LEDGER_EXTENSION: &str = "sandbox-requests";
/// Version of the ledger file.
pub const LEDGER_VERSION: u8 = 1;
const HOUR_MS: i64 = 60 * 60 * 1000;

/// A profile the person attached to a live sandbox with a signed decision
/// (ADR 0053 §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Attached {
    pub(crate) sandbox_id: SandboxId,
    pub(crate) profile: String,
    /// The request whose decision attached it.
    pub(crate) request_id: SecretRequestId,
    /// When the proxy applied it (Unix ms, its clock).
    pub(crate) at: i64,
}

/// A request the proxy raised for a sandbox: what it needs to check the
/// server's answers and the sandbox's hourly cap, never the proposal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Raised {
    pub(crate) sandbox_id: SandboxId,
    pub(crate) request_id: SecretRequestId,
    /// SHA-256 of the proposal the proxy sealed.
    pub(crate) proposal_digest: Blob,
    /// When the proxy raised it (Unix ms, its clock).
    pub(crate) created_at: i64,
    pub(crate) expires_at: i64,
    /// The last status the proxy read.
    pub(crate) status: SecretRequestState,
}

/// What the proxy keeps of its sandboxes' requests: the attached profiles
/// and the requests it raised. Saved in its own file next to the store
/// ([`load`], [`save`]), so the store keeps the format an older proxy
/// reads; carried in Klav Cloud's hand-off with the store.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Ledger {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) attached: Vec<Attached>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) raised: Vec<Raised>,
}

impl Ledger {
    /// Whether it holds nothing (the enclave's hand-off leaves it out).
    #[cfg_attr(not(feature = "enclave"), allow(dead_code))]
    pub(crate) fn is_empty(&self) -> bool {
        self.attached.is_empty() && self.raised.is_empty()
    }

    /// The profiles attached to `sandbox`, in the order they were.
    pub(crate) fn attached_to(&self, sandbox: SandboxId) -> Vec<String> {
        self.attached
            .iter()
            .filter(|a| a.sandbox_id == sandbox)
            .map(|a| a.profile.clone())
            .collect()
    }

    /// The request that attached `profile` to `sandbox`.
    pub(crate) fn attached_by(&self, sandbox: SandboxId, profile: &str) -> Option<SecretRequestId> {
        self.attached
            .iter()
            .find(|a| a.sandbox_id == sandbox && a.profile == profile)
            .map(|a| a.request_id)
    }

    /// The requests raised for `sandbox`, oldest first.
    pub(crate) fn raised_for(&self, sandbox: SandboxId) -> Vec<&Raised> {
        self.raised
            .iter()
            .filter(|r| r.sandbox_id == sandbox)
            .collect()
    }

    /// Forgets what belongs to a sandbox not in `live`. Whether it changed.
    pub(crate) fn keep_only(&mut self, live: &HashSet<SandboxId>) -> bool {
        let before = (self.attached.len(), self.raised.len());
        self.attached.retain(|a| live.contains(&a.sandbox_id));
        self.raised.retain(|r| live.contains(&r.sandbox_id));
        before != (self.attached.len(), self.raised.len())
    }

    /// Records a request the proxy raised, keeping the newest
    /// [`MAX_KEPT_PER_SANDBOX`] of its sandbox.
    fn note_raised(&mut self, raised: Raised) {
        let sandbox = raised.sandbox_id;
        self.raised.retain(|r| r.request_id != raised.request_id);
        self.raised.push(raised);
        let mine = self.raised_for(sandbox).len();
        if mine > MAX_KEPT_PER_SANDBOX {
            let mut drop = mine - MAX_KEPT_PER_SANDBOX;
            self.raised.retain(|r| {
                if drop > 0 && r.sandbox_id == sandbox {
                    drop -= 1;
                    false
                } else {
                    true
                }
            });
        }
    }

    /// Notes the status the proxy read. Whether it changed.
    fn note_status(&mut self, id: SecretRequestId, status: SecretRequestState) -> bool {
        match self.raised.iter_mut().find(|r| r.request_id == id) {
            Some(r) if r.status != status => {
                r.status = status;
                true
            }
            _ => false,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LedgerFile {
    v: u8,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    attached: Vec<Attached>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    raised: Vec<Raised>,
}

/// The ledger file next to the store at `store`.
pub fn path_of(store: &Path) -> PathBuf {
    store.with_extension(LEDGER_EXTENSION)
}

/// Reads the ledger file, or an empty one when it is missing. Refuses one
/// it cannot read, as the store does: a forgotten attachment would only
/// take a profile away from a sandbox, but a file this proxy cannot read
/// is not one it should overwrite.
pub(crate) fn load(path: &Path) -> Result<Ledger, String> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Ledger::default()),
        Err(e) => return Err(format!("sandbox requests {}: {e}", path.display())),
        Ok(_) => {}
    }
    crate::app::check_key_file(path).map_err(|e| {
        e.to_string()
            .replace("key file", "sandbox requests file")
            .replace("the key", "the file")
    })?;
    let bytes =
        std::fs::read(path).map_err(|e| format!("sandbox requests {}: {e}", path.display()))?;
    let file: LedgerFile = serde_json::from_slice(&bytes).map_err(|_| {
        format!(
            "sandbox requests {} cannot be read; klav-proxy does not start over on its own. Move it away to forget the profiles added to live sandboxes",
            path.display()
        )
    })?;
    if file.v != LEDGER_VERSION {
        return Err(format!(
            "sandbox requests {} is version {}, and this klav-proxy reads version {LEDGER_VERSION}",
            path.display(),
            file.v
        ));
    }
    Ok(Ledger {
        attached: file.attached,
        raised: file.raised,
    })
}

/// Writes the ledger file (0600, replaced atomically).
pub(crate) fn save(path: &Path, ledger: &Ledger) -> Result<(), String> {
    let bytes = serde_json::to_vec(&LedgerFile {
        v: LEDGER_VERSION,
        attached: ledger.attached.clone(),
        raised: ledger.raised.clone(),
    })
    .map_err(|e| e.to_string())?;
    klav_client::home::write_private(path, &bytes).map_err(|e| e.to_string())
}

/// Whether `name` is a profile a sandbox may have attached: a base-URL
/// profile of the grant in force, with no MCP, tunnel or Postgres part.
pub(crate) fn attachable(profiles: &crate::profiles::Profiles, name: &str) -> bool {
    profiles
        .get(name)
        .is_some_and(|p| p.mcp.is_none() && p.tunnel.is_none() && !p.caller_only)
        && profiles.pg(name).is_none()
}

/// The waits in progress, one per sandbox (Q10).
#[derive(Default)]
pub(crate) struct Waits {
    waiting: Mutex<HashSet<SandboxId>>,
    last_refresh: Mutex<Option<Instant>>,
}

/// A sandbox's turn to wait; given back when dropped.
pub(crate) struct WaitTurn<'a> {
    waits: &'a Waits,
    sandbox: SandboxId,
}

impl Drop for WaitTurn<'_> {
    fn drop(&mut self) {
        self.waits
            .waiting
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.sandbox);
    }
}

impl Waits {
    /// `sandbox`'s turn to wait, or none while it already waits.
    pub(crate) fn take(&self, sandbox: SandboxId) -> Option<WaitTurn<'_>> {
        let fresh = self
            .waiting
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(sandbox);
        // Built only when taken: a turn dropped here would give back the
        // one already held.
        fresh.then(|| WaitTurn {
            waits: self,
            sandbox,
        })
    }

    /// How many sandboxes wait now (tests).
    #[cfg(test)]
    pub(crate) fn waiting(&self) -> usize {
        self.waiting.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Whether a refresh of the grant for an attachment may go now: at
    /// most one every [`REFRESH_AT_MOST_EVERY`].
    fn may_refresh(&self) -> bool {
        let mut last = self.last_refresh.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if last.is_some_and(|t| now.duration_since(t) < REFRESH_AT_MOST_EVERY) {
            return false;
        }
        *last = Some(now);
        true
    }
}

/// A sandbox's proposal as it sends it: ADR 0046's
/// [`SecretRequestProposal`] without `vault_id`, `project_id`,
/// `target_item_id` and `sandbox_id` (a sandbox knows none, and the proxy
/// names the sandbox), with `profile` in their place for `update` (Q5). A
/// body with any other field is refused.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SandboxProposal {
    /// `1` when present.
    #[serde(default)]
    pub(crate) v: Option<u32>,
    pub(crate) mode: SecretRequestMode,
    #[serde(default)]
    pub(crate) kind: Option<ItemKind>,
    #[serde(default)]
    pub(crate) title: Option<String>,
    /// `update`: one of this sandbox's own profiles.
    #[serde(default)]
    pub(crate) profile: Option<String>,
    pub(crate) field: String,
    #[serde(default)]
    pub(crate) placeholder: Option<String>,
    #[serde(default)]
    pub(crate) setup_url: Option<String>,
    #[serde(default)]
    pub(crate) base_url: Option<String>,
    #[serde(default)]
    pub(crate) urls: Vec<String>,
    #[serde(default)]
    pub(crate) notes: Option<String>,
    #[serde(default)]
    pub(crate) proxy_proposal: Option<ProxyProposal>,
}

/// `POST /_klav/secret-requests`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateBody {
    pub(crate) reason: String,
    pub(crate) proposal: SandboxProposal,
}

/// Why a request of these routes was not served, with fixed texts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Refused {
    /// The channel's own refusals (ended sandbox, pause, server out of
    /// reach).
    Channel(ChannelError),
    /// Not a body or query these routes read; the text is the check that
    /// failed on what the sandbox sent.
    BadRequest(String),
    /// The account's `sandbox_secret_requests` switch is off.
    Off,
    /// The person has not let this sandbox's issuer ask.
    IssuerOff,
    /// No profile of this sandbox has that name (`update`).
    NoProfile,
    /// No request of this sandbox has that ID.
    NoRequest,
    /// This sandbox's own rate, or the server's caps.
    RateLimited { retry_after: u64 },
    /// This sandbox already waits on one of its requests.
    Waiting,
    /// The server refused the proxy, or is older than these requests.
    ByServer,
    /// What the server answered does not check: a decision not signed by
    /// the account, for another request, sandbox or agent (T306).
    Unverifiable,
}

impl Refused {
    fn texts(&self) -> (StatusCode, &'static str, String, &'static str) {
        match self {
            Self::Channel(_) => unreachable!("answered by the channel"),
            Self::BadRequest(why) => (
                StatusCode::BAD_REQUEST,
                "klav_bad_request",
                format!("Klav's credential proxy did not take this secret request: {why}."),
                "Fix the request and send it once more. Never put a secret value in a request: the person types it on their own device.",
            ),
            Self::Off => (
                StatusCode::FORBIDDEN,
                "klav_secret_requests_off",
                "Secret requests from sandboxes are turned off for this account.".into(),
                "Tell the person this exact message: they can turn them on with `klav proxy sandbox-secret-requests enable` once every device runs a Klav that knows them. Do not retry until they say so.",
            ),
            Self::IssuerOff => (
                StatusCode::FORBIDDEN,
                "klav_secret_requests_off",
                "The person has not let sandboxes started by this sandbox's issuer ask for secrets.".into(),
                "Tell the person this exact message: `klav proxy issuer add <issuer> --secret-requests` lets them ask. Do not retry until they say so.",
            ),
            Self::NoProfile => (
                StatusCode::NOT_FOUND,
                "klav_not_found",
                "This sandbox has no profile with that name.".into(),
                "Ask `sandbox_info` for this sandbox's profiles and name one of them. This sandbox cannot see or name anything else of the person's vault.",
            ),
            Self::NoRequest => (
                StatusCode::NOT_FOUND,
                "klav_not_found",
                "This sandbox has no secret request with that ID.".into(),
                "Use the request_id the proxy gave when this sandbox raised the request.",
            ),
            Self::RateLimited { .. } => (
                StatusCode::TOO_MANY_REQUESTS,
                "klav_rate_limited",
                "Too many secret requests from this sandbox for now.".into(),
                "Wait until retry_after seconds have passed. Do not raise the same request again: wait on the one already open.",
            ),
            Self::Waiting => (
                StatusCode::TOO_MANY_REQUESTS,
                "klav_rate_limited",
                "This sandbox already waits on one of its secret requests.".into(),
                "Wait for that answer first; one wait at a time.",
            ),
            Self::ByServer => (
                StatusCode::FORBIDDEN,
                "klav_not_allowed",
                "The Klav server refused this secret request: it may be older than secret requests from sandboxes, or the person may have revoked this credential proxy.".into(),
                "Tell the person this exact message and stop. Do not retry in a loop.",
            ),
            Self::Unverifiable => (
                StatusCode::BAD_GATEWAY,
                "klav_not_allowed",
                "Klav's credential proxy could not verify the person's signature on this secret request's answer, so it does not use it.".into(),
                "Tell the person this exact message and stop. Do not retry in a loop.",
            ),
        }
    }
}

impl IntoResponse for Refused {
    fn into_response(self) -> Response {
        if let Self::Channel(e) = self {
            return crate::channel::refusal(e);
        }
        let (status, code, message, next) = self.texts();
        let mut res = fixed(status, code, &message, next);
        if let Self::RateLimited { retry_after } = self {
            let secs = retry_after.max(1);
            if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
                res.headers_mut().insert(header::RETRY_AFTER, v);
            }
        } else if self == Self::Waiting {
            res.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        }
        res
    }
}

/// The answer to a raise.
#[derive(Debug, Serialize)]
pub(crate) struct Raise {
    pub(crate) v: u8,
    pub(crate) request_id: SecretRequestId,
    pub(crate) status: &'static str,
    pub(crate) expires_at: i64,
    /// The server folded it into this sandbox's identical open request.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(crate) already_open: bool,
    pub(crate) next: &'static str,
}

/// The answer to a read: the verified outcome, nothing of the vault.
#[derive(Debug, Serialize)]
pub(crate) struct Outcome {
    pub(crate) v: u8,
    pub(crate) request_id: SecretRequestId,
    pub(crate) status: &'static str,
    pub(crate) expires_at: i64,
    /// The field the person saved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) field: Option<String>,
    /// The profile the person granted the proxy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) proxy_profile: Option<String>,
    /// Whether this sandbox may call `proxy_profile` now.
    pub(crate) attached: bool,
    /// In `update`, this sandbox's profile whose credential it was.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) profile: Option<String>,
    pub(crate) next: String,
}

/// What a verified answer of the server says (T306).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Judged {
    Pending,
    Expired,
    Denied,
    Fulfilled {
        field: Option<String>,
        proxy_profile: Option<String>,
        /// The signed decision attaches `proxy_profile` to this sandbox.
        attach: bool,
    },
}

/// Judges `info`, the server's answer about a request this proxy (`agent`)
/// raised for `sandbox`: the account's signature over the request ID, the
/// proxy's agent ID, the digest and the decision bytes, `attach_sandbox`
/// included, against the identity the proxy pinned (`account`); the
/// digest it sealed when it still has it. Pure, so a test can hand it any
/// forgery.
pub(crate) fn judge(
    account: &PublicIdentity,
    agent: AgentId,
    sandbox: SandboxId,
    info: &SecretRequestInfo,
    expected_digest: Option<&[u8; 32]>,
) -> Result<Judged, Refused> {
    let decision = klav_sdk::secret_requests::verify_sandbox_secret_request_info(
        account,
        agent,
        sandbox,
        info,
        expected_digest,
    )
    .map_err(|_| Refused::Unverifiable)?;
    Ok(match (info.status, decision) {
        (SecretRequestState::Pending, None) => Judged::Pending,
        (SecretRequestState::Expired, None) => Judged::Expired,
        (SecretRequestState::Denied, Some(d)) if d.status == SecretRequestStatus::Denied => {
            Judged::Denied
        }
        (SecretRequestState::Fulfilled, Some(d)) if d.status == SecretRequestStatus::Fulfilled => {
            let attach = d.attach_sandbox == Some(sandbox) && d.proxy_profile.is_some();
            Judged::Fulfilled {
                field: d.field,
                proxy_profile: d.proxy_profile,
                attach,
            }
        }
        // A pending or expired request with a decision, or the reverse.
        _ => return Err(Refused::Unverifiable),
    })
}

/// The JSON of a refusal or an answer, never cached.
fn no_store(mut res: Response) -> Response {
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

/// The sandbox bound to the connection, for these routes: the page guard
/// first (T303), then the key, then the sandbox's own rate.
async fn caller(
    state: &ProxyState,
    peer: &Peer,
    headers: &HeaderMap,
) -> Result<Bound, Box<Response>> {
    if let Some(refused) = crate::channel::from_a_page(headers) {
        return Err(Box::new(refused));
    }
    let bound = crate::claims::bound(state, &peer.key)
        .await
        .map_err(|e| Box::new(crate::channel::refusal(e)))?;
    if let Err(retry_after) = state.check_control_rate(bound.sandbox_id) {
        return Err(Box::new(
            Refused::RateLimited { retry_after }.into_response(),
        ));
    }
    Ok(bound)
}

/// `POST /_klav/secret-requests`.
pub(crate) async fn create(
    State(state): State<Arc<ProxyState>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let bound = match caller(&state, &peer, &headers).await {
        Ok(bound) => bound,
        Err(res) => return no_store(*res),
    };
    let run = async {
        let bytes = tokio::time::timeout(BODY_TIMEOUT, axum::body::to_bytes(body, MAX_BODY))
            .await
            .map_err(|_| Refused::BadRequest("its body did not arrive in time".into()))?
            .map_err(|_| Refused::BadRequest(format!("its body is over {MAX_BODY} bytes")))?;
        let asked: CreateBody = serde_json::from_slice(&bytes).map_err(|_| {
            Refused::BadRequest(
                "the body is not `{reason, proposal}` with the fields of a sandbox's proposal (it never names a vault, project, item or sandbox)".into(),
            )
        })?;
        raise(&state, &bound, asked).await
    };
    let res = match run.await {
        Ok(raised) => Json(raised).into_response(),
        Err(refused) => {
            tracing::info!(sandbox = %bound.sandbox_id, error = refused.texts_code(), "sandbox secret request refused");
            refused.into_response()
        }
    };
    no_store(res)
}

impl Refused {
    /// Its `error` code, for the log.
    fn texts_code(&self) -> &'static str {
        match self {
            Self::Channel(e) => crate::channel::code(*e),
            other => other.texts().1,
        }
    }
}

/// The proposal the proxy seals for `bound`, from what it sent.
pub(crate) fn proposal_for(
    state: &ProxyState,
    bound: &Bound,
    asked: SandboxProposal,
) -> Result<SecretRequestProposal, Refused> {
    if asked.v.is_some_and(|v| v != SECRET_REQUEST_FORMAT_VERSION) {
        return Err(Refused::BadRequest(format!(
            "`v` is {SECRET_REQUEST_FORMAT_VERSION} when present"
        )));
    }
    let target_item_id = match (asked.mode, asked.profile.as_deref()) {
        (SecretRequestMode::Create, None) => None,
        (SecretRequestMode::Create, Some(_)) => {
            return Err(Refused::BadRequest(
                "`profile` is only for `update` mode".into(),
            ));
        }
        (SecretRequestMode::Update, None) => {
            return Err(Refused::BadRequest(
                "`update` mode names one of this sandbox's profiles in `profile`".into(),
            ));
        }
        (SecretRequestMode::Update, Some(name)) => Some(own_item(state, bound, name)?),
    };
    let proposal = SecretRequestProposal {
        v: SECRET_REQUEST_FORMAT_VERSION,
        mode: asked.mode,
        kind: asked.kind,
        title: asked.title,
        vault_id: None,
        project_id: None,
        target_item_id,
        field: asked.field,
        placeholder: asked.placeholder,
        setup_url: asked.setup_url,
        base_url: asked.base_url,
        urls: asked.urls,
        notes: asked.notes,
        proxy_proposal: asked.proxy_proposal,
        env_link: None,
        sandbox_id: Some(bound.sandbox_id),
    };
    proposal
        .validate_for_sandbox(bound.sandbox_id)
        .map_err(|e| Refused::BadRequest(e.to_string()))?;
    Ok(proposal)
}

/// The item of `name`, one of `bound`'s own profiles (issued or
/// attached), as the grant in force has it. Anything else, the proxy's
/// other profiles included, is [`Refused::NoProfile`] (T302).
fn own_item(state: &ProxyState, bound: &Bound, name: &str) -> Result<ItemId, Refused> {
    if !bound.may_use(name) {
        return Err(Refused::NoProfile);
    }
    let profiles = state.profiles();
    profiles
        .get(name)
        .and_then(Profile::item)
        .or_else(|| profiles.pg(name).map(|p| p.item))
        .ok_or(Refused::NoProfile)
}

/// Checks, seals, signs and posts a sandbox's request.
async fn raise(state: &ProxyState, bound: &Bound, asked: CreateBody) -> Result<Raise, Refused> {
    let sandbox = bound.sandbox_id;
    if !state.sandbox_secret_requests() {
        return Err(Refused::Off);
    }
    if state.paused() {
        return Err(Refused::Channel(ChannelError::AgentsPaused));
    }
    let issuer = state
        .sandboxes()
        .issuer_of(sandbox)
        .await
        .ok_or(Refused::Channel(ChannelError::Revoked))?;
    if !state
        .issuer(issuer)
        .await
        .is_some_and(|i| i.secret_requests)
    {
        return Err(Refused::IssuerOff);
    }
    let reason = asked.reason;
    let proposal = proposal_for(state, bound, asked.proposal)?;
    let (request, digest) = {
        let session = state.session().await;
        session
            .agent()
            .seal_sandbox_secret_request(sandbox, &reason, &proposal)
            .map_err(|e| match e {
                ClientError::Invalid(why) => Refused::BadRequest(why),
                // Never the proposal: only why it was not sealed (a v2
                // identity of the account that does not verify, ADR 0057
                // layer 08, is a security event for the operator).
                ClientError::Security(_) => {
                    tracing::error!(sandbox = %sandbox, error = %e, "a sandbox's secret request was not sealed for the account: refused");
                    Refused::ByServer
                }
                _ => {
                    tracing::warn!(sandbox = %sandbox, error = %e, "a sandbox's secret request could not be sealed for the account: refused");
                    Refused::ByServer
                }
            })?
    };
    drop(proposal);
    // The sandbox's hourly cap, from what this proxy raised: an identical
    // open request is folded by the server, so it does not count.
    let now = state.sandboxes().now();
    {
        let store = state.sandboxes().store.lock().await;
        let mine = store.requests.raised_for(sandbox);
        let same_open = mine.iter().any(|r| {
            r.proposal_digest.as_bytes() == digest.as_slice()
                && r.status == SecretRequestState::Pending
                && r.expires_at > now
        });
        let in_hour: Vec<i64> = mine
            .iter()
            .map(|r| r.created_at)
            .filter(|t| now.saturating_sub(*t) < HOUR_MS)
            .collect();
        let cap = usize::try_from(MAX_SANDBOX_SECRET_REQUESTS_PER_HOUR).unwrap_or(6);
        if !same_open && in_hour.len() >= cap {
            let oldest = in_hour.iter().min().copied().unwrap_or(now);
            let wait_ms = (oldest + HOUR_MS - now).max(1000);
            return Err(Refused::RateLimited {
                retry_after: u64::try_from(wait_ms).unwrap_or(60_000).div_ceil(1000),
            });
        }
    }
    let posted: Result<PendingSecretRequest, ClientError> = {
        let session = state.session().await;
        session
            .agent()
            .call(
                reqwest::Method::POST,
                "/v1/agent/secret-requests",
                Some(&request),
            )
            .await
    };
    let pending = posted.map_err(|e| server_refusal(&e, false))?;
    let already_open = pending.request_id != request.id;
    if already_open {
        // Folded into an open request: only one of this sandbox's, from
        // this proxy, for the very proposal it sealed.
        let info = fetch(state, pending.request_id, 0)
            .await
            .map_err(|e| server_refusal(&e, true))?;
        let proxy = state.proxy_id().await;
        if info.agent_id != proxy
            || info.sandbox_id != Some(sandbox)
            || info.proposal_digest.as_bytes() != digest.as_slice()
        {
            tracing::warn!(sandbox = %sandbox, "the server folded a sandbox's secret request into one that is not that sandbox's: refused");
            return Err(Refused::Unverifiable);
        }
    }
    {
        let mut store = state.sandboxes().store.lock().await;
        if !already_open
            || !store
                .requests
                .raised
                .iter()
                .any(|r| r.request_id == pending.request_id)
        {
            store.requests.note_raised(Raised {
                sandbox_id: sandbox,
                request_id: pending.request_id,
                proposal_digest: Blob::new(digest.to_vec()),
                created_at: now,
                expires_at: pending.expires_at,
                status: SecretRequestState::Pending,
            });
            if let Err(e) = state.sandboxes().save_requests(&store) {
                // The request exists either way; only the hourly count and
                // the digest check of a later read miss it.
                tracing::error!(error = %e, "could not save the sandbox requests");
            }
        }
    }
    tracing::info!(sandbox = %sandbox, already_open, "sandbox secret request raised");
    Ok(Raise {
        v: VERSION,
        request_id: pending.request_id,
        status: "pending",
        expires_at: pending.expires_at,
        already_open,
        next: "The person will see this request on their Mac or iPhone and type the value there; it never reaches this sandbox. Read it with GET /_klav/secret-requests/<request_id>?wait=25 until it is no longer pending. Do not raise it again.",
    })
}

/// What the sandbox gets for the server's refusal. `reading`: a read, where
/// a `404` is an unknown request.
fn server_refusal(e: &ClientError, reading: bool) -> Refused {
    match e {
        ClientError::Network(_) => Refused::Channel(ChannelError::ServerUnreachable),
        ClientError::Paused(_) => Refused::Channel(ChannelError::AgentsPaused),
        ClientError::Api {
            code: Some(ErrorCode::SandboxSecretRequestsOff),
            ..
        } => Refused::Off,
        ClientError::Api {
            code: Some(ErrorCode::SandboxRevoked | ErrorCode::SandboxNotFound),
            ..
        } => Refused::Channel(ChannelError::Revoked),
        ClientError::Api { status: 429, .. } => Refused::RateLimited { retry_after: 60 },
        ClientError::Api { status: 404, .. } | ClientError::NotFound(_) if reading => {
            Refused::NoRequest
        }
        // `update` of an item the server does not find in the proxy's
        // grant: the same answer as a profile the sandbox lacks (T302).
        ClientError::Api { status: 404, .. } | ClientError::NotFound(_) => Refused::NoProfile,
        ClientError::Api { status: 400, .. } | ClientError::Invalid(_) => Refused::BadRequest(
            "the Klav server did not take it (check the proposal's fields)".into(),
        ),
        ClientError::Security(_) => Refused::Unverifiable,
        _ => Refused::ByServer,
    }
}

/// The server's answer about `id`, waiting up to `wait_secs`, read without
/// holding the session while the server waits.
async fn fetch(
    state: &ProxyState,
    id: SecretRequestId,
    wait_secs: u64,
) -> Result<SecretRequestInfo, ClientError> {
    let path = if wait_secs == 0 {
        format!("/v1/agent/secret-requests/{id}")
    } else {
        format!("/v1/agent/secret-requests/{id}?wait={wait_secs}")
    };
    let detached = {
        let session = state.session().await;
        session.agent().detach_get(&path)
    };
    let info: SecretRequestInfo = detached.call().await?;
    if info.id != id {
        return Err(ClientError::Security(
            "the server answered for another secret request".into(),
        ));
    }
    Ok(info)
}

/// The `wait` of a read's query: absent is 0; capped at [`MAX_WAIT_SECS`].
pub(crate) fn wait_of(query: Option<&str>) -> Result<u64, Refused> {
    let Some(query) = query else {
        return Ok(0);
    };
    let mut wait = 0;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if name != "wait" {
            continue;
        }
        if value.is_empty() || value.len() > 5 || !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Refused::BadRequest(format!(
                "`wait` is a number of seconds, at most {MAX_WAIT_SECS}"
            )));
        }
        wait = value.parse::<u64>().unwrap_or(0).min(MAX_WAIT_SECS);
    }
    Ok(wait)
}

/// `GET /_klav/secret-requests/{id}[?wait=N]`.
pub(crate) async fn read(
    State(state): State<Arc<ProxyState>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    UrlPath(raw): UrlPath<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let bound = match caller(&state, &peer, &headers).await {
        Ok(bound) => bound,
        Err(res) => return no_store(*res),
    };
    let res = match read_inner(&state, &peer, bound, &raw, query.as_deref()).await {
        Ok(outcome) => Json(outcome).into_response(),
        Err(refused) => refused.into_response(),
    };
    no_store(res)
}

async fn read_inner(
    state: &ProxyState,
    peer: &Peer,
    bound: Bound,
    raw: &str,
    query: Option<&str>,
) -> Result<Outcome, Refused> {
    let wait = wait_of(query)?;
    // A malformed ID is just an unknown one.
    let id: SecretRequestId = raw.parse().map_err(|_| Refused::NoRequest)?;
    let sandbox = bound.sandbox_id;
    let proxy = state.proxy_id().await;
    // Its owner first, with no wait: a foreign or unknown ID is answered at
    // once, and alike (T302).
    let owned =
        |info: &SecretRequestInfo| info.agent_id == proxy && info.sandbox_id == Some(sandbox);
    let mut info = fetch(state, id, 0)
        .await
        .map_err(|e| server_refusal(&e, true))?;
    if !owned(&info) {
        return Err(Refused::NoRequest);
    }
    let mut bound = bound;
    if info.status == SecretRequestState::Pending && wait > 0 {
        let waits = state.sandbox_waits();
        let _turn = waits.take(sandbox).ok_or(Refused::Waiting)?;
        let deadline = Instant::now() + Duration::from_secs(wait);
        loop {
            let left = deadline.saturating_duration_since(Instant::now()).as_secs();
            if left == 0 {
                break;
            }
            let asked = Instant::now();
            info = fetch(state, id, left)
                .await
                .map_err(|e| server_refusal(&e, true))?;
            if !owned(&info) {
                return Err(Refused::NoRequest);
            }
            if info.status != SecretRequestState::Pending {
                break;
            }
            // A server that answers before its wait is over.
            let pause = Duration::from_secs(1).saturating_sub(asked.elapsed());
            tokio::time::sleep(pause).await;
        }
        // The sandbox may have ended while it waited: it learns that, and
        // nothing is attached for it.
        bound = crate::claims::bound(state, &peer.key)
            .await
            .map_err(Refused::Channel)?;
    }
    let expected = {
        let store = state.sandboxes().store.lock().await;
        store
            .requests
            .raised
            .iter()
            .find(|r| r.request_id == id && r.sandbox_id == sandbox)
            .and_then(|r| <[u8; 32]>::try_from(r.proposal_digest.as_bytes()).ok())
    };
    let account = {
        let session = state.session().await;
        session
            .agent()
            .config()
            .account_public_identity
            .as_ref()
            .and_then(|b| match PublicIdentity::decode(b.as_bytes()) {
                Ok(account) => Some(account),
                Err(e) => {
                    if let Some(version) = e.newer_format() {
                        tracing::warn!(
                            version,
                            "the account's identity is in a newer Klav format: update klav-proxy"
                        );
                    }
                    None
                }
            })
    }
    .ok_or(Refused::Unverifiable)?;
    let judged = match judge(&account, proxy, sandbox, &info, expected.as_ref()) {
        Ok(judged) => judged,
        Err(refused) => {
            tracing::warn!(sandbox = %sandbox, "a sandbox's secret request answer does not verify against the account: not used");
            return Err(refused);
        }
    };
    {
        let mut store = state.sandboxes().store.lock().await;
        if store.requests.note_status(id, info.status)
            && let Err(e) = state.sandboxes().save_requests(&store)
        {
            tracing::error!(error = %e, "could not save the sandbox requests");
        }
    }
    Ok(outcome(state, &bound, &info, judged).await)
}

/// The answer for a verified `judged`, attaching its profile when the
/// person's signed decision says so.
async fn outcome(
    state: &ProxyState,
    bound: &Bound,
    info: &SecretRequestInfo,
    judged: Judged,
) -> Outcome {
    let base = |status: &'static str, next: String| Outcome {
        v: VERSION,
        request_id: info.id,
        status,
        expires_at: info.expires_at,
        field: None,
        proxy_profile: None,
        attached: false,
        profile: None,
        next,
    };
    match judged {
        Judged::Pending => base(
            "pending",
            "The person has not answered yet. Read it again with ?wait=25; do not raise it again.".into(),
        ),
        Judged::Expired => base(
            "expired",
            "Nobody answered in time, or this sandbox's request ended with it. Ask the person before raising it again.".into(),
        ),
        Judged::Denied => base(
            "denied",
            "The person declined. Do not ask for this secret again unless they say so.".into(),
        ),
        Judged::Fulfilled {
            field,
            proxy_profile,
            attach,
        } => {
            // `update`: which of this sandbox's profiles it was, by the
            // item the proxy mapped it to; never the item.
            let updated = info.target_item_id.and_then(|item| {
                let profiles = state.profiles();
                bound
                    .profiles
                    .iter()
                    .chain(bound.attached.iter())
                    .find(|n| {
                        profiles.get(n).and_then(Profile::item) == Some(item)
                            || profiles.pg(n).map(|p| p.item) == Some(item)
                    })
                    .cloned()
            });
            let (attached, next) = match (&proxy_profile, attach) {
                (Some(name), true) => match attach_profile(state, bound, info.id, name).await {
                    Attach::Done => (
                        true,
                        format!(
                            "The person added the profile `{name}` for this sandbox: call it at /{name}/… on this sandbox's forwarder now, until the sandbox ends. `sandbox_info` lists it."
                        ),
                    ),
                    Attach::NotYet => (
                        false,
                        format!(
                            "The person added the profile `{name}` for this sandbox, but the credential proxy has not received it yet. Read this request again in a few seconds."
                        ),
                    ),
                    Attach::NotBaseUrl => (
                        false,
                        format!(
                            "The person granted the profile `{name}`, but it is not a base-URL profile, so only a new sandbox can use it. Ask whoever starts your sandboxes for a new one that includes it."
                        ),
                    ),
                },
                (Some(name), false) => (
                    false,
                    format!(
                        "The person saved the secret and gave the credential proxy the profile `{name}`, but not to this sandbox. Ask whoever starts your sandboxes for a new one that includes it."
                    ),
                ),
                (None, _) => (
                    false,
                    match &updated {
                        Some(name) => format!(
                            "The person updated the credential of the profile `{name}`: this sandbox's next call through it uses the new value."
                        ),
                        None => "The person saved the secret in their vault. This sandbox reaches only its credential proxy's profiles, so it cannot use it: ask whoever starts your sandboxes for a new one with a profile for it.".into(),
                    },
                ),
            };
            Outcome {
                field,
                proxy_profile,
                attached,
                profile: updated,
                ..base("fulfilled", next)
            }
        }
    }
}

/// What came of attaching a profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Attach {
    Done,
    /// Not in the proxy's grant yet, or the store could not be saved.
    NotYet,
    /// In the grant, but an MCP, tunnel or Postgres profile (Q12).
    NotBaseUrl,
}

/// Attaches `profile` to `bound`'s sandbox, once the grant in force has it
/// as a base-URL profile and the sandbox is still live. Only after the
/// account's signed decision named this sandbox ([`judge`]).
async fn attach_profile(
    state: &ProxyState,
    bound: &Bound,
    request: SecretRequestId,
    profile: &str,
) -> Attach {
    let sandbox = bound.sandbox_id;
    if bound.profiles.iter().any(|p| p == profile) {
        // Issued already: nothing to add.
        return Attach::Done;
    }
    let known = |state: &ProxyState| {
        let profiles = state.profiles();
        if attachable(&profiles, profile) {
            Some(true)
        } else if profiles.get(profile).is_some() || profiles.pg(profile).is_some() {
            Some(false)
        } else {
            None
        }
    };
    let mut found = known(state);
    if found.is_none() && state.sandbox_waits().may_refresh() {
        if let Err(e) = state.refresh_grant().await {
            tracing::warn!(
                kind = crate::proxy::redacted_kind(&e),
                "could not refresh the grant for a profile added to a sandbox"
            );
        }
        found = known(state);
    }
    match found {
        None => return Attach::NotYet,
        Some(false) => return Attach::NotBaseUrl,
        Some(true) => {}
    }
    let sandboxes = state.sandboxes();
    let mut store = sandboxes.store.lock().await;
    if !store.sandboxes.iter().any(|s| s.sandbox_id == sandbox) {
        // Ended meanwhile (T308): the next read says so.
        return Attach::NotYet;
    }
    if store.requests.attached_by(sandbox, profile).is_some() {
        return Attach::Done;
    }
    let now = sandboxes.now();
    store.requests.attached.push(Attached {
        sandbox_id: sandbox,
        profile: profile.to_owned(),
        request_id: request,
        at: now,
    });
    if let Err(e) = sandboxes.save_requests(&store) {
        tracing::error!(error = %e, "could not save the sandbox requests");
        store
            .requests
            .attached
            .retain(|a| !(a.sandbox_id == sandbox && a.profile == profile));
        return Attach::NotYet;
    }
    tracing::info!(sandbox = %sandbox, "a profile the person added for this sandbox is attached");
    Attach::Done
}

/// One of the sandbox's requests in its view (ADR 0053 §2): the last
/// status the proxy read.
#[derive(Debug, Serialize)]
pub(crate) struct ViewRequest {
    pub(crate) request_id: SecretRequestId,
    pub(crate) status: SecretRequestState,
    pub(crate) expires_at: i64,
}

/// The requests of `sandbox` for its view, newest first, as the proxy last
/// read them (a pending one past its expiry is shown expired).
pub(crate) fn view_requests(ledger: &Ledger, sandbox: SandboxId, now: i64) -> Vec<ViewRequest> {
    let mut out: Vec<ViewRequest> = ledger
        .raised_for(sandbox)
        .into_iter()
        .map(|r| ViewRequest {
            request_id: r.request_id,
            status: if r.status == SecretRequestState::Pending && r.expires_at <= now {
                SecretRequestState::Expired
            } else {
                r.status
            },
            expires_at: r.expires_at,
        })
        .collect();
    out.reverse();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use klav_core::crypto::agent::{SecretRequestDecisionToSign, sign_secret_request_decision};
    use klav_core::crypto::identity::IdentityKeyPair;
    use klav_core::secret_request::SecretRequestDecision;

    fn decision(
        request: SecretRequestId,
        agent: AgentId,
        attach: Option<SandboxId>,
        profile: Option<&str>,
    ) -> SecretRequestDecision {
        SecretRequestDecision {
            v: SECRET_REQUEST_FORMAT_VERSION,
            request_id: request,
            agent_id: agent,
            status: SecretRequestStatus::Fulfilled,
            in_grant: false,
            vault_id: None,
            project_id: None,
            item_id: None,
            field: Some("api_key".into()),
            proxy_profile: profile.map(str::to_owned),
            env_linked: None,
            attach_sandbox: attach,
        }
    }

    fn info_signed(
        signer: &IdentityKeyPair,
        agent: AgentId,
        sandbox: Option<SandboxId>,
        digest: [u8; 32],
        d: &SecretRequestDecision,
    ) -> SecretRequestInfo {
        let bytes = serde_json::to_vec(d).expect("json");
        let decided_at = 1_700_000_000_000i64;
        let sig = sign_secret_request_decision(
            signer,
            &SecretRequestDecisionToSign {
                request: d.request_id,
                agent,
                proposal_digest: &digest,
                decision: &bytes,
                decided_at_ms: 1_700_000_000_000,
            },
        );
        SecretRequestInfo {
            id: d.request_id,
            agent_id: agent,
            agent_name: "klav-proxy".into(),
            mode: SecretRequestMode::Create,
            target_item_id: None,
            reason: "deploy".into(),
            proposal_digest: Blob::new(digest.to_vec()),
            proposal_blob: None,
            status: SecretRequestState::Fulfilled,
            created_at: decided_at - 1000,
            expires_at: decided_at + 3_600_000,
            decided_at: Some(decided_at),
            decision: Some(Blob::new(bytes)),
            signature: Some(Blob::new(sig.to_bytes().to_vec())),
            sandbox_id: sandbox,
            sandbox_label: Some("chat-1".into()),
        }
    }

    /// T306: only the account's signature, over this request, this proxy,
    /// this sandbox and the digest the proxy sealed, attaches anything.
    #[test]
    fn only_the_accounts_signed_decision_for_this_sandbox_is_taken() {
        let account = IdentityKeyPair::generate();
        let attacker = IdentityKeyPair::generate();
        let proxy = AgentId::generate();
        let a = SandboxId::generate();
        let b = SandboxId::generate();
        let id = SecretRequestId::generate();
        let digest = [7u8; 32];
        let good = decision(id, proxy, Some(a), Some("vercel"));
        let info = info_signed(&account, proxy, Some(a), digest, &good);
        assert_eq!(
            judge(account.public(), proxy, a, &info, Some(&digest)),
            Ok(Judged::Fulfilled {
                field: Some("api_key".into()),
                proxy_profile: Some("vercel".into()),
                attach: true,
            })
        );
        // After a restart the proxy may not have the digest: the signature
        // still binds it.
        assert!(judge(account.public(), proxy, a, &info, None).is_ok());
        let refused = Err(Refused::Unverifiable);
        // Signed by someone else.
        let forged = info_signed(&attacker, proxy, Some(a), digest, &good);
        assert_eq!(judge(account.public(), proxy, a, &forged, None), refused);
        // B's genuine attach, shown to A.
        let for_b = decision(id, proxy, Some(b), Some("vercel"));
        let b_info = info_signed(&account, proxy, Some(b), digest, &for_b);
        assert_eq!(judge(account.public(), proxy, a, &b_info, None), refused);
        // B's decision moved under A's sandbox by the server.
        let mut moved = b_info.clone();
        moved.sandbox_id = Some(a);
        assert_eq!(judge(account.public(), proxy, a, &moved, None), refused);
        // The profile swapped after signing.
        let mut swapped = info.clone();
        let other = decision(id, proxy, Some(a), Some("stripe"));
        swapped.decision = Some(Blob::new(serde_json::to_vec(&other).expect("json")));
        assert_eq!(judge(account.public(), proxy, a, &swapped, None), refused);
        // Another digest than the proposal the proxy sealed.
        assert_eq!(
            judge(account.public(), proxy, a, &info, Some(&[8u8; 32])),
            refused
        );
        // Fulfilled with no decision.
        let mut bare = info.clone();
        bare.decision = None;
        bare.signature = None;
        bare.decided_at = None;
        assert_eq!(judge(account.public(), proxy, a, &bare, None), refused);
        // Another agent's request.
        let other_agent = AgentId::generate();
        assert_eq!(
            judge(account.public(), other_agent, a, &info, None),
            refused
        );
        // A decision that names the sandbox but carries an item (T302).
        let mut leaky = decision(id, proxy, Some(a), Some("vercel"));
        leaky.in_grant = true;
        leaky.vault_id = Some(klav_core::ids::VaultId::generate());
        leaky.project_id = Some(klav_core::ids::ProjectId::generate());
        leaky.item_id = Some(ItemId::generate());
        let leaky = info_signed(&account, proxy, Some(a), digest, &leaky);
        assert_eq!(judge(account.public(), proxy, a, &leaky, None), refused);
        // Fulfilled without an attach: not attached.
        let plain = decision(id, proxy, None, Some("vercel"));
        let plain = info_signed(&account, proxy, Some(a), digest, &plain);
        assert!(matches!(
            judge(account.public(), proxy, a, &plain, None),
            Ok(Judged::Fulfilled { attach: false, .. })
        ));
        // A pending one with no decision is pending; with one, tampered.
        let mut pending = info.clone();
        pending.status = SecretRequestState::Pending;
        assert_eq!(judge(account.public(), proxy, a, &pending, None), refused);
        pending.decision = None;
        pending.signature = None;
        pending.decided_at = None;
        assert_eq!(
            judge(account.public(), proxy, a, &pending, None),
            Ok(Judged::Pending)
        );
    }

    /// T299, the stop rule: a sandbox's body cannot name a sandbox, a
    /// vault, a project or an item, whatever it spells.
    #[test]
    fn a_body_never_names_a_sandbox_vault_project_or_item() {
        let ok = r#"{"reason":"deploy","proposal":{"mode":"create","kind":"api_key","title":"Vercel","field":"api_key"}}"#;
        assert!(serde_json::from_str::<CreateBody>(ok).is_ok());
        let id = SandboxId::generate();
        for extra in [
            format!(r#""sandbox_id":"{id}""#),
            format!(r#""sandbox":"{id}""#),
            format!(r#""target_item_id":"{}""#, ItemId::generate()),
            format!(r#""vault_id":"{}""#, klav_core::ids::VaultId::generate()),
            format!(
                r#""project_id":"{}""#,
                klav_core::ids::ProjectId::generate()
            ),
            r#""value":"sk_live_x""#.to_owned(),
        ] {
            let in_proposal = ok.replace(
                r#""field":"api_key"}"#,
                &format!(r#""field":"api_key",{extra}}}"#),
            );
            assert!(
                serde_json::from_str::<CreateBody>(&in_proposal).is_err(),
                "{in_proposal}"
            );
            let beside = ok.replace(r#"{"reason""#, &format!(r#"{{{extra},"reason""#));
            assert!(
                serde_json::from_str::<CreateBody>(&beside).is_err(),
                "{beside}"
            );
        }
    }

    #[test]
    fn a_wait_is_capped_and_only_digits() {
        assert_eq!(wait_of(None), Ok(0));
        assert_eq!(wait_of(Some("wait=3")), Ok(3));
        assert_eq!(wait_of(Some("wait=600")), Ok(MAX_WAIT_SECS));
        assert_eq!(wait_of(Some("other=1")), Ok(0));
        for bad in ["wait=", "wait=-1", "wait=1.5", "wait=999999", "wait=x"] {
            assert!(wait_of(Some(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn one_wait_per_sandbox() {
        let waits = Waits::default();
        let a = SandboxId::generate();
        let b = SandboxId::generate();
        let first = waits.take(a).expect("first");
        assert!(waits.take(a).is_none(), "a second wait of A");
        let other = waits.take(b).expect("B waits apart");
        drop(first);
        assert!(waits.take(a).is_some(), "free again");
        drop(other);
    }

    /// The ledger reads what it wrote, keeps only live sandboxes' entries
    /// and the newest per sandbox, and an empty one is the empty object.
    #[test]
    fn the_ledger_round_trips_and_forgets_ended_sandboxes() {
        let a = SandboxId::generate();
        let b = SandboxId::generate();
        let mut ledger = Ledger::default();
        assert_eq!(serde_json::to_string(&ledger).expect("json"), "{}");
        for i in 0..(MAX_KEPT_PER_SANDBOX + 3) {
            ledger.note_raised(Raised {
                sandbox_id: a,
                request_id: SecretRequestId::generate(),
                proposal_digest: Blob::new(vec![1; 32]),
                created_at: i as i64,
                expires_at: 10,
                status: SecretRequestState::Pending,
            });
        }
        assert_eq!(ledger.raised_for(a).len(), MAX_KEPT_PER_SANDBOX);
        assert_eq!(ledger.raised_for(a)[0].created_at, 3, "the oldest went");
        ledger.attached.push(Attached {
            sandbox_id: b,
            profile: "vercel".into(),
            request_id: SecretRequestId::generate(),
            at: 1,
        });
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("p.sandbox-requests");
        save(&path, &ledger).expect("save");
        assert_eq!(load(&path).expect("load"), ledger);
        assert_eq!(ledger.attached_to(b), ["vercel"]);
        assert!(ledger.keep_only(&[a].into_iter().collect()));
        assert!(ledger.attached_to(b).is_empty());
        assert!(!ledger.keep_only(&[a].into_iter().collect()));
        std::fs::write(&path, br#"{"v":2}"#).expect("write");
        assert!(load(&path).is_err());
        assert_eq!(
            load(&dir.path().join("missing")).expect("none"),
            Ledger::default()
        );
    }

    /// ADR 0059 §5.1 (T360): a `caller_only` profile is never one a
    /// sandbox may attach, though the grant in force has it and it is a
    /// base-URL profile — the guard, not its absence from the grant, is
    /// what refuses it.
    #[test]
    fn a_caller_only_profile_is_never_attachable() {
        let profile = |name: &str, caller_only: bool| crate::profiles::Profile {
            name: name.into(),
            resource: crate::profiles::ProfileResource::Item(klav_core::ids::ItemId::generate()),
            field: None,
            header: axum::http::header::AUTHORIZATION,
            prefix: "Bearer ".into(),
            upstream: crate::profiles::Upstream {
                host: "api.example.com".into(),
                port: 443,
            },
            rate_per_minute: 60,
            mcp: None,
            tunnel: None,
            request_timeout: None,
            bridge: None,
            oauth: None,
            caller_only,
        };
        let profiles = crate::profiles::Profiles::from_list(vec![
            profile("api", false),
            profile("callers", true),
        ]);
        assert!(attachable(&profiles, "api"), "a base-URL profile attaches");
        assert!(
            !attachable(&profiles, "callers"),
            "a caller_only profile never does, though the grant has it"
        );
        assert!(!attachable(&profiles, "unknown"), "an unknown one neither");
    }
}
