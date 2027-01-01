//! `request_secret`, `get_secret_request` and `klav-forward secret-request
//! wait` (ADR 0053 §3.6, §4, §5; layer 8): a sandbox asks the person for a
//! missing secret through its proxy, and reads the verified outcome.
//!
//! - **No key, no value.** The arguments are the proposal's metadata. There
//!   is no field for a value, a vault, a project or an item, and any key
//!   not listed here is refused before anything leaves this process, so a
//!   value pasted into an unknown field never reaches the forwarder.
//!   Refusals name the key, never what it held.
//! - **The forwarder relays, the proxy decides.** `POST /_klav/secret-requests`
//!   and `GET /_klav/secret-requests/{id}?wait=N` go to the running
//!   forwarder's loopback port, which relays them over the pinned channel
//!   (`docs/api.md` §8.10). The proxy seals, signs, verifies the person's
//!   signature and attaches; this module only words the answer.
//! - **Waits are short reads.** A tool's `wait_seconds` (at most
//!   [`MAX_WAIT`]) is spent as reads of at most [`MAX_READ_WAIT`] each, the
//!   proxy's own cap. A second wait of the same sandbox is refused with
//!   `429` and `Retry-After: 1` (a background `secret-request wait` beside a
//!   tool's wait): it sleeps that long and reads again. A raise is never
//!   retried.
//! - **What reaches the LLM** from a read is the proxy's closed outcome
//!   (`status`, `field`, `proxy_profile`, `attached`, `profile`, `next`),
//!   with what only the forwarder knows added: the local URL and variable
//!   of a profile the person attached or updated. Never an item, vault or
//!   project ID: the proxy sends none, and nothing else it sends is kept.
//!   The proxy's `next` of a decided outcome is the one text of a `200`
//!   passed on (at most 1 KiB, no control characters): only it tells "not
//!   at the proxy yet", "not a base-URL profile" and "not to this sandbox"
//!   apart. A pending one gets this module's words.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use klav_core::ids::SecretRequestId;
use klav_core::proxy_preset::{FUTURE_SANDBOXES_ASK, ProxyAccessAsk};
use serde_json::{Map, Value, json};

use super::{Asked, Failure, STATUS_REQUEST, answers_for, ask_within, ended_or_not_running};
use super::{no_answer, not_running};
use crate::{http, setup};

/// The proxy's routes for a sandbox's secret requests (ADR 0053 §3).
pub const ROUTE: &str = "/_klav/secret-requests";
/// The tools.
pub const REQUEST_SECRET: &str = "request_secret";
/// See [`REQUEST_SECRET`].
pub const REQUEST_PROXY_ACCESS: &str = "request_proxy_access";
/// See [`REQUEST_SECRET`].
pub const GET_SECRET_REQUEST: &str = "get_secret_request";
/// The longest wait of one read: the proxy's cap (ADR 0053 §4, Q10).
pub const MAX_READ_WAIT: Duration = Duration::from_secs(25);
/// The longest wait a tool takes (ADR 0053 §4, as `klav mcp`'s).
pub const MAX_WAIT: Duration = Duration::from_secs(600);
/// `request_secret`'s wait when the agent names none (ADR 0053 §4).
pub const DEFAULT_REQUEST_WAIT: Duration = Duration::from_secs(60);
/// What a read may take beyond its wait: the proxy verifies the decision
/// and may refresh its grant for an attach (5 s at most) first.
const READ_MARGIN: Duration = Duration::from_secs(20);
/// The shortest time between the starts of two reads: a read that comes
/// back pending at once (a proxy that does not wait) never turns into a
/// loop against the sandbox's 30 reads a minute.
const READ_SPACING: Duration = Duration::from_secs(1);
/// The time between reads once another wait holds the sandbox's slot.
const POLL_SPACING: Duration = Duration::from_secs(5);
/// The longest body the proxy takes (`docs/api.md` §8.10).
const MAX_BODY: usize = 16 * 1024;
/// The format of the proxy's answers this version reads.
const VERSION: u64 = 1;
/// The longest `next` of the proxy passed on.
const MAX_NEXT: usize = 1024;
/// The proxy's text for a profile it does not have: an older proxy answers
/// these routes with it, as for a profile named `_klav` (ADR 0053 §8).
/// `klav-proxy`'s tests check it is still its fallback's text.
pub const UNKNOWN_PROFILE: &str = "Klav's credential proxy has no profile with that name.";

/// The `Klav-Error` codes of these routes whose `message` and `next` are
/// passed on, on top of the view's.
const REQUEST_CODES: &[&str] = &[
    "klav_secret_requests_off",
    "klav_not_found",
    "klav_bad_request",
];

/// The item kinds a sandbox may propose, as `klav mcp` names them.
const KINDS: &[(&str, &str, &str)] = &[
    ("api_key", "api_key", "api_key"),
    ("database", "database", "url"),
    ("login", "login", "password"),
    ("note", "note", "secret"),
    ("ssh_key", "ssh_key", "private_key"),
    ("totp", "totp", "totp"),
];

/// The arguments of `request_secret` that become the proposal, as the
/// proxy reads them.
const PROPOSAL_KEYS: &[&str] = &[
    "title",
    "profile",
    "field",
    "placeholder",
    "setup_url",
    "base_url",
    "notes",
];

/// The keys of a `proxy_proposal` (`ProxyProposal`, ADR 0046 §2).
const PROXY_KEYS: &[&str] = &[
    "preset",
    "profile",
    "upstream",
    "header",
    "prefix",
    "methods",
    "ask_methods",
    "path_prefixes",
    "rate_per_minute",
];

/// The arguments of `request_proxy_access` (ADR 0068 §8).
const ACCESS_KEYS: &[&str] = &[
    "reason",
    "preset",
    "upstream",
    "profile",
    "header",
    "prefix",
    "methods",
    "ask_methods",
    "path_prefixes",
    "setup_url",
    "future_sandboxes",
    "wait_seconds",
];

/// Why an argument names something a sandbox has no part in.
fn forbidden(key: &str) -> Option<&'static str> {
    Some(match key {
        "vault_id" | "project_id" | "item_id" | "target_item_id" | "project" | "vault" | "ref"
        | "reference" => {
            "a sandbox cannot see or name the person's vaults, projects or items: in update mode, name one of this sandbox's profiles in `profile` (sandbox_info lists them)"
        }
        "sandbox_id" | "sandbox" => {
            "the proxy names this sandbox itself, from its channel; a request cannot name one"
        }
        "env_link" => {
            "a sandbox cannot use the person's project environments: propose a proxy profile instead"
        }
        "value" | "secret" | "password" | "token" | "api_key" | "key" => {
            "never send a secret value: the person types it in a hidden field on their own device"
        }
        _ => return None,
    })
}

/// A wrong argument, before anything is sent.
fn bad_argument(message: String) -> Failure {
    Failure::new(
        "klav_forward_bad_arguments",
        message,
        "Fix the arguments and call the tool once more. Never put a secret value in a request: the person types it on their own device.",
    )
}

fn string_of(args: &Map<String, Value>, key: &str) -> Result<Option<String>, Failure> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(bad_argument(format!("`{key}` must be a string."))),
    }
}

fn strings_of(args: &Map<String, Value>, key: &str) -> Result<Option<Vec<Value>>, Failure> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(a)) if a.iter().all(Value::is_string) => Ok(Some(a.clone())),
        Some(_) => Err(bad_argument(format!(
            "`{key}` must be an array of strings."
        ))),
    }
}

/// `wait_seconds`, at most [`MAX_WAIT`].
pub fn wait_of(args: &Map<String, Value>, default: Duration) -> Result<Duration, Failure> {
    match args.get("wait_seconds") {
        None | Some(Value::Null) => Ok(default),
        Some(v) => v
            .as_u64()
            .map(|s| Duration::from_secs(s).min(MAX_WAIT))
            .ok_or_else(|| {
                bad_argument("`wait_seconds` must be a whole number of seconds (0 to 600).".into())
            }),
    }
}

fn object_of(args: &Value) -> Result<&Map<String, Value>, Failure> {
    match args {
        Value::Object(m) => Ok(m),
        Value::Null => {
            static EMPTY: std::sync::OnceLock<Map<String, Value>> = std::sync::OnceLock::new();
            Ok(EMPTY.get_or_init(Map::new))
        }
        _ => Err(bad_argument("The arguments must be an object.".into())),
    }
}

/// Every key of `args` is in `known`; a key that names a vault, an item,
/// a sandbox or a value says why it has no place here.
fn only_known(
    args: &Map<String, Value>,
    known: &[&str],
    within: &str,
    tool: &str,
) -> Result<(), Failure> {
    for key in args.keys() {
        if known.contains(&key.as_str()) {
            continue;
        }
        // A key is named back only when it reads like an argument's name:
        // a value pasted as a key (digits, capitals) is never echoed.
        let shown: String =
            if key.len() <= 32 && key.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
                format!("`{within}{key}`")
            } else {
                "an argument".into()
            };
        return Err(bad_argument(match forbidden(key) {
            Some(why) => format!("{shown} is refused: {why}."),
            None => {
                format!("{shown} is not an argument of {tool} (its arguments are in tools/list).")
            }
        }));
    }
    Ok(())
}

/// The body of `POST /_klav/secret-requests` for `request_secret`'s
/// arguments, and its wait. Checks only what this side must: the shape,
/// and that nothing names a vault, an item, a sandbox or a value. The
/// proxy checks the rest (`validate_for_sandbox`), with its own words.
pub fn request_body(args: &Value) -> Result<(Value, Duration), Failure> {
    let args = object_of(args)?;
    let mut known: Vec<&str> = vec![
        "reason",
        "mode",
        "type",
        "kind",
        "urls",
        "proxy_proposal",
        "wait_seconds",
    ];
    known.extend_from_slice(PROPOSAL_KEYS);
    only_known(args, &known, "", REQUEST_SECRET)?;
    let reason = string_of(args, "reason")?.unwrap_or_default();
    if reason.trim().is_empty() {
        return Err(bad_argument(
            "`reason` is required: say why you need this secret (the person reads it).".into(),
        ));
    }
    let mode = string_of(args, "mode")?.unwrap_or_else(|| "create".into());
    if !matches!(mode.as_str(), "create" | "update") {
        return Err(bad_argument(
            "`mode` must be \"create\" or \"update\".".into(),
        ));
    }
    let kind = match (string_of(args, "type")?, string_of(args, "kind")?) {
        (Some(a), Some(b)) if a != b => {
            return Err(bad_argument(
                "`type` and `kind` name two kinds: give one.".into(),
            ));
        }
        (a, b) => a.or(b),
    };
    let kind = match kind {
        None => None,
        Some(k) => Some(
            KINDS
                .iter()
                .find(|(name, _, _)| *name == k.replace('-', "_"))
                .ok_or_else(|| {
                    bad_argument(
                        "`type` must be one of api_key, database, login, note, ssh_key or totp."
                            .into(),
                    )
                })?,
        ),
    };
    let mut proposal = Map::new();
    proposal.insert("mode".into(), mode.clone().into());
    for key in PROPOSAL_KEYS {
        if let Some(v) = string_of(args, key)? {
            proposal.insert((*key).into(), v.into());
        }
    }
    if let Some(urls) = strings_of(args, "urls")? {
        proposal.insert("urls".into(), urls.into());
    }
    if mode == "update" {
        if !proposal.contains_key("profile") {
            return Err(bad_argument(
                "In update mode, `profile` names the profile of this sandbox whose credential changes (sandbox_info lists them).".into(),
            ));
        }
        if !proposal.contains_key("field") {
            return Err(bad_argument(
                "In update mode, `field` names the secret field that changes (such as api_key or password).".into(),
            ));
        }
        if kind.is_some() {
            return Err(bad_argument(
                "`type` is for create mode: an update keeps the item's kind.".into(),
            ));
        }
    } else {
        if proposal.contains_key("profile") {
            return Err(bad_argument(
                "`profile` is for update mode. To propose a new proxy profile, use `proxy_proposal.profile`.".into(),
            ));
        }
        let (_, wire, field) = kind.copied().unwrap_or(KINDS[0]);
        proposal.insert("kind".into(), wire.into());
        proposal
            .entry("field")
            .or_insert_with(|| Value::from(field));
    }
    match args.get("proxy_proposal") {
        None | Some(Value::Null) => {}
        Some(Value::Object(p)) => {
            only_known(p, PROXY_KEYS, "proxy_proposal.", REQUEST_SECRET)?;
            proposal.insert("proxy_proposal".into(), Value::Object(p.clone()));
        }
        Some(_) => {
            return Err(bad_argument(
                "`proxy_proposal` must be an object (profile, upstream, header, prefix, path_prefixes…).".into(),
            ));
        }
    }
    let wait = wait_of(args, DEFAULT_REQUEST_WAIT)?;
    let body = json!({ "reason": reason, "proposal": proposal });
    if body.to_string().len() > MAX_BODY {
        return Err(bad_argument(format!(
            "The request is longer than the {} KiB the proxy takes: shorten its texts.",
            MAX_BODY / 1024
        )));
    }
    Ok((body, wait))
}

/// `request_secret`'s arguments for `request_proxy_access`'s: an ordinary
/// request for a new API key whose `proxy_proposal` says the service. Older
/// proxies, servers and apps already know it, and a newer app also offers
/// the person what they have for that host (ADR 0068 §8).
///
/// The sandbox says what it needs, never which credential: nothing here, and
/// nothing in the answer, tells it whether the person or the proxy has one.
pub fn access_args(args: &Value) -> Result<Value, Failure> {
    let args = object_of(args)?;
    only_known(args, ACCESS_KEYS, "", REQUEST_PROXY_ACCESS)?;
    let list = |key: &str| -> Result<Option<Vec<String>>, Failure> {
        Ok(strings_of(args, key)?.map(|l| {
            l.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        }))
    };
    let ask = ProxyAccessAsk {
        preset: string_of(args, "preset")?,
        upstream: string_of(args, "upstream")?,
        profile: string_of(args, "profile")?,
        header: string_of(args, "header")?,
        prefix: string_of(args, "prefix")?,
        methods: list("methods")?,
        ask_methods: list("ask_methods")?,
        path_prefixes: list("path_prefixes")?,
    };
    // Its errors are fixed texts: they never repeat what was sent.
    let proposal = ask
        .proposal()
        .map_err(|e| bad_argument(format!("This access can't be asked for: {e}.")))?;
    let future = match args.get("future_sandboxes") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return Err(bad_argument(
                "`future_sandboxes` must be true or false.".into(),
            ));
        }
    };
    let mut reason = string_of(args, "reason")?.unwrap_or_default();
    if future && !reason.trim().is_empty() {
        reason = format!("{} {FUTURE_SANDBOXES_ASK}", reason.trim());
    }
    let host = proposal
        .upstream
        .trim_start_matches("https://")
        .trim_end_matches('/')
        .to_owned();
    let mut out = json!({
        "reason": reason,
        "mode": "create",
        "type": "api_key",
        "title": host,
        "proxy_proposal": proposal,
    });
    for key in ["setup_url", "wait_seconds"] {
        if let Some(v) = args.get(key).filter(|v| !v.is_null()) {
            out[key] = v.clone();
        }
    }
    Ok(out)
}

/// `get_secret_request`'s request ID and wait.
pub fn read_args(args: &Value) -> Result<(SecretRequestId, Duration), Failure> {
    let args = object_of(args)?;
    for key in args.keys() {
        if !matches!(key.as_str(), "request_id" | "wait_seconds") {
            return Err(bad_argument(
                "get_secret_request takes only `request_id` and `wait_seconds`.".into(),
            ));
        }
    }
    let id = string_of(args, "request_id")?
        .ok_or_else(|| bad_argument("`request_id` is required.".into()))?;
    let id = parse_id(&id).ok_or_else(|| {
        bad_argument(
            "`request_id` is not a secret request ID: use the request_id request_secret gave."
                .into(),
        )
    })?;
    Ok((id, wait_of(args, Duration::ZERO)?))
}

/// A request ID, as the proxy gives it.
pub fn parse_id(text: &str) -> Option<SecretRequestId> {
    text.trim().parse().ok()
}

/// The forwarder this state directory names: its port and sandbox.
struct Forwarder {
    dir: PathBuf,
    state: setup::State,
}

impl Forwarder {
    fn load(dir: &Path) -> Result<Self, Failure> {
        match setup::load_state(dir) {
            Ok(Some(state)) => Ok(Self {
                dir: dir.to_owned(),
                state,
            }),
            Ok(None) => Err(not_running(&format!(
                "no forwarder state in {}",
                dir.display()
            ))),
            Err(e) => Err(not_running(&e)),
        }
    }

    fn port(&self) -> u16 {
        self.state.port
    }

    /// `request` on the forwarder's port, with `within` for the answer.
    async fn ask(&self, request: &str, within: Duration) -> Result<http::Answer, Failure> {
        match ask_within(self.port(), request, within).await {
            Ok(a) => Ok(a),
            Err(Asked::Nothing) => Err(ended_or_not_running(&self.dir, &self.state)),
            Err(Asked::NoAnswer) => Err(no_answer(self.port(), within)),
        }
    }

    /// A refusal of these routes, as the LLM gets it.
    async fn refused(&self, answer: &http::Answer, route: &str) -> Failure {
        let Some(r) = super::klav_refusal_among(answer, REQUEST_CODES) else {
            return Failure::new(
                "klav_forward_unexpected_answer",
                format!(
                    "127.0.0.1:{} answered {route} with {} and none of Klav's codes.",
                    self.port(),
                    answer.status
                ),
                "Run `klav-forward status` and tell the person what it says. Do not retry in a loop and do not look for a token elsewhere.",
            );
        };
        // An older proxy answers these routes from its call fallback, as a
        // profile `_klav`. Only this sandbox's own status tells the
        // forwarder apart from another program on its port.
        if answer.status == 403 && r.error == "klav_not_allowed" && r.message == UNKNOWN_PROFILE {
            return match ask_within(self.port(), STATUS_REQUEST, super::ANSWER_WAIT).await {
                Ok(s) if s.status == 200 && answers_for(&s, &self.state.sandbox.sandbox_id) => {
                    proxy_too_old()
                }
                _ => not_running(&format!(
                    "127.0.0.1:{} does not answer like this sandbox's forwarder (another program, such as a klav-proxy, may listen there)",
                    self.port()
                )),
            };
        }
        let mut f = Failure::from(r);
        if answer.status == 429 {
            f.retry_after = Some(retry_after(answer).unwrap_or(60));
        }
        f
    }
}

/// `Retry-After` in seconds, when it is one.
fn retry_after(answer: &http::Answer) -> Option<u64> {
    answer.header("retry-after")?.trim().parse().ok()
}

fn proxy_too_old() -> Failure {
    Failure::new(
        "klav_forward_proxy_too_old",
        "Klav's credential proxy is older than this klav-forward: it does not take secret requests from sandboxes.".into(),
        "Tell the person: update klav-proxy (Klav updates Klav Cloud's proxy itself), then ask again. Until then, ask them to add the secret with `klav proxy grant` and start a new sandbox with it. Do not retry in a loop and do not look for a token elsewhere.",
    )
}

fn post(port: u16, body: &str) -> String {
    format!(
        "POST {ROUTE} HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\naccept: application/json\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn get(port: u16, id: SecretRequestId, wait: Duration) -> String {
    let path = if wait.is_zero() {
        format!("{ROUTE}/{id}")
    } else {
        format!(
            "{ROUTE}/{id}?wait={}",
            wait.min(MAX_READ_WAIT).as_secs().max(1)
        )
    };
    format!(
        "GET {path} HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\naccept: application/json\r\nconnection: close\r\n\r\n"
    )
}

/// A raise the proxy accepted.
struct Raised {
    id: SecretRequestId,
    expires_at: i64,
    already_open: bool,
}

/// `request_secret`: raises the request, then waits up to `wait_seconds`.
pub async fn request_secret(state_dir: &Path, args: &Value) -> Result<Value, Failure> {
    let (body, wait) = request_body(args)?;
    let fw = Forwarder::load(state_dir)?;
    let answer = fw
        .ask(&post(fw.port(), &body.to_string()), super::ANSWER_WAIT)
        .await?;
    if answer.status != 200 {
        return Err(fw.refused(&answer, &format!("POST {ROUTE}")).await);
    }
    let raised = parse_raised(&answer).ok_or_else(|| unexpected(fw.port(), "POST"))?;
    if wait.is_zero() {
        return Ok(pending(
            &fw,
            raised.id,
            raised.expires_at,
            raised.already_open,
        ));
    }
    match wait_for(&fw, raised.id, wait).await {
        Ok(Read::Pending { expires_at }) => {
            Ok(pending(&fw, raised.id, expires_at, raised.already_open))
        }
        Ok(Read::Done(v)) => Ok(v),
        Err(mut f) => {
            // It was raised: the agent still has its ID.
            f.request_id = Some(raised.id.to_string());
            Err(f)
        }
    }
}

/// `request_proxy_access`: [`request_secret`] for a service, not a value.
pub async fn request_proxy_access(state_dir: &Path, args: &Value) -> Result<Value, Failure> {
    request_secret(state_dir, &access_args(args)?).await
}

/// `get_secret_request`.
pub async fn get_secret_request(state_dir: &Path, args: &Value) -> Result<Value, Failure> {
    let (id, wait) = read_args(args)?;
    wait_outcome(state_dir, id, wait).await
}

/// Reads `id` until it is decided or `wait` has passed: the outcome, or
/// the pending answer with its `wait_command`. `klav-forward
/// secret-request wait` and the tools share it.
pub async fn wait_outcome(
    state_dir: &Path,
    id: SecretRequestId,
    wait: Duration,
) -> Result<Value, Failure> {
    let fw = Forwarder::load(state_dir)?;
    match wait_for(&fw, id, wait).await? {
        Read::Pending { expires_at } => Ok(pending(&fw, id, expires_at, false)),
        Read::Done(v) => Ok(v),
    }
}

/// What a read came to.
enum Read {
    Pending { expires_at: i64 },
    Done(Value),
}

/// Reads `id` at least once, then again while it is pending and `wait`
/// lasts, each read waiting at most [`MAX_READ_WAIT`]. Once the proxy says
/// the sandbox's one wait is taken (a background `secret-request wait`
/// beside a tool's), it polls without `?wait`, [`POLL_SPACING`] apart: a
/// read without a wait always passes, and the two stay within the
/// sandbox's 30 reads a minute.
async fn wait_for(fw: &Forwarder, id: SecretRequestId, wait: Duration) -> Result<Read, Failure> {
    let deadline = Instant::now() + wait;
    let mut polling = false;
    let mut last_expires: Option<i64> = None;
    loop {
        let started = Instant::now();
        let left = deadline.saturating_duration_since(started);
        let this = if polling {
            Duration::ZERO
        } else {
            left.min(MAX_READ_WAIT)
        };
        let answer = fw
            .ask(&get(fw.port(), id, this), this + READ_MARGIN)
            .await?;
        if answer.status == 200 {
            let outcome = parse_outcome(&answer, id).ok_or_else(|| unexpected(fw.port(), "GET"))?;
            if outcome.get("status").and_then(Value::as_str) != Some("pending") {
                return Ok(Read::Done(shown(fw.port(), &outcome)));
            }
            let expires_at = outcome
                .get("expires_at")
                .and_then(Value::as_i64)
                .unwrap_or_default();
            last_expires = Some(expires_at);
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(Read::Pending { expires_at });
            }
            let spacing = if polling { POLL_SPACING } else { READ_SPACING };
            tokio::time::sleep(spacing.saturating_sub(started.elapsed()).min(left)).await;
            continue;
        }
        let refused = fw.refused(&answer, &format!("GET {ROUTE}/{id}")).await;
        // Another wait of this sandbox holds the one slot, or its rate is
        // spent: from now on poll, after the pause the proxy asks for if
        // the wait lasts that long.
        if answer.status == 429 && refused.error == "klav_rate_limited" {
            polling = true;
            let left = deadline.saturating_duration_since(Instant::now());
            let pause = Duration::from_secs(retry_after(&answer).unwrap_or(1).clamp(1, 60));
            if pause < left {
                tokio::time::sleep(pause).await;
                continue;
            }
            // No time left for another read: what it last read, if any.
            if let Some(expires_at) = last_expires {
                return Ok(Read::Pending { expires_at });
            }
        }
        return Err(refused);
    }
}

fn unexpected(port: u16, method: &str) -> Failure {
    Failure::new(
        "klav_forward_unexpected_answer",
        format!(
            "127.0.0.1:{port} answered {method} {ROUTE} with something that is not a secret request this klav-forward reads."
        ),
        "Run `klav-forward status` and tell the person what it says; this sandbox may need a newer klav-forward. Do not retry in a loop and do not look for a token elsewhere.",
    )
}

fn parse_raised(answer: &http::Answer) -> Option<Raised> {
    let v: Value = serde_json::from_slice(&answer.body).ok()?;
    if v.get("v")?.as_u64()? != VERSION || v.get("status")?.as_str()? != "pending" {
        return None;
    }
    Some(Raised {
        id: parse_id(v.get("request_id")?.as_str()?)?,
        expires_at: v.get("expires_at")?.as_i64()?,
        already_open: v.get("already_open").and_then(Value::as_bool) == Some(true),
    })
}

/// The proxy's outcome for `id`, only its own keys (`docs/api.md` §8.10).
fn parse_outcome(answer: &http::Answer, id: SecretRequestId) -> Option<Map<String, Value>> {
    let v: Value = serde_json::from_slice(&answer.body).ok()?;
    if v.get("v")?.as_u64()? != VERSION || parse_id(v.get("request_id")?.as_str()?)? != id {
        return None;
    }
    let status = v.get("status")?.as_str()?;
    if !matches!(status, "pending" | "fulfilled" | "denied" | "expired") {
        return None;
    }
    let mut out = Map::new();
    out.insert("request_id".into(), id.to_string().into());
    out.insert("status".into(), status.into());
    out.insert(
        "expires_at".into(),
        v.get("expires_at").and_then(Value::as_i64)?.into(),
    );
    for key in ["field", "proxy_profile", "profile"] {
        if let Some(s) = v.get(key).and_then(Value::as_str) {
            out.insert(key.into(), s.into());
        }
    }
    out.insert(
        "attached".into(),
        (v.get("attached").and_then(Value::as_bool) == Some(true)).into(),
    );
    if let Some(next) = v
        .get("next")
        .and_then(Value::as_str)
        .filter(|n| n.len() <= MAX_NEXT && !n.chars().any(char::is_control))
    {
        out.insert("next".into(), next.into());
    }
    Some(out)
}

/// The local URL and variable of `profile` on the forwarder's port, if its
/// name gives a variable (the text goes into commands an agent runs).
fn local(port: u16, profile: &str) -> Option<(String, String)> {
    let var = setup::profile_variable(profile)?;
    Some((format!("http://127.0.0.1:{port}/{profile}"), var))
}

/// A decided outcome, with the local URL of a profile this sandbox can
/// call now.
fn shown(port: u16, outcome: &Map<String, Value>) -> Value {
    let mut out = Value::Object(outcome.clone());
    let status = outcome.get("status").and_then(Value::as_str);
    let attached = outcome.get("attached").and_then(Value::as_bool) == Some(true);
    let name = |k: &str| outcome.get(k).and_then(Value::as_str).map(str::to_owned);
    let usable = match status {
        Some("fulfilled") if attached => name("proxy_profile"),
        Some("fulfilled") => name("profile"),
        _ => None,
    };
    if let Some((url, var)) = usable.as_deref().and_then(|p| local(port, p)) {
        out["local_url"] = url.into();
        out["env"] = var.into();
        out["env_command"] = "eval \"$(klav-forward env)\"".into();
    }
    if out.get("next").is_none() {
        out["next"] = match status {
            Some("fulfilled") => "The person saved the secret. Call sandbox_info to see what this sandbox can use now.",
            Some("denied") => "The person declined. Do not ask for this secret again unless they say so.",
            _ => "Nobody answered in time. Ask the person before raising it again.",
        }
        .into();
    }
    if attached && out.get("local_url").is_some() {
        out["note"] = "Its env variable is not in shells started before: use local_url, or run env_command again.".into();
    }
    out
}

/// A single-quoted shell word.
fn quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// The command that waits on `id` in the background.
pub fn wait_command(state_dir: &Path, id: SecretRequestId) -> String {
    let mut cmd = format!("klav-forward secret-request wait {id} --timeout 10m --json");
    if state_dir != setup::default_state_dir() {
        cmd.push_str(" --state-dir ");
        cmd.push_str(&quoted(&state_dir.display().to_string()));
    }
    cmd
}

/// The answer while the person has not decided.
fn pending(fw: &Forwarder, id: SecretRequestId, expires_at: i64, already_open: bool) -> Value {
    let wait = wait_command(&fw.dir, id);
    let mut out = json!({
        "status": "pending",
        "request_id": id.to_string(),
        "expires_at": expires_at,
        "attached": false,
        "wait_command": wait,
        "next": format!(
            "The person must answer this on their Mac or iPhone; the credential never reaches this sandbox. 1) Tell them what you asked for and why (never ask them to paste it in chat). 2) Run wait_command now in the background so you are woken when they decide. 3) When it exits 0, call get_secret_request with request_id \"{id}\" (or read wait_command's JSON) and use the local_url it gives. Exit 5 means denied and 6 expired: tell the person and do not try another way. Exit 4 means nobody decided in time: ask whether to wait longer. Do not raise the same request again."
        ),
    });
    if already_open {
        out["already_open"] = true.into();
        out["note"] = "The same request was already open: this is that one, not a new card.".into();
    }
    out
}

/// The exit code of `klav-forward secret-request wait` for an outcome
/// (ADR 0053 §4, as `klav agent secret-request wait`'s).
pub fn exit_code_of(outcome: &Value) -> u8 {
    match outcome.get("status").and_then(Value::as_str) {
        Some("fulfilled") => 0,
        Some("pending") => 4,
        Some("denied") => 5,
        Some("expired") => 6,
        _ => 1,
    }
}

#[cfg(test)]
mod tests;
