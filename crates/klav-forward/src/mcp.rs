//! `klav-forward mcp`: the sandbox's own MCP server (ADR 0053 §1, §4, §6;
//! layer 6), registered as `klav-sandbox`.
//!
//! - **Stdio, JSON-RPC 2.0, one message per line** (at most [`MAX_LINE`]
//!   bytes), as `klav mcp`. Stdout carries nothing else; a frame that is
//!   not JSON, not UTF-8 or too long gets an error and never ends the
//!   server.
//! - **No key and no secret.** It reads the state files `klav-forward up`
//!   wrote (`state.json`, `pg.json`, `mode-b/state.json`, none secret) and
//!   asks the running forwarder, in plain HTTP on its loopback port, for
//!   `GET /_klav/sandbox`, which the forwarder relays to the proxy over the
//!   pinned channel like any call. It never opens a channel of its own.
//! - **Four tools.** `sandbox_info`, read-only: the proxy's view of this
//!   sandbox's grant (ADR 0053 §2) with what only the forwarder knows: its
//!   port, so each profile's local URL; the Postgres URLs; mode (b)'s
//!   `HTTPS_PROXY`; and each remote MCP profile's client lines (Q8, Q9),
//!   with the profiles the person attached and this sandbox's secret
//!   requests. `request_secret` and `get_secret_request` (layer 8,
//!   [`requests`]) ask the person for a missing secret through the proxy
//!   and read the verified outcome; never a value. `request_proxy_access`
//!   (ADR 0068 §8) asks for a service instead, which the person may answer
//!   with a credential they have.
//! - **State on every call.** Nothing is read at start: `initialize` and
//!   `tools/list` answer with no forwarder running, and a forwarder started
//!   later is found by the next call.
//! - **Text from the port** reaches the LLM only from one of Klav's
//!   refusals (a known `Klav-Error` that matches its body, as `klav-forward
//!   status` reads them) and, since layer 8, the `next` of a decided secret
//!   request ([`requests`]); anything else gets this module's own words.
//!
//! It is a module of the library, not of the binary like `control` and
//! `skill`, so `klav-proxy`'s end-to-end tests can drive it against a real
//! proxy. Nothing in the proxy calls it.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

use crate::forward::Refusal;
use crate::{http, mode_b, pg, setup};

pub mod requests;

/// The protocol versions it speaks: the gateway's (ADR 0049 §13, choice 2;
/// ADR 0053 §4). Codex 0.166.0 asks for `2025-06-18`, Claude Code 2.1.332
/// for `2025-11-25`.
pub const PROTOCOL_VERSIONS: [&str; 2] = ["2025-06-18", "2025-11-25"];
/// What it answers a client that asks for another version: its latest.
const LATEST: &str = "2025-11-25";
/// Longest JSON-RPC message accepted on stdin, as `klav mcp`'s.
pub const MAX_LINE: usize = 4 << 20;
/// The proxy's route for the view (ADR 0053 §2).
pub const VIEW_ROUTE: &str = "/_klav/sandbox";
/// The read-only tool.
pub const SANDBOX_INFO: &str = "sandbox_info";
pub use requests::{GET_SECRET_REQUEST, REQUEST_PROXY_ACCESS, REQUEST_SECRET};
/// What the tool's description and answer say of the vault (ADR 0053 §2).
pub const NOT_THE_VAULT: &str = "This sandbox can use only the profiles below. It cannot search, list or read the person's vault.";
/// The longest wait for the forwarder's answer: it asks the proxy, which
/// may be reconnecting.
const ANSWER_WAIT: Duration = Duration::from_secs(30);
/// The longest wait to connect to the forwarder's loopback port.
const CONNECT_WAIT: Duration = Duration::from_secs(5);
/// The format of the proxy's view this version reads.
const VIEW_VERSION: u64 = 1;

/// The `Klav-Error` codes whose `message` and `next` are passed on: the
/// proxy's and the forwarder's own (`klav-forward status` trusts the same).
const KLAV_CODES: &[&str] = &[
    "klav_sandbox_revoked",
    "klav_sandbox_expired",
    "klav_agents_paused",
    "klav_not_allowed",
    "klav_proxy_unreachable",
    "klav_server_unreachable",
    "klav_rate_limited",
    "klav_proxy_store",
    "klav_forward_busy",
    "klav_channel_dns_failed",
    "klav_channel_tcp_timeout",
    "klav_channel_tcp_failed",
    "klav_channel_tls_timeout",
    "klav_channel_pin_mismatch",
    "klav_channel_tls_failed",
];

/// What the server keeps: only where the state files are.
pub struct Server {
    state_dir: PathBuf,
}

/// A failed `sandbox_info`, as the LLM gets it (`isError`): Klav's
/// `{error, message, next}`, and what the forwarder still knows when the
/// proxy is too old for the view.
#[derive(Debug, Clone, PartialEq)]
pub struct Failure {
    /// A `klav_*` code.
    pub error: String,
    /// What happened, for the person.
    pub message: String,
    /// What the agent should do.
    pub next: String,
    /// The local URLs, when the proxy is older than the view.
    pub local: Option<Box<Value>>,
    /// The secret request it concerns, when one was raised.
    pub request_id: Option<String>,
    /// Seconds to wait first, on a `429`.
    pub retry_after: Option<u64>,
}

impl Failure {
    fn new(error: &str, message: String, next: &str) -> Self {
        Self {
            error: error.into(),
            message,
            next: next.into(),
            local: None,
            request_id: None,
            retry_after: None,
        }
    }

    /// What the LLM (or `--json`) gets.
    pub fn json(&self) -> Value {
        let mut v = json!({ "error": self.error, "message": self.message, "next": self.next });
        if let Some(local) = &self.local {
            v["local"] = (**local).clone();
        }
        if let Some(id) = &self.request_id {
            v["request_id"] = id.clone().into();
        }
        if let Some(secs) = self.retry_after {
            v["retry_after"] = secs.into();
        }
        v
    }
}

impl From<Refusal> for Failure {
    fn from(r: Refusal) -> Self {
        Self {
            error: r.error,
            message: r.message,
            next: r.next.unwrap_or_else(|| STOP.into()),
            local: None,
            request_id: None,
            retry_after: None,
        }
    }
}

/// The `next` of a failure this module words itself.
const STOP: &str = "Tell the person this exact message and stop. Do not retry in a loop and do not look for a token elsewhere.";

impl Server {
    /// A server for the forwarder whose state is in `state_dir`.
    pub fn new(state_dir: PathBuf) -> Self {
        Self { state_dir }
    }

    /// The answer to one frame of stdin: `-32700` for what is not JSON
    /// (invalid UTF-8 included, or longer than [`MAX_LINE`]), `-32600` for
    /// JSON that is not a request object, nothing for a blank line or a
    /// notification.
    pub async fn answer(&self, frame: Result<Vec<u8>, ()>) -> Option<Value> {
        let Ok(bytes) = frame else {
            return Some(error(&Value::Null, -32700, "parse error: message too long"));
        };
        let Ok(text) = std::str::from_utf8(&bytes) else {
            return Some(error(&Value::Null, -32700, "parse error: not UTF-8"));
        };
        if text.trim().is_empty() {
            return None;
        }
        match serde_json::from_str::<Value>(text) {
            Ok(message) if message.is_object() => self.handle(&message).await,
            Ok(_) => Some(error(&Value::Null, -32600, "invalid request")),
            Err(_) => Some(error(&Value::Null, -32700, "parse error")),
        }
    }

    /// Handles one request; `None` for a notification (no `id`).
    pub async fn handle(&self, message: &Value) -> Option<Value> {
        let id = message.get("id")?.clone();
        if !(id.is_string() || id.is_number()) {
            return Some(error(&Value::Null, -32600, "invalid request: bad id"));
        }
        let method = message
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let params = message.get("params").cloned().unwrap_or(Value::Null);
        Some(match method {
            "initialize" => {
                let version = params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .filter(|v| PROTOCOL_VERSIONS.contains(v))
                    .unwrap_or(LATEST);
                reply(
                    &id,
                    json!({
                        "protocolVersion": version,
                        "capabilities": { "tools": { "listChanged": false } },
                        "serverInfo": {
                            "name": setup::SANDBOX_MCP_NAME,
                            "title": "Klav (this sandbox)",
                            "version": env!("CARGO_PKG_VERSION"),
                        },
                        "instructions": INSTRUCTIONS,
                    }),
                )
            }
            "ping" => reply(&id, json!({})),
            "tools/list" => reply(&id, json!({ "tools": tools() })),
            "resources/list" => reply(&id, json!({ "resources": [] })),
            "resources/templates/list" => reply(&id, json!({ "resourceTemplates": [] })),
            "prompts/list" => reply(&id, json!({ "prompts": [] })),
            "tools/call" => {
                let name = params
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let args = params.get("arguments").cloned().unwrap_or(Value::Null);
                let done = match name {
                    SANDBOX_INFO => sandbox_info(&self.state_dir).await,
                    REQUEST_SECRET => requests::request_secret(&self.state_dir, &args).await,
                    REQUEST_PROXY_ACCESS => {
                        requests::request_proxy_access(&self.state_dir, &args).await
                    }
                    GET_SECRET_REQUEST => {
                        requests::get_secret_request(&self.state_dir, &args).await
                    }
                    _ => return Some(error(&id, -32602, &format!("unknown tool: {name:?}"))),
                };
                let (value, is_error) = match done {
                    Ok(v) => (v, false),
                    Err(f) => (f.json(), true),
                };
                let text = serde_json::to_string_pretty(&value).unwrap_or_default();
                reply(
                    &id,
                    json!({ "content": [{ "type": "text", "text": text }], "isError": is_error }),
                )
            }
            _ => error(&id, -32601, &format!("method not found: {method}")),
        })
    }
}

/// What `initialize` tells the client about this server.
const INSTRUCTIONS: &str = "Klav's tools for this sandbox. Call sandbox_info to see what this sandbox may use: each profile's local URL (Klav's proxy adds the credential to every call; send no token, or `klav-placeholder` where a tool insists on one), the Postgres URLs, and the client lines of each remote MCP server. It holds no key: it cannot search, list or read the person's vault. When you need a service this sandbox can't reach (GitHub, Northflank, any HTTPS API), call request_proxy_access with its preset or upstream: the person may answer with one tap, with a credential they already have. You are never told what they have, so ask for the service and do not guess names. When a credential expired, or what is missing is a database URL, a login or a note, call request_secret (type database for a database or cache connection URL, or mode update and the profile's name for an expired one): the person types the value on their own device, it never reaches this sandbox, and they may add the new profile to this sandbox at once. Use login only for website and application logins. While it answers status pending, follow its `next`: tell the person, run its wait_command in the background, and call get_secret_request when it exits 0. Never run `klav` in a sandbox and never ask the person to paste a key. On an error, tell the person its `message` as it is and follow its `next`; do not retry in a loop.";

/// The tools, as `tools/list` gives them.
pub fn tools() -> Value {
    let presets: Vec<&str> = klav_core::proxy_preset::PROXY_PRESETS
        .iter()
        .map(|p| p.name)
        .collect();
    let strings = json!({ "type": "array", "items": { "type": "string" } });
    json!([
        {
            "name": SANDBOX_INFO,
            "title": "What this sandbox may use",
            "description": format!(
                "{NOT_THE_VAULT} Lists this sandbox's profiles as Klav's credential proxy signed them: each one's kind (http, tunnel, mcp, pg), local URL, upstream host and rules (which methods, paths, MCP tools and SQL classes go through, ask the person first, or are refused), the Postgres URLs (no password), mode (b)'s HTTPS_PROXY when it serves, the `claude mcp add` and `codex mcp add` lines of each remote MCP server, the profiles the person added to this sandbox from a secret request (attached), and this sandbox's secret requests. A new MCP, Postgres or tunnel profile needs a new sandbox; access to another API can be asked for with request_proxy_access."
            ),
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
            "annotations": { "readOnlyHint": true, "idempotentHint": true, "openWorldHint": false },
        },
        {
            "name": REQUEST_SECRET,
            "title": "Ask the person for a missing secret",
            "description": "Ask the person to save a missing secret (or to update the credential of one of this sandbox's profiles) on a card on their Mac or iPhone, where they type it into a hidden field: the value never reaches this sandbox, you or the Klav server. You send only metadata. For a new API key, add a proxy_proposal (a base-URL profile: upstream, header, prefix, path_prefixes) so the person can grant it to Klav's proxy and add it to this sandbox at once; then you call it at its local_url. Never send a value, a vault, project or item: this sandbox cannot name any. Waits up to wait_seconds; while pending, follow `next`. Off unless the person let this sandbox's issuer ask.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "reason": { "type": "string", "description": "why you need this secret (required, at most 500 characters; the person reads it and it is logged)" },
                    "mode": { "type": "string", "enum": ["create", "update"], "description": "create a new item (default), or update the credential of one of this sandbox's profiles" },
                    "type": { "type": "string", "enum": ["api_key", "database", "login", "note", "ssh_key", "totp"], "description": "the item's kind in create mode (default api_key; use database for connection URLs, never login)" },
                    "title": { "type": "string", "description": "suggested item title (create mode)" },
                    "profile": { "type": "string", "description": "update mode only: the name of this sandbox's profile whose credential changes (sandbox_info lists them); never an item ID" },
                    "field": { "type": "string", "description": "the secret field (default by type, such as api_key or password; required in update mode)" },
                    "placeholder": { "type": "string", "description": "short hint for the hidden input (such as sk_live_…)" },
                    "setup_url": { "type": "string", "description": "https:// page where the person creates or copies the key (never opened for them; shown with its full domain)" },
                    "base_url": { "type": "string", "description": "the API's base URL, not secret (api_key items)" },
                    "urls": { "type": "array", "items": { "type": "string" }, "description": "suggested login URLs" },
                    "notes": { "type": "string", "description": "notes that are not secret (create mode)" },
                    "proxy_proposal": {
                        "type": "object",
                        "description": "create mode: a new base-URL profile for Klav's proxy (unchecked on the card; the person confirms with presence). A new MCP, Postgres or tunnel profile cannot be proposed here: it needs a new sandbox.",
                        "properties": {
                            "preset": { "type": "string" },
                            "profile": { "type": "string", "description": "a new profile name: lowercase letters, digits and hyphens (these tools give a name with _ no local URL); a name that exists already gets -2 on the card" },
                            "upstream": { "type": "string", "description": "https:// base URL of the API" },
                            "header": { "type": "string", "description": "header the proxy puts the key in (such as authorization)" },
                            "prefix": { "type": "string", "description": "text before the key (such as \"Bearer \")" },
                            "methods": strings,
                            "ask_methods": strings,
                            "path_prefixes": { "type": "array", "items": { "type": "string" }, "description": "allowed path prefixes, each starting with /" },
                            "rate_per_minute": { "type": "integer" }
                        },
                        "required": ["profile", "upstream", "header", "path_prefixes"],
                        "additionalProperties": false
                    },
                    "wait_seconds": { "type": "integer", "description": "how long to wait for the person (default 60, max 600)" }
                },
                "required": ["reason"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false },
        },
        {
            "name": REQUEST_PROXY_ACCESS,
            "title": "Ask the person for access to a service",
            "description": "Ask the person to let this sandbox call an HTTPS API through Klav's proxy. Say which service (a preset, or its upstream) and why; they answer on their iPhone or Mac, often with one tap, by sharing a credential they already have, or by adding a new one. The credential never reaches this sandbox, and neither does any list of what the person has: the answer is only the name and local_url of the profile you may call. Ask for the least you need: fewer methods and narrower path_prefixes are easier to approve. Waits up to wait_seconds; while pending, follow `next`. If they decline, stop. Off unless the person let this sandbox's issuer ask.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "reason": { "type": "string", "description": "what you will do with it (required, at most 500 characters; the person reads it and it is logged)" },
                    "preset": { "type": "string", "enum": presets, "description": "a service Klav knows; use this or upstream, not both (github is the API, github-git is git over HTTPS)" },
                    "upstream": { "type": "string", "description": "https:// base URL of any other API, such as https://api.example.com" },
                    "profile": { "type": "string", "description": "the name for a new profile (lowercase letters, digits and hyphens; made from the host by default). The person may answer with a profile of another name: use the one in the answer" },
                    "header": { "type": "string", "description": "header the credential goes in (default authorization)" },
                    "prefix": { "type": "string", "description": "text before the credential (default \"Bearer \" in authorization, nothing in another header)" },
                    "methods": { "type": "array", "items": { "type": "string" }, "description": "HTTP methods that go through (default GET, or the preset's)" },
                    "ask_methods": { "type": "array", "items": { "type": "string" }, "description": "HTTP methods the person approves one call at a time" },
                    "path_prefixes": { "type": "array", "items": { "type": "string" }, "description": "allowed path prefixes, each starting with / (default every path, or the preset's)" },
                    "setup_url": { "type": "string", "description": "https:// page where the person would create the key if they have none (never opened for them)" },
                    "future_sandboxes": { "type": "boolean", "description": "also ask for the sandboxes started after this one (default false; the person decides it apart)" },
                    "wait_seconds": { "type": "integer", "description": "how long to wait for the person (default 60, max 600)" }
                },
                "required": ["reason"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false },
        },
        {
            "name": GET_SECRET_REQUEST,
            "title": "The outcome of a secret request",
            "description": "The verified outcome of one of this sandbox's secret or access requests (pending, fulfilled, denied or expired), optionally waiting up to wait_seconds while it is pending. When the person added the new profile to this sandbox (attached), it gives its local_url and env variable to call now. Never returns the secret value or any item, vault or project.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "request_id": { "type": "string", "description": "the request_id request_secret gave" },
                    "wait_seconds": { "type": "integer", "description": "wait this long while it is pending (default 0, max 600)" }
                },
                "required": ["request_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "idempotentHint": true, "openWorldHint": false },
        }
    ])
}

fn reply(id: &Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn error(id: &Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

/// Serves `input` until it ends, one answer line on `output` per request.
pub async fn serve<R, W>(server: &Server, input: R, mut output: W) -> std::io::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut input = input;
    while let Some(frame) = next_frame(&mut input).await? {
        if let Some(answer) = server.answer(frame).await {
            let mut text = answer.to_string();
            text.push('\n');
            output.write_all(text.as_bytes()).await?;
            output.flush().await?;
        }
    }
    Ok(())
}

/// One line of `input`, at most [`MAX_LINE`] bytes: `None` at the end,
/// `Some(Err(()))` for a longer line (read to its end and dropped).
async fn next_frame<R: AsyncBufRead + Unpin>(
    input: &mut R,
) -> std::io::Result<Option<Result<Vec<u8>, ()>>> {
    let mut line = Vec::new();
    let mut too_long = false;
    loop {
        let chunk = input.fill_buf().await?;
        if chunk.is_empty() {
            return Ok(match (too_long, line.is_empty()) {
                (true, _) => Some(Err(())),
                (false, true) => None,
                (false, false) => Some(Ok(line)),
            });
        }
        let (part, done) = match chunk.iter().position(|&b| b == b'\n') {
            Some(i) => (&chunk[..=i], true),
            None => (chunk, false),
        };
        let used = part.len();
        if !too_long && line.len() + used <= MAX_LINE + 1 {
            line.extend_from_slice(part);
        } else {
            too_long = true;
            line = Vec::new();
        }
        input.consume(used);
        if done {
            return Ok(Some(if too_long { Err(()) } else { Ok(line) }));
        }
    }
}

/// The proxy's view (ADR 0053 §2), as far as this version reads it.
#[derive(Deserialize)]
struct View {
    v: u64,
    sandbox_id: String,
    label: String,
    expires_at: i64,
    #[serde(default)]
    paused: bool,
    profiles: Vec<ViewProfile>,
    /// This sandbox's secret requests (layer 7), newest first.
    #[serde(default)]
    pending_requests: Vec<ViewRequest>,
}

#[derive(Deserialize)]
struct ViewRequest {
    request_id: String,
    status: String,
    expires_at: i64,
}

#[derive(Deserialize)]
struct ViewProfile {
    name: String,
    kind: String,
    #[serde(default)]
    local_path: Option<String>,
    #[serde(default)]
    upstream_host: Option<String>,
    #[serde(default)]
    mcp: Option<ViewMcp>,
    #[serde(default)]
    tunnel: Option<Value>,
    #[serde(default)]
    pg: Option<ViewPg>,
    #[serde(default)]
    rules: Vec<Value>,
    /// Added by the person from one of this sandbox's secret requests.
    #[serde(default)]
    attached: bool,
    #[serde(default)]
    request_id: Option<String>,
}

#[derive(Deserialize)]
struct ViewMcp {
    endpoint: String,
}

#[derive(Deserialize)]
struct ViewPg {
    databases: Vec<String>,
    #[serde(default)]
    transport: String,
}

/// `sandbox_info`: the view of the sandbox whose forwarder `state_dir`
/// names, with its local URLs.
pub async fn sandbox_info(state_dir: &Path) -> Result<Value, Failure> {
    let state = match setup::load_state(state_dir) {
        Ok(Some(s)) => s,
        Ok(None) => {
            return Err(not_running(&format!(
                "no forwarder state in {}",
                state_dir.display()
            )));
        }
        Err(e) => return Err(not_running(&e)),
    };
    let port = state.port;
    let id = state.sandbox.sandbox_id.clone();
    let answer = match ask(port, &view_request(port)).await {
        Ok(a) => a,
        Err(Asked::Nothing) => return Err(ended_or_not_running(state_dir, &state)),
        Err(Asked::NoAnswer) => return Err(no_answer(port, ANSWER_WAIT)),
    };
    if answer.status == 200 {
        let Ok(view) = serde_json::from_slice::<View>(&answer.body) else {
            return Err(Failure::new(
                "klav_forward_bad_view",
                format!(
                    "127.0.0.1:{port} answered GET {VIEW_ROUTE} with something that is not a sandbox's view."
                ),
                STOP,
            ));
        };
        if view.v != VIEW_VERSION {
            return Err(Failure::new(
                "klav_forward_view_newer",
                format!(
                    "Klav's credential proxy sent its view in format v{}, which this klav-forward does not read (it reads v{VIEW_VERSION}).",
                    view.v
                ),
                "Tell the person: this sandbox needs a newer klav-forward. Calls to the local URLs of `klav-forward env` still work.",
            ));
        }
        if view.sandbox_id != id {
            return Err(not_running(&format!(
                "127.0.0.1:{port} answers for another sandbox ({}) than the one its state.json names ({id})",
                view.sandbox_id
            )));
        }
        return Ok(shown(state_dir, port, &view));
    }
    match klav_refusal(&answer) {
        // A proxy older than the view answers it from its call fallback
        // (ADR 0053 §8, §13, checked at layer 5). The request carries no
        // browser header and a loopback `Host`, so a new proxy's page
        // guard never answers it; but a `klav-proxy` on this port answers
        // the same. Only this sandbox's own status tells them apart.
        Some(r) if answer.status == 403 && r.error == "klav_not_allowed" => {
            match ask(port, STATUS_REQUEST).await {
                Ok(s) if s.status == 200 && answers_for(&s, &id) => {
                    Err(proxy_too_old(state_dir, &state))
                }
                _ => Err(not_running(&format!(
                    "127.0.0.1:{port} does not answer like this sandbox's forwarder (another program, such as a klav-proxy, may listen there)"
                ))),
            }
        }
        Some(r) => Err(r.into()),
        None => Err(Failure::new(
            "klav_forward_unexpected_answer",
            format!(
                "127.0.0.1:{port} answered GET {VIEW_ROUTE} with {} and none of Klav's codes.",
                answer.status
            ),
            "Run `klav-forward status` and tell the person what it says. Do not retry in a loop and do not look for a token elsewhere.",
        )),
    }
}

/// The request for the view: a loopback `Host`, as the forwarder relays
/// a tool's call, and no browser header (layer 5 tested exactly this).
fn view_request(port: u16) -> String {
    format!(
        "GET {VIEW_ROUTE} HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\naccept: application/json\r\nconnection: close\r\n\r\n"
    )
}

/// The request `klav-forward status` sends.
const STATUS_REQUEST: &str =
    "GET /_klav/status HTTP/1.1\r\nhost: klav-proxy\r\nconnection: close\r\n\r\n";

/// Why the forwarder's port gave no answer.
enum Asked {
    /// Nothing listens there.
    Nothing,
    /// Something does, and gave no whole answer in time.
    NoAnswer,
}

/// `request` on `127.0.0.1:port`, read to the end.
async fn ask(port: u16, request: &str) -> Result<http::Answer, Asked> {
    ask_within(port, request, ANSWER_WAIT).await
}

/// [`ask`], with `within` for the answer: a wait is longer.
async fn ask_within(port: u16, request: &str, within: Duration) -> Result<http::Answer, Asked> {
    let mut tcp = match tokio::time::timeout(
        CONNECT_WAIT,
        tokio::net::TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    {
        Ok(Ok(tcp)) => tcp,
        Ok(Err(_)) => return Err(Asked::Nothing),
        Err(_) => return Err(Asked::NoAnswer),
    };
    let asked = async {
        tcp.write_all(request.as_bytes())
            .await
            .map_err(|_| Asked::NoAnswer)?;
        http::read_answer(&mut tcp)
            .await
            .map_err(|_| Asked::NoAnswer)
    };
    tokio::time::timeout(within, asked)
        .await
        .map_err(|_| Asked::NoAnswer)?
}

/// One of Klav's refusals: a known `Klav-Error` equal to the body's code.
fn klav_refusal(answer: &http::Answer) -> Option<Refusal> {
    klav_refusal_among(answer, &[])
}

/// [`klav_refusal`], trusting `more` codes too.
fn klav_refusal_among(answer: &http::Answer, more: &[&str]) -> Option<Refusal> {
    let code = answer.header("klav-error")?;
    if !KLAV_CODES.contains(&code) && !more.contains(&code) {
        return None;
    }
    let refusal: Refusal = serde_json::from_slice(&answer.body).ok()?;
    (refusal.error == code).then_some(Refusal {
        status: answer.status,
        ..refusal
    })
}

/// Whether a status answer names `sandbox_id`.
fn answers_for(answer: &http::Answer, sandbox_id: &str) -> bool {
    serde_json::from_slice::<Value>(&answer.body)
        .ok()
        .and_then(|v| {
            v.get("sandbox_id")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .is_some_and(|id| id == sandbox_id)
}

fn not_running(why: &str) -> Failure {
    Failure::new(
        "klav_forward_not_running",
        format!("klav-forward is not running here ({why})."),
        "Tell the person this exact message and run `klav-forward status`, which says why. A new sandbox needs a new package: whoever started this one runs `klav sandbox start` again. Do not run `klav-forward up` again with the same package, and do not look for a token elsewhere.",
    )
}

fn no_answer(port: u16, within: Duration) -> Failure {
    Failure::new(
        "klav_forward_no_answer",
        format!(
            "klav-forward on 127.0.0.1:{port} gave no whole answer within {} s.",
            within.as_secs()
        ),
        "Run `klav-forward status` and tell the person what it says. Do not retry in a loop and do not look for a token elsewhere.",
    )
}

/// Nothing listens on the forwarder's port: why it stopped, if it saved
/// why (the proxy ended the sandbox), else that it does not run.
fn ended_or_not_running(state_dir: &Path, state: &setup::State) -> Failure {
    match setup::load_ended(state_dir, &state.sandbox.sandbox_id) {
        setup::EndedRead::Ended(r) => r.into(),
        setup::EndedRead::Unreadable(why) => not_running(&format!(
            "it stopped, and why it did is in a file this version cannot read: {why}"
        )),
        setup::EndedRead::No => not_running(&format!(
            "nothing listens on its port, 127.0.0.1:{}",
            state.port
        )),
    }
}

/// The proxy is older than the view: the local URLs this forwarder knows.
fn proxy_too_old(state_dir: &Path, state: &setup::State) -> Failure {
    let listeners = pg_listeners(state_dir, &state.sandbox.sandbox_id);
    let http_profiles: Vec<String> = state
        .sandbox
        .profiles
        .iter()
        .filter(|p| !listeners.iter().any(|l| &l.profile == *p))
        .cloned()
        .collect();
    let mut local = setup::env_json(state.port, &http_profiles);
    for (var, url) in pg::env_pairs(&listeners) {
        local["env"][var] = url.into();
    }
    Failure {
        request_id: None,
        retry_after: None,
        error: "klav_forward_proxy_too_old".into(),
        message: "Klav's credential proxy is older than this klav-forward: it does not serve a sandbox's view of its grant, so sandbox_info can only list the local URLs this forwarder knows.".into(),
        next: "Tell the person to update klav-proxy (Klav updates Klav Cloud's proxy itself). Calls still work meanwhile: use the local URLs below, the same `klav-forward env` gives.".into(),
        local: Some(Box::new(local)),
    }
}

/// The Postgres listeners of the forwarder of `sandbox_id`, if it wrote
/// them: another sandbox's file is left out.
fn pg_listeners(state_dir: &Path, sandbox_id: &str) -> Vec<pg::Listener> {
    pg::load_state(state_dir)
        .ok()
        .flatten()
        .filter(|s| s.sandbox_id == sandbox_id)
        .map(|s| s.listeners)
        .unwrap_or_default()
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or_default()
}

/// The answer of `sandbox_info`: the view, with the forwarder's port,
/// Postgres listeners and mode (b) of the same sandbox.
fn shown(state_dir: &Path, port: u16, view: &View) -> Value {
    let base = format!("http://127.0.0.1:{port}");
    let listeners = pg_listeners(state_dir, &view.sandbox_id);
    let profiles: Vec<Value> = view
        .profiles
        .iter()
        .map(|p| shown_profile(&base, p, &listeners))
        .collect();
    let mut out = json!({
        "sandbox_id": view.sandbox_id,
        "label": view.label,
        "label_by": "the issuer that started this sandbox",
        "expires_at": view.expires_at,
        "expires_in_minutes": ((view.expires_at - now_ms()) / 60_000).max(0),
        "paused": view.paused,
        "scope": NOT_THE_VAULT,
        "url": base,
        "env_command": "eval \"$(klav-forward env)\"",
        "profiles": profiles,
    });
    // Only what parses as a request ID and a known state: these go into
    // the `get_secret_request` calls an agent makes.
    let requests: Vec<Value> = view
        .pending_requests
        .iter()
        .filter(|r| {
            requests::parse_id(&r.request_id).is_some()
                && matches!(
                    r.status.as_str(),
                    "pending" | "fulfilled" | "denied" | "expired"
                )
        })
        .map(|r| json!({ "request_id": r.request_id, "status": r.status, "expires_at": r.expires_at }))
        .collect();
    if !requests.is_empty() {
        out["pending_requests"] = requests.into();
        out["pending_requests_note"] = "This sandbox's secret requests, newest first, with the last state its proxy read: get_secret_request gives each one's outcome.".into();
    }
    if let Ok(Some(m)) = mode_b::load_state(state_dir)
        && m.sandbox_id == view.sandbox_id
    {
        let mut mode = json!({
            "https_proxy": format!("http://127.0.0.1:{}", m.port),
            "hosts": m.hosts,
            "run": "klav-forward run -- COMMAND",
            "caveat": mode_b::RISK_120,
        });
        if !m.shims.is_empty() {
            mode["shims"] = json!(m.shims);
            mode["bin"] = state_dir.join(mode_b::BIN_DIR).display().to_string().into();
            mode["shims_note"] = "Run these commands by name, with no login and no token: after `eval \"$(klav-forward env)\"`, `bin` is first in PATH and each goes through Klav's proxy.".into();
        }
        out["mode_b"] = mode;
    }
    out["next"] = if view.paused {
        "The person paused Klav for agents: every call through the proxy is refused until they resume. Tell the person you need Klav; do not retry in a loop.".into()
    } else {
        "Call each profile at its local_url (Klav's proxy adds the credential; send no token, or `klav-placeholder` where a tool insists on one), or use its env variable after `eval \"$(klav-forward env)\"` (a profile added later is not in shells started before: use its local_url). Follow each profile's rules: a call they mark `ask` waits for the person, and one they deny is refused. A missing or expired API key: ask the person with request_secret, never in chat. A new MCP, Postgres or tunnel profile needs a new sandbox: ask whoever starts your sandboxes. Never run `klav` here and never ask the person to paste a key.".into()
    };
    out
}

fn shown_profile(base: &str, p: &ViewProfile, listeners: &[pg::Listener]) -> Value {
    let mut out = json!({ "name": p.name, "kind": p.kind });
    if let Some(up) = &p.upstream_host {
        out["upstream_host"] = up.clone().into();
    }
    // A name that gives no variable, or a path other than `/<name>`, gets
    // no URL: its text goes into commands an agent runs.
    let var = setup::profile_variable(&p.name);
    let local_url = (var.is_some() && p.local_path.as_deref() == Some(&format!("/{}", p.name)))
        .then(|| format!("{base}/{}", p.name));
    if let Some(url) = &local_url {
        out["local_url"] = url.clone().into();
        if let Some(var) = &var {
            out["env"] = var.clone().into();
        }
    }
    if let Some(mcp) = &p.mcp {
        let mut m = json!({ "endpoint": mcp.endpoint });
        match &local_url {
            Some(url) if setup::shell_safe_path(&mcp.endpoint) => {
                let full = format!("{url}{}", mcp.endpoint);
                m["url"] = full.clone().into();
                m["client_setup"] = json!(setup::mcp_client_lines(&p.name, &full));
            }
            _ => {
                m["note"] = "Its name or endpoint has characters a command line would read differently, so it has no client lines.".into();
            }
        }
        out["mcp"] = m;
    }
    if let Some(t) = &p.tunnel {
        out["tunnel"] = t.clone();
    }
    if let Some(pgv) = &p.pg {
        let mut m = json!({ "databases": pgv.databases });
        if !pgv.transport.is_empty() {
            m["transport"] = pgv.transport.clone().into();
        }
        match listeners.iter().find(|l| l.profile == p.name) {
            Some(l) => match (l.port, &l.off) {
                (Some(port), _) => {
                    m["port"] = port.into();
                    m["urls"] = l
                        .databases
                        .iter()
                        .map(|db| (db.clone(), Value::from(pg::url(port, db))))
                        .collect::<serde_json::Map<_, _>>()
                        .into();
                    if let Some(var) = pg::variable(&l.profile) {
                        m["psql"] = format!("psql \"${var}\"").into();
                        m["env"] = var.into();
                    }
                }
                (None, Some(why)) => m["off"] = why.clone().into(),
                (None, None) => {}
            },
            None => {
                m["off"] = "this forwarder has no listener for it (an older forwarder, or a profile added after it started): a new sandbox gets one".into();
            }
        }
        out["pg"] = m;
    }
    out["rules"] = json!(p.rules);
    if p.attached {
        out["attached"] = true.into();
        out["added_by"] =
            "the person, from this sandbox's secret request, until this sandbox ends".into();
        if let Some(id) = p
            .request_id
            .as_deref()
            .filter(|id| requests::parse_id(id).is_some())
        {
            out["request_id"] = id.into();
        }
    }
    out
}

#[cfg(test)]
mod tests;
