//! `request_secret`, `get_secret_request` and the wait against a stand-in
//! forwarder on a loopback port: the requests they send, every outcome and
//! refusal of `docs/api.md` §8.10, and what never leaves this process. The
//! real proxy is tested end to end in `klav-proxy`
//! (`sandbox_requests_e2e_tests::klav_forward_mcp_asks_and_the_attached_profile_works`).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::TestDir;
use crate::forward::Bound;
use crate::mcp::Server;

const ID: &str = "sbx_0123456789abcdef";

/// A stand-in for the forwarder's port: answers each request with the next
/// answer of the first script whose path prefix matches (the last answer
/// repeats), and keeps every request it got, body included.
struct StandIn {
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
}

type Script = Vec<(String, VecDeque<Vec<u8>>)>;

async fn stand_in(script: Vec<(&str, Vec<Vec<u8>>)>) -> StandIn {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&seen);
    let script: Arc<Mutex<Script>> = Arc::new(Mutex::new(
        script
            .into_iter()
            .map(|(p, a)| (p.to_owned(), a.into()))
            .collect(),
    ));
    tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                return;
            };
            let Some(mut raw) = http::read_head(&mut tcp).await else {
                continue;
            };
            let text = String::from_utf8_lossy(&raw).into_owned();
            let end = text.find("\r\n\r\n").expect("head") + 4;
            let length: usize = text[..end]
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length: ")
                        .map(|v| v.trim().parse().expect("length"))
                })
                .unwrap_or(0);
            while raw.len() < end + length {
                let mut more = [0u8; 4096];
                let n = tcp.read(&mut more).await.expect("read");
                assert!(n > 0, "the body is shorter than its content-length");
                raw.extend_from_slice(&more[..n]);
            }
            let request = String::from_utf8(raw).expect("utf-8");
            let path = request.split(' ').nth(1).unwrap_or_default().to_owned();
            kept.lock().expect("lock").push(request);
            let answer = {
                let mut script = script.lock().expect("lock");
                script
                    .iter_mut()
                    .find(|(p, _)| path.starts_with(p.as_str()))
                    .map(|(_, a)| {
                        if a.len() > 1 {
                            a.pop_front().expect("answer")
                        } else {
                            a.front().cloned().expect("answer")
                        }
                    })
            };
            let answer = answer
                .unwrap_or_else(|| b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n".to_vec());
            let _ = tcp.write_all(&answer).await;
            let _ = tcp.shutdown().await;
        }
    });
    StandIn { port, seen }
}

impl StandIn {
    fn seen(&self) -> Vec<String> {
        self.seen.lock().expect("lock").clone()
    }
}

fn ok(body: &Value) -> Vec<u8> {
    let body = body.to_string();
    format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn refused(status: u16, code: &str, message: &str, next: &str) -> Vec<u8> {
    http::error_answer(
        status,
        "Refused",
        code,
        &json!({ "error": code, "message": message, "next": next }),
    )
}

fn with_header(answer: Vec<u8>, header: &str) -> Vec<u8> {
    let text = String::from_utf8(answer).expect("utf-8");
    text.replacen("\r\n", &format!("\r\n{header}\r\n"), 1)
        .into_bytes()
}

fn request_id() -> String {
    SecretRequestId::generate().to_string()
}

fn raised(id: &str) -> Vec<u8> {
    ok(&json!({
        "v": 1, "request_id": id, "status": "pending", "expires_at": 1_900_000_000_000_i64,
        "next": "Read it with GET /_klav/secret-requests/<request_id>?wait=25 until it is no longer pending."
    }))
}

fn outcome(id: &str, status: &str, extra: &Value) -> Vec<u8> {
    let mut v = json!({
        "v": 1, "request_id": id, "status": status, "expires_at": 1_900_000_000_000_i64,
        "attached": false, "next": format!("the proxy's next for {status}")
    });
    for (k, x) in extra.as_object().expect("object") {
        v[k] = x.clone();
    }
    ok(&v)
}

fn state_dir(port: u16) -> TestDir {
    let dir = TestDir::new();
    setup::save_state(
        dir.path(),
        &setup::State {
            v: 1,
            pid: 1,
            port,
            sandbox: Bound {
                sandbox_id: ID.into(),
                label: "chat-alpha".into(),
                profiles: vec!["railway".into()],
                expires_at: i64::MAX / 2,
                hosts: None,
                pg: None,
            },
        },
    )
    .expect("state");
    dir
}

/// `tools/call name` through the server: the parsed text and whether it
/// is an error.
async fn call(dir: &Path, name: &str, args: Value) -> (Value, bool) {
    let server = Server::new(dir.to_owned());
    let answer = server
        .handle(&json!({
            "jsonrpc": "2.0", "id": 9, "method": "tools/call",
            "params": { "name": name, "arguments": args }
        }))
        .await
        .expect("an answer");
    let result = &answer["result"];
    let text = result["content"][0]["text"].as_str().expect("text");
    (
        serde_json::from_str(text).expect("json text"),
        result["isError"].as_bool().expect("isError"),
    )
}

fn new_key() -> Value {
    json!({
        "reason": "Deploy the preview to Vercel",
        "title": "Vercel deploy token",
        "placeholder": "vck_…",
        "setup_url": "https://vercel.com/account/tokens",
        "proxy_proposal": {
            "profile": "vercel", "upstream": "https://api.vercel.com",
            "header": "authorization", "prefix": "Bearer ",
            "methods": ["GET"], "path_prefixes": ["/v1"]
        },
        "wait_seconds": 0
    })
}

/// The `?wait=` of every read in `seen`.
fn waits(seen: &[String]) -> Vec<Option<u64>> {
    seen.iter()
        .filter(|r| r.starts_with("GET "))
        .map(|r| {
            let path = r.split(' ').nth(1).expect("path");
            path.split_once("?wait=")
                .map(|(_, n)| n.parse().expect("digits"))
        })
        .collect()
}

#[tokio::test]
async fn a_raise_sends_only_the_proposal_and_answers_pending_with_its_wait_command() {
    let id = request_id();
    let fwd = stand_in(vec![(ROUTE, vec![raised(&id)])]).await;
    let dir = state_dir(fwd.port);
    let (out, is_error) = call(dir.path(), REQUEST_SECRET, new_key()).await;
    assert!(!is_error, "{out}");
    assert_eq!(out["status"], "pending");
    assert_eq!(out["request_id"], id);
    assert_eq!(out["attached"], false);
    let wait = out["wait_command"].as_str().expect("wait_command");
    assert!(
        wait.starts_with(&format!(
            "klav-forward secret-request wait {id} --timeout 10m --json --state-dir '"
        )),
        "{wait}"
    );
    assert!(out["next"].as_str().unwrap().contains("wait_command"));

    // One POST, with nothing a page sends and its exact length; no read
    // with `wait_seconds: 0`.
    let seen = fwd.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    let (head, body) = seen[0].split_once("\r\n\r\n").expect("head");
    let lower = head.to_ascii_lowercase();
    assert!(
        lower.starts_with("post /_klav/secret-requests http/1.1\r\n"),
        "{head}"
    );
    assert!(lower.contains(&format!("host: 127.0.0.1:{}\r\n", fwd.port)));
    assert!(lower.contains(&format!("content-length: {}", body.len())));
    assert!(!lower.contains("origin") && !lower.contains("sec-fetch"));
    let sent: Value = serde_json::from_str(body).expect("json body");
    assert_eq!(
        sent,
        json!({
            "reason": "Deploy the preview to Vercel",
            "proposal": {
                "mode": "create", "kind": "api_key", "field": "api_key",
                "title": "Vercel deploy token", "placeholder": "vck_…",
                "setup_url": "https://vercel.com/account/tokens",
                "proxy_proposal": {
                    "profile": "vercel", "upstream": "https://api.vercel.com",
                    "header": "authorization", "prefix": "Bearer ",
                    "methods": ["GET"], "path_prefixes": ["/v1"]
                }
            }
        })
    );
}

/// ADR 0068 §8: asking for a service is an ordinary request on the wire, so
/// a proxy, a server and an app that don't know it still take it.
#[tokio::test]
async fn asking_for_a_service_sends_an_ordinary_request_for_it() {
    let id = request_id();
    let fwd = stand_in(vec![(ROUTE, vec![raised(&id)])]).await;
    let dir = state_dir(fwd.port);
    let args = json!({
        "reason": " Open a pull request ", "preset": "github",
        "future_sandboxes": true, "wait_seconds": 0
    });
    let (out, is_error) = call(dir.path(), REQUEST_PROXY_ACCESS, args).await;
    assert!(!is_error, "{out}");
    assert_eq!(out["status"], "pending");
    let seen = fwd.seen();
    let (_, body) = seen[0].split_once("\r\n\r\n").expect("head");
    assert_eq!(
        serde_json::from_str::<Value>(body).expect("json body"),
        json!({
            "reason": format!("Open a pull request {FUTURE_SANDBOXES_ASK}"),
            "proposal": {
                "mode": "create", "kind": "api_key", "field": "api_key",
                "title": "api.github.com",
                "proxy_proposal": {
                    "preset": "github", "profile": "github",
                    "upstream": "https://api.github.com",
                    "header": "authorization", "prefix": "Bearer ",
                    "methods": ["GET", "POST", "PATCH"], "ask_methods": ["DELETE"],
                    "path_prefixes": ["/"]
                }
            }
        })
    );
}

/// What a sandbox can't say never leaves it, and isn't echoed.
#[test]
fn an_access_request_names_a_service_and_nothing_of_the_vault() {
    let value = "ghp_0123456789abcdef";
    for bad in [
        json!({ "reason": "r" }),
        json!({ "reason": "r", "preset": "github", "upstream": "https://api.example.com" }),
        json!({ "reason": "r", "preset": value }),
        json!({ "reason": "r", "preset": "github", "item": value }),
        json!({ "reason": "r", "preset": "github", "token": value }),
        json!({ "reason": "r", "preset": "github", "vault": "Personal" }),
        json!({ "reason": "r", "preset": "github", "future_sandboxes": "yes" }),
        json!({ "reason": "r", "upstream": format!("http://{value}.example.com") }),
        json!({ "reason": "r", "preset": "github", "methods": "GET" }),
    ] {
        let refused = access_args(&bad).expect_err("refused").json().to_string();
        assert!(refused.contains("klav_forward_bad_arguments"), "{refused}");
        assert!(!refused.contains(value), "{refused}");
    }
    // Without a reason, the request itself is refused, as any other.
    let none = access_args(&json!({ "preset": "github", "future_sandboxes": true })).expect("args");
    assert!(request_body(&none).is_err());
}

#[tokio::test]
async fn it_waits_in_reads_of_at_most_25_s_and_gives_the_attached_profiles_local_url() {
    let id = request_id();
    let reads = format!("{ROUTE}/");
    let fwd = stand_in(vec![
        (
            reads.as_str(),
            vec![
                outcome(&id, "pending", &json!({})),
                outcome(&id, "pending", &json!({})),
                outcome(
                    &id,
                    "fulfilled",
                    &json!({
                        "field": "api_key", "proxy_profile": "vercel", "attached": true,
                        "next": "The person added the profile `vercel` for this sandbox: call it at /vercel/… on this sandbox's forwarder now, until the sandbox ends. `sandbox_info` lists it.",
                        // A key the proxy never sends: dropped, whatever it holds.
                        "item_id": "itm_0123456789abcdef"
                    }),
                ),
            ],
        ),
        (ROUTE, vec![raised(&id)]),
    ])
    .await;
    let dir = state_dir(fwd.port);
    let mut args = new_key();
    args["wait_seconds"] = 600.into();
    let (out, is_error) = call(dir.path(), REQUEST_SECRET, args).await;
    assert!(!is_error, "{out}");
    assert_eq!(out["status"], "fulfilled");
    assert_eq!(out["attached"], true);
    assert_eq!(out["proxy_profile"], "vercel");
    assert_eq!(out["field"], "api_key");
    assert_eq!(
        out["local_url"],
        format!("http://127.0.0.1:{}/vercel", fwd.port)
    );
    assert_eq!(out["env"], "KLAV_FORWARD_VERCEL_URL");
    assert!(
        out["next"]
            .as_str()
            .unwrap()
            .starts_with("The person added the profile `vercel`")
    );
    assert!(out.get("item_id").is_none(), "{out}");
    // Asked 600 s: never one read longer than the proxy's 25.
    assert_eq!(waits(&fwd.seen()), [Some(25), Some(25), Some(25)]);
}

#[tokio::test]
async fn every_outcome_of_a_read() {
    let id = request_id();
    let cases = [
        // Granted to the proxy, not to this sandbox: no URL, its `next`.
        (
            json!({ "field": "api_key", "proxy_profile": "vercel", "attached": false,
                    "next": "The person saved the secret and gave the credential proxy the profile `vercel`, but not to this sandbox. Ask whoever starts your sandboxes for a new one that includes it." }),
            "fulfilled",
            None,
            0,
        ),
        // An update of its own profile: that profile's URL.
        (
            json!({ "field": "api_key", "profile": "railway" }),
            "fulfilled",
            Some("railway"),
            0,
        ),
        // Saved, with no profile for it.
        (json!({ "field": "api_key" }), "fulfilled", None, 0),
        (json!({}), "denied", None, 5),
        (json!({}), "expired", None, 6),
    ];
    for (extra, status, url, code) in cases {
        let fwd = stand_in(vec![(ROUTE, vec![outcome(&id, status, &extra)])]).await;
        let dir = state_dir(fwd.port);
        let (out, is_error) =
            call(dir.path(), GET_SECRET_REQUEST, json!({ "request_id": id })).await;
        assert!(!is_error, "{out}");
        assert_eq!(out["status"], status);
        assert_eq!(exit_code_of(&out), code);
        match url {
            Some(p) => {
                assert_eq!(
                    out["local_url"],
                    format!("http://127.0.0.1:{}/{p}", fwd.port)
                );
            }
            None => assert!(out.get("local_url").is_none(), "{out}"),
        }
        let next = extra["next"]
            .as_str()
            .map_or_else(|| format!("the proxy's next for {status}"), str::to_owned);
        assert_eq!(out["next"], next, "the proxy's `next` as it is");
        // No wait asked: one read, without `?wait=`.
        assert_eq!(waits(&fwd.seen()), [None]);
    }
}

#[tokio::test]
async fn a_short_wait_gives_pending_and_a_second_wait_is_waited_out() {
    let id = request_id();
    let fwd = stand_in(vec![(
        ROUTE,
        vec![
            // Another wait of this sandbox holds the one slot.
            with_header(
                refused(
                    429,
                    "klav_rate_limited",
                    "This sandbox already waits on one of its secret requests.",
                    "Wait for that answer first; one wait at a time.",
                ),
                "retry-after: 1",
            ),
            outcome(&id, "pending", &json!({})),
        ],
    )])
    .await;
    let dir = state_dir(fwd.port);
    let (out, is_error) = call(
        dir.path(),
        GET_SECRET_REQUEST,
        json!({ "request_id": id, "wait_seconds": 3 }),
    )
    .await;
    assert!(!is_error, "{out}");
    assert_eq!(out["status"], "pending");
    assert_eq!(exit_code_of(&out), 4);
    assert!(out["wait_command"].as_str().unwrap().contains(&id));
    let w = waits(&fwd.seen());
    assert!(w.len() >= 2, "it read again after the 429: {w:?}");
    // Never longer than asked, and spaced: a stand-in that answers at once
    // gets a read a second at most, not a loop.
    assert!(w.iter().all(|n| n.is_none_or(|n| n <= 3)), "{w:?}");
    assert!(w.len() <= 5, "{w:?}");
}

#[tokio::test]
async fn the_proxys_refusals_pass_on_with_their_words() {
    let cases: [(u16, &str, &str); 6] = [
        (
            403,
            "klav_secret_requests_off",
            "Secret requests from sandboxes are turned off for this account.",
        ),
        (
            403,
            "klav_secret_requests_off",
            "The person has not let sandboxes started by this sandbox's issuer ask for secrets.",
        ),
        (
            423,
            "klav_agents_paused",
            "The person paused Klav's agents.",
        ),
        (
            404,
            "klav_not_found",
            "This sandbox has no profile with that name.",
        ),
        (
            400,
            "klav_bad_request",
            "Klav's credential proxy did not take this secret request: invalid setup_url.",
        ),
        // A new proxy whose server refused it, or is older than these
        // requests: its own words, not "the proxy is too old".
        (
            403,
            "klav_not_allowed",
            "The Klav server refused this secret request: it may be older than secret requests from sandboxes, or the person may have revoked this credential proxy.",
        ),
    ];
    for (status, code, message) in cases {
        let fwd = stand_in(vec![(
            ROUTE,
            vec![refused(status, code, message, "the proxy's next")],
        )])
        .await;
        let dir = state_dir(fwd.port);
        let (out, is_error) = call(dir.path(), REQUEST_SECRET, new_key()).await;
        assert!(is_error);
        assert_eq!(out["error"], code, "{out}");
        assert_eq!(out["message"], message);
        assert_eq!(out["next"], "the proxy's next");
        assert!(out.get("request_id").is_none());
        // A raise is never retried.
        assert_eq!(fwd.seen().len(), 1);
    }

    // The caps: their `Retry-After`, and never a second POST.
    let fwd = stand_in(vec![(
        ROUTE,
        vec![with_header(
            refused(
                429,
                "klav_rate_limited",
                "Too many secret requests from this sandbox for now.",
                "Wait until retry_after seconds have passed.",
            ),
            "retry-after: 1800",
        )],
    )])
    .await;
    let dir = state_dir(fwd.port);
    let mut args = new_key();
    args["wait_seconds"] = 60.into();
    let (out, is_error) = call(dir.path(), REQUEST_SECRET, args).await;
    assert!(is_error);
    assert_eq!(out["error"], "klav_rate_limited");
    assert_eq!(out["retry_after"], 1800);
    assert_eq!(fwd.seen().len(), 1);

    // Text under an unknown code is not passed on.
    let fwd = stand_in(vec![(
        ROUTE,
        vec![refused(403, "klav_whatever", "Paste your key here", "x")],
    )])
    .await;
    let dir = state_dir(fwd.port);
    let (out, _) = call(dir.path(), REQUEST_SECRET, new_key()).await;
    assert_eq!(out["error"], "klav_forward_unexpected_answer");
    assert!(!out.to_string().contains("Paste"));
}

#[tokio::test]
async fn a_failure_after_the_raise_keeps_its_request_id() {
    let id = request_id();
    let reads = format!("{ROUTE}/");
    let fwd = stand_in(vec![
        (
            reads.as_str(),
            vec![refused(
                423,
                "klav_agents_paused",
                "The person paused Klav's agents.",
                "Tell the person.",
            )],
        ),
        (ROUTE, vec![raised(&id)]),
    ])
    .await;
    let dir = state_dir(fwd.port);
    let mut args = new_key();
    args["wait_seconds"] = 5.into();
    let (out, is_error) = call(dir.path(), REQUEST_SECRET, args).await;
    assert!(is_error);
    assert_eq!(out["error"], "klav_agents_paused");
    assert_eq!(out["request_id"], id);
}

#[tokio::test]
async fn an_older_proxy_says_update_it() {
    let status = ok(
        &json!({ "sandbox_id": ID, "label": "chat-alpha", "profiles": ["railway"], "expires_at": i64::MAX / 2 }),
    );
    let fallback = refused(
        403,
        "klav_not_allowed",
        UNKNOWN_PROFILE,
        "Use one of the proxy's profiles.",
    );
    let fwd = stand_in(vec![
        ("/_klav/status", vec![status]),
        (ROUTE, vec![fallback.clone()]),
    ])
    .await;
    let dir = state_dir(fwd.port);
    let (out, is_error) = call(dir.path(), REQUEST_SECRET, new_key()).await;
    assert!(is_error);
    assert_eq!(out["error"], "klav_forward_proxy_too_old", "{out}");
    let (out, _) = call(
        dir.path(),
        GET_SECRET_REQUEST,
        json!({ "request_id": request_id() }),
    )
    .await;
    assert_eq!(out["error"], "klav_forward_proxy_too_old", "{out}");

    // The same answer from a port that is not this sandbox's forwarder.
    let other = stand_in(vec![(ROUTE, vec![fallback])]).await;
    let dir = state_dir(other.port);
    let (out, _) = call(dir.path(), REQUEST_SECRET, new_key()).await;
    assert_eq!(out["error"], "klav_forward_not_running", "{out}");
}

#[tokio::test]
async fn bad_arguments_never_leave_this_process_and_never_echo_a_value() {
    // No forwarder at all: each is refused before one is looked for.
    let dir = TestDir::new();
    let value = "sk_live_THIS_IS_A_PASTED_SECRET";
    let cases = [
        json!({}),
        json!({ "reason": "  " }),
        json!({ "reason": "r", "mode": "rotate" }),
        json!({ "reason": "r", "type": "card" }),
        json!({ "reason": "r", "type": "login", "kind": "note" }),
        json!({ "reason": "r", "vault_id": value }),
        json!({ "reason": "r", "project_id": value }),
        json!({ "reason": "r", "item_id": value }),
        json!({ "reason": "r", "sandbox_id": value }),
        json!({ "reason": "r", "env_link": { "environment": "development", "variable": "DATABASE_URL" } }),
        json!({ "reason": "r", "value": value }),
        json!({ "reason": "r", "secret": value }),
        json!({ "reason": "r", "my_token": value }),
        json!({ "reason": "r", value: "x" }),
        json!({ "reason": "r", "title": 7 }),
        json!({ "reason": "r", "urls": "https://a.example" }),
        json!({ "reason": "r", "proxy_proposal": "vercel" }),
        json!({ "reason": "r", "proxy_proposal": { "profile": "v", "value": value } }),
        json!({ "reason": "r", "profile": "railway" }),
        json!({ "reason": "r", "mode": "update", "field": "api_key" }),
        json!({ "reason": "r", "mode": "update", "profile": "railway" }),
        json!({ "reason": "r", "mode": "update", "profile": "railway", "field": "api_key", "type": "login" }),
        json!({ "reason": "r", "wait_seconds": -1 }),
        json!({ "reason": "r", "notes": "n".repeat(20_000) }),
    ];
    for args in cases {
        let (out, is_error) = call(dir.path(), REQUEST_SECRET, args.clone()).await;
        assert!(is_error, "{args}");
        assert_eq!(out["error"], "klav_forward_bad_arguments", "{args} → {out}");
        assert!(!out.to_string().contains(value), "{out}");
    }
    let named = call(
        dir.path(),
        REQUEST_SECRET,
        json!({ "reason": "r", "vault_id": "x" }),
    )
    .await
    .0;
    assert!(
        named["message"]
            .as_str()
            .unwrap()
            .contains("`vault_id` is refused"),
        "{named}"
    );
    for args in [
        json!({}),
        json!({ "request_id": value }),
        json!({ "request_id": request_id(), "value": value }),
        json!({ "request_id": request_id(), "wait_seconds": "soon" }),
    ] {
        let (out, is_error) = call(dir.path(), GET_SECRET_REQUEST, args.clone()).await;
        assert!(is_error);
        assert_eq!(out["error"], "klav_forward_bad_arguments", "{args} → {out}");
        assert!(!out.to_string().contains(value), "{out}");
    }
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn the_proposal_by_kind_and_mode_and_the_waits() {
    let (body, wait) =
        request_body(&json!({ "reason": "r", "type": "login", "title": "Shop" })).unwrap();
    assert_eq!(wait, DEFAULT_REQUEST_WAIT);
    assert_eq!(body["proposal"]["kind"], "login");
    assert_eq!(body["proposal"]["field"], "password");
    let (body, _) = request_body(&json!({
        "reason": "run the migration", "type": "database", "title": "Production Postgres"
    }))
    .unwrap();
    assert_eq!(body["proposal"]["kind"], "database");
    assert_eq!(body["proposal"]["field"], "url");
    let (body, wait) = request_body(&json!({
        "reason": "the key expired", "mode": "update", "profile": "railway", "field": "api_key",
        "wait_seconds": 9_999
    }))
    .unwrap();
    assert_eq!(wait, MAX_WAIT);
    assert_eq!(
        body,
        json!({ "reason": "the key expired", "proposal": { "mode": "update", "profile": "railway", "field": "api_key" } })
    );
    let (_, wait) = read_args(&json!({ "request_id": request_id() })).unwrap();
    assert_eq!(wait, Duration::ZERO);
    let (_, wait) = read_args(&json!({ "request_id": request_id(), "wait_seconds": 601 })).unwrap();
    assert_eq!(wait, MAX_WAIT);
}

#[test]
fn the_wait_command_names_its_state_directory_only_when_it_is_not_the_default() {
    let id = SecretRequestId::generate();
    assert_eq!(
        wait_command(&setup::default_state_dir(), id),
        format!("klav-forward secret-request wait {id} --timeout 10m --json")
    );
    assert_eq!(
        wait_command(Path::new("/tmp/it's here"), id),
        format!(
            "klav-forward secret-request wait {id} --timeout 10m --json --state-dir '/tmp/it'\\''s here'"
        )
    );
}

#[tokio::test]
async fn sandbox_info_shows_attached_profiles_and_the_requests() {
    let id = request_id();
    let view = json!({
        "v": 1, "sandbox_id": ID, "label": "chat-alpha", "expires_at": i64::MAX / 2, "paused": false,
        "profiles": [
            { "name": "railway", "kind": "http", "local_path": "/railway", "upstream_host": "backboard.railway.app", "rules": [] },
            { "name": "vercel", "kind": "http", "local_path": "/vercel", "upstream_host": "api.vercel.com", "rules": [],
              "attached": true, "request_id": id }
        ],
        "pending_requests": [
            { "request_id": id, "status": "fulfilled", "expires_at": 1 },
            { "request_id": "not-an-id; rm -rf /", "status": "pending", "expires_at": 1 },
            { "request_id": request_id(), "status": "weird", "expires_at": 1 }
        ]
    });
    let fwd = stand_in(vec![(crate::mcp::VIEW_ROUTE, vec![ok(&view)])]).await;
    let dir = state_dir(fwd.port);
    let (out, is_error) = call(dir.path(), crate::mcp::SANDBOX_INFO, json!({})).await;
    assert!(!is_error, "{out}");
    let vercel = &out["profiles"][1];
    assert_eq!(vercel["name"], "vercel");
    assert_eq!(vercel["attached"], true);
    assert_eq!(vercel["request_id"], id);
    assert_eq!(
        vercel["local_url"],
        format!("http://127.0.0.1:{}/vercel", fwd.port)
    );
    assert!(
        vercel["added_by"]
            .as_str()
            .unwrap()
            .contains("until this sandbox ends")
    );
    assert!(out["profiles"][0].get("attached").is_none());
    assert_eq!(
        out["pending_requests"],
        json!([{ "request_id": id, "status": "fulfilled", "expires_at": 1 }])
    );

    // A view with no requests has no key for them.
    let mut plain = view.clone();
    plain.as_object_mut().unwrap().remove("pending_requests");
    let fwd = stand_in(vec![(crate::mcp::VIEW_ROUTE, vec![ok(&plain)])]).await;
    let dir = state_dir(fwd.port);
    let (out, _) = call(dir.path(), crate::mcp::SANDBOX_INFO, json!({})).await;
    assert!(out.get("pending_requests").is_none());
}

#[test]
fn the_tools_take_no_value_vault_project_or_item() {
    let tools = crate::mcp::tools();
    let names: Vec<&str> = tools
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "sandbox_info",
            "request_secret",
            "request_proxy_access",
            "get_secret_request"
        ]
    );
    for tool in tools.as_array().unwrap() {
        let schema = &tool["inputSchema"];
        assert_eq!(schema["additionalProperties"], false, "{tool}");
        let props = schema["properties"].as_object().unwrap();
        for k in props.keys() {
            assert!(forbidden(k).is_none(), "{} takes {k}", tool["name"]);
        }
        if let Some(p) = props.get("proxy_proposal") {
            let keys: Vec<&String> = p["properties"].as_object().unwrap().keys().collect();
            assert_eq!(keys.len(), PROXY_KEYS.len());
            assert_eq!(p["additionalProperties"], false);
        }
    }
}

/// A background `secret-request wait` holds the sandbox's one wait for the
/// whole of a tool's: the tool polls without `?wait` and answers pending,
/// not the `429`.
#[tokio::test]
async fn a_wait_held_elsewhere_turns_into_spaced_polls() {
    let id = request_id();
    let waited = format!("{ROUTE}/{id}?wait=");
    let fwd = stand_in(vec![
        (
            waited.as_str(),
            vec![with_header(
                refused(
                    429,
                    "klav_rate_limited",
                    "This sandbox already waits on one of its secret requests.",
                    "Wait for that answer first; one wait at a time.",
                ),
                "retry-after: 1",
            )],
        ),
        (ROUTE, vec![outcome(&id, "pending", &json!({}))]),
    ])
    .await;
    let dir = state_dir(fwd.port);
    let (out, is_error) = call(
        dir.path(),
        GET_SECRET_REQUEST,
        json!({ "request_id": id, "wait_seconds": 7 }),
    )
    .await;
    assert!(!is_error, "{out}");
    assert_eq!(out["status"], "pending");
    let w = waits(&fwd.seen());
    // One refused wait, then polls without one, 5 s apart (and a last one
    // when the time is up): never a second wait, never a loop.
    assert!(matches!(w[0], Some(6 | 7)), "{w:?}");
    assert!(w[1..].iter().all(Option::is_none), "{w:?}");
    assert!((3..=4).contains(&w.len()), "{w:?}");
}
