//! The `klav-forward mcp` binary as an MCP client starts it: JSON-RPC on
//! its real stdin and stdout, against no forwarder and against a stand-in
//! one. Its stdout carries only JSON-RPC lines, and it exits 0 when stdin
//! ends. The proxy's own view is tested end to end in `klav-proxy`.

#![allow(clippy::unwrap_used)]

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_klav-forward");

/// A directory of its own, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        let n: [u8; 8] = klav_core::crypto::random::array();
        let dir = std::env::temp_dir().join(format!(
            "kfw-mcp-{}",
            n.iter().map(|b| format!("{b:02x}")).collect::<String>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs `klav-forward mcp --state-dir dir` with `input` on stdin: every
/// stdout line, parsed, and the exit code.
fn mcp(dir: &Path, input: &str) -> (Vec<Value>, Option<i32>) {
    let mut child = Command::new(BIN)
        .args(["mcp", "--state-dir"])
        .arg(dir)
        .env_remove("KLAV_SANDBOX")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let mut out = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    let code = child.wait().unwrap().code();
    let lines = out
        .lines()
        .map(|l| {
            let v: Value = serde_json::from_str(l).unwrap_or_else(|_| panic!("not JSON: {l:?}"));
            assert_eq!(v["jsonrpc"], "2.0", "{l}");
            v
        })
        .collect();
    (lines, code)
}

const SESSION: &str = concat!(
    r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"codex-mcp-client","version":"0.166.0"}}}"#,
    "\n",
    r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
    "\n",
    r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"progressToken":0}}}"#,
    "\n",
    "this is not json\n",
    r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sandbox_info","arguments":{}}}"#,
    "\n",
);

fn tool_text(answer: &Value) -> (Value, bool) {
    let result = &answer["result"];
    (
        serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap(),
        result["isError"].as_bool().unwrap(),
    )
}

#[test]
fn with_no_forwarder_it_still_speaks_mcp_and_says_why() {
    let dir = Dir::new();
    let (lines, code) = mcp(&dir.0, SESSION);
    assert_eq!(code, Some(0));
    assert_eq!(lines.len(), 4, "{lines:?}");
    assert_eq!(lines[0]["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], "klav-sandbox");
    assert_eq!(lines[1]["result"]["tools"][0]["name"], "sandbox_info");
    assert_eq!(lines[2]["error"]["code"], -32700);
    let (said, is_error) = tool_text(&lines[3]);
    assert!(is_error);
    assert_eq!(said["error"], "klav_forward_not_running");
    // It created nothing in the state directory.
    assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 0);
}

#[test]
fn it_asks_the_forwarder_on_its_port_for_the_view() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let id = "sbx_00112233445566778899aabbccddeeff";
    let view = json!({
        "v": 1, "sandbox_id": id, "label": "chat", "expires_at": i64::MAX / 2, "paused": false,
        "profiles": [{ "name": "railway", "kind": "http", "local_path": "/railway",
                       "upstream_host": "backboard.railway.app", "rules": [] }]
    })
    .to_string();
    let served = std::thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            tcp.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
        }
        write!(
            tcp,
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{view}",
            view.len()
        )
        .unwrap();
        String::from_utf8(head).unwrap()
    });
    let dir = Dir::new();
    std::fs::write(
        dir.0.join("state.json"),
        json!({
            "v": 1, "pid": 1, "port": port,
            "sandbox": { "sandbox_id": id, "label": "chat", "profiles": ["railway"], "expires_at": i64::MAX / 2 }
        })
        .to_string(),
    )
    .unwrap();
    let (lines, code) = mcp(&dir.0, SESSION);
    assert_eq!(code, Some(0));
    let (info, is_error) = tool_text(&lines[3]);
    assert!(!is_error, "{info}");
    assert_eq!(
        info["profiles"][0]["local_url"],
        format!("http://127.0.0.1:{port}/railway")
    );
    let head = served.join().unwrap();
    assert!(
        head.starts_with("GET /_klav/sandbox HTTP/1.1\r\n"),
        "{head}"
    );
}

/// A stand-in forwarder on a thread: each connection gets the next answer
/// of the first script whose path prefix matches (the last one repeats);
/// every request, body included, is kept.
fn scripted(
    script: Vec<(&'static str, Vec<String>)>,
) -> (u16, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let kept = std::sync::Arc::clone(&seen);
    let mut script: Vec<(&str, std::collections::VecDeque<String>)> =
        script.into_iter().map(|(p, a)| (p, a.into())).collect();
    std::thread::spawn(move || {
        for tcp in listener.incoming() {
            let Ok(mut tcp) = tcp else { return };
            let mut raw = Vec::new();
            let mut byte = [0u8; 1];
            while !raw.ends_with(b"\r\n\r\n") {
                if tcp.read_exact(&mut byte).is_err() {
                    break;
                }
                raw.push(byte[0]);
            }
            let head = String::from_utf8_lossy(&raw).into_owned();
            let length: usize = head
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length: ")
                        .map(|v| v.trim().parse().unwrap())
                })
                .unwrap_or(0);
            let mut body = vec![0u8; length];
            tcp.read_exact(&mut body).unwrap();
            let path = head.split(' ').nth(1).unwrap_or_default().to_owned();
            kept.lock()
                .unwrap()
                .push(format!("{head}{}", String::from_utf8_lossy(&body)));
            let answer = script
                .iter_mut()
                .find(|(p, _)| path.starts_with(p))
                .map(|(_, a)| {
                    if a.len() > 1 {
                        a.pop_front().unwrap()
                    } else {
                        a.front().cloned().unwrap()
                    }
                })
                .unwrap_or_else(|| "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n".into());
            let _ = tcp.write_all(answer.as_bytes());
        }
    });
    (port, seen)
}

fn ok(body: &Value) -> String {
    let body = body.to_string();
    format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
}

const SANDBOX: &str = "sbx_00112233445566778899aabbccddeeff";

fn state(dir: &Path, port: u16) {
    std::fs::write(
        dir.join("state.json"),
        json!({
            "v": 1, "pid": 1, "port": port,
            "sandbox": { "sandbox_id": SANDBOX, "label": "chat", "profiles": ["railway"], "expires_at": i64::MAX / 2 }
        })
        .to_string(),
    )
    .unwrap();
}

/// A secret request ID, as the proxy makes them.
fn request_id() -> String {
    klav_core::ids::SecretRequestId::generate().to_string()
}

fn outcome(id: &str, status: &str, extra: &Value) -> String {
    let mut v = json!({
        "v": 1, "request_id": id, "status": status, "expires_at": 1_900_000_000_000_i64,
        "attached": false, "next": format!("next for {status}")
    });
    for (k, x) in extra.as_object().unwrap() {
        v[k] = x.clone();
    }
    ok(&v)
}

/// `klav-forward secret-request wait …`: stdout, stderr and the exit code.
fn wait(dir: &Path, args: &[&str]) -> (String, String, Option<i32>) {
    let out = Command::new(BIN)
        .args(["secret-request", "wait"])
        .args(args)
        .arg("--state-dir")
        .arg(dir)
        .env_remove("KLAV_SANDBOX")
        .output()
        .unwrap();
    (
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
        out.status.code(),
    )
}

#[test]
fn secret_request_wait_exits_by_the_outcome() {
    let id = request_id();
    let (port, seen) = scripted(vec![(
        "/_klav/secret-requests/",
        vec![
            outcome(&id, "pending", &json!({})),
            outcome(
                &id,
                "fulfilled",
                &json!({ "field": "api_key", "proxy_profile": "vercel", "attached": true }),
            ),
        ],
    )]);
    let dir = Dir::new();
    state(&dir.0, port);
    let (stdout, _, code) = wait(&dir.0, &[&id, "--timeout", "10m", "--json"]);
    assert_eq!(code, Some(0), "{stdout}");
    let out: Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(out["status"], "fulfilled");
    assert_eq!(out["local_url"], format!("http://127.0.0.1:{port}/vercel"));
    assert_eq!(out["env"], "KLAV_FORWARD_VERCEL_URL");
    // Each read waits at most the proxy's 25 s.
    for r in seen.lock().unwrap().iter() {
        assert!(
            r.starts_with(&format!("GET /_klav/secret-requests/{id}?wait=25 ")),
            "{r}"
        );
    }

    // The same, for a person.
    let (stdout, stderr, code) = wait(&dir.0, &[&id]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains(&format!("{id}  fulfilled")), "{stdout}");
    assert!(
        stdout.contains("vercel (added to this sandbox)"),
        "{stdout}"
    );
    assert!(stderr.contains("next for fulfilled"), "{stderr}");

    for (status, exit) in [("denied", 5), ("expired", 6)] {
        let (port, _) = scripted(vec![(
            "/_klav/secret-requests/",
            vec![outcome(&id, status, &json!({}))],
        )]);
        state(&dir.0, port);
        let (stdout, _, code) = wait(&dir.0, &[&id, "--json"]);
        assert_eq!(code, Some(exit), "{stdout}");
    }

    // Still pending when the time is up: 4, with its wait command.
    let (port, seen) = scripted(vec![(
        "/_klav/secret-requests/",
        vec![outcome(&id, "pending", &json!({}))],
    )]);
    state(&dir.0, port);
    let (stdout, _, code) = wait(&dir.0, &[&id, "--timeout", "1", "--json"]);
    assert_eq!(code, Some(4), "{stdout}");
    let out: Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(out["status"], "pending");
    assert!(out["wait_command"].as_str().unwrap().contains(&id));
    // Never longer than the second it was given (the last read, once no
    // time is left, waits for nothing).
    assert!(
        seen.lock()
            .unwrap()
            .iter()
            .all(|r| r.contains("?wait=1 ") || r.contains(&format!("/{id} HTTP/1.1"))),
        "{seen:?}"
    );

    // Paused: 7, with the proxy's words.
    let body = json!({ "error": "klav_agents_paused", "message": "The person paused Klav's agents.", "next": "Tell the person." }).to_string();
    let (port, _) = scripted(vec![(
        "/_klav/secret-requests/",
        vec![format!(
            "HTTP/1.1 423 Locked\r\nklav-error: klav_agents_paused\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        )],
    )]);
    state(&dir.0, port);
    let (stdout, _, code) = wait(&dir.0, &[&id, "--json"]);
    assert_eq!(code, Some(7), "{stdout}");
    assert_eq!(
        serde_json::from_str::<Value>(stdout.trim()).unwrap()["error"],
        "klav_agents_paused"
    );

    // Not an ID: a usage error, nothing asked.
    let (_, stderr, code) = wait(&dir.0, &["sk_live_not_an_id"]);
    assert_eq!(code, Some(2));
    assert!(!stderr.contains("sk_live"), "{stderr}");

    // No forwarder: 1.
    let empty = Dir::new();
    let (stdout, _, code) = wait(&empty.0, &[&id, "--json"]);
    assert_eq!(code, Some(1));
    assert_eq!(
        serde_json::from_str::<Value>(stdout.trim()).unwrap()["error"],
        "klav_forward_not_running"
    );
}

#[test]
fn request_secret_over_stdio_raises_and_names_its_wait_command() {
    let id = request_id();
    let (port, seen) = scripted(vec![(
        "/_klav/secret-requests",
        vec![ok(&json!({
            "v": 1, "request_id": id, "status": "pending", "expires_at": 1_900_000_000_000_i64, "next": "n"
        }))],
    )]);
    let dir = Dir::new();
    state(&dir.0, port);
    let input = format!(
        "{}\n{}\n",
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": { "name": "request_secret", "arguments": {
                "reason": "Deploy the preview", "title": "Vercel token", "wait_seconds": 0,
                "proxy_proposal": { "profile": "vercel", "upstream": "https://api.vercel.com",
                                    "header": "authorization", "prefix": "Bearer ", "path_prefixes": ["/v1"] }
            } }
        })
    );
    let (lines, code) = mcp(&dir.0, &input);
    assert_eq!(code, Some(0));
    let names: Vec<&str> = lines[0]["result"]["tools"]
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
    let (out, is_error) = tool_text(&lines[1]);
    assert!(!is_error, "{out}");
    assert_eq!(out["status"], "pending");
    assert_eq!(out["request_id"], id);
    assert!(out["wait_command"].as_str().unwrap().starts_with(&format!(
        "klav-forward secret-request wait {id} --timeout 10m --json"
    )));
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert!(
        seen[0].starts_with("POST /_klav/secret-requests HTTP/1.1\r\n"),
        "{}",
        seen[0]
    );
}
