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
