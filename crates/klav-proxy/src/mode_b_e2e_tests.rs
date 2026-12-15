//! Mode (b) through `klav-forward` end to end (ADR 0052 §1.1, §15; layer
//! 6): the forwarder's own code claims the sandbox over the pinned channel,
//! issues the sandbox's certificates through `klav-core`, writes its files
//! and serves `HTTPS_PROXY`; real clients, with only the variables
//! `klav-forward run` sets, reach the fake provider's API host and tunnel
//! host through it and the proxy (the world of `tunnel_e2e_tests`).
//!
//! **The client matrix** (ADR 0052 §15): `reqwest` and a `tokio-tungstenite`
//! WebSocket always run; Node (`fetch`, and undici's `WebSocket` through
//! the `EnvHttpProxyAgent` that `NODE_USE_ENV_PROXY=1` installs), Python
//! (`urllib`), Go (`net/http`) and curl run when installed. A client that
//! is missing is skipped with a line on stderr, unless
//! `KLAV_CLIENT_MATRIX_REQUIRE` (a comma-separated list, set by CI) names
//! it: then the test fails. Each client also checks the name constraints
//! of an added root, against the fixtures in
//! `tests/fixtures/name-constraints`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use klav_core::crypto::channel::TlsSigner;
use klav_forward::forward::{Proxy, RelayLimits};
use klav_forward::mode_b::{self, Hosts, Seen};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

use crate::tunnel_e2e_tests::{Setup, TOKEN, TUNNEL_HOST, World, world};

const SECOND: Duration = Duration::from_secs(1);
/// What a tool sends in place of the token.
const PLACEHOLDER: &str = "Bearer klav-placeholder";

/// A forwarder's mode (b) for the world's sandbox: claimed by
/// `klav_forward`'s own `Proxy`, its files in a directory of its own.
struct Forwarder {
    port: u16,
    dir: tempfile::TempDir,
    env: BTreeMap<&'static str, String>,
    ca: CertificateDer<'static>,
    seen: Arc<Seen>,
}

impl Forwarder {
    /// Claims the world's sandbox and serves mode (b) for the hosts the
    /// claim named, plus `extra` (hosts the proxy never signed, as a
    /// forwarder whose certificate outlived a change would have).
    async fn start(w: &World, extra: &[&str]) -> Self {
        let proxy = Arc::new(
            Proxy::new(
                &format!("tls://{}", w.addr),
                w.package.proxy_pin,
                TlsSigner::channel_key(),
            )
            .expect("proxy"),
        );
        let bound = proxy.claim(&w.package).await.expect("claim");
        let mut list = bound.hosts.clone().expect("the claim names hosts");
        assert_eq!(
            list,
            ["imds.test", TUNNEL_HOST, w.api().as_str()],
            "the claim's hosts"
        );
        list.extend(extra.iter().map(|h| (*h).to_owned()));
        let (hosts, left_out) = Hosts::parse(&list);
        assert!(left_out.is_empty(), "{left_out:?}");
        let (ca_pem, mode) = mode_b::certificates(hosts, bound.expires_at).expect("certificates");
        let ca = CertificateDer::from_pem_slice(ca_pem.as_bytes()).expect("ca");
        let dir = tempfile::tempdir().expect("tempdir");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let state = mode_b::write_files(
            dir.path(),
            Path::new("/usr/local/bin/klav-forward"),
            &ca_pem,
            &bound.sandbox_id,
            port,
            mode.hosts(),
            &bound.profiles,
        )
        .expect("files");
        assert_eq!(state.shims, ["northflank"]);
        let env = mode_b::run_env(dir.path(), &state);
        let mode = Arc::new(mode);
        let seen = Arc::clone(mode.seen());
        tokio::spawn(mode_b::serve(
            listener,
            proxy,
            mode,
            Arc::new(tokio::sync::Semaphore::new(12)),
            RelayLimits::default(),
        ));
        Self {
            port,
            dir,
            env,
            ca,
            seen,
        }
    }

    /// A `CONNECT` to `target` on the forwarder: the stream, and the status
    /// and whole head (with a body, if the answer has one) it answered.
    async fn connect(&self, target: &str) -> (TcpStream, u16, String) {
        let mut tcp = TcpStream::connect(("127.0.0.1", self.port))
            .await
            .expect("connect");
        tcp.write_all(format!("CONNECT {target} HTTP/1.1\r\nhost: {target}\r\n\r\n").as_bytes())
            .await
            .expect("write");
        let (status, head) = answer(&mut tcp).await;
        (tcp, status, head)
    }

    /// TLS to `name` on a stream the forwarder opened, trusting only the
    /// sandbox's CA.
    async fn tls(
        &self,
        tcp: TcpStream,
        name: &str,
    ) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        tls_trusting(&self.ca, tcp, name).await
    }
}

/// A client stream over TLS that trusts only `ca`, with ALPN `http/1.1`.
async fn tls_trusting<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    ca: &CertificateDer<'static>,
    tcp: S,
    name: &str,
) -> std::io::Result<tokio_rustls::client::TlsStream<S>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.clone()).expect("root");
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from(name.to_owned()).expect("name"), tcp)
        .await
}

/// One answer's status and head, and its body by `content-length`.
async fn answer<S: AsyncRead + Unpin>(io: &mut S) -> (u16, String) {
    let read = async {
        let mut raw = Vec::new();
        let mut byte = [0u8; 1];
        while !raw.ends_with(b"\r\n\r\n") {
            if io.read(&mut byte).await.expect("read") == 0 {
                panic!("closed before an answer: {}", String::from_utf8_lossy(&raw));
            }
            raw.push(byte[0]);
        }
        let mut head = String::from_utf8_lossy(&raw).to_ascii_lowercase();
        let status: u16 = head[9..12].parse().expect("status");
        let len: usize = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .map_or(0, |v| v.trim().parse().expect("length"));
        let mut body = vec![0u8; len];
        io.read_exact(&mut body).await.expect("body");
        head.push_str(&String::from_utf8_lossy(&body));
        (status, head)
    };
    tokio::time::timeout(15 * SECOND, read)
        .await
        .expect("an answer in time")
}

/// The clients CI requires (`KLAV_CLIENT_MATRIX_REQUIRE`).
fn required(client: &str) -> bool {
    std::env::var("KLAV_CLIENT_MATRIX_REQUIRE")
        .unwrap_or_default()
        .split(',')
        .any(|c| c.trim() == client)
}

/// Whether `client` runs here: its version line, or `None` (said on stderr)
/// when it is not installed or cannot take part, which fails the test if
/// CI requires it.
#[allow(clippy::print_stderr)]
fn available(client: &str, program: &str, version: &[&str]) -> Option<String> {
    let out = std::process::Command::new(program).args(version).output();
    let line = match out {
        Ok(o) if o.status.success() => {
            let text = String::from_utf8_lossy(&o.stdout).into_owned()
                + &String::from_utf8_lossy(&o.stderr);
            text.lines().next().unwrap_or_default().trim().to_owned()
        }
        _ => {
            assert!(
                !required(client),
                "{client} is required by KLAV_CLIENT_MATRIX_REQUIRE but `{program}` is not installed"
            );
            eprintln!("client matrix: {client}: skipped, `{program}` is not installed");
            return None;
        }
    };
    // Node honors NODE_USE_ENV_PROXY from 22.21 and 24.0 (ADR 0052 §1.1):
    // an older one cannot take part.
    if client == "node" {
        let version: Vec<u32> = line
            .trim_start_matches('v')
            .split('.')
            .filter_map(|n| n.parse().ok())
            .collect();
        let new_enough = matches!(version.as_slice(), [22, minor, ..] if *minor >= 21)
            || version.first().is_some_and(|major| *major >= 24);
        if !new_enough {
            assert!(
                !required(client),
                "node is required but {line} predates NODE_USE_ENV_PROXY (22.21 or 24.0)"
            );
            eprintln!(
                "client matrix: node: skipped, {line} predates NODE_USE_ENV_PROXY (22.21 or 24.0)"
            );
            return None;
        }
    }
    // macOS's own curl is built on LibreSSL 3.3, which has no Ed25519
    // signatures in TLS 1.3: it can never take part (risk 120).
    if client == "curl" && (line.contains("LibreSSL") || line.contains("SecureTransport")) {
        assert!(
            !required(client),
            "curl is required but this one is LibreSSL/SecureTransport: {line}"
        );
        eprintln!(
            "client matrix: curl: skipped, {line} (LibreSSL has no Ed25519 in TLS 1.3; Linux curl uses OpenSSL)"
        );
        return None;
    }
    Some(line)
}

/// What a client script printed.
#[derive(Debug, Default, serde::Deserialize)]
struct Got {
    #[serde(default)]
    version: String,
    status: Option<u16>,
    #[serde(default)]
    body: String,
    error: Option<String>,
    dispatcher: Option<String>,
    echo: Option<String>,
}

const NODE: &str = r#"
const [url, mode] = process.argv.slice(2);
// Undici 8 exposes a compatibility wrapper at .1. Older Node releases only have .1.
const d = globalThis[Symbol.for('undici.globalDispatcher.2')] ?? globalThis[Symbol.for('undici.globalDispatcher.1')];
const out = { version: `node ${process.version} undici ${process.versions.undici}`, dispatcher: d?.constructor?.name ?? null };
try {
  if (mode === 'ws') {
    out.echo = await new Promise((resolve, reject) => {
      const s = new WebSocket(url, { headers: { authorization: 'Bearer klav-placeholder' } });
      s.binaryType = 'arraybuffer';
      const t = setTimeout(() => reject(new Error('timeout')), 15000);
      s.onopen = () => s.send('hello from node');
      s.onmessage = (m) => { clearTimeout(t); resolve(String(m.data)); s.close(); };
      s.onerror = (e) => { clearTimeout(t); reject(new Error(e.message ?? e.type)); };
    });
  } else {
    const r = await fetch(url, { headers: { authorization: 'Bearer klav-placeholder' } });
    out.status = r.status;
    out.body = await r.text();
  }
} catch (e) {
  out.error = String(e.cause?.message ?? e.message);
}
console.log(JSON.stringify(out));
"#;

const PYTHON: &str = r#"
import json, ssl, sys, urllib.request
out = {"version": f"python {sys.version.split()[0]} ({ssl.OPENSSL_VERSION})"}
try:
    req = urllib.request.Request(sys.argv[1], headers={"authorization": "Bearer klav-placeholder"})
    with urllib.request.urlopen(req, timeout=15) as r:
        out["status"] = r.status
        out["body"] = r.read().decode()
except Exception as e:
    out["error"] = str(e)
print(json.dumps(out))
"#;

const GO: &str = r#"package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
)

func main() {
	out := map[string]any{"version": "go " + runtime.Version()}
	req, _ := http.NewRequest("GET", os.Args[1], nil)
	req.Header.Set("authorization", "Bearer klav-placeholder")
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		out["error"] = err.Error()
	} else {
		b, _ := io.ReadAll(r.Body)
		out["status"] = r.StatusCode
		out["body"] = string(b)
	}
	j, _ := json.Marshal(out)
	fmt.Println(string(j))
}
"#;

/// The external clients of the matrix: a name, its program and how it
/// says its version.
const CLIENTS: &[(&str, &str, &[&str])] = &[
    ("node", "node", &["--version"]),
    ("python", "python3", &["--version"]),
    ("go", "go", &["version"]),
    ("curl", "curl", &["--version"]),
];

/// Runs `client` against `url` with only `env` added (and no proxy
/// variable of the test's own), as `klav-forward run` would; `mode` is
/// `ws` for Node's WebSocket.
async fn run_client(
    client: &str,
    scripts: &Path,
    env: &BTreeMap<&'static str, String>,
    url: &str,
    mode: &str,
) -> Got {
    let mut cmd = match client {
        "node" => {
            let mut c = tokio::process::Command::new("node");
            c.arg(scripts.join("get.mjs")).args([url, mode]);
            c
        }
        "python" => {
            let mut c = tokio::process::Command::new("python3");
            c.arg("-I").arg(scripts.join("get.py")).arg(url);
            c
        }
        "go" => {
            let mut c = tokio::process::Command::new("go");
            c.arg("run").arg(scripts.join("get.go")).arg(url);
            c
        }
        "curl" => {
            let mut c = tokio::process::Command::new("curl");
            c.args(["-sS", "--max-time", "15", "-H"])
                .arg(format!("authorization: {PLACEHOLDER}"))
                .args(["-w", "\n%{http_code}", url]);
            c
        }
        other => panic!("no client {other}"),
    };
    for var in [
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "NO_PROXY",
        "no_proxy",
    ] {
        cmd.env_remove(var);
    }
    cmd.envs(env).current_dir(scripts).kill_on_drop(true);
    let out = tokio::time::timeout(120 * SECOND, cmd.output())
        .await
        .expect("the client in time")
        .expect("the client runs");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    if client == "curl" {
        return if out.status.success() {
            let (body, code) = stdout.rsplit_once('\n').unwrap_or((&stdout, "0"));
            Got {
                status: code.trim().parse().ok(),
                body: body.to_owned(),
                ..Got::default()
            }
        } else {
            Got {
                error: Some(String::from_utf8_lossy(&out.stderr).trim().to_owned()),
                ..Got::default()
            }
        };
    }
    let line = stdout.lines().rev().find(|l| l.starts_with('{'));
    serde_json::from_str(line.unwrap_or("{}")).unwrap_or_else(|_| {
        panic!(
            "{client} printed no result: {stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

/// A directory with the clients' scripts.
fn scripts() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    for (name, text) in [("get.mjs", NODE), ("get.py", PYTHON), ("get.go", GO)] {
        std::fs::write(dir.path().join(name), text).expect("script");
    }
    dir
}

/// The client matrix (ADR 0052 §15): each client, with only the variables
/// `klav-forward run` sets, reaches the API host and (Node) the tunnel host
/// through the forwarder's mode (b) and the proxy. The provider gets the
/// real token on each; no client ever sees it.
#[allow(clippy::print_stderr)]
#[tokio::test(flavor = "multi_thread")]
async fn every_client_reaches_the_api_and_tunnel_hosts_through_mode_b() {
    let w = world(Setup::unclaimed()).await;
    let fwd = Forwarder::start(&w, &[]).await;
    let api = format!("https://{}", w.api());
    let token = format!("Bearer {TOKEN}");
    let provider_saw = |path: &str| {
        let seen = w.provider.requests();
        let last = seen
            .iter()
            .rev()
            .find(|s| s.target == path)
            .unwrap_or_else(|| panic!("the provider never saw {path}: {seen:?}"));
        assert_eq!(last.header("authorization"), Some(token.as_str()), "{path}");
    };

    // reqwest (rustls-webpki), with the same proxy and only the sandbox's
    // CA: a test process cannot set its own environment safely.
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::https(format!("http://127.0.0.1:{}", fwd.port)).expect("proxy"))
        .tls_certs_only([reqwest::Certificate::from_der(&fwd.ca).expect("ca")])
        .build()
        .expect("client");
    let res = client
        .get(format!("{api}/v1/reqwest"))
        .header("authorization", PLACEHOLDER)
        .send()
        .await
        .expect("reqwest through mode (b)");
    assert_eq!(res.status(), 200);
    assert!(!res.text().await.expect("body").contains(TOKEN));
    provider_saw("/v1/reqwest");
    eprintln!("client matrix: reqwest (rustls-webpki): HTTPS ok");

    // A WebSocket (tokio-tungstenite) to the tunnel host, the way
    // `northflank forward` opens one: frames both ways.
    let (tcp, status, head) = fwd.connect(&format!("{TUNNEL_HOST}:443")).await;
    assert_eq!(status, 200, "{head}");
    let tls = fwd.tls(tcp, TUNNEL_HOST).await.expect("tls");
    let mut req = format!("wss://{TUNNEL_HOST}/tunnel/rust")
        .into_client_request()
        .expect("request");
    req.headers_mut()
        .insert("authorization", PLACEHOLDER.parse().expect("value"));
    let (mut ws, _) = tokio_tungstenite::client_async(req, tls)
        .await
        .expect("101");
    ws.send(Message::binary(vec![0u8, 1, 2, b'R']))
        .await
        .expect("send");
    let echo = loop {
        match tokio::time::timeout(5 * SECOND, ws.next())
            .await
            .expect("echo")
        {
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
            other => break other,
        }
    };
    assert!(matches!(echo, Some(Ok(Message::Binary(b))) if b.as_ref() == [0u8, 1, 2, b'R']));
    ws.close(None).await.expect("close");
    provider_saw("/tunnel/rust");
    eprintln!("client matrix: tokio-tungstenite: WebSocket ok");

    let scripts = scripts();
    for (client, program, version) in CLIENTS {
        let Some(line) = available(client, program, version) else {
            continue;
        };
        let path = format!("/v1/{client}");
        let got = run_client(
            client,
            scripts.path(),
            &fwd.env,
            &format!("{api}{path}"),
            "",
        )
        .await;
        assert_eq!(got.status, Some(200), "{client} ({line}): {got:?}");
        assert!(!got.body.contains(TOKEN), "{client}: {}", got.body);
        provider_saw(&path);
        let mut said = format!("client matrix: {client} ({line}): HTTPS ok");
        if *client == "node" {
            // undici's WebSocket through the dispatcher NODE_USE_ENV_PROXY
            // installs: a `CONNECT` to the tunnel host, an Ed25519 chain
            // from NODE_EXTRA_CA_CERTS (ADR 0052 §15).
            assert_eq!(
                got.dispatcher.as_deref(),
                Some("EnvHttpProxyAgent"),
                "{got:?}"
            );
            let ws = run_client(
                client,
                scripts.path(),
                &fwd.env,
                &format!("wss://{TUNNEL_HOST}/tunnel/node"),
                "ws",
            )
            .await;
            assert_eq!(ws.echo.as_deref(), Some("hello from node"), "{ws:?}");
            provider_saw("/tunnel/node");
            said = format!(
                "client matrix: {client} ({}, global dispatcher {}): fetch ok, WebSocket ok",
                got.version,
                got.dispatcher.unwrap_or_default()
            );
        } else if !got.version.is_empty() {
            said = format!("client matrix: {client} ({}): HTTPS ok", got.version);
        }
        eprintln!("{said}");
    }
    let seen = fwd.seen.snapshot();
    assert_eq!(seen.tls_failed, 0, "{seen:?}");
    assert_eq!(seen.refused, 0, "{seen:?}");
    assert!(seen.intercepted >= 2, "{seen:?}");
    // Nothing of the forwarder's files is secret, and none is in the
    // system's trust store: all under its own directory.
    for file in [mode_b::CA_FILE, mode_b::BUNDLE_FILE, mode_b::STATE_FILE] {
        let text =
            std::fs::read_to_string(fwd.dir.path().join(mode_b::DIR).join(file)).expect("file");
        assert!(!text.contains(TOKEN));
        assert!(!text.contains("PRIVATE KEY"));
    }
}

/// What mode (b) never opens or forwards: a host that is not Klav's passes
/// through untouched (the forwarder holds no certificate for it); an SNI
/// that is not the `CONNECT` host gets `unrecognized_name`; a `Host` that
/// is not it gets the proxy's `421`; a host the forwarder still lists but
/// the proxy does not sign gets the proxy's refusal as the proxy wrote it;
/// anything but a `CONNECT` gets `405`.
#[tokio::test(flavor = "multi_thread")]
async fn mode_b_passes_other_hosts_through_and_refuses_what_it_must() {
    let w = world(Setup::unclaimed()).await;
    let fwd = Forwarder::start(&w, &["unsigned.test"]).await;
    let before = w.provider.requests().len();

    // Pass-through: bytes to and from a TCP server, never decrypted.
    let echo = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let echo_port = echo.local_addr().expect("addr").port();
    tokio::spawn(async move {
        let (mut s, _) = echo.accept().await.expect("accept");
        let mut buf = [0u8; 64];
        let n = s.read(&mut buf).await.expect("read");
        s.write_all(&buf[..n]).await.expect("write");
    });
    let (mut tcp, status, head) = fwd.connect(&format!("localhost:{echo_port}")).await;
    assert_eq!(status, 200, "{head}");
    tcp.write_all(b"not TLS at all").await.expect("write");
    let mut back = [0u8; 14];
    tokio::time::timeout(5 * SECOND, tcp.read_exact(&mut back))
        .await
        .expect("echo in time")
        .expect("echo");
    assert_eq!(&back, b"not TLS at all");
    let seen = fwd.seen.snapshot();
    assert_eq!(seen.passed, 1);
    assert_eq!(seen.passed_hosts, [format!("localhost:{echo_port}")]);

    // An SNI that is not the `CONNECT` host: no certificate, an alert.
    let (tcp, status, _) = fwd.connect(&w.api()).await;
    assert_eq!(status, 200);
    let err = fwd.tls(tcp, "elsewhere.test").await.expect_err("refused");
    assert!(
        err.to_string().contains("nrecognisedName") || err.to_string().contains("nrecognizedName"),
        "{err}"
    );

    // A `Host` that is not the connection's host: the proxy's `421`.
    let (tcp, status, _) = fwd.connect(&w.api()).await;
    assert_eq!(status, 200);
    let mut tls = fwd.tls(tcp, "upstream.test").await.expect("tls");
    tls.write_all(b"GET /v1/x HTTP/1.1\r\nhost: elsewhere.test\r\n\r\n")
        .await
        .expect("write");
    let (status, head) = answer(&mut tls).await;
    assert_eq!(status, 421, "{head}");
    assert_eq!(
        w.provider.requests().len(),
        before,
        "nothing reached the provider"
    );

    // A host the proxy does not sign for this sandbox: its refusal, whole.
    let (_, status, head) = fwd.connect("unsigned.test:443").await;
    assert_eq!(status, 403, "{head}");
    assert!(head.contains("klav-error: klav_not_allowed"), "{head}");
    assert!(head.contains("\"error\":\"klav_not_allowed\""), "{head}");

    // Anything but a `CONNECT`.
    let mut tcp = TcpStream::connect(("127.0.0.1", fwd.port))
        .await
        .expect("connect");
    tcp.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n")
        .await
        .expect("write");
    let (status, head) = answer(&mut tcp).await;
    assert_eq!(status, 405, "{head}");
    assert!(head.contains("klav-error: klav_not_allowed"), "{head}");

    let seen = fwd.seen.snapshot();
    assert_eq!(seen.tls_failed, 1, "{seen:?}");
    assert_eq!(seen.refused, 1, "{seen:?}");
    assert_eq!(
        seen.last_refusal.map(|r| (r.host, r.status)),
        Some(("unsigned.test:443".to_owned(), 403))
    );
    assert_eq!(w.provider.requests().len(), before);
}

/// A `CONNECT` server for the name-constraint fixtures: `metadata.test`
/// gets the leaf inside the CA's constraint, `evil.test` the one outside.
async fn constrained_server() -> u16 {
    let fixture = |name: &str| {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/name-constraints")
            .join(name)
    };
    let config = |leaf: &str| {
        let cert = CertificateDer::from_pem_file(fixture(&format!("{leaf}.pem"))).expect("cert");
        let key = PrivateKeyDer::Pkcs8(
            std::fs::read(fixture(&format!("{leaf}.key.der")))
                .expect("key")
                .into(),
        );
        let mut c = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("fixture");
        c.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(c)
    };
    let (inside, outside) = (config("in"), config("out"));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let (inside, outside) = (Arc::clone(&inside), Arc::clone(&outside));
            tokio::spawn(async move {
                let Some(head) = klav_forward::http::read_head(&mut tcp).await else {
                    return;
                };
                let host = String::from_utf8_lossy(&head)
                    .split(' ')
                    .nth(1)
                    .and_then(|a| a.rsplit_once(':'))
                    .map(|(h, _)| h.to_owned())
                    .unwrap_or_default();
                let config = if host == "evil.test" { outside } else { inside };
                if tcp
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let Ok(mut tls) = tokio_rustls::TlsAcceptor::from(config).accept(tcp).await else {
                    return;
                };
                let _ = klav_forward::http::read_head(&mut tls).await;
                let _ = tls
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                    )
                    .await;
                let _ = tls.shutdown().await;
            });
        }
    });
    port
}

/// Name constraints on a root the user added (ADR 0052 §15, first row):
/// each client trusts a CA whose critical NameConstraints permit only
/// `metadata.test`, through the same variables; a leaf inside is accepted
/// and a leaf outside (`evil.test`) refused. Defence in depth only: no key
/// remains in a sandbox to sign such a leaf (§1.1).
#[allow(clippy::print_stderr)]
#[tokio::test(flavor = "multi_thread")]
async fn every_client_enforces_the_name_constraints_of_an_added_root() {
    let port = constrained_server().await;
    let ca_path: PathBuf =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/name-constraints/ca.pem");
    let ca_path = ca_path.to_string_lossy().into_owned();
    let proxy = format!("http://127.0.0.1:{port}");
    let env: BTreeMap<&'static str, String> = BTreeMap::from([
        ("HTTPS_PROXY", proxy.clone()),
        ("https_proxy", proxy.clone()),
        ("NO_PROXY", "127.0.0.1,localhost".to_owned()),
        ("no_proxy", "127.0.0.1,localhost".to_owned()),
        ("NODE_USE_ENV_PROXY", "1".to_owned()),
        ("NODE_EXTRA_CA_CERTS", ca_path.clone()),
        ("SSL_CERT_FILE", ca_path.clone()),
        ("REQUESTS_CA_BUNDLE", ca_path.clone()),
        ("CURL_CA_BUNDLE", ca_path.clone()),
    ]);

    // rustls-webpki, through reqwest.
    let ca = CertificateDer::from_pem_file(&ca_path).expect("ca");
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::https(&proxy).expect("proxy"))
        .tls_certs_only([reqwest::Certificate::from_der(&ca).expect("ca")])
        .build()
        .expect("client");
    let inside = client.get("https://metadata.test/").send().await;
    assert_eq!(inside.expect("inside").status(), 200);
    let outside = client.get("https://evil.test/").send().await;
    assert!(outside.is_err(), "{outside:?}");
    eprintln!("name constraints: reqwest (rustls-webpki): enforced");

    let scripts = scripts();
    for (client, program, version) in CLIENTS {
        let Some(line) = available(client, program, version) else {
            continue;
        };
        let inside = run_client(client, scripts.path(), &env, "https://metadata.test/", "").await;
        assert_eq!(
            inside.status,
            Some(200),
            "{client} ({line}) inside: {inside:?}"
        );
        let outside = run_client(client, scripts.path(), &env, "https://evil.test/", "").await;
        assert!(
            outside.status.is_none() && outside.error.is_some(),
            "{client} ({line}) accepted a leaf outside the constraint: {outside:?}"
        );
        eprintln!(
            "name constraints: {client} ({line}): enforced ({})",
            outside.error.unwrap_or_default()
        );
    }
}
