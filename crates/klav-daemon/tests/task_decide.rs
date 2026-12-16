//! Exact task decisions through `klavd` do not list every task first;
//! the CLI's ID prefixes still do. A counting proxy in front of the real
//! server records the person's HTTP requests.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::ServerProcess;
use klav_client::agents::GrantRequest;
use klav_client::ops::SecretText;
use klav_client::tasks::TaskCard;
use klav_client::{Home, SignupRequest, signup};
use klav_core::crypto::agent::{self, SignedRequest};
use klav_core::crypto::identity::IdentityKeyPair;
use klav_core::crypto::kdf::MasterPassword;
use klav_core::crypto::random;
use klav_core::ids::AgentId;
use klav_core::model::item::{Item, ItemKind};
use klav_core::policy::{Permission, Policy};
use klav_core::task::{TASK_FORMAT_VERSION, TaskAccessRequest, TaskRequest};
use klav_daemon::client::DaemonClient;
use klav_daemon::protocol::{DaemonStatus, Request};
use klav_daemon::{Config, serve};
use klav_proto::Blob;
use klav_proto::agent::{
    HEADER_AGENT, HEADER_NONCE, HEADER_SIGNATURE, HEADER_TIMESTAMP, RegisterAgent,
};
use klav_proto::task::{PendingTask, TaskStatus};
use tokio::io::{self, AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const PASSWORD: &str = "correct horse battery staple";

struct CountingProxy {
    upstream: String,
    events: Arc<Mutex<Vec<String>>>,
}

impl CountingProxy {
    fn clear(&self) {
        self.events.lock().expect("proxy events").clear();
    }

    fn events(&self) -> Vec<String> {
        self.events.lock().expect("proxy events").clone()
    }
}

async fn read_head<R: AsyncRead + Unpin>(io: &mut R) -> io::Result<Vec<u8>> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 64 * 1024 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "large head"));
        }
        match io.read(&mut byte).await {
            Ok(1) => head.push(byte[0]),
            Ok(_) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "head")),
            Err(e) => return Err(e),
        }
    }
    Ok(head)
}

fn header(head: &[u8], wanted: &str) -> Option<String> {
    let text = std::str::from_utf8(head).expect("HTTP head");
    text.lines().skip(1).find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case(wanted)
            .then(|| value.trim().to_owned())
    })
}

fn content_length(head: &[u8]) -> usize {
    header(head, "content-length")
        .map(|value| value.parse().expect("content length"))
        .unwrap_or(0)
}

fn chunked(head: &[u8]) -> bool {
    header(head, "transfer-encoding").is_some_and(|value| value.eq_ignore_ascii_case("chunked"))
}

fn request_event(head: &[u8]) -> String {
    let text = std::str::from_utf8(head).expect("request head");
    let mut parts = text
        .lines()
        .next()
        .expect("request line")
        .split_whitespace();
    format!(
        "{} {}",
        parts.next().expect("method"),
        parts.next().expect("path")
    )
}

fn close_after_answer(head: &[u8]) -> Vec<u8> {
    let text = std::str::from_utf8(head).expect("request head");
    let mut out = String::new();
    let mut lines = text.lines();
    out.push_str(lines.next().expect("request line"));
    out.push_str("\r\n");
    for line in lines {
        if line.is_empty() {
            break;
        }
        let name = line.split_once(':').map_or("", |(name, _)| name);
        if !name.trim().eq_ignore_ascii_case("connection") {
            out.push_str(line.trim_end());
            out.push_str("\r\n");
        }
    }
    out.push_str("connection: close\r\n\r\n");
    out.into_bytes()
}

async fn read_line<R: AsyncRead + Unpin>(io: &mut R) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while !line.ends_with(b"\r\n") {
        if line.len() > 64 * 1024 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "large line"));
        }
        match io.read(&mut byte).await {
            Ok(1) => line.push(byte[0]),
            Ok(_) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "line")),
            Err(e) => return Err(e),
        }
    }
    Ok(line)
}

async fn copy_bytes<R: AsyncRead + Unpin>(
    from: &mut R,
    to: &mut TcpStream,
    mut len: usize,
) -> io::Result<()> {
    let mut buf = vec![0u8; 16 * 1024];
    while len > 0 {
        let take = len.min(buf.len());
        from.read_exact(&mut buf[..take]).await?;
        to.write_all(&buf[..take]).await?;
        len -= take;
    }
    Ok(())
}

async fn copy_chunked<R: AsyncRead + Unpin>(from: &mut R, to: &mut TcpStream) -> io::Result<()> {
    loop {
        let line = read_line(from).await?;
        to.write_all(&line).await?;
        let text = std::str::from_utf8(&line).expect("chunk size");
        let size =
            usize::from_str_radix(text.trim_end().split(';').next().expect("chunk size"), 16)
                .expect("chunk size");
        if size == 0 {
            loop {
                let trailer = read_line(from).await?;
                to.write_all(&trailer).await?;
                if trailer == b"\r\n" {
                    return Ok(());
                }
            }
        }
        copy_bytes(from, to, size + 2).await?;
    }
}

async fn proxy_connection(
    mut downstream: TcpStream,
    upstream: &str,
    events: Arc<Mutex<Vec<String>>>,
) -> io::Result<()> {
    let head = read_head(&mut downstream).await?;
    let len = content_length(&head);
    let mut body = vec![0u8; len];
    downstream.read_exact(&mut body).await?;
    events
        .lock()
        .expect("proxy events")
        .push(request_event(&head));
    let mut upstream = TcpStream::connect(upstream).await?;
    upstream.write_all(&close_after_answer(&head)).await?;
    upstream.write_all(&body).await?;
    let response_head = tokio::time::timeout(Duration::from_secs(30), read_head(&mut upstream))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "upstream answer"))??;
    downstream.write_all(&response_head).await?;
    if chunked(&response_head) {
        copy_chunked(&mut upstream, &mut downstream).await?;
    } else {
        copy_bytes(
            &mut upstream,
            &mut downstream,
            content_length(&response_head),
        )
        .await?;
    }
    downstream.shutdown().await
}

async fn counting_proxy(server: &ServerProcess) -> (Arc<CountingProxy>, String) {
    let proxy = Arc::new(CountingProxy {
        upstream: server
            .url
            .strip_prefix("http://")
            .expect("local server")
            .trim_end_matches('/')
            .to_owned(),
        events: Arc::new(Mutex::new(Vec::new())),
    });
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("proxy listener");
    let url = format!("http://{}", listener.local_addr().expect("proxy address"));
    let counting = Arc::clone(&proxy);
    tokio::spawn(async move {
        while let Ok((downstream, _)) = listener.accept().await {
            let upstream = counting.upstream.clone();
            let events = Arc::clone(&counting.events);
            tokio::spawn(async move {
                let _ = proxy_connection(downstream, &upstream, events).await;
            });
        }
    });
    (proxy, url)
}

async fn post_json(
    server: &str,
    path: &str,
    headers: &[(&str, String)],
    body: &[u8],
) -> (u16, serde_json::Value) {
    let addr = server
        .strip_prefix("http://")
        .expect("local server")
        .trim_end_matches('/');
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let mut head = format!(
        "POST {path} HTTP/1.1\r\nhost: {addr}\r\ncontent-length: {}\r\nconnection: close\r\n",
        body.len()
    );
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await.expect("write");
    stream.write_all(body).await.expect("write body");
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .await
        .expect("read answer");
    let split = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("answer head");
    let head = std::str::from_utf8(&response[..split]).expect("answer head");
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("answer status");
    let body = &response[split + 4..];
    let json = serde_json::from_slice(body).unwrap_or(serde_json::Value::Null);
    (status, json)
}

fn login() -> Item {
    let mut item = Item::from_template(ItemKind::Login, "Invoices").expect("test item");
    item.field_mut("username")
        .expect("test item")
        .set_value("ana")
        .expect("test item");
    item.field_mut("password")
        .expect("test item")
        .set_value("not-a-real-secret")
        .expect("test item");
    item.add_url("https://invoices.example.com/login")
        .expect("test item");
    item
}

struct TestAgent {
    id: AgentId,
    keys: IdentityKeyPair,
    server: String,
}

impl TestAgent {
    async fn register(server: &str) -> (Self, String) {
        let agent = Self {
            id: AgentId::generate(),
            keys: IdentityKeyPair::generate(),
            server: server.to_owned(),
        };
        let body = serde_json::to_vec(&RegisterAgent {
            id: agent.id,
            email: "ana@example.com".into(),
            name: "invoices-bot".into(),
            public_identity: Blob::new(agent.keys.public().encode().to_vec()),
            note: None,
        })
        .expect("register request");
        let (status, answer) = post_json(
            server,
            "/v1/agents/register",
            &[("content-type", "application/json".to_owned())],
            &body,
        )
        .await;
        assert_eq!(status, 202, "{answer}");
        let words = agent::pairing_code(agent.keys.public());
        (agent, words)
    }

    async fn post(&self, path: &str, body: &serde_json::Value) -> (u16, serde_json::Value) {
        let bytes = serde_json::to_vec(body).expect("agent request");
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_millis();
        let timestamp = u64::try_from(timestamp).expect("time");
        let nonce = random::array::<16>();
        let signature = agent::sign_request(
            &self.keys,
            &SignedRequest {
                agent: self.id,
                method: "POST",
                path,
                timestamp_ms: timestamp,
                nonce: &nonce,
                body_digest: &agent::body_digest(&bytes),
            },
        );
        post_json(
            &self.server,
            path,
            &[
                (HEADER_AGENT, self.id.to_string()),
                (HEADER_TIMESTAMP, timestamp.to_string()),
                (HEADER_NONCE, Blob::new(nonce.to_vec()).to_text()),
                (
                    HEADER_SIGNATURE,
                    Blob::new(signature.to_bytes().to_vec()).to_text(),
                ),
                ("content-type", "application/json".to_owned()),
            ],
            &bytes,
        )
        .await
    }

    async fn ask_task(&self, task: &str, access: TaskAccessRequest) -> PendingTask {
        let request = TaskRequest {
            v: TASK_FORMAT_VERSION,
            task: task.into(),
            reason: "Reconcile the month's expenses".into(),
            duration_secs: 7200,
            access: vec![access],
        };
        let (status, body) = self
            .post(
                "/v1/agent/tasks",
                &serde_json::to_value(&request).expect("task request"),
            )
            .await;
        assert_eq!(status, 202, "{body}");
        serde_json::from_value(body).expect("pending task")
    }
}

struct PendingDecision {
    id: klav_core::ids::TaskId,
    digest: String,
}

async fn person_and_tasks(server: &str, home: &Home) -> (PendingDecision, PendingDecision) {
    let (mut person, _kit) = signup(
        home,
        SignupRequest {
            server: server.to_owned(),
            email: "ana@example.com".into(),
            password: MasterPassword::new(PASSWORD),
            device_name: "laptop".into(),
            device_kind: klav_proto::auth::DeviceKind::Cli,
            invite: None,
        },
    )
    .await
    .expect("sign-up");
    let vault = person.find_vault("Personal").expect("vault");
    let project = person.find_project(vault, "General").expect("project");
    let item = login();
    let item_id = item.id();
    person
        .add_item(vault, project, &item)
        .await
        .expect("add item");
    let (agent, words) = TestAgent::register(server).await;
    person
        .approve_agent(
            agent.id,
            GrantRequest {
                projects: vec![project.to_string()],
                vaults: Vec::new(),
                policy: Policy::default(),
            },
            &words,
        )
        .await
        .expect("approve agent");
    let access = TaskAccessRequest {
        vault_id: vault,
        project_id: project,
        item_id,
        permissions: vec![Permission::Fill],
        domain: None,
    };
    let first = agent
        .ask_task("Download the invoices", access.clone())
        .await;
    let second = agent.ask_task("Download the credit notes", access).await;
    let cards = person.tasks(false).await.expect("task cards");
    let decision = |pending: PendingTask| {
        let id = pending.pending_task_id;
        let card = cards.iter().find(|card| card.id == id).expect("task card");
        PendingDecision {
            id,
            digest: card.request_digest.clone(),
        }
    };
    (decision(first), decision(second))
}

async fn wait_until_listening(home: &Home, daemon: &tokio::task::JoinHandle<Result<(), String>>) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while DaemonClient::connect(home).await.is_none() {
        assert!(!daemon.is_finished(), "klavd stopped before it listened");
        assert!(
            tokio::time::Instant::now() < deadline,
            "klavd did not listen within 60 s"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn daemon(home: &Home) -> tokio::sync::oneshot::Sender<()> {
    let config = Config {
        home: home.clone(),
        idle_lock: Duration::from_secs(600),
        touch_id: false,
        sync_after: klav_daemon::SYNC_AFTER,
        build: None,
    };
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let daemon = tokio::spawn(serve(config, async {
        let _ = stopped.await;
    }));
    wait_until_listening(home, &daemon).await;
    stop
}

fn counts(events: &[String]) -> (usize, usize, usize, usize) {
    let list = events
        .iter()
        .filter(|e| e.as_str() == "GET /v1/tasks")
        .count();
    let exact = events
        .iter()
        .filter(|e| e.starts_with("GET /v1/tasks/") && !e.ends_with("/decide"))
        .count();
    let agents = events
        .iter()
        .filter(|e| e.starts_with("GET /v1/agents/"))
        .count();
    let decisions = events
        .iter()
        .filter(|e| e.starts_with("POST /v1/tasks/") && e.ends_with("/decide"))
        .count();
    (list, exact, agents, decisions)
}

#[tokio::test(flavor = "multi_thread")]
async fn exact_approvals_skip_the_task_listing_and_prefixes_keep_it() {
    let server = ServerProcess::start(900);
    let (proxy, url) = counting_proxy(&server).await;
    let dir = tempfile::tempdir().expect("test home");
    let home = Home::at(dir.path().join("laptop"));
    let (exact, prefixed) = person_and_tasks(&url, &home).await;
    let _stop = daemon(&home).await;
    let mut client = DaemonClient::connect(&home).await.expect("klavd");
    let _: (DaemonStatus, Vec<String>) = client
        .call(Request::Unlock {
            password: Some(SecretText::new(PASSWORD)),
            passkey_flow: false,
        })
        .await
        .expect("unlock");
    let (cards, _): (Vec<TaskCard>, Vec<String>) = client
        .call(Request::Tasks { all: false })
        .await
        .expect("list tasks in the daemon session");
    assert_eq!(cards.len(), 2);

    proxy.clear();
    let (approved, _): (TaskCard, Vec<String>) = client
        .call(Request::DecideTask {
            task: exact.id.to_string(),
            approve: true,
            digest: exact.digest,
            choice: Default::default(),
            password: Some(SecretText::new(PASSWORD)),
        })
        .await
        .expect("approve by exact ID");
    assert_eq!(approved.status, TaskStatus::Approved);
    let events = proxy.events();
    assert_eq!(
        counts(&events),
        (0, 2, 2, 1),
        "exact approval request sequence: {events:?}"
    );

    proxy.clear();
    let text = prefixed.id.to_string();
    let (denied, _): (TaskCard, Vec<String>) = client
        .call(Request::DecideTask {
            task: text[..8].to_owned(),
            approve: false,
            digest: prefixed.digest,
            choice: Default::default(),
            password: None,
        })
        .await
        .expect("deny by prefix");
    assert_eq!(denied.status, TaskStatus::Denied);
    let events = proxy.events();
    assert_eq!(
        counts(&events),
        (1, 1, 1, 1),
        "prefix denial request sequence: {events:?}"
    );
}
