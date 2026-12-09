//! A new client against an older server:
//!
//! - one that predates `item_version` on an attachment declaration (ADR
//!   0036 layer 2) refuses the unknown field with a 400, and the client
//!   declares once more without it;
//! - one that predates `KD2-` device links (ADR 0057 §4.1, layer 09)
//!   refuses the 1216-byte key with a 400 that names `pk_n`, and the new
//!   device says the server must be updated: it never falls back to a
//!   `KD1-` link, which would put the Secret Key on the relay under X25519
//!   alone.
//!
//! The older server is the real one behind a forwarder that answers those
//! requests the way an older build does, and passes everything else
//! through.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use common::ServerProcess;
use klav_client::device_link::{DeviceLinkNew, OLDER_SERVER};
use klav_client::{ClientError, Home, SignupRequest, signup};
use klav_core::crypto::kdf::MasterPassword;
use klav_core::model::item::{Item, ItemKind};
use klav_proto::auth::DeviceKind;
use klav_proto::link::{LinkClaimRequest, LinkOfferRequest};

struct Older {
    upstream: String,
    http: reqwest::Client,
    refused: AtomicUsize,
    declared: AtomicUsize,
    /// Device-link requests refused for their v2 key.
    links_refused: AtomicUsize,
}

/// What an older build answers: a 400 with its own words.
fn bad_request(message: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        axum::Json(serde_json::json!({ "error": "bad_request", "message": message })),
    )
        .into_response()
}

/// How a server from before `KD2-` links answers a device-link request
/// with a v2 key, or `None` to pass it through: its `LinkClaimRequest`
/// refuses unknown fields, and its offer takes only a 32-byte key. The
/// messages are the ones the layer-08 `klav-server` answers.
fn older_link_answer(path: &str, body: &[u8]) -> Option<Response> {
    if path == "/v1/links/claim" {
        let claim: LinkClaimRequest = serde_json::from_slice(body).ok()?;
        return claim.pk_n.is_some().then(|| {
            bad_request(
                "invalid body: Failed to deserialize the JSON body into the target type: pk_n: unknown field `pk_n`, expected one of `link_id`, `fetch_key`, `wait_secs` at line 1 column 120",
            )
        });
    }
    if path.starts_with("/v1/links/") && path.ends_with("/offer") {
        let offer: LinkOfferRequest = serde_json::from_slice(body).ok()?;
        return (offer.pk_n.len() != 32).then(|| bad_request("pk_n: expected 32 bytes"));
    }
    None
}

async fn forward(State(older): State<Arc<Older>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let body = axum::body::to_bytes(body, 64 * 1024 * 1024)
        .await
        .expect("body");
    let path = parts
        .uri
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_owned();
    let declaring = parts.method == axum::http::Method::POST && path.ends_with("/attachments");
    if declaring {
        if body.windows(12).any(|w| w == b"item_version") {
            older.refused.fetch_add(1, Ordering::SeqCst);
            // What an older build answers: its `CreateAttachment` refuses
            // unknown fields.
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(serde_json::json!({
                    "error": "bad_request",
                    "message": "invalid body: Failed to deserialize the JSON body into the target type: unknown field `item_version`, expected one of `id`, `size`, `wrapped_key` at line 1 column 120",
                })),
            )
                .into_response();
        }
        older.declared.fetch_add(1, Ordering::SeqCst);
    }
    if parts.method == axum::http::Method::POST
        && let Some(refusal) = older_link_answer(&path, &body)
    {
        older.links_refused.fetch_add(1, Ordering::SeqCst);
        return refusal;
    }
    let mut out = older
        .http
        .request(parts.method, format!("{}{path}", older.upstream));
    for (name, value) in &parts.headers {
        if name != "host" && name != "content-length" {
            out = out.header(name, value);
        }
    }
    let res = out.body(body).send().await.expect("forward");
    let mut back = Response::builder().status(res.status().as_u16());
    for (name, value) in res.headers() {
        if name != "content-length" && name != "transfer-encoding" {
            back = back.header(name, value);
        }
    }
    back.body(Body::from(res.bytes().await.expect("answer")))
        .expect("response")
}

/// The real server behind the forwarder, and the forwarder's URL.
async fn older_server(server: &ServerProcess) -> (Arc<Older>, String) {
    let older = Arc::new(Older {
        upstream: server.url.trim_end_matches('/').to_owned(),
        http: reqwest::Client::new(),
        refused: AtomicUsize::new(0),
        declared: AtomicUsize::new(0),
        links_refused: AtomicUsize::new(0),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    let app = Router::new()
        .fallback(forward)
        .with_state(Arc::clone(&older));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (older, url)
}

async fn signed_in(dir: &tempfile::TempDir, url: &str) -> klav_client::Unlocked {
    signup(
        &Home::at(dir.path().join("laptop")),
        SignupRequest {
            server: url.to_owned(),
            email: "ana@example.com".into(),
            password: MasterPassword::new("correct horse battery staple"),
            device_name: "laptop".into(),
            device_kind: DeviceKind::Cli,
            invite: None,
        },
    )
    .await
    .expect("sign-up")
    .0
}

fn is_older_server(e: &ClientError) -> bool {
    matches!(e, ClientError::Invalid(message) if message == OLDER_SERVER)
}

#[tokio::test(flavor = "multi_thread")]
async fn an_attachment_uploads_to_a_server_without_item_version() {
    let server = ServerProcess::start(900);
    let (older, url) = older_server(&server).await;
    let dir = tempfile::tempdir().expect("tempdir");
    let mut ana = signed_in(&dir, &url).await;
    let vault = ana.find_vault("Personal").expect("vault");
    let project = ana.find_project(vault, "General").expect("project");
    let item = Item::from_template(ItemKind::Login, "GitHub").expect("item");
    ana.add_item(vault, project, &item).await.expect("add");
    ana.attach("GitHub", "notes", "notes.txt", Some("text/plain"), b"notes")
        .await
        .expect("attach through an older server");
    assert_eq!(older.refused.load(Ordering::SeqCst), 1);
    assert_eq!(older.declared.load(Ordering::SeqCst), 1);
    let loc = ana.find_item("GitHub").expect("find");
    let opened = ana.open_item(loc).expect("open");
    let file = opened.attachments().first().map(|a| a.id).expect("file");
    let content = ana.download_attachment(loc, file).await.expect("download");
    assert_eq!(content.as_slice(), b"notes");
}

/// Mode A: the new device's first claim carries its X-Wing key, which an
/// older server refuses as an unknown field. The new device says the server
/// must be updated, and no slot is ever opened for the code it showed.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_device_showing_a_kd2_code_asks_to_update_an_older_server() {
    let server = ServerProcess::start(900);
    let (older, url) = older_server(&server).await;
    let dir = tempfile::tempdir().expect("tempdir");
    let ana = signed_in(&dir, &url).await;

    let new = DeviceLinkNew::mode_a(&url).expect("mode A");
    let qr = new.qr_text();
    assert!(qr.starts_with("KD2-"), "{qr}");
    let Err(e) = new.claim().await else {
        panic!("an older server took a KD2- claim");
    };
    assert!(is_older_server(&e), "{e}");
    assert_eq!(older.links_refused.load(Ordering::SeqCst), 1);
    // Nothing was retried as a `KD1-` link: the signed-in device finds no
    // slot for the code.
    assert!(ana.inspect_device_link(&qr).await.is_err());
}

/// Mode B: the new device answers the signed-in device's `KD2-` code with
/// a 1216-byte key, which an older server refuses for its length. The new
/// device says the server must be updated, and the signed-in device never
/// gets a key to seal to.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_device_reading_a_kd2_code_asks_to_update_an_older_server() {
    let server = ServerProcess::start(900);
    let (older, url) = older_server(&server).await;
    let dir = tempfile::tempdir().expect("tempdir");
    let ana = signed_in(&dir, &url).await;

    let slot = ana.open_device_link().await.expect("open a slot");
    assert!(slot.qr_text.starts_with("KD2-"), "{}", slot.qr_text);
    let Err(e) = DeviceLinkNew::mode_b(&slot.qr_text, "new-device", DeviceKind::Cli).await else {
        panic!("an older server took a 1216-byte offer");
    };
    assert!(is_older_server(&e), "{e}");
    assert_eq!(older.links_refused.load(Ordering::SeqCst), 1);
    let state = ana.poll_device_link(&slot).await.expect("poll");
    assert!(!state.ready);
    assert!(state.pk_n().is_none());
}
