//! End-to-end device linking against the real server (ADR 0029), in v2
//! (`KD2-`, ADR 0057 §4.1) and with the `KD1-` codes of older devices.

mod common;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::ServerProcess;
use klav_client::device_link::{DeviceLinkNew, login_with_device_link};
use klav_client::{Home, SignupRequest, signup};
use klav_core::crypto::CryptoError;
use klav_core::crypto::device::{
    self, ApprovedBy, DeviceLinkKeyPair, DeviceLinkOffer, DeviceLinkOfferA, DeviceLinkOfferB,
    DeviceLinkPayload, FetchKey,
};
use klav_core::crypto::identity::{PublicIdentity, open_identity};
use klav_core::crypto::kdf::MasterPassword;
use klav_core::crypto::kdf::{KdfParams, derive_account_keys};
use klav_core::crypto::secret_key::SecretKey;
use klav_core::crypto::v2::{self, DeviceLinkOfferV2, DeviceLinkPublicKey, XWingKeyPair};
use klav_proto::Blob;
use klav_proto::auth::DeviceKind;
use klav_proto::link::{LinkClaimRequest, LinkClaimResponse};
use secrecy::ExposeSecret;
use sqlx::AnyPool;
use sqlx::any::AnyPoolOptions;

const PASSWORD: &str = "correct horse battery staple";

fn now_u64() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_millis() as u64
}

/// The account identity as a real client unlocks it: from the files, the
/// master password and the kit's Secret Key. The test needs it to play a
/// malicious relay that hands N a package whose §5.3 signature is wrong.
fn identity_from_home(
    home: &Home,
    secret_key_text: &str,
) -> klav_core::crypto::identity::IdentityKeyPair {
    let account = klav_client::account(home).expect("account");
    let params = KdfParams::decode(account.kdf_params.as_bytes()).expect("kdf");
    let secret = SecretKey::parse(secret_key_text).expect("secret key");
    let keys = derive_account_keys(&MasterPassword::new(PASSWORD), &secret, &params).expect("keys");
    let public =
        PublicIdentity::decode(account.public_identity.as_bytes()).expect("public identity");
    open_identity(
        keys.kek(),
        account.account_id,
        &public,
        account.sealed_identity.as_bytes(),
    )
    .expect("identity")
}

/// Runs `edit` on the server's SQLite database with the server stopped.
async fn with_db<F, Fut>(server: &mut ServerProcess, edit: F)
where
    F: FnOnce(AnyPool) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    server.stop();
    sqlx::any::install_default_drivers();
    let url = format!("sqlite://{}", server.dir.path().join("klav.db").display());
    let pool = AnyPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .expect("open server db");
    edit(pool.clone()).await;
    pool.close().await;
    server.restart();
}

async fn existing(server: &ServerProcess, home: &Home, email: &str) -> klav_client::Unlocked {
    existing_at(&server.url, home, email).await
}

async fn existing_at(server_url: &str, home: &Home, email: &str) -> klav_client::Unlocked {
    signup(
        home,
        SignupRequest {
            server: server_url.to_owned(),
            email: email.into(),
            password: MasterPassword::new(PASSWORD),
            device_name: "existing".into(),
            device_kind: DeviceKind::Cli,
            invite: None,
        },
    )
    .await
    .expect("signup")
    .0
}

async fn finish_new(
    server: &ServerProcess,
    email: &str,
    received: klav_client::device_link::DeviceLinkReceived,
    home: &Home,
) -> klav_client::Unlocked {
    assert_eq!(
        received.server(),
        device::canonical_server_url(&server.url).expect("canonical URL")
    );
    assert_eq!(received.email(), email);
    login_with_device_link(
        home,
        &received,
        &MasterPassword::new(PASSWORD),
        "new-device",
        DeviceKind::Cli,
    )
    .await
    .expect("linked login")
}

async fn inspect_when_waiting(
    e: &klav_client::Unlocked,
    qr: &str,
) -> klav_client::device_link::DeviceLinkPreview {
    for _ in 0..100 {
        if let Ok(preview) = e.inspect_device_link(qr).await
            && preview.waiting
        {
            return preview;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("new device never waited");
}

#[tokio::test(flavor = "multi_thread")]
async fn mode_a_full_flow_records_provenance_and_rejects_a_photographed_qr() {
    let server = ServerProcess::start(900);
    let dirs = tempfile::tempdir().unwrap();
    let e = existing(&server, &Home::at(dirs.path().join("e")), "ana@example.com").await;
    let new_home = Home::at(dirs.path().join("n"));

    let pending = DeviceLinkNew::mode_a(&server.url).unwrap();
    let qr = pending.qr_text();
    assert!(qr.starts_with("KD2-"), "an updated new device shows KD2-");
    let n_words = pending.words();
    let claim = tokio::spawn(async move { pending.claim().await });
    let preview = inspect_when_waiting(&e, &qr).await;
    assert_eq!(preview.version, 2);
    assert_eq!(preview.words, n_words);
    assert!(preview.words_match(&n_words.to_uppercase().replace(' ', ",")));
    e.approve_device_link_a(&preview).await.unwrap();
    let received = claim.await.unwrap().unwrap();
    assert_eq!(received.version(), 2);
    assert_eq!(received.pk_n().as_bytes().len(), v2::XWING_PUBLIC_KEY_LEN);
    let n = finish_new(&server, "ana@example.com", received, &new_home).await;

    let devices = n.devices().await.unwrap();
    let new = devices.devices.iter().find(|d| d.current).unwrap();
    assert_eq!(new.added_from_device_id, Some(e.account().device_id));
    assert_eq!(new.added_from_device_name.as_deref(), Some("existing"));

    // A photograph of the QR has the link id, not the fetch key: claiming
    // with another key, even with a key of its own to upload, is not found
    // and never returns the payload.
    let bystander = XWingKeyPair::generate();
    let wrong = LinkClaimRequest {
        link_id: preview.link_id,
        fetch_key: vec![0; 32].into(),
        wait_secs: Some(0),
        pk_n: Some(bystander.public_key().as_slice().into()),
    };
    let res = reqwest::Client::new()
        .post(format!("{}/v1/links/claim", server.url))
        .json(&wrong)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread")]
async fn mode_b_full_flow_and_tampered_key_changes_the_words() {
    let server = ServerProcess::start(900);
    let dirs = tempfile::tempdir().unwrap();
    let e = existing(&server, &Home::at(dirs.path().join("e")), "bea@example.com").await;
    let new_home = Home::at(dirs.path().join("n"));

    let slot = e.open_device_link().await.unwrap();
    assert!(
        slot.qr_text.starts_with("KD2-"),
        "an updated device shows KD2-"
    );
    let pending = DeviceLinkNew::mode_b(&slot.qr_text, "new-device", DeviceKind::Cli)
        .await
        .unwrap();
    let n_words = pending.words();
    let claim = tokio::spawn(async move { pending.claim().await });

    let state = loop {
        let state = e.poll_device_link(&slot).await.unwrap();
        if state.ready {
            break state;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert_eq!(state.device_name.as_deref(), Some("new-device"));
    assert_eq!(state.words.as_deref(), Some(n_words.as_str()));
    assert!(matches!(state.pk_n(), Some(DeviceLinkPublicKey::V2(_))));

    // A server swapping pk_N cannot produce the same comparison words.
    let offer = DeviceLinkOfferV2::parse(&slot.qr_text).unwrap();
    let swapped = XWingKeyPair::generate();
    assert_ne!(
        v2::link_verification_code_v2(&offer, swapped.public_key()),
        n_words
    );

    e.approve_device_link_b(&slot, &state).await.unwrap();
    let received = claim.await.unwrap().unwrap();
    assert_eq!(received.version(), 2);
    let n = finish_new(&server, "bea@example.com", received, &new_home).await;
    let devices = n.devices().await.unwrap();
    let new = devices.devices.iter().find(|d| d.current).unwrap();
    assert_eq!(new.added_from_device_name.as_deref(), Some("existing"));

    // The completed link is single-use: even a correctly shaped replay with
    // a wrong key is absent (the relay's exact-key replay case is covered by
    // klav-server's relay tests).
    let replay = LinkClaimRequest {
        link_id: slot.link_id,
        fetch_key: Blob::from(vec![1; 32]),
        wait_secs: Some(0),
        pk_n: None,
    };
    let res = reqwest::Client::new()
        .post(format!("{}/v1/links/claim", server.url))
        .json(&replay)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::NOT_FOUND);
}

/// An older new device's `KD1-` code (mode A, X25519 in the QR code) is
/// still approved by an updated device, in v1; and a replayed claim with
/// the same fetch key gets nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_kd1_code_from_an_older_new_device_is_approved_in_v1_and_not_replayed() {
    let server = ServerProcess::start(900);
    let dirs = tempfile::tempdir().unwrap();
    let e = existing(
        &server,
        &Home::at(dirs.path().join("e")),
        "replay@example.com",
    )
    .await;

    // A controlled mode-A fixture, so the test knows the fetch key that a
    // real new device never exposes after use: an older build's N.
    let recipient = DeviceLinkKeyPair::generate();
    let fetch = [0x42; 32];
    let fetch_key = FetchKey::from_bytes(fetch);
    let link_id = device::link_id_from_fetch_key(&fetch_key);
    let offer = DeviceLinkOffer::A(
        DeviceLinkOfferA::for_server(link_id, *recipient.public_key(), &server.url).unwrap(),
    );
    let qr = offer.to_qr_text();
    assert!(qr.starts_with("KD1-"));
    let request = LinkClaimRequest {
        link_id,
        fetch_key: fetch.as_slice().into(),
        wait_secs: Some(30),
        pk_n: None,
    };
    let http = reqwest::Client::new();
    let url = format!("{}/v1/links/claim", server.url);
    let first_task = {
        let http = http.clone();
        let url = url.clone();
        let request = request.clone();
        tokio::spawn(async move { http.post(url).json(&request).send().await.unwrap() })
    };
    let preview = inspect_when_waiting(&e, &qr).await;
    assert_eq!(preview.version, 1);
    assert_eq!(
        preview.words,
        device::verification_code(&offer, recipient.public_key())
    );
    e.approve_device_link_a(&preview).await.unwrap();
    let first = tokio::time::timeout(Duration::from_secs(5), first_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.status(), reqwest::StatusCode::OK);
    let body: LinkClaimResponse = first.json().await.unwrap();
    // What the older device opens: a v1 package with the v1 signature.
    assert_eq!(body.blob.as_bytes()[0], 0x01);
    let opened = device::open_device_link_payload(
        &recipient,
        &offer,
        body.blob.as_bytes(),
        &device::canonical_server_url(&server.url).unwrap(),
        now_u64(),
    )
    .expect("the v1 package opens");
    let account = PublicIdentity::decode(e.account().public_identity.as_bytes()).unwrap();
    device::verify_device_link_payload(&opened, &account, recipient.public_key())
        .expect("the v1 signature verifies");

    let replay = http.post(url).json(&request).send().await.unwrap();
    assert_eq!(replay.status(), reqwest::StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_invalid_account_signature_signs_out_and_deregisters_the_new_device() {
    let mut server = ServerProcess::start(900);
    let dirs = tempfile::tempdir().unwrap();
    let e_home = Home::at(dirs.path().join("e"));
    let (e, emergency) = signup(
        &e_home,
        SignupRequest {
            server: server.url.clone(),
            email: "carol@example.com".into(),
            password: MasterPassword::new(PASSWORD),
            device_name: "existing".into(),
            device_kind: DeviceKind::Cli,
            invite: None,
        },
    )
    .await
    .expect("signup");
    let secret_key_text = emergency.secret_key().to_text().expose_secret().to_owned();
    let identity = identity_from_home(&e_home, &secret_key_text);
    let new_home = Home::at(dirs.path().join("n"));

    // Mode B lets the test replace the stored blob before N starts claiming.
    let slot = e.open_device_link().await.unwrap();
    let pending = DeviceLinkNew::mode_b(&slot.qr_text, "new-device", DeviceKind::Cli)
        .await
        .unwrap();
    let state = loop {
        let state = e.poll_device_link(&slot).await.unwrap();
        if state.ready {
            break state;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    let Some(DeviceLinkPublicKey::V2(pk_n)) = state.pk_n().cloned() else {
        panic!("N answers a KD2- code with an X-Wing key");
    };
    e.approve_device_link_b(&slot, &state).await.unwrap();

    // The honest relay checked the valid upload. A malicious relay then hands
    // N another package: same recipient and plaintext bindings, but its §5.3
    // signature is for another ephemeral key. HPKE still opens, so the check
    // that must catch it is the post-login account-signature verification.
    let canonical = device::canonical_server_url(&server.url).expect("canonical URL");
    let offer = DeviceLinkOfferV2::parse(&slot.qr_text).unwrap();
    let wrong_key = XWingKeyPair::generate();
    let issued = now_u64();
    let wrong_signature = v2::sign_device_link_v2(
        &identity,
        e.account().account_id,
        slot.link_id,
        wrong_key.public_key(),
        e.account().device_id,
        &canonical,
        issued,
    )
    .unwrap();
    let package = DeviceLinkPayload::new(
        slot.link_id,
        &canonical,
        "carol@example.com".into(),
        e.account().account_id,
        SecretKey::parse(&secret_key_text).unwrap(),
        ApprovedBy::new(e.account().device_id, "existing".into()).unwrap(),
        issued,
        issued + 300_000,
        wrong_signature,
    )
    .unwrap();
    let evil = v2::seal_device_link_payload_v2(&package, &pk_n, &offer).unwrap();
    let link_text = slot.link_id.to_string();
    with_db(&mut server, move |pool| async move {
        sqlx::query("UPDATE device_links SET payload_blob = $1 WHERE link_id = $2")
            .bind(evil)
            .bind(link_text)
            .execute(&pool)
            .await
            .expect("replace payload");
    })
    .await;

    let received = pending.claim().await.expect("package opens");
    let result = login_with_device_link(
        &new_home,
        &received,
        &MasterPassword::new(PASSWORD),
        "new-device",
        DeviceKind::Cli,
    )
    .await;
    match result {
        Err(klav_client::ClientError::Security(message)) => {
            assert!(message.contains("device-link package"));
        }
        Err(other) => panic!("wrong error: {other}"),
        Ok(_) => panic!("an invalid §5.3 signature logged in"),
    }
    assert!(matches!(
        klav_client::account(&new_home),
        Err(klav_client::ClientError::NotLoggedIn)
    ));
    let devices = e.devices().await.unwrap();
    let new = devices
        .devices
        .iter()
        .find(|d| d.name == "new-device")
        .expect("the login registered the device before the check");
    assert!(
        new.revoked_at.is_some(),
        "the bad link device is deregistered"
    );
}

/// A forwarding proxy that plays the server for these tests and tampers
/// with the new device's key in link states: mode B's `offer.pk_n`, or the
/// key a mode-A `KD2-` device uploaded (`pk_n`). Everything else is the
/// real `klav-server`, unchanged.
struct PkSwap {
    upstream: String,
    http: reqwest::Client,
    swapped_pk: Vec<u8>,
}

async fn forward_swapping_pk(
    axum::extract::State(proxy): axum::extract::State<std::sync::Arc<PkSwap>>,
    req: axum::extract::Request,
) -> axum::response::Response {
    use axum::body::Body;
    use axum::response::IntoResponse;
    let (parts, body) = req.into_parts();
    let body = axum::body::to_bytes(body, 64 * 1024 * 1024)
        .await
        .expect("body");
    let path = parts
        .uri
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_owned();
    let link_state_get = parts.method == axum::http::Method::GET
        && path.starts_with("/v1/links/")
        && path.split('/').count() == 4;
    let mut out = proxy
        .http
        .request(parts.method, format!("{}{path}", proxy.upstream));
    for (name, value) in &parts.headers {
        if name != "host" && name != "content-length" {
            out = out.header(name, value);
        }
    }
    let res = out.body(body).send().await.expect("forward");
    let status = res.status();
    let mut back = axum::response::Response::builder().status(status.as_u16());
    for (name, value) in res.headers() {
        if name != "content-length" && name != "transfer-encoding" {
            back = back.header(name, value);
        }
    }
    let bytes = res.bytes().await.expect("answer");
    if link_state_get && status.is_success() {
        let mut json: serde_json::Value = serde_json::from_slice(&bytes).expect("link state json");
        let swapped = serde_json::Value::String(Blob::new(proxy.swapped_pk.clone()).to_text());
        if let Some(offer) = json.get_mut("offer") {
            offer["pk_n"] = swapped.clone();
        }
        if json.get("pk_n").is_some() {
            json["pk_n"] = swapped;
        }
        return back
            .body(Body::from(serde_json::to_vec(&json).expect("json")))
            .expect("response");
    }
    if !link_state_get {
        return back.body(Body::from(bytes)).expect("response");
    }
    (status, bytes).into_response()
}

/// Starts a [`PkSwap`] in front of `server` and returns its URL.
async fn swapping_proxy(server: &ServerProcess, swapped_pk: Vec<u8>) -> String {
    let proxy = std::sync::Arc::new(PkSwap {
        upstream: server.url.trim_end_matches('/').to_owned(),
        http: reqwest::Client::new(),
        swapped_pk,
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let proxy_url = format!("http://{}", listener.local_addr().expect("addr"));
    let app = axum::Router::new()
        .fallback(forward_swapping_pk)
        .with_state(proxy);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    proxy_url
}

async fn ready_offer(
    e: &klav_client::Unlocked,
    slot: &klav_client::device_link::DeviceLinkSlot,
) -> klav_client::device_link::DeviceLinkOfferState {
    loop {
        let state = e.poll_device_link(slot).await.expect("poll");
        if state.ready {
            return state;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Mode B v2: a server that swaps N's X-Wing key for its own changes the
/// six words (the person's barrier), and even an approval of the swapped
/// key is refused by the real relay, so nothing reaches N.
#[tokio::test(flavor = "multi_thread")]
async fn a_tampered_server_swapping_pk_n_in_mode_b_produces_different_words() {
    let server = ServerProcess::start(900);
    let swapped = XWingKeyPair::generate();
    let proxy_url = swapping_proxy(&server, swapped.public_key().to_vec()).await;

    let dirs = tempfile::tempdir().unwrap();
    let e = existing_at(
        &proxy_url,
        &Home::at(dirs.path().join("e")),
        "erin@example.com",
    )
    .await;

    let slot = e.open_device_link().await.unwrap();
    let pending = DeviceLinkNew::mode_b(&slot.qr_text, "new-device", DeviceKind::Cli)
        .await
        .unwrap();
    let n_words = pending.words();
    let state = ready_offer(&e, &slot).await;
    assert_ne!(
        state.words.as_deref(),
        Some(n_words.as_str()),
        "the server-swapped public key must change the six words"
    );
    // A person who approves anyway seals to the swapped key, which the
    // relay never took from N: the upload is refused.
    assert!(e.approve_device_link_b(&slot, &state).await.is_err());
}

/// Mode B v2: a server that swaps N's X-Wing key for a 32-byte X25519 key
/// (a downgrade to v1) is refused before any words are shown.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_downgrading_a_kd2_offer_to_a_classical_key_is_refused() {
    let server = ServerProcess::start(900);
    let classical = DeviceLinkKeyPair::generate();
    let proxy_url = swapping_proxy(&server, classical.public_key().to_vec()).await;
    let dirs = tempfile::tempdir().unwrap();
    let e = existing_at(
        &proxy_url,
        &Home::at(dirs.path().join("e")),
        "down@example.com",
    )
    .await;
    let slot = e.open_device_link().await.unwrap();
    let _pending = DeviceLinkNew::mode_b(&slot.qr_text, "new-device", DeviceKind::Cli)
        .await
        .unwrap();
    let result = loop {
        match e.poll_device_link(&slot).await {
            Ok(state) if !state.ready => tokio::time::sleep(Duration::from_millis(25)).await,
            other => break other,
        }
    };
    match result {
        Err(klav_client::ClientError::Security(message)) => {
            assert!(message.contains("version 1 link"), "{message}");
        }
        Err(other) => panic!("wrong error: {other}"),
        Ok(_) => panic!("a classical key for a KD2- code was accepted"),
    }
}

/// Mode A v2: a malicious server that swaps the uploaded X-Wing key for
/// another valid one fails the commitment in the `KD2-` code the approving
/// device scanned: `DeviceLinkMismatch`, and nothing is ever sealed.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_swapping_the_uploaded_key_in_mode_a_fails_the_commitment() {
    let mut server = ServerProcess::start(900);
    let swapped = XWingKeyPair::generate();
    let proxy_url = swapping_proxy(&server, swapped.public_key().to_vec()).await;
    let dirs = tempfile::tempdir().unwrap();
    let e = existing_at(
        &proxy_url,
        &Home::at(dirs.path().join("e")),
        "commit@example.com",
    )
    .await;

    let pending = DeviceLinkNew::mode_a(&server.url).unwrap();
    let qr = pending.qr_text();
    let link_id = pending.link_id();
    // N waits, which opens its slot with its key.
    let claim = tokio::spawn(async move { pending.claim().await });
    // The same server's code: E is signed in through the proxy, so the
    // code's server digest must name the proxy's address for E to read it.
    let offer = DeviceLinkOfferV2::parse(&qr).unwrap();
    let DeviceLinkOfferV2::A(offer_a) = offer else {
        panic!("mode A");
    };
    let at_proxy = DeviceLinkOfferV2::A(v2::DeviceLinkOfferAV2 {
        server_hash: device::server_hash(&proxy_url).unwrap(),
        ..offer_a
    });
    let mut result = e.inspect_device_link(&at_proxy.to_qr_text()).await;
    for _ in 0..200 {
        // Until N's first claim lands there is no slot (`404`).
        if !matches!(
            &result,
            Err(klav_client::ClientError::Api { status: 404, .. })
        ) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
        result = e.inspect_device_link(&at_proxy.to_qr_text()).await;
    }
    match result {
        Err(klav_client::ClientError::Crypto(CryptoError::DeviceLinkMismatch(_))) => {}
        Err(other) => panic!("wrong error: {other}"),
        Ok(_) => panic!("a swapped key passed the KD2- commitment"),
    }
    claim.abort();
    let link_text = link_id.to_string();
    with_db(&mut server, move |pool| async move {
        let blob: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT payload_blob FROM device_links WHERE link_id = $1")
                .bind(link_text)
                .fetch_one(&pool)
                .await
                .expect("slot");
        assert!(blob.is_none(), "nothing was sealed");
    })
    .await;
}

/// Mode B, an older signed-in device that shows a `KD1-` code: an updated
/// new device answers with an X25519 key and opens the v1 package.
#[tokio::test(flavor = "multi_thread")]
async fn an_updated_new_device_reads_an_older_devices_kd1_code() {
    let server = ServerProcess::start(900);
    let dirs = tempfile::tempdir().unwrap();
    let e = existing(
        &server,
        &Home::at(dirs.path().join("e")),
        "kd1b@example.com",
    )
    .await;
    let new_home = Home::at(dirs.path().join("n"));

    // What an older E shows for its slot: the v1 mode-B offer.
    let slot = e.open_device_link().await.unwrap();
    let kd1 = DeviceLinkOffer::B(
        DeviceLinkOfferB::new(
            slot.link_id,
            device::generate_qr_nonce(),
            &device::canonical_server_url(&server.url).unwrap(),
        )
        .unwrap(),
    )
    .to_qr_text();
    assert!(kd1.starts_with("KD1-"));
    let pending = DeviceLinkNew::mode_b(&kd1, "new-device", DeviceKind::Cli)
        .await
        .unwrap();
    let n_words = pending.words();
    let claim = tokio::spawn(async move { pending.claim().await });
    let old_slot = e.device_link_slot(&kd1).unwrap();
    let state = ready_offer(&e, &old_slot).await;
    assert!(matches!(state.pk_n(), Some(DeviceLinkPublicKey::V1(_))));
    assert_eq!(state.words.as_deref(), Some(n_words.as_str()));
    e.approve_device_link_b(&old_slot, &state).await.unwrap();
    let received = claim.await.unwrap().unwrap();
    assert_eq!(received.version(), 1);
    let n = finish_new(&server, "kd1b@example.com", received, &new_home).await;
    assert!(n.devices().await.unwrap().devices.iter().any(|d| d.current));
}

/// Mode B v2: a package altered on the server does not open on N.
#[tokio::test(flavor = "multi_thread")]
async fn a_tampered_v2_package_does_not_open() {
    let mut server = ServerProcess::start(900);
    let dirs = tempfile::tempdir().unwrap();
    let e = existing(
        &server,
        &Home::at(dirs.path().join("e")),
        "flip@example.com",
    )
    .await;
    let slot = e.open_device_link().await.unwrap();
    let pending = DeviceLinkNew::mode_b(&slot.qr_text, "new-device", DeviceKind::Cli)
        .await
        .unwrap();
    let state = ready_offer(&e, &slot).await;
    e.approve_device_link_b(&slot, &state).await.unwrap();
    let link_text = slot.link_id.to_string();
    with_db(&mut server, move |pool| async move {
        let mut blob: Vec<u8> =
            sqlx::query_scalar("SELECT payload_blob FROM device_links WHERE link_id = $1")
                .bind(&link_text)
                .fetch_one(&pool)
                .await
                .expect("payload");
        assert_eq!(&blob[..2], &[0x02, 0x22], "a v2 package");
        let last = blob.len() - 1;
        blob[last] ^= 1;
        sqlx::query("UPDATE device_links SET payload_blob = $1 WHERE link_id = $2")
            .bind(blob)
            .bind(link_text)
            .execute(&pool)
            .await
            .expect("tamper");
    })
    .await;
    match pending.claim().await {
        Err(klav_client::ClientError::Crypto(CryptoError::Decryption)) => {}
        Err(other) => panic!("wrong error: {other}"),
        Ok(_) => panic!("a tampered package opened"),
    }
}
