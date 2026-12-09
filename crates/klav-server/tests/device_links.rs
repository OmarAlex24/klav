//! Device-link relay slots, abuse limits, login provenance, audit and push
//! (ADR 0029), against the real server and real `klav-core` formats.

mod common;

use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use common::TestServer;
use common::client::Session;
use data_encoding::BASE64;
use klav_core::crypto::device::{
    self, ApprovedBy, DeviceLinkKeyPair, DeviceLinkOffer, DeviceLinkOfferA, DeviceLinkOfferB,
    DeviceLinkPayload, FetchKey, LinkId, seal_device_link_payload, sign_device_link,
};
use klav_core::crypto::secret_key::SecretKey;
use klav_core::crypto::sign;
use klav_core::crypto::v2::{
    self, DeviceLinkOfferAV2, DeviceLinkOfferV2, MAX_LINK_PAYLOAD_V2_BLOB_LEN, XWingKeyPair,
};
use klav_proto::Blob;
use klav_proto::audit::AuditEvent;
use klav_proto::auth::{DeviceInfo, DeviceKind, DeviceList, LoginFinishResponse};
use klav_proto::link::{
    LinkClaimRequest, LinkClaimResponse, LinkOfferRequest, LinkPayloadRequest, LinkState,
    OpenLinkRequest,
};
use klav_server::ApnsConfig;
use serde_json::{Value, json};
use sqlx::Row;
use tokio::sync::mpsc;

struct Fixture {
    recipient: DeviceLinkKeyPair,
    fetch: [u8; 32],
    offer: DeviceLinkOffer,
    link_id: LinkId,
}

fn now_u64() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_millis() as u64
}

fn fixture(mode: char, server: &str) -> Fixture {
    let recipient = DeviceLinkKeyPair::generate();
    let fetch = [0x42; 32];
    let key = FetchKey::from_bytes(fetch);
    let (link_id, offer) = if mode == 'a' {
        let link_id = device::link_id_from_fetch_key(&key);
        (
            link_id,
            DeviceLinkOffer::A(
                DeviceLinkOfferA::for_server(link_id, *recipient.public_key(), server)
                    .expect("mode A offer"),
            ),
        )
    } else {
        let link_id = LinkId::generate();
        (
            link_id,
            DeviceLinkOffer::B(
                DeviceLinkOfferB::new(link_id, [7; 16], server).expect("mode B offer"),
            ),
        )
    };
    Fixture {
        recipient,
        fetch,
        offer,
        link_id,
    }
}

fn claim_hash(fetch: [u8; 32]) -> Vec<u8> {
    device::link_id_from_fetch_key(&FetchKey::from_bytes(fetch))
        .as_bytes()
        .to_vec()
}

fn claim(fixture: &Fixture, wait_secs: Option<u64>) -> LinkClaimRequest {
    LinkClaimRequest {
        link_id: fixture.link_id,
        fetch_key: fixture.fetch.as_slice().into(),
        wait_secs,
        pk_n: None,
    }
}

fn payload(
    server: &TestServer,
    e: &Session,
    creds: &common::client::Credentials,
    f: &Fixture,
) -> LinkPayloadRequest {
    let issued = now_u64();
    let signature = sign_device_link(
        &e.identity,
        creds.account_id,
        f.link_id,
        f.recipient.public_key(),
        e.device_id,
        &server.base,
        issued,
    )
    .expect("signature");
    let secret = SecretKey::parse(&creds.secret_key_text).expect("secret key");
    let package = DeviceLinkPayload::new(
        f.link_id,
        &server.base,
        creds.email.clone(),
        creds.account_id,
        secret,
        ApprovedBy::new(e.device_id, "existing device".into()).expect("approver"),
        issued,
        issued + 300_000,
        signature,
    )
    .expect("payload");
    let blob = seal_device_link_payload(&package, f.recipient.public_key(), &f.offer)
        .expect("sealed payload");
    LinkPayloadRequest {
        blob: blob.into(),
        signature: signature.to_bytes().as_slice().into(),
        pk_n: f.recipient.public_key().as_slice().into(),
        issued_at_ms: issued,
        approved_by_device_id: e.device_id,
        server: server.base.clone(),
    }
}

async fn open_b(server: &TestServer, e: &Session, link_id: LinkId) -> StatusCode {
    server
        .post_auth(e, "/v1/links")
        .json(&OpenLinkRequest { link_id })
        .send()
        .await
        .expect("request")
        .status()
}

async fn offer_b(server: &TestServer, f: &Fixture, name: &str) -> StatusCode {
    server
        .post_json(
            &format!("/v1/links/{}/offer", f.link_id),
            &LinkOfferRequest {
                pk_n: f.recipient.public_key().as_slice().into(),
                claim_hash: claim_hash(f.fetch).into(),
                device_name: name.into(),
                device_kind: DeviceKind::Other,
            },
        )
        .await
        .status()
}

async fn put_payload(
    server: &TestServer,
    e: &Session,
    link_id: LinkId,
    body: &LinkPayloadRequest,
) -> StatusCode {
    server
        .put_auth(e, &format!("/v1/links/{link_id}/payload"))
        .json(body)
        .send()
        .await
        .expect("request")
        .status()
}

#[tokio::test]
async fn mode_a_long_poll_relay_wakes_and_hands_over_once() {
    let server = TestServer::start().await;
    let creds = server.signup("ana@example.com", "pw").await;
    let e = server.login(&creds, "existing").await;
    let f = fixture('a', &server.base);

    let http = server.http.clone();
    let url = server.url("/v1/links/claim");
    let body = claim(&f, Some(60));
    let claim_task = tokio::spawn(async move {
        http.post(url)
            .json(&body)
            .send()
            .await
            .expect("claim request")
    });

    let mut state: Option<LinkState> = None;
    for _ in 0..30 {
        let res = server
            .get_auth(&e, &format!("/v1/links/{}", f.link_id))
            .send()
            .await
            .expect("state");
        if res.status() == StatusCode::OK {
            let current: LinkState = res.json().await.expect("state body");
            if current.waiting {
                state = Some(current);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let state = state.expect("N is waiting");
    assert!(state.waiting);
    assert_eq!(state.same_network, Some(true));
    assert!(!state.payload_ready);

    let package = payload(&server, &e, &creds, &f);
    assert_eq!(
        put_payload(&server, &e, f.link_id, &package).await,
        StatusCode::CREATED
    );
    let res = tokio::time::timeout(Duration::from_secs(5), claim_task)
        .await
        .expect("claim wakes immediately")
        .expect("claim task");
    assert_eq!(res.status(), StatusCode::OK);
    let got: LinkClaimResponse = res.json().await.expect("claim body");
    assert_eq!(got.blob.as_bytes(), package.blob.as_bytes());

    let second = server
        .post_json("/v1/links/claim", &claim(&f, Some(0)))
        .await;
    assert_eq!(second.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn mode_b_offer_payload_and_claim_are_single_use() {
    let server = TestServer::start().await;
    let creds = server.signup("bea@example.com", "pw").await;
    let e = server.login(&creds, "existing").await;
    let f = fixture('b', &server.base);

    assert_eq!(open_b(&server, &e, f.link_id).await, StatusCode::CREATED);
    assert_eq!(
        offer_b(&server, &f, "new tablet").await,
        StatusCode::CREATED
    );
    assert_eq!(
        offer_b(&server, &f, "new tablet").await,
        StatusCode::CONFLICT
    );

    let state: LinkState = server
        .get_auth(&e, &format!("/v1/links/{}", f.link_id))
        .send()
        .await
        .expect("state")
        .json()
        .await
        .expect("state body");
    let offer = state.offer.expect("offer");
    assert_eq!(offer.device_name, "new tablet");
    assert_eq!(offer.pk_n.as_bytes(), f.recipient.public_key());
    assert_eq!(state.same_network, Some(true));

    let package = payload(&server, &e, &creds, &f);
    assert_eq!(
        put_payload(&server, &e, f.link_id, &package).await,
        StatusCode::CREATED
    );
    assert_eq!(
        put_payload(&server, &e, f.link_id, &package).await,
        StatusCode::CONFLICT
    );

    let got = server
        .post_json("/v1/links/claim", &claim(&f, Some(0)))
        .await;
    assert_eq!(got.status(), StatusCode::OK);
    let got: LinkClaimResponse = got.json().await.expect("claim body");
    assert_eq!(got.blob.as_bytes(), package.blob.as_bytes());
    let second = server
        .post_json("/v1/links/claim", &claim(&f, Some(0)))
        .await;
    assert_eq!(second.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn wrong_fetch_keys_close_the_slot_after_five_attempts() {
    let server = TestServer::start().await;
    let creds = server.signup("cinco@example.com", "pw").await;
    let e = server.login(&creds, "existing").await;
    let f = fixture('b', &server.base);
    assert_eq!(open_b(&server, &e, f.link_id).await, StatusCode::CREATED);
    assert_eq!(offer_b(&server, &f, "new").await, StatusCode::CREATED);

    let mut wrong = f.fetch;
    wrong[0] ^= 1;
    for _ in 0..5 {
        let bad = server
            .post_json(
                "/v1/links/claim",
                &LinkClaimRequest {
                    link_id: f.link_id,
                    fetch_key: wrong.as_slice().into(),
                    wait_secs: Some(0),
                    pk_n: None,
                },
            )
            .await;
        assert_eq!(bad.status(), StatusCode::NOT_FOUND);
    }
    let db = server.raw_db().await;
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM device_links WHERE link_id = $1")
        .bind(f.link_id.to_string())
        .fetch_one(&db)
        .await
        .expect("count");
    assert_eq!(rows, 0, "the fifth wrong key closes the slot");
}

#[tokio::test]
async fn expired_slots_are_gone_and_accounts_have_at_most_three_open() {
    let server = TestServer::start().await;
    let creds = server.signup("cap@example.com", "pw").await;
    let e = server.login(&creds, "existing").await;
    let expired = fixture('b', &server.base);
    assert_eq!(
        open_b(&server, &e, expired.link_id).await,
        StatusCode::CREATED
    );
    let db = server.raw_db().await;
    sqlx::query("UPDATE device_links SET expires_at = 1 WHERE link_id = $1")
        .bind(expired.link_id.to_string())
        .execute(&db)
        .await
        .expect("expire");
    assert_eq!(
        server
            .get_auth(&e, &format!("/v1/links/{}", expired.link_id))
            .send()
            .await
            .expect("state")
            .status(),
        StatusCode::NOT_FOUND
    );

    // The expired row does not count as open; three live rows do.
    let mut ids = Vec::new();
    for _ in 0..3 {
        let f = fixture('b', &server.base);
        assert_eq!(open_b(&server, &e, f.link_id).await, StatusCode::CREATED);
        ids.push(f.link_id);
    }
    assert_eq!(
        open_b(&server, &e, LinkId::generate()).await,
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn bad_signature_and_wrong_account_are_rejected() {
    let server = TestServer::start().await;
    let creds = server.signup("owner@example.com", "pw").await;
    let other_creds = server.signup("other@example.com", "pw").await;
    let e = server.login(&creds, "existing").await;
    let other = server.login(&other_creds, "other").await;
    let f = fixture('b', &server.base);
    assert_eq!(open_b(&server, &e, f.link_id).await, StatusCode::CREATED);
    assert_eq!(offer_b(&server, &f, "new").await, StatusCode::CREATED);

    assert_eq!(
        server
            .get_auth(&other, &format!("/v1/links/{}", f.link_id))
            .send()
            .await
            .expect("state")
            .status(),
        StatusCode::NOT_FOUND
    );
    let mut bad = payload(&server, &e, &creds, &f);
    let mut bytes = bad.signature.into_bytes();
    bytes[0] ^= 1;
    bad.signature = Blob::new(bytes);
    assert_eq!(
        put_payload(&server, &e, f.link_id, &bad).await,
        StatusCode::BAD_REQUEST
    );

    let other_payload = payload(&server, &other, &other_creds, &f);
    assert_eq!(
        put_payload(&server, &other, f.link_id, &other_payload).await,
        StatusCode::NOT_FOUND
    );
    let good = payload(&server, &e, &creds, &f);
    assert_eq!(
        put_payload(&server, &e, f.link_id, &good).await,
        StatusCode::CREATED
    );
}

async fn mock_apns(
    dir: &std::path::Path,
) -> (
    ApnsConfig,
    mpsc::UnboundedReceiver<(String, HeaderMap, Value)>,
) {
    let (tx, rx) = mpsc::unbounded_channel();
    async fn receive(
        State(tx): State<mpsc::UnboundedSender<(String, HeaderMap, Value)>>,
        Path(token): Path<String>,
        headers: HeaderMap,
        body: String,
    ) -> StatusCode {
        let _ = tx.send((
            token,
            headers,
            serde_json::from_str(&body).expect("push json"),
        ));
        StatusCode::OK
    }
    let app = Router::new()
        .route("/3/device/{token}", post(receive))
        .with_state(tx);
    let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("bind mock apns");
    let addr = listener.local_addr().expect("mock apns addr");
    tokio::spawn(async move { axum::serve(listener, app).await.expect("mock apns") });
    let key = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
        .expect("apns key");
    let path = dir.join("key.p8");
    std::fs::write(
        &path,
        format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            BASE64.encode(key.as_ref())
        ),
    )
    .expect("write apns key");
    (
        ApnsConfig {
            key_path: Some(path),
            key: None,
            key_id: "KEY1234567".into(),
            team_id: "TEAM123456".into(),
            topic: "dev.klav.ios".into(),
            endpoint_override: Some(format!("http://{addr}")),
        },
        rx,
    )
}

#[tokio::test]
async fn login_finish_consumes_link_and_records_provenance_audit_and_push() {
    let keys = tempfile::tempdir().expect("tempdir");
    let (apns, mut rx) = mock_apns(keys.path()).await;
    let server = TestServer::start_with(|c| c.push.apns = Some(apns)).await;
    let creds = server.signup("linked@example.com", "pw").await;
    let e = server.login(&creds, "existing").await;
    server
        .put_auth(&e, "/v1/devices/current/push")
        .json(&json!({"token": "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90", "environment": "sandbox"}))
        .send()
        .await
        .expect("push registration");
    let f = fixture('b', &server.base);
    assert_eq!(open_b(&server, &e, f.link_id).await, StatusCode::CREATED);
    assert_eq!(
        offer_b(&server, &f, "new tablet").await,
        StatusCode::CREATED
    );
    let package = payload(&server, &e, &creds, &f);
    assert_eq!(
        put_payload(&server, &e, f.link_id, &package).await,
        StatusCode::CREATED
    );
    assert_eq!(
        server
            .post_json("/v1/links/claim", &claim(&f, Some(0)))
            .await
            .status(),
        StatusCode::OK
    );

    let (res, _) = server
        .login_raw_link(
            &creds,
            "pw",
            DeviceInfo {
                id: None,
                name: "new tablet".into(),
                kind: DeviceKind::Other,
            },
            Some(f.link_id),
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let login: LoginFinishResponse = res.json().await.expect("login body");
    let new_device = login.device_id;

    let devices: DeviceList = server
        .get_auth(&e, "/v1/devices")
        .send()
        .await
        .expect("devices")
        .json()
        .await
        .expect("devices body");
    let added = devices
        .devices
        .iter()
        .find(|d| d.id == new_device)
        .expect("new device");
    assert_eq!(added.added_from_device_id, Some(e.device_id));
    assert_eq!(added.added_from_device_name.as_deref(), Some("existing"));

    let db = server.raw_db().await;
    let row = sqlx::query("SELECT event FROM audit_events WHERE action = 'device.linked'")
        .fetch_one(&db)
        .await
        .expect("device.linked event");
    let bytes: Vec<u8> = row.try_get("event").unwrap();
    let event: AuditEvent = serde_json::from_slice(&bytes).expect("audit event");
    assert_eq!(event.device_id, Some(new_device));
    assert_eq!(event.new_device_id, Some(new_device));
    assert_eq!(event.approved_by_device_id, Some(e.device_id));
    assert_eq!(event.link_id, Some(f.link_id));
    let signature = event.account_signature.expect("account signature");
    assert_eq!(signature.as_bytes(), package.signature.as_bytes());
    let signed = event.signed.expect("signed tuple");
    let mut pk_n = [0u8; 32];
    pk_n.copy_from_slice(package.pk_n.as_bytes());
    let issued = package.issued_at_ms.to_be_bytes();
    let expected = sign::signed_message(
        device::LABEL_DEVICE_LINK_SIGNATURE,
        &[
            creds.account_id.as_bytes(),
            f.link_id.as_bytes(),
            &pk_n,
            e.device_id.as_bytes(),
            server.base.as_bytes(),
            &issued,
        ],
    )
    .expect("signed message");
    assert_eq!(signed.as_bytes(), expected.as_slice());

    let (_token, _headers, push) = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("device push")
        .expect("push channel");
    assert_eq!(
        push["klav"],
        json!({"type": "device", "id": new_device.to_string()})
    );

    let (replay, _) = server
        .login_raw_link(
            &creds,
            "pw",
            DeviceInfo {
                id: None,
                name: "replay".into(),
                kind: DeviceKind::Other,
            },
            Some(f.link_id),
        )
        .await;
    assert_eq!(replay.status(), StatusCode::NOT_FOUND);
    let linked: Option<String> =
        sqlx::query_scalar("SELECT linked_device_id FROM device_links WHERE link_id = $1")
            .bind(f.link_id.to_string())
            .fetch_optional(&db)
            .await
            .expect("link row");
    assert_eq!(linked.as_deref(), Some(new_device.to_string().as_str()));
}

// ------------------------------------------------------------------ v2 --

/// A v2 link (ADR 0057 §4.1): an X-Wing key and a `KD2-` offer.
struct FixtureV2 {
    recipient: XWingKeyPair,
    fetch: [u8; 32],
    offer: DeviceLinkOfferV2,
    link_id: LinkId,
}

fn fixture_v2(mode: char, server: &str, fetch: [u8; 32]) -> FixtureV2 {
    let recipient = XWingKeyPair::generate();
    let (link_id, offer) = if mode == 'a' {
        let link_id = device::link_id_from_fetch_key(&FetchKey::from_bytes(fetch));
        (
            link_id,
            DeviceLinkOfferV2::A(
                DeviceLinkOfferAV2::for_server(link_id, recipient.public_key(), server)
                    .expect("mode A v2 offer"),
            ),
        )
    } else {
        let link_id = LinkId::generate();
        (
            link_id,
            DeviceLinkOfferV2::B(
                DeviceLinkOfferB::new(link_id, [7; 16], server).expect("mode B v2 offer"),
            ),
        )
    };
    FixtureV2 {
        recipient,
        fetch,
        offer,
        link_id,
    }
}

fn claim_v2(f: &FixtureV2, fetch: [u8; 32], pk_n: Option<&[u8]>) -> LinkClaimRequest {
    LinkClaimRequest {
        link_id: f.link_id,
        fetch_key: fetch.as_slice().into(),
        wait_secs: Some(0),
        pk_n: pk_n.map(|k| k.to_vec().into()),
    }
}

/// E's v2 package for `f`, sealed and signed for `pk_n` (N's key unless a
/// test swaps it).
fn payload_v2(
    server: &TestServer,
    e: &Session,
    creds: &common::client::Credentials,
    f: &FixtureV2,
) -> LinkPayloadRequest {
    let issued = now_u64();
    let pk_n = f.recipient.public_key();
    let signature = v2::sign_device_link_v2(
        &e.identity,
        creds.account_id,
        f.link_id,
        pk_n,
        e.device_id,
        &server.base,
        issued,
    )
    .expect("signature");
    let package = DeviceLinkPayload::new(
        f.link_id,
        &server.base,
        creds.email.clone(),
        creds.account_id,
        SecretKey::parse(&creds.secret_key_text).expect("secret key"),
        ApprovedBy::new(e.device_id, "existing device".into()).expect("approver"),
        issued,
        issued + 300_000,
        signature,
    )
    .expect("payload");
    let blob = v2::seal_device_link_payload_v2(&package, pk_n, &f.offer).expect("sealed payload");
    LinkPayloadRequest {
        blob: blob.into(),
        signature: signature.to_bytes().as_slice().into(),
        pk_n: pk_n.as_slice().into(),
        issued_at_ms: issued,
        approved_by_device_id: e.device_id,
        server: server.base.clone(),
    }
}

async fn link_state(
    server: &TestServer,
    e: &Session,
    link_id: LinkId,
) -> (StatusCode, Option<LinkState>) {
    let res = server
        .get_auth(e, &format!("/v1/links/{link_id}"))
        .send()
        .await
        .expect("state");
    let status = res.status();
    let body = if status == StatusCode::OK {
        Some(res.json().await.expect("state body"))
    } else {
        None
    };
    (status, body)
}

async fn stored_pk_n(server: &TestServer, link_id: LinkId) -> Option<Vec<u8>> {
    let db = server.raw_db().await;
    sqlx::query_scalar("SELECT offer_pk_n FROM device_links WHERE link_id = $1")
        .bind(link_id.to_string())
        .fetch_optional(&db)
        .await
        .expect("slot row")
        .flatten()
}

#[tokio::test]
async fn mode_a_v2_key_upload_needs_the_fetch_key_and_is_write_once() {
    let server = TestServer::start().await;
    let creds = server.signup("kd2@example.com", "pw").await;
    let e = server.login(&creds, "existing").await;
    let f = fixture_v2('a', &server.base, [0x51; 32]);
    let pk_n = f.recipient.public_key().as_slice();
    let bystander_key = XWingKeyPair::generate();
    let bystander_pk = bystander_key.public_key().as_slice();
    let mut wrong_fetch = f.fetch;
    wrong_fetch[0] ^= 1;

    // A bystander who photographed the QR code knows `link_id`, the
    // commitment and the server digest, not the fetch key: it can neither
    // open the slot with its own key nor write one into it.
    let res = server
        .post_json(
            "/v1/links/claim",
            &claim_v2(&f, wrong_fetch, Some(bystander_pk)),
        )
        .await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        link_state(&server, &e, f.link_id).await.0,
        StatusCode::NOT_FOUND
    );

    // N opens its slot with its key in a claim the fetch key authenticates.
    let res = server
        .post_json("/v1/links/claim", &claim_v2(&f, f.fetch, Some(pk_n)))
        .await;
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    let (_, state) = link_state(&server, &e, f.link_id).await;
    let state = state.expect("state");
    assert_eq!(state.pk_n.expect("uploaded key").as_bytes(), pk_n);
    assert!(state.offer.is_none());
    // E's check against the scanned code passes for N's key.
    let DeviceLinkOfferV2::A(offer_a) = &f.offer else {
        unreachable!()
    };
    offer_a
        .check_pk_n(f.recipient.public_key())
        .expect("committed key");

    // The bystander, again, cannot overwrite it.
    let res = server
        .post_json(
            "/v1/links/claim",
            &claim_v2(&f, wrong_fetch, Some(bystander_pk)),
        )
        .await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    assert_eq!(stored_pk_n(&server, f.link_id).await.as_deref(), Some(pk_n));

    // N's own retries carry the same key: fine. Another key, even with the
    // fetch key, is a conflict, and the first key stays.
    let res = server
        .post_json("/v1/links/claim", &claim_v2(&f, f.fetch, Some(pk_n)))
        .await;
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    let res = server
        .post_json(
            "/v1/links/claim",
            &claim_v2(&f, f.fetch, Some(bystander_pk)),
        )
        .await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    assert_eq!(stored_pk_n(&server, f.link_id).await.as_deref(), Some(pk_n));
    // A claim without the key just waits.
    let res = server
        .post_json("/v1/links/claim", &claim_v2(&f, f.fetch, None))
        .await;
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    // A 32-byte key is not a mode-A upload.
    let res = server
        .post_json("/v1/links/claim", &claim_v2(&f, f.fetch, Some(&[9; 32])))
        .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    // E: a v1 package (32-byte key) for this v2 slot, or a v2 package for
    // another key, is refused; the one for N's key is accepted.
    let v1 = fixture('a', &server.base);
    let mut v1_package = payload(&server, &e, &creds, &v1);
    assert_eq!(
        put_payload(&server, &e, f.link_id, &v1_package).await,
        StatusCode::BAD_REQUEST
    );
    v1_package.pk_n = pk_n.to_vec().into();
    assert_eq!(
        put_payload(&server, &e, f.link_id, &v1_package).await,
        StatusCode::BAD_REQUEST,
        "a v1 package with a v2 key"
    );
    let swapped = FixtureV2 {
        recipient: XWingKeyPair::generate(),
        fetch: f.fetch,
        offer: f.offer.clone(),
        link_id: f.link_id,
    };
    let DeviceLinkOfferV2::A(offer_a) = &f.offer else {
        unreachable!()
    };
    let swapped_offer = DeviceLinkOfferV2::A(
        DeviceLinkOfferAV2::for_server(f.link_id, swapped.recipient.public_key(), &server.base)
            .expect("offer"),
    );
    assert!(offer_a.check_pk_n(swapped.recipient.public_key()).is_err());
    let swapped = FixtureV2 {
        offer: swapped_offer,
        ..swapped
    };
    assert_eq!(
        put_payload(
            &server,
            &e,
            f.link_id,
            &payload_v2(&server, &e, &creds, &swapped)
        )
        .await,
        StatusCode::BAD_REQUEST,
        "a package for a key N did not upload"
    );
    let package = payload_v2(&server, &e, &creds, &f);
    assert_eq!(
        put_payload(&server, &e, f.link_id, &package).await,
        StatusCode::CREATED
    );
    // Once the package is there, no key changes.
    let res = server
        .post_json(
            "/v1/links/claim",
            &claim_v2(&f, f.fetch, Some(bystander_pk)),
        )
        .await;
    assert_eq!(res.status(), StatusCode::CONFLICT);

    let got = server
        .post_json("/v1/links/claim", &claim_v2(&f, f.fetch, Some(pk_n)))
        .await;
    assert_eq!(got.status(), StatusCode::OK);
    let got: LinkClaimResponse = got.json().await.expect("claim body");
    let opened = v2::open_device_link_payload_v2(
        &f.recipient,
        &f.offer,
        got.blob.as_bytes(),
        &server.base,
        now_u64(),
    )
    .expect("v2 package opens");
    v2::verify_device_link_payload_v2(&opened, e.identity.public(), f.recipient.public_key())
        .expect("v2 signature");
}

#[tokio::test]
async fn concurrent_first_claims_with_the_same_key_keep_one_slot() {
    let server = TestServer::start().await;
    let creds = server.signup("race@example.com", "pw").await;
    let e = server.login(&creds, "existing").await;
    let f = fixture_v2('a', &server.base, [0x52; 32]);
    let pk_n = f.recipient.public_key().to_vec();
    let request = claim_v2(&f, f.fetch, Some(&pk_n));
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let http = server.http.clone();
        let url = server.url("/v1/links/claim");
        let request = request.clone();
        tasks.push(tokio::spawn(async move {
            http.post(url)
                .json(&request)
                .send()
                .await
                .expect("claim")
                .status()
        }));
    }
    for task in tasks {
        assert_eq!(task.await.expect("task"), StatusCode::NO_CONTENT);
    }
    let db = server.raw_db().await;
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM device_links WHERE link_id = $1")
        .bind(f.link_id.to_string())
        .fetch_one(&db)
        .await
        .expect("count");
    assert_eq!(rows, 1);
    let (_, state) = link_state(&server, &e, f.link_id).await;
    assert_eq!(
        state.expect("state").pk_n.expect("key").as_bytes(),
        pk_n.as_slice()
    );
}

#[tokio::test]
async fn mode_b_v2_offer_payload_and_claim() {
    let server = TestServer::start().await;
    let creds = server.signup("modeb2@example.com", "pw").await;
    let e = server.login(&creds, "existing").await;
    let f = fixture_v2('b', &server.base, [0x53; 32]);
    assert_eq!(open_b(&server, &e, f.link_id).await, StatusCode::CREATED);
    let offer = |pk: &[u8]| LinkOfferRequest {
        pk_n: pk.to_vec().into(),
        claim_hash: claim_hash(f.fetch).into(),
        device_name: "new phone".into(),
        device_kind: DeviceKind::Ios,
    };
    // A key that is neither 32 nor 1216 bytes.
    let res = server
        .post_json(&format!("/v1/links/{}/offer", f.link_id), &offer(&[1; 33]))
        .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let res = server
        .post_json(
            &format!("/v1/links/{}/offer", f.link_id),
            &offer(f.recipient.public_key()),
        )
        .await;
    assert_eq!(res.status(), StatusCode::CREATED);
    let (_, state) = link_state(&server, &e, f.link_id).await;
    let state = state.expect("state");
    assert_eq!(
        state.offer.expect("offer").pk_n.as_bytes(),
        f.recipient.public_key().as_slice()
    );
    assert!(state.pk_n.is_none(), "mode B's key is in the offer");

    // In mode B the key goes with the offer, never with the claim.
    let res = server
        .post_json(
            "/v1/links/claim",
            &claim_v2(&f, f.fetch, Some(f.recipient.public_key())),
        )
        .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    let package = payload_v2(&server, &e, &creds, &f);
    assert_eq!(
        put_payload(&server, &e, f.link_id, &package).await,
        StatusCode::CREATED
    );
    let got = server
        .post_json("/v1/links/claim", &claim_v2(&f, f.fetch, None))
        .await;
    assert_eq!(got.status(), StatusCode::OK);
    let got: LinkClaimResponse = got.json().await.expect("claim body");
    v2::open_device_link_payload_v2(
        &f.recipient,
        &f.offer,
        got.blob.as_bytes(),
        &server.base,
        now_u64(),
    )
    .expect("v2 package opens");
}

#[tokio::test]
async fn payloads_of_the_other_version_bad_headers_and_sizes_are_refused() {
    let server = TestServer::start().await;
    let creds = server.signup("sizes@example.com", "pw").await;
    let e = server.login(&creds, "existing").await;

    // Mode B with a 32-byte offer: a v2 package (with a 1216-byte key) and
    // a v1 package with the 1216-byte key both fail; the v1 one passes.
    let f1 = fixture('b', &server.base);
    assert_eq!(open_b(&server, &e, f1.link_id).await, StatusCode::CREATED);
    assert_eq!(offer_b(&server, &f1, "old").await, StatusCode::CREATED);
    let v2_shape = fixture_v2('b', &server.base, [0x54; 32]);
    let mut v2_package = payload_v2(
        &server,
        &e,
        &creds,
        &FixtureV2 {
            link_id: f1.link_id,
            offer: DeviceLinkOfferV2::B(
                DeviceLinkOfferB::new(f1.link_id, [7; 16], &server.base).expect("offer"),
            ),
            ..v2_shape
        },
    );
    assert_eq!(
        put_payload(&server, &e, f1.link_id, &v2_package).await,
        StatusCode::BAD_REQUEST,
        "the v2 key is not the offered one"
    );
    v2_package.pk_n = f1.recipient.public_key().as_slice().into();
    assert_eq!(
        put_payload(&server, &e, f1.link_id, &v2_package).await,
        StatusCode::BAD_REQUEST,
        "a v2 package with a 32-byte key"
    );
    let mut bad_header = payload(&server, &e, &creds, &f1);
    let mut bytes = bad_header.blob.into_bytes();
    bytes[0] = 0x03;
    bad_header.blob = Blob::new(bytes);
    assert_eq!(
        put_payload(&server, &e, f1.link_id, &bad_header).await,
        StatusCode::BAD_REQUEST
    );
    let mut bad_kind = payload(&server, &e, &creds, &f1);
    let mut bytes = bad_kind.blob.into_bytes();
    bytes[1] = 0x21;
    bad_kind.blob = Blob::new(bytes);
    assert_eq!(
        put_payload(&server, &e, f1.link_id, &bad_kind).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        put_payload(&server, &e, f1.link_id, &payload(&server, &e, &creds, &f1)).await,
        StatusCode::CREATED
    );

    // Mode B v2: the largest v2 package fits the default JSON body limit;
    // one byte more is refused by size.
    let f2 = fixture_v2('b', &server.base, [0x55; 32]);
    assert_eq!(open_b(&server, &e, f2.link_id).await, StatusCode::CREATED);
    let res = server
        .post_json(
            &format!("/v1/links/{}/offer", f2.link_id),
            &LinkOfferRequest {
                pk_n: f2.recipient.public_key().as_slice().into(),
                claim_hash: claim_hash(f2.fetch).into(),
                device_name: "new".into(),
                device_kind: DeviceKind::Other,
            },
        )
        .await;
    assert_eq!(res.status(), StatusCode::CREATED);
    let mut largest = payload_v2(&server, &e, &creds, &f2);
    let mut too_big = largest.clone();
    let mut bytes = largest.blob.into_bytes();
    bytes.resize(MAX_LINK_PAYLOAD_V2_BLOB_LEN, 0x5a);
    largest.blob = Blob::new(bytes.clone());
    bytes.push(0);
    too_big.blob = Blob::new(bytes);
    assert_eq!(
        put_payload(&server, &e, f2.link_id, &too_big).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        put_payload(&server, &e, f2.link_id, &largest).await,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn login_finish_records_a_v2_link_with_the_v2_signed_message() {
    let server = TestServer::start().await;
    let creds = server.signup("linked2@example.com", "pw").await;
    let e = server.login(&creds, "existing").await;
    let f = fixture_v2('a', &server.base, [0x56; 32]);
    let pk_n = f.recipient.public_key();
    let res = server
        .post_json("/v1/links/claim", &claim_v2(&f, f.fetch, Some(pk_n)))
        .await;
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    let package = payload_v2(&server, &e, &creds, &f);
    assert_eq!(
        put_payload(&server, &e, f.link_id, &package).await,
        StatusCode::CREATED
    );
    assert_eq!(
        server
            .post_json("/v1/links/claim", &claim_v2(&f, f.fetch, Some(pk_n)))
            .await
            .status(),
        StatusCode::OK
    );
    let (res, _) = server
        .login_raw_link(
            &creds,
            "pw",
            DeviceInfo {
                id: None,
                name: "new laptop".into(),
                kind: DeviceKind::Cli,
            },
            Some(f.link_id),
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let login: LoginFinishResponse = res.json().await.expect("login body");

    let db = server.raw_db().await;
    let row = sqlx::query("SELECT event FROM audit_events WHERE action = 'device.linked'")
        .fetch_one(&db)
        .await
        .expect("device.linked event");
    let bytes: Vec<u8> = row.try_get("event").unwrap();
    let event: AuditEvent = serde_json::from_slice(&bytes).expect("audit event");
    assert_eq!(event.new_device_id, Some(login.device_id));
    assert_eq!(
        event.account_signature.expect("signature").as_bytes(),
        package.signature.as_bytes()
    );
    let expected = v2::device_link_signature_message_v2(
        creds.account_id,
        f.link_id,
        pk_n,
        e.device_id,
        &server.base,
        package.issued_at_ms,
    )
    .expect("signed message");
    assert_eq!(
        event.signed.expect("signed").as_bytes(),
        expected.as_slice()
    );
}

/// A3 of ADR 0057 layer 11's review: after the cutover (the account's
/// format version floor at 2) a new device gets the account's keys in a v2
/// package only: a v1 package is refused (`400`) and stores nothing; a v2
/// one is taken.
#[tokio::test]
async fn after_the_cutover_a_v1_package_is_refused() {
    let server = TestServer::start().await;
    let creds = server.signup("floor@example.com", "pw").await;
    let e = server.login(&creds, "existing").await;
    let res = server
        .put_auth(&e, "/v1/devices/current/format")
        .json(&serde_json::json!({ "format_version": 2 }))
        .send()
        .await
        .expect("report");
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    let db = server.raw_db().await;
    sqlx::query("UPDATE accounts SET format_version_floor = 2 WHERE id = $1")
        .bind(creds.account_id.to_string())
        .execute(&db)
        .await
        .expect("floor");

    let f1 = fixture('b', &server.base);
    assert_eq!(open_b(&server, &e, f1.link_id).await, StatusCode::CREATED);
    assert_eq!(offer_b(&server, &f1, "old").await, StatusCode::CREATED);
    assert_eq!(
        put_payload(&server, &e, f1.link_id, &payload(&server, &e, &creds, &f1)).await,
        StatusCode::BAD_REQUEST
    );
    let stored: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT payload_blob FROM device_links WHERE link_id = $1")
            .bind(f1.link_id.to_string())
            .fetch_one(&db)
            .await
            .expect("slot");
    assert!(stored.is_none());

    let f2 = fixture_v2('b', &server.base, [0x56; 32]);
    assert_eq!(open_b(&server, &e, f2.link_id).await, StatusCode::CREATED);
    let res = server
        .post_json(
            &format!("/v1/links/{}/offer", f2.link_id),
            &LinkOfferRequest {
                pk_n: f2.recipient.public_key().as_slice().into(),
                claim_hash: claim_hash(f2.fetch).into(),
                device_name: "new".into(),
                device_kind: DeviceKind::Other,
            },
        )
        .await;
    assert_eq!(res.status(), StatusCode::CREATED);
    assert_eq!(
        put_payload(
            &server,
            &e,
            f2.link_id,
            &payload_v2(&server, &e, &creds, &f2)
        )
        .await,
        StatusCode::CREATED
    );
}
