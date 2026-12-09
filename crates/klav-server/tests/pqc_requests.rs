//! ADR 0057 layer 08 on the server: secret-request proposals (`0x25`) in
//! v1 or v2, each with its own bounds, and what `/v1/agent/me` tells an
//! agent before it seals anything for the person's devices (the account's
//! v2 identity and the oldest active device's format version). Sealed
//! Postgres statements (`0x29`) in v2 are in `pg_guard.rs`, beside v1.
//! Runs on SQLite, and on Postgres with `KLAV_TEST_DATABASE_URL`.

mod common;

use common::TestServer;
use common::agent::TestAgent;
use common::client::Session;
use klav_core::crypto::agent::{MAX_SECRET_REQUEST_BLOB_LEN, SECRET_REQUEST_BLOB_OVERHEAD};
use klav_core::crypto::v2::{self, MAX_SECRET_REQUEST_V2_BLOB_LEN, SECRET_REQUEST_V2_OVERHEAD};
use klav_core::ids::SecretRequestId;
use klav_core::policy::{Effect, Permission, Policy, Rule};
use klav_core::secret_request::SecretRequestMode;
use klav_proto::Blob;
use klav_proto::agent::{AgentFormats, AgentMe};
use klav_proto::auth::PublishIdentityV2;
use klav_proto::secret_request::CreateSecretRequest;
use reqwest::{Method, StatusCode};
use serde_json::json;

/// An account with one active agent, and another device of the account.
async fn world() -> (TestServer, Session, TestAgent, Session) {
    let server = TestServer::start().await;
    let creds = server.signup("ana@example.com", "pw").await;
    let ana = server.login(&creds, "laptop").await;
    let phone = server.login(&creds, "phone").await;
    let vault = server.create_vault(&ana).await;
    let project = server.create_project(&ana, &vault).await;
    let agent = TestAgent::new();
    server
        .register_agent_ok(&agent, "ana@example.com", "claude")
        .await;
    let policy = Policy {
        rules: vec![Rule::new(Permission::Inject, Effect::Allow)],
        expires_at: None,
    };
    let grant = TestServer::build_grant(&ana, &agent, 1, policy, &[(&vault, &project)]);
    assert_eq!(
        server.post_grant(&ana, &agent, &grant).await.status(),
        StatusCode::OK
    );
    (server, ana, agent, phone)
}

/// A blob with the shape of a proposal: `version ‖ 0x25` and `len` bytes
/// in all. The server never opens it.
fn proposal(version: u8, len: usize) -> Vec<u8> {
    let mut blob = vec![version, 0x25];
    blob.resize(len, 0x5a);
    blob
}

async fn create(server: &TestServer, agent: &TestAgent, blob: Vec<u8>) -> StatusCode {
    let body = CreateSecretRequest {
        id: SecretRequestId::generate(),
        mode: SecretRequestMode::Create,
        target_item_id: None,
        reason: "deploy needs the Stripe key".into(),
        proposal_digest: Blob::new(vec![7; 32]),
        proposal_blob: Blob::new(blob),
        sandbox: None,
    };
    server
        .agent_call(
            agent,
            Method::POST,
            "/v1/agent/secret-requests",
            Some(&serde_json::to_value(&body).expect("json")),
        )
        .await
        .status()
}

async fn formats(server: &TestServer, agent: &TestAgent) -> AgentFormats {
    let me: AgentMe = server
        .agent_call(agent, Method::GET, "/v1/agent/me", None)
        .await
        .json()
        .await
        .expect("me");
    me.formats.expect("this server tracks formats")
}

#[tokio::test]
async fn proposals_are_taken_in_v1_or_v2_each_within_its_own_bounds() {
    let (server, _ana, agent, _) = world().await;
    assert_eq!(MAX_SECRET_REQUEST_BLOB_LEN, 8192);
    assert_eq!(MAX_SECRET_REQUEST_V2_BLOB_LEN, 9280);
    // Out of bounds for their version, another version or another kind:
    // each is `400`, and none counts toward the pending cap.
    let mut kind = proposal(2, 2000);
    kind[1] = 0x29;
    for (what, blob) in [
        (
            "v1, 8193 bytes",
            proposal(1, MAX_SECRET_REQUEST_BLOB_LEN + 1),
        ),
        (
            "v2, 9281 bytes",
            proposal(2, MAX_SECRET_REQUEST_V2_BLOB_LEN + 1),
        ),
        (
            "v1, no ciphertext",
            proposal(1, SECRET_REQUEST_BLOB_OVERHEAD),
        ),
        ("v2, no ciphertext", proposal(2, SECRET_REQUEST_V2_OVERHEAD)),
        ("v2 header, a v1 size", proposal(2, 500)),
        (
            "v1 header, a v2 size",
            proposal(1, MAX_SECRET_REQUEST_V2_BLOB_LEN),
        ),
        ("version 3", proposal(3, 2000)),
        ("version 0", proposal(0, 2000)),
        ("another kind", kind),
        ("a bare header", vec![0x02, 0x25]),
    ] {
        assert_eq!(
            create(&server, &agent, blob).await,
            StatusCode::BAD_REQUEST,
            "{what}"
        );
    }
    // The bounds of each version, inclusive.
    for (what, blob) in [
        ("v1, 8192 bytes", proposal(1, MAX_SECRET_REQUEST_BLOB_LEN)),
        (
            "v2, 9280 bytes",
            proposal(2, MAX_SECRET_REQUEST_V2_BLOB_LEN),
        ),
        (
            "v1, one byte",
            proposal(1, SECRET_REQUEST_BLOB_OVERHEAD + 1),
        ),
        ("v2, one byte", proposal(2, SECRET_REQUEST_V2_OVERHEAD + 1)),
    ] {
        assert_eq!(
            create(&server, &agent, blob).await,
            StatusCode::ACCEPTED,
            "{what}"
        );
    }
}

#[tokio::test]
async fn an_agent_learns_the_accounts_v2_identity_and_its_devices_floor() {
    let (server, ana, agent, phone) = world().await;
    // Nothing published, devices on format 1: v1 for everyone.
    let f = formats(&server, &agent).await;
    assert!(
        f.account_public_identity_v2.is_none() && f.account_public_identity_v2_signature.is_none()
    );
    assert_eq!(f.oldest_device_format_version, 1);
    assert!(!f.devices_read_v2());

    // The account's v2 identity, as a device publishes it.
    let v2 = ana.identity.v2();
    let sig =
        v2::sign_identity_v2(&ana.identity, ana.account_id.as_bytes(), v2.public()).expect("sign");
    let published = PublishIdentityV2 {
        public_identity_v2: Blob::new(v2.public().encode()),
        signature: Blob::new(sig.to_bytes().to_vec()),
    };
    let res = server
        .put_auth(&ana, "/v1/account/identity-v2")
        .json(&published)
        .send()
        .await
        .expect("request");
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    let f = formats(&server, &agent).await;
    assert_eq!(
        f.account_public_identity_v2.as_ref(),
        Some(&published.public_identity_v2)
    );
    assert_eq!(
        f.account_public_identity_v2_signature.as_ref(),
        Some(&published.signature)
    );
    assert!(!f.devices_read_v2(), "the device still reads only v1");

    // The floor is the oldest active device's: the phone on 1 keeps it at
    // 1, and it rises once both report 2.
    let report = |s: &Session| {
        server
            .put_auth(s, "/v1/devices/current/format")
            .json(&json!({"format_version": 2}))
            .send()
    };
    assert_eq!(
        report(&ana).await.expect("request").status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        formats(&server, &agent).await.oldest_device_format_version,
        1
    );
    assert_eq!(
        report(&phone).await.expect("request").status(),
        StatusCode::NO_CONTENT
    );
    let f = formats(&server, &agent).await;
    assert_eq!(f.oldest_device_format_version, 2);
    assert!(f.devices_read_v2());
}

/// A3 of layer 11's review: after the cutover (the account's format
/// version floor at 2) nothing new is sealed with a classical key, so a
/// proposal in v1 is refused (`400`) and one in v2 is still taken.
#[tokio::test]
async fn after_the_cutover_a_v1_proposal_is_refused() {
    let (server, ana, agent, _) = world().await;
    let db = server.raw_db().await;
    sqlx::query("UPDATE accounts SET format_version_floor = 2 WHERE id = $1")
        .bind(ana.account_id.to_string())
        .execute(&db)
        .await
        .expect("floor");
    assert_eq!(
        create(
            &server,
            &agent,
            proposal(1, SECRET_REQUEST_BLOB_OVERHEAD + 1)
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        create(&server, &agent, proposal(2, SECRET_REQUEST_V2_OVERHEAD + 1)).await,
        StatusCode::ACCEPTED
    );
}
