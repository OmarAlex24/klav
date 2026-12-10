//! ADR 0057 layer 07 on the server: an agent's v2 identity
//! (`PUT /v1/agent/identity-v2`, migration `0032`) and project and item
//! keys shared in v1 or v2 (`0x21`, `0x23`). Runs on SQLite, and on
//! Postgres with `KLAV_TEST_DATABASE_URL`, so migration `0032` is
//! exercised on both.

mod common;

use common::TestServer;
use common::agent::{TestAgent, now_ms};
use common::client::Session;
use common::vault::{TestProject, TestVault, login_item};
use klav_core::crypto::agent as agent_crypto;
use klav_core::crypto::identity::IdentityKeyPair;
use klav_core::crypto::keys::ItemKey;
use klav_core::crypto::v2::{self, PublicIdentityV2, ShareRecipient};
use klav_core::ids::ItemId;
use klav_core::model::item::{SealedItem, open_item};
use klav_core::policy::{Effect, Permission, Policy, Rule};
use klav_proto::Blob;
use klav_proto::agent::{
    AGENT_IDENTITY_V2_PATH, AgentInfo, AgentList, AgentMe, AgentStatus, GRANT_PAYLOAD_VERSION,
    GRANT_PAYLOAD_VERSION_ITEMS, GrantPayload, GrantedItem, GrantedProject,
};
use klav_proto::auth::PublishIdentityV2;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

/// What `agent` publishes: its derived v2 identity and the v1 key's
/// cross-signature with its ID as the subject.
fn published(agent: &TestAgent) -> PublishIdentityV2 {
    let v2 = agent.keys.v2();
    let sig = v2::sign_identity_v2(&agent.keys, agent.id.as_bytes(), v2.public()).expect("sign");
    PublishIdentityV2 {
        public_identity_v2: Blob::new(v2.public().encode()),
        signature: Blob::new(sig.to_bytes().to_vec()),
    }
}

async fn publish(server: &TestServer, agent: &TestAgent, body: &Value) -> StatusCode {
    server
        .agent_call(agent, Method::PUT, AGENT_IDENTITY_V2_PATH, Some(body))
        .await
        .status()
}

fn body(p: &PublishIdentityV2) -> Value {
    serde_json::to_value(p).expect("json")
}

async fn info(server: &TestServer, s: &Session, agent: &TestAgent) -> AgentInfo {
    server
        .get_auth(s, &format!("/v1/agents/{}", agent.id))
        .send()
        .await
        .expect("request")
        .json()
        .await
        .expect("agent")
}

async fn me(server: &TestServer, agent: &TestAgent) -> AgentMe {
    server
        .agent_call(agent, Method::GET, "/v1/agent/me", None)
        .await
        .json()
        .await
        .expect("me")
}

fn read_policy() -> Policy {
    Policy {
        rules: vec![Rule::new(Permission::Reveal, Effect::Allow)],
        expires_at: None,
    }
}

/// A grant of `project` whose key is sealed with `seal` (or replaced by
/// `key_bytes` when given), signed by the account.
fn project_grant(
    s: &Session,
    agent: &TestAgent,
    version: u64,
    vault: &TestVault,
    project: &TestProject,
    shared_key: Vec<u8>,
) -> klav_proto::agent::SignedGrant {
    let ctx = vault.project_ctx(project.id);
    let payload = GrantPayload {
        v: GRANT_PAYLOAD_VERSION,
        account_id: s.account_id,
        agent_id: agent.id,
        version,
        issued_at: now_ms(),
        policy: read_policy(),
        projects: vec![GrantedProject {
            vault_id: vault.id,
            owner_account_id: vault.owner,
            project_id: project.id,
            shared_key: Blob::new(shared_key),
            labels: Blob::new(agent_crypto::seal_grant_labels(
                &project.key,
                &ctx,
                agent.id,
                br#"{"vault":"V","project":"P"}"#,
            )),
        }],
        items: Vec::new(),
        profiles: Vec::new(),
        issuers: Vec::new(),
        sandbox: None,
        local_clients: Vec::new(),
        released: Vec::new(),
        bridges: Vec::new(),
        bridge: None,
        callers: Vec::new(),
    };
    TestServer::sign_payload(s, agent, &payload)
}

fn item_grant(
    s: &Session,
    agent: &TestAgent,
    version: u64,
    vault: &TestVault,
    project: &TestProject,
    item: ItemId,
    shared_key: Vec<u8>,
) -> klav_proto::agent::SignedGrant {
    let payload = GrantPayload {
        v: GRANT_PAYLOAD_VERSION_ITEMS,
        account_id: s.account_id,
        agent_id: agent.id,
        version,
        issued_at: now_ms(),
        policy: Policy {
            rules: [Permission::Reveal, Permission::Inject, Permission::Fill]
                .into_iter()
                .map(|p| Rule::new(p, Effect::Deny))
                .collect(),
            expires_at: None,
        },
        projects: Vec::new(),
        items: vec![GrantedItem {
            vault_id: vault.id,
            owner_account_id: vault.owner,
            project_id: project.id,
            item_id: item,
            shared_key: Blob::new(shared_key),
        }],
        profiles: Vec::new(),
        issuers: Vec::new(),
        sandbox: None,
        local_clients: Vec::new(),
        released: Vec::new(),
        bridges: Vec::new(),
        bridge: None,
        callers: Vec::new(),
    };
    TestServer::sign_payload(s, agent, &payload)
}

#[tokio::test]
async fn a_pending_agent_publishes_its_v2_identity_once_and_the_person_sees_it() {
    let server = TestServer::start().await;
    let ana = server
        .login(&server.signup("ana@example.com", "pw").await, "laptop")
        .await;
    let agent = TestAgent::new();
    server
        .register_agent_ok(&agent, "ana@example.com", "bot")
        .await;

    // Before: nothing listed, and `me` says the server lacks it.
    let before = info(&server, &ana, &agent).await;
    assert!(before.public_identity_v2.is_none() && before.public_identity_v2_signature.is_none());
    assert_eq!(
        me(&server, &agent).await.formats.map(|f| f.identity_v2),
        Some(false)
    );

    // Published while pending, then again (a retry): both 204.
    let p = published(&agent);
    assert_eq!(
        publish(&server, &agent, &body(&p)).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        publish(&server, &agent, &body(&p)).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        me(&server, &agent).await.formats.map(|f| f.identity_v2),
        Some(true)
    );

    // The person's device sees exactly those bytes, in the list too, and
    // they verify with the v1 identity it pins.
    let listed = info(&server, &ana, &agent).await;
    assert_eq!(
        listed.public_identity_v2.as_ref(),
        Some(&p.public_identity_v2)
    );
    assert_eq!(
        listed.public_identity_v2_signature.as_ref(),
        Some(&p.signature)
    );
    let recipient = ShareRecipient::pinned(
        agent.keys.public().clone(),
        agent.id.as_bytes(),
        listed.public_identity_v2.as_ref().map(Blob::as_bytes),
        listed
            .public_identity_v2_signature
            .as_ref()
            .map(Blob::as_bytes),
    )
    .expect("verifies");
    assert_eq!(recipient.version(), 2);
    let list: AgentList = server
        .get_auth(&ana, "/v1/agents")
        .send()
        .await
        .expect("request")
        .json()
        .await
        .expect("list");
    assert_eq!(
        list.agents[0].public_identity_v2.as_ref(),
        Some(&p.public_identity_v2)
    );

    // Another identity the agent's own key signed is still refused: the
    // stored one never changes (409).
    let other_xwing = IdentityKeyPair::generate().v2();
    let different = PublicIdentityV2::new(
        Box::new(*other_xwing.public().xwing_public_key()),
        *agent.keys.public().ed25519(),
    )
    .expect("v2");
    let sig = v2::sign_identity_v2(&agent.keys, agent.id.as_bytes(), &different).expect("sign");
    let swap = PublishIdentityV2 {
        public_identity_v2: Blob::new(different.encode()),
        signature: Blob::new(sig.to_bytes().to_vec()),
    };
    assert_eq!(
        publish(&server, &agent, &body(&swap)).await,
        StatusCode::CONFLICT
    );
    assert_eq!(
        info(&server, &ana, &agent)
            .await
            .public_identity_v2
            .as_ref(),
        Some(&p.public_identity_v2)
    );
}

#[tokio::test]
async fn the_server_checks_a_published_v2_identity_and_who_publishes_it() {
    let server = TestServer::start().await;
    let ana = server
        .login(&server.signup("ana@example.com", "pw").await, "laptop")
        .await;
    let agent = TestAgent::new();
    server
        .register_agent_ok(&agent, "ana@example.com", "bot")
        .await;
    let p = published(&agent);
    let mut bad = Vec::new();

    // A signature over another subject (the account's ID).
    let v2 = agent.keys.v2();
    let wrong_subject =
        v2::sign_identity_v2(&agent.keys, ana.account_id.as_bytes(), v2.public()).expect("sign");
    bad.push((
        "another subject",
        json!({"public_identity_v2": p.public_identity_v2, "signature": Blob::new(wrong_subject.to_bytes().to_vec())}),
    ));
    // Another agent's identity and signature (its own key signed it).
    let stranger = TestAgent::new();
    bad.push(("someone else's identity", body(&published(&stranger))));
    // A changed signature byte, a short signature.
    let mut sig = p.signature.as_bytes().to_vec();
    sig[0] ^= 1;
    bad.push((
        "a changed signature",
        json!({"public_identity_v2": p.public_identity_v2, "signature": Blob::new(sig)}),
    ));
    bad.push((
        "a short signature",
        json!({"public_identity_v2": p.public_identity_v2, "signature": Blob::new(vec![1; 63])}),
    ));
    // The v1 identity in its place, a truncated v2 one, and filler of the
    // right length whose X-Wing key is unusable.
    bad.push((
        "a v1 identity",
        json!({"public_identity_v2": Blob::new(agent.keys.public().encode().to_vec()), "signature": p.signature}),
    ));
    let mut short = p.public_identity_v2.as_bytes().to_vec();
    short.pop();
    bad.push((
        "a truncated identity",
        json!({"public_identity_v2": Blob::new(short), "signature": p.signature}),
    ));
    let filler = PublicIdentityV2::new(
        Box::new([0xff; v2::XWING_PUBLIC_KEY_LEN]),
        *agent.keys.public().ed25519(),
    )
    .expect("v2");
    let filler_sig = v2::sign_identity_v2(&agent.keys, agent.id.as_bytes(), &filler).expect("sign");
    bad.push((
        "an unusable X-Wing key",
        json!({"public_identity_v2": Blob::new(filler.encode()), "signature": Blob::new(filler_sig.to_bytes().to_vec())}),
    ));
    bad.push((
        "an unknown field",
        json!({"public_identity_v2": p.public_identity_v2, "signature": p.signature, "extra": 1}),
    ));
    for (what, body) in &bad {
        assert_eq!(
            publish(&server, &agent, body).await,
            StatusCode::BAD_REQUEST,
            "{what}"
        );
    }
    assert!(
        info(&server, &ana, &agent)
            .await
            .public_identity_v2
            .is_none()
    );

    // Only the agent itself, by a signed request: the person's session
    // carries no agent signature (401), and neither does an unsigned call.
    let res = server
        .put_auth(&ana, AGENT_IDENTITY_V2_PATH)
        .json(&body(&p))
        .send()
        .await
        .expect("request");
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    // A denied agent may not publish.
    let denied = TestAgent::new();
    server
        .register_agent_ok(&denied, "ana@example.com", "denied")
        .await;
    let res = server
        .post_auth(&ana, &format!("/v1/agents/{}/deny", denied.id))
        .send()
        .await
        .expect("request");
    assert!(res.status().is_success());
    assert_eq!(
        publish(&server, &denied, &body(&published(&denied))).await,
        StatusCode::FORBIDDEN
    );
    // Nor does its `me` carry the formats: it has no use for them.
    let denied_me = me(&server, &denied).await;
    assert_eq!(denied_me.status, AgentStatus::Denied);
    assert!(denied_me.formats.is_none(), "{denied_me:?}");
    // Concurrent publications of the same identity all succeed, and leave
    // it once.
    let results = futures_join(&server, &agent, &p).await;
    assert!(
        results.iter().all(|s| *s == StatusCode::NO_CONTENT),
        "{results:?}"
    );
    assert_eq!(
        info(&server, &ana, &agent)
            .await
            .public_identity_v2
            .as_ref(),
        Some(&p.public_identity_v2)
    );
}

async fn futures_join(
    server: &TestServer,
    agent: &TestAgent,
    p: &PublishIdentityV2,
) -> Vec<StatusCode> {
    let b = body(p);
    let (a, c, d, e) = tokio::join!(
        publish(server, agent, &b),
        publish(server, agent, &b),
        publish(server, agent, &b),
        publish(server, agent, &b),
    );
    vec![a, c, d, e]
}

#[tokio::test]
async fn shared_keys_are_taken_in_v1_or_v2_with_each_versions_length() {
    let server = TestServer::start().await;
    let ana = server
        .login(&server.signup("ana@example.com", "pw").await, "laptop")
        .await;
    let vault = server.create_vault(&ana).await;
    let project = server.create_project(&ana, &vault).await;
    let ctx = vault.project_ctx(project.id);

    // An agent without a v2 identity: v1 is taken, v2 is not.
    let legacy = TestAgent::new();
    server
        .register_agent_ok(&legacy, "ana@example.com", "legacy")
        .await;
    let legacy_v2 = ShareRecipient::pinned(
        legacy.keys.public().clone(),
        legacy.id.as_bytes(),
        Some(&published(&legacy).public_identity_v2.into_bytes()),
        Some(published(&legacy).signature.as_bytes()),
    )
    .expect("verifies")
    .share_project_key(&ctx, &project.key)
    .expect("seals");
    let res = server
        .post_grant(
            &ana,
            &legacy,
            &project_grant(&ana, &legacy, 1, &vault, &project, legacy_v2),
        )
        .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let v1 = ShareRecipient::v1_only(legacy.keys.public().clone())
        .share_project_key(&ctx, &project.key)
        .expect("seals");
    assert_eq!(v1.len(), 82);
    let res = server
        .post_grant(
            &ana,
            &legacy,
            &project_grant(&ana, &legacy, 1, &vault, &project, v1),
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);

    // An agent with a v2 identity: v2 (1170 bytes) is taken, and so is v1.
    let agent = TestAgent::new();
    server
        .register_agent_ok(&agent, "ana@example.com", "bot")
        .await;
    assert_eq!(
        publish(&server, &agent, &body(&published(&agent))).await,
        StatusCode::NO_CONTENT
    );
    let listed = info(&server, &ana, &agent).await;
    let recipient = ShareRecipient::pinned(
        agent.keys.public().clone(),
        agent.id.as_bytes(),
        listed.public_identity_v2.as_ref().map(Blob::as_bytes),
        listed
            .public_identity_v2_signature
            .as_ref()
            .map(Blob::as_bytes),
    )
    .expect("verifies");
    let v2_key = recipient
        .share_project_key(&ctx, &project.key)
        .expect("seals");
    assert_eq!(v2_key.len(), 1170);
    assert_eq!(&v2_key[..2], &[0x02, 0x21]);

    // Malformed versions and lengths first: each is 400.
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut v2_short = v2_key.clone();
    v2_short.truncate(82);
    cases.push(("v2 header, v1 length", v2_short));
    let mut v1_long = v2_key.clone();
    v1_long[0] = 0x01;
    cases.push(("v1 header, v2 length", v1_long));
    let mut v3 = v2_key.clone();
    v3[0] = 0x03;
    cases.push(("version 3", v3));
    let mut v0 = v2_key.clone();
    v0[0] = 0x00;
    cases.push(("version 0", v0));
    let mut item_kind = v2_key.clone();
    item_kind[1] = 0x23;
    cases.push(("an item key's kind", item_kind));
    let mut long = v2_key.clone();
    long.push(0);
    cases.push(("one byte too many", long));
    for (what, key) in cases {
        let res = server
            .post_grant(
                &ana,
                &agent,
                &project_grant(&ana, &agent, 1, &vault, &project, key),
            )
            .await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{what}");
    }
    let res = server
        .post_grant(
            &ana,
            &agent,
            &project_grant(&ana, &agent, 1, &vault, &project, v2_key.clone()),
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    // The agent reads its grant back with the v2 key, byte for byte.
    let me = me(&server, &agent).await;
    let payload: GrantPayload =
        serde_json::from_slice(me.grant.expect("grant").payload.as_bytes()).expect("payload");
    assert_eq!(payload.projects[0].shared_key.as_bytes(), v2_key.as_slice());
    let opened = v2::SharedKeyOpener::new(&agent.keys)
        .project_key(&ctx, payload.projects[0].shared_key.as_bytes())
        .expect("opens");
    // It is the project key: it opens the labels sealed with it.
    let labels = agent_crypto::open_grant_labels(
        &opened,
        &ctx,
        agent.id,
        payload.projects[0].labels.as_bytes(),
    )
    .expect("the opened key is the project key");
    assert_eq!(labels.as_slice(), br#"{"vault":"V","project":"P"}"#);

    // Item keys (`0x23`) the same way, for a credential proxy.
    let proxy = TestAgent::new();
    server
        .register_agent_ok(&proxy, "ana@example.com", "proxy")
        .await;
    assert_eq!(
        publish(&server, &proxy, &body(&published(&proxy))).await,
        StatusCode::NO_CONTENT
    );
    let (item_key, wire) = server
        .create_item(&ana, &vault, &project, &login_item("Railway", "ana", "t"))
        .await;
    let item = wire.id;
    let item_ctx = vault.item_ctx(project.id, item);
    let listed = info(&server, &ana, &proxy).await;
    let proxy_recipient = ShareRecipient::pinned(
        proxy.keys.public().clone(),
        proxy.id.as_bytes(),
        listed.public_identity_v2.as_ref().map(Blob::as_bytes),
        listed
            .public_identity_v2_signature
            .as_ref()
            .map(Blob::as_bytes),
    )
    .expect("verifies");
    let sealed = proxy_recipient
        .share_item_key(&item_ctx, &item_key)
        .expect("seals");
    assert_eq!(&sealed[..2], &[0x02, 0x23]);
    let mut wrong_kind = sealed.clone();
    wrong_kind[1] = 0x21;
    let res = server
        .post_grant(
            &ana,
            &proxy,
            &item_grant(&ana, &proxy, 1, &vault, &project, item, wrong_kind),
        )
        .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let res = server
        .post_grant(
            &ana,
            &proxy,
            &item_grant(&ana, &proxy, 1, &vault, &project, item, sealed.clone()),
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let opened: ItemKey = v2::SharedKeyOpener::new(&proxy.keys)
        .item_key(&item_ctx, &sealed)
        .expect("opens");
    // It is the item key: it opens the item.
    let opened_item = open_item(
        &opened,
        &item_ctx,
        wire.version,
        &SealedItem {
            overview: wire.overview.clone().expect("overview").into_bytes(),
            details: wire.details.clone().expect("details").into_bytes(),
        },
    )
    .expect("the opened key is the item key");
    assert_eq!(opened_item.id(), item);
    drop(item_key);
}

#[tokio::test]
async fn an_agent_refuses_a_v2_key_sealed_for_another_context_recipient_or_tampered() {
    let server = TestServer::start().await;
    let ana = server
        .login(&server.signup("ana@example.com", "pw").await, "laptop")
        .await;
    let vault = server.create_vault(&ana).await;
    let project = server.create_project(&ana, &vault).await;
    let other = server.create_project(&ana, &vault).await;
    let ctx = vault.project_ctx(project.id);
    let agent = TestAgent::new();
    server
        .register_agent_ok(&agent, "ana@example.com", "bot")
        .await;
    let p = published(&agent);
    assert_eq!(
        publish(&server, &agent, &body(&p)).await,
        StatusCode::NO_CONTENT
    );
    let recipient = ShareRecipient::pinned(
        agent.keys.public().clone(),
        agent.id.as_bytes(),
        Some(p.public_identity_v2.as_bytes()),
        Some(p.signature.as_bytes()),
    )
    .expect("verifies");
    let stranger = TestAgent::new();
    let stranger_recipient = ShareRecipient::pinned(
        stranger.keys.public().clone(),
        stranger.id.as_bytes(),
        Some(published(&stranger).public_identity_v2.as_bytes()),
        Some(published(&stranger).signature.as_bytes()),
    )
    .expect("verifies");
    let mut tampered = recipient
        .share_project_key(&ctx, &project.key)
        .expect("seals");
    tampered[v2::SHARED_KEY_V2_LEN - 1] ^= 1;
    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "sealed for another project",
            recipient
                .share_project_key(&vault.project_ctx(other.id), &project.key)
                .expect("seals"),
        ),
        (
            "sealed for another agent",
            stranger_recipient
                .share_project_key(&ctx, &project.key)
                .expect("seals"),
        ),
        ("a changed byte", tampered),
    ];
    // The account signs each one, and the server cannot tell: it stores it.
    // The agent opens nothing.
    for (version, (what, key)) in (1..).zip(cases) {
        let res = server
            .post_grant(
                &ana,
                &agent,
                &project_grant(&ana, &agent, version, &vault, &project, key),
            )
            .await;
        assert_eq!(res.status(), StatusCode::OK, "{what}");
        let me = me(&server, &agent).await;
        let payload: GrantPayload =
            serde_json::from_slice(me.grant.expect("grant").payload.as_bytes()).expect("payload");
        assert!(
            matches!(
                v2::SharedKeyOpener::new(&agent.keys)
                    .project_key(&ctx, payload.projects[0].shared_key.as_bytes()),
                Err(klav_core::crypto::CryptoError::Decryption)
            ),
            "{what}"
        );
    }
}
