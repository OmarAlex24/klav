//! ADR 0057 stage B on the server (layer 11): the vault-key rotation to
//! an owner wrap alone (`POST /v1/vaults/{id}/rotate-key`, a
//! compare-and-swap of the generation and the vault's revision), the
//! account's format version floor (`PUT /v1/account/format-floor`) with
//! its preconditions, and what the floor enforces afterwards. Runs on
//! SQLite, and on Postgres with `KLAV_TEST_DATABASE_URL`, so migration
//! `0034` is exercised on both.

mod common;

use common::TestServer;
use common::agent::{TestAgent, now_ms};
use common::client::Session;
use common::vault::{TestProject, TestVault, login_item, seal};
use klav_core::crypto::agent as agent_crypto;
use klav_core::crypto::context::VaultContext;
use klav_core::crypto::identity::IdentityKeyPair;
use klav_core::crypto::keys::{AccountWrapKey, ProjectKey, VaultKey};
use klav_core::crypto::random;
use klav_core::crypto::share::{share_vault_key, sign_vault_key};
use klav_core::crypto::v2::{self, ShareRecipient};
use klav_core::crypto::wrap::{
    open_owner_vault_key, sign_owner_vault_key, unwrap_project_key, wrap_owner_vault_key,
    wrap_project_key,
};
use klav_core::ids::{ItemId, ProjectId, VaultId};
use klav_core::policy::{Effect, Permission, Policy, Rule};
use klav_proto::agent::{
    AGENT_IDENTITY_V2_PATH, AgentInfo, GRANT_PAYLOAD_VERSION, GrantPayload, GrantedProject,
    SignedGrant,
};
use klav_proto::auth::{FormatFloorState, PublishIdentityV2};
use klav_proto::sync::{AccountFormats, Changes, SyncState};
use klav_proto::vault::{
    CreateProject, CreateVault, OwnerWrap, ProjectList, ResealedItem, RewrappedProjectKey,
    RotateProject, RotateVaultKey, SignVaultKey, UpdateProject, UpdateVault, Vault,
};
use klav_proto::{Blob, ErrorBody, ErrorCode};
use reqwest::{Method, StatusCode};
use serde_json::json;
use sqlx::Row;

async fn report(server: &TestServer, s: &Session, version: u32) -> StatusCode {
    server
        .put_auth(s, "/v1/devices/current/format")
        .json(&json!({ "format_version": version }))
        .send()
        .await
        .expect("request")
        .status()
}

async fn formats(server: &TestServer, s: &Session) -> AccountFormats {
    let state: SyncState = server
        .get_auth(s, "/v1/sync")
        .send()
        .await
        .expect("request")
        .json()
        .await
        .expect("sync state");
    state.formats.expect("this server tracks formats")
}

async fn vault(server: &TestServer, s: &Session, id: VaultId) -> Vault {
    server
        .get_auth(s, &format!("/v1/vaults/{id}"))
        .send()
        .await
        .expect("request")
        .json()
        .await
        .expect("vault")
}

fn ctx(s: &Session, id: VaultId) -> VaultContext {
    VaultContext {
        account: s.account_id,
        vault: id,
    }
}

/// The owner wrap of `key` at `generation`, signed by `signer`.
fn wrapped(
    s: &Session,
    signer: &IdentityKeyPair,
    id: VaultId,
    key: &VaultKey,
    generation: u32,
) -> (Vec<u8>, Vec<u8>) {
    let blob = wrap_owner_vault_key(
        &AccountWrapKey::derive(&s.identity, s.account_id),
        &ctx(s, id),
        generation,
        key,
    );
    let sig = sign_owner_vault_key(signer, &ctx(s, id), generation, &blob).expect("sign");
    (blob, sig.to_bytes().to_vec())
}

/// Stage A's wrap of the vault's key beside its `0x20`.
async fn stage_a(server: &TestServer, s: &Session, v: &TestVault) {
    let (blob, sig) = wrapped(s, &s.identity, v.id, &v.key, 1);
    let res = server
        .put_auth(s, &format!("/v1/vaults/{}/owner-wrap", v.id))
        .json(&OwnerWrap {
            wrapped_key: Blob::new(blob),
            generation: 1,
            signature: Blob::new(sig),
        })
        .send()
        .await
        .expect("request");
    assert_eq!(res.status(), StatusCode::OK);
}

async fn projects(server: &TestServer, s: &Session, id: VaultId) -> ProjectList {
    server
        .get_auth(s, &format!("/v1/vaults/{id}/projects"))
        .send()
        .await
        .expect("request")
        .json()
        .await
        .expect("projects")
}

/// A rotation of `v` to `new_key`, prepared from what the server lists now:
/// every live project re-wrapped (with `projects` as the client opened
/// them) and the vault's metadata at the next version.
async fn rotation(
    server: &TestServer,
    s: &Session,
    v: &TestVault,
    open: &[&TestProject],
    new_key: &VaultKey,
    expected: Option<u32>,
) -> RotateVaultKey {
    let current = vault(server, s, v.id).await;
    let generation = expected.map_or(1, |g| g + 1);
    let (blob, sig) = wrapped(s, &s.identity, v.id, new_key, generation);
    let listed = projects(server, s, v.id).await;
    RotateVaultKey {
        expected_generation: expected,
        expected_revision: current.revision,
        shared_key: Blob::new(blob),
        generation,
        signature: Blob::new(sig),
        version: current.version + 1,
        meta: Blob::new(random::array::<48>().to_vec()),
        projects: listed
            .projects
            .iter()
            .map(|p| {
                let key = &open
                    .iter()
                    .find(|o| o.id == p.id)
                    .expect("project opened")
                    .key;
                RewrappedProjectKey {
                    project_id: p.id,
                    version: p.version,
                    wrapped_key: Blob::new(wrap_project_key(new_key, &v.project_ctx(p.id), key)),
                }
            })
            .collect(),
        items: Vec::new(),
    }
}

async fn rotate(
    server: &TestServer,
    s: &Session,
    id: VaultId,
    body: &RotateVaultKey,
) -> reqwest::Response {
    server
        .post_auth(s, &format!("/v1/vaults/{id}/rotate-key"))
        .json(body)
        .send()
        .await
        .expect("request")
}

async fn status_and_code(res: reqwest::Response) -> (StatusCode, Option<ErrorCode>, String) {
    let status = res.status();
    let body: Option<ErrorBody> = res.json().await.ok();
    (
        status,
        body.as_ref().map(|b| b.error),
        body.map(|b| b.message).unwrap_or_default(),
    )
}

/// The owner's stored row of `id`: `shared_key`, its generation, and the
/// stage A wrap.
async fn stored(server: &TestServer, id: VaultId) -> (Vec<u8>, Option<i64>, Option<Vec<u8>>) {
    let db = server.raw_db().await;
    let row = sqlx::query(
        "SELECT shared_key, shared_key_generation, owner_wrap FROM vault_members \
         WHERE vault_id = $1",
    )
    .bind(id.to_string())
    .fetch_one(&db)
    .await
    .expect("member row");
    (
        row.get("shared_key"),
        row.get("shared_key_generation"),
        row.get("owner_wrap"),
    )
}

#[tokio::test]
async fn a_vault_key_rotates_to_an_owner_wrap_alone_with_everything_resealed() {
    let server = TestServer::start().await;
    let creds = server.signup("ana@example.com", "pw").await;
    let ana = server.login(&creds, "laptop").await;
    let phone = server.login(&creds, "phone").await;
    let bea = server
        .login(&server.signup("bea@example.com", "pw").await, "laptop")
        .await;
    let v = server.create_vault(&ana).await;
    let p1 = server.create_project(&ana, &v).await;
    let p2 = server.create_project(&ana, &v).await;
    let item = login_item("Railway", "ana", "s3cret");
    let (item_key, wire) = server.create_item(&ana, &v, &p1, &item).await;
    stage_a(&server, &ana, &v).await;
    let new_key = VaultKey::generate();
    let mut body = rotation(&server, &ana, &v, &[&p1, &p2], &new_key, Some(1)).await;
    let resealed = seal(&v, &p1, &item, &item_key, wire.version + 1);
    body.items = vec![ResealedItem {
        item_id: item.id(),
        version: wire.version + 1,
        overview: Blob::new(resealed.sealed.overview),
        details: Blob::new(resealed.sealed.details),
    }];

    // Not before every active device reads version 2.
    assert_eq!(report(&server, &ana, 2).await, StatusCode::NO_CONTENT);
    let (status, _, message) = status_and_code(rotate(&server, &ana, v.id, &body).await).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(message.contains("1 active device"), "{message}");
    assert_eq!(report(&server, &phone, 2).await, StatusCode::NO_CONTENT);

    // Refused, each with the vault untouched: the shape, the generation's
    // rule, the signature, and anything that would strand an object under
    // the old key or race another device.
    let bad: Vec<(&str, RotateVaultKey, StatusCode)> = vec![
        (
            "a 0x20 as the new key",
            RotateVaultKey {
                shared_key: Blob::new(
                    share_vault_key(ana.identity.public(), &ctx(&ana, v.id), &new_key).unwrap(),
                ),
                ..body.clone()
            },
            StatusCode::BAD_REQUEST,
        ),
        (
            "generation not one more",
            RotateVaultKey {
                generation: 3,
                ..body.clone()
            },
            StatusCode::BAD_REQUEST,
        ),
        (
            "signed at another generation",
            {
                let (blob, _) = wrapped(&ana, &ana.identity, v.id, &new_key, 2);
                let sig = sign_owner_vault_key(&ana.identity, &ctx(&ana, v.id), 3, &blob).unwrap();
                RotateVaultKey {
                    shared_key: Blob::new(blob),
                    signature: Blob::new(sig.to_bytes().to_vec()),
                    ..body.clone()
                }
            },
            StatusCode::BAD_REQUEST,
        ),
        (
            "signed by another identity",
            {
                let (blob, sig) = wrapped(&ana, &bea.identity, v.id, &new_key, 2);
                RotateVaultKey {
                    shared_key: Blob::new(blob),
                    signature: Blob::new(sig),
                    ..body.clone()
                }
            },
            StatusCode::BAD_REQUEST,
        ),
        (
            "another expected generation",
            {
                let (blob, sig) = wrapped(&ana, &ana.identity, v.id, &new_key, 1);
                RotateVaultKey {
                    expected_generation: None,
                    generation: 1,
                    shared_key: Blob::new(blob),
                    signature: Blob::new(sig),
                    ..body.clone()
                }
            },
            StatusCode::CONFLICT,
        ),
        (
            "a project missing",
            RotateVaultKey {
                projects: body.projects[..1].to_vec(),
                ..body.clone()
            },
            StatusCode::CONFLICT,
        ),
        (
            "a project listed twice",
            RotateVaultKey {
                projects: [body.projects.clone(), body.projects[..1].to_vec()].concat(),
                ..body.clone()
            },
            StatusCode::BAD_REQUEST,
        ),
        (
            "a stale project version",
            {
                let mut b = body.clone();
                b.projects[0].version += 1;
                b
            },
            StatusCode::CONFLICT,
        ),
        (
            "a stale vault revision",
            RotateVaultKey {
                expected_revision: body.expected_revision - 1,
                ..body.clone()
            },
            StatusCode::CONFLICT,
        ),
        (
            "a stale metadata version",
            RotateVaultKey {
                version: body.version + 1,
                ..body.clone()
            },
            StatusCode::CONFLICT,
        ),
        (
            "a stale item version",
            {
                let mut b = body.clone();
                b.items[0].version += 1;
                b
            },
            StatusCode::CONFLICT,
        ),
    ];
    let before = stored(&server, v.id).await;
    for (what, b, want) in bad {
        let (status, _, message) = status_and_code(rotate(&server, &ana, v.id, &b).await).await;
        assert_eq!(status, want, "{what}: {message}");
        assert_eq!(stored(&server, v.id).await, before, "{what}");
    }
    // Another account cannot see the vault at all; a malformed body is
    // refused before anything.
    assert_eq!(
        rotate(&server, &bea, v.id, &body).await.status(),
        StatusCode::NOT_FOUND
    );
    let mut extra = serde_json::to_value(&body).unwrap();
    extra["extra"] = json!(1);
    let res = server
        .post_auth(&ana, &format!("/v1/vaults/{}/rotate-key", v.id))
        .json(&extra)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    // Rotated: the `0x09` alone, its generation and signature; the `0x20`
    // and the stage A wrap are gone from the database.
    let res = rotate(&server, &ana, v.id, &body).await;
    assert_eq!(res.status(), StatusCode::OK);
    let after: Vault = res.json().await.unwrap();
    assert_eq!(after.shared_key.as_bytes(), body.shared_key.as_bytes());
    assert_eq!(after.shared_key_generation, Some(2));
    assert_eq!(
        after.shared_key_signature.as_ref().map(Blob::as_bytes),
        Some(body.signature.as_bytes())
    );
    assert_eq!(after.owner_wrap, None);
    assert_eq!(after.version, body.version);
    let (key, generation, beside) = stored(&server, v.id).await;
    assert_eq!(&key[..2], &[0x01, 0x09]);
    assert_eq!((generation, beside), (Some(2), None));
    let db = server.raw_db().await;
    let left: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM vault_members WHERE vault_id = $1 AND owner_wrap IS NOT NULL",
    )
    .bind(v.id.to_string())
    .fetch_one(&db)
    .await
    .unwrap();
    assert_eq!(left, 0);
    // It opens to the new key, and every project key under it is the same
    // project key as before.
    let opened = open_owner_vault_key(
        &AccountWrapKey::derive(&ana.identity, ana.account_id),
        &ctx(&ana, v.id),
        2,
        after.shared_key.as_bytes(),
    )
    .unwrap();
    for p in projects(&server, &ana, v.id).await.projects {
        let expected = [&p1, &p2].into_iter().find(|o| o.id == p.id).unwrap();
        let rewrapped = p.wrapped_key.expect("live project");
        let unwrapped =
            unwrap_project_key(&opened, &v.project_ctx(p.id), rewrapped.as_bytes()).unwrap();
        let probe = klav_core::crypto::keys::ItemKey::generate();
        let ictx = v.item_ctx(p.id, item.id());
        let sealed = klav_core::crypto::wrap::wrap_item_key(&expected.key, &ictx, &probe);
        assert!(klav_core::crypto::wrap::unwrap_item_key(&unwrapped, &ictx, &sealed).is_ok());
        // The old vault key opens none of them.
        assert!(unwrap_project_key(&v.key, &v.project_ctx(p.id), rewrapped.as_bytes()).is_err());
    }
    // The resealed item is the next version, its old one in the history.
    let changes: Changes = server
        .get_auth(&phone, &format!("/v1/vaults/{}/changes?since=0", v.id))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let synced = changes.vault.expect("vault record");
    assert_eq!(synced.shared_key_generation, Some(2));
    assert_eq!(synced.owner_wrap, None);
    let synced_item = changes.items.iter().find(|i| i.id == item.id()).unwrap();
    assert_eq!(synced_item.version, wire.version + 1);
    assert_eq!(synced_item.wrapped_key, wire.wrapped_key);
    // Logged in the owner's chain.
    let chain = server.chain_of(&ana).await;
    let logged = chain
        .iter()
        .find(|e| e.action == "vault.key_rotated")
        .expect("logged");
    assert_eq!(logged.vault_id, Some(v.id));
    assert_eq!(logged.device_id, Some(ana.device_id));
    assert!(
        logged
            .outcome
            .as_deref()
            .unwrap()
            .starts_with("generation 2")
    );

    // No `0x20` route applies any more: no signature over it, and no
    // second owner wrap beside the `0x09`.
    let res = server
        .put_auth(&ana, &format!("/v1/vaults/{}/signature", v.id))
        .json(&SignVaultKey {
            shared_key_signature: Blob::new(vec![0; 64]),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let (blob, sig) = wrapped(&ana, &ana.identity, v.id, &new_key, 1);
    let res = server
        .put_auth(&ana, &format!("/v1/vaults/{}/owner-wrap", v.id))
        .json(&OwnerWrap {
            wrapped_key: Blob::new(blob),
            generation: 1,
            signature: Blob::new(sig),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CONFLICT);
    // The same body again is the old generation: refused.
    assert_eq!(
        rotate(&server, &ana, v.id, &body).await.status(),
        StatusCode::CONFLICT
    );
    // A later rotation goes on from generation 2.
    let next = rotation(
        &server,
        &ana,
        &v,
        &[&p1, &p2],
        &VaultKey::generate(),
        Some(2),
    )
    .await;
    // `p1`/`p2` keys are the same: the rotation kept them.
    assert_eq!(
        rotate(&server, &ana, v.id, &next).await.status(),
        StatusCode::OK
    );
    assert_eq!(stored(&server, v.id).await.1, Some(3));
}

#[tokio::test]
async fn a_vault_with_only_a_0x20_rotates_to_generation_1_and_a_deleted_one_too() {
    let server = TestServer::start().await;
    let ana = server
        .login(&server.signup("ana@example.com", "pw").await, "laptop")
        .await;
    assert_eq!(report(&server, &ana, 2).await, StatusCode::NO_CONTENT);
    let v = server.create_vault(&ana).await;
    let p = server.create_project(&ana, &v).await;
    // From none, the next is 1; `Some(0)` would claim a wrap there is not.
    let wrong = rotation(&server, &ana, &v, &[&p], &VaultKey::generate(), Some(0)).await;
    assert_eq!(
        rotate(&server, &ana, v.id, &wrong).await.status(),
        StatusCode::CONFLICT
    );
    let body = rotation(&server, &ana, &v, &[&p], &VaultKey::generate(), None).await;
    assert_eq!(body.generation, 1);
    assert_eq!(
        rotate(&server, &ana, v.id, &body).await.status(),
        StatusCode::OK
    );
    assert_eq!(stored(&server, v.id).await.1, Some(1));

    // A deleted vault, waiting for its purge, rotates as well: its `0x20`
    // goes too.
    let gone = server.create_vault(&ana).await;
    let res = server
        .delete_auth(&ana, &format!("/v1/vaults/{}", gone.id))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    let body = rotation(&server, &ana, &gone, &[], &VaultKey::generate(), None).await;
    assert_eq!(
        rotate(&server, &ana, gone.id, &body).await.status(),
        StatusCode::OK
    );
    assert_eq!(&stored(&server, gone.id).await.0[..2], &[0x01, 0x09]);
}

#[tokio::test]
async fn of_two_devices_racing_to_rotate_one_wins_and_the_other_gets_409() {
    let server = TestServer::start().await;
    let creds = server.signup("ana@example.com", "pw").await;
    let laptop = server.login(&creds, "laptop").await;
    let phone = server.login(&creds, "phone").await;
    for s in [&laptop, &phone] {
        assert_eq!(report(&server, s, 2).await, StatusCode::NO_CONTENT);
    }
    let v = server.create_vault(&laptop).await;
    let p = server.create_project(&laptop, &v).await;
    stage_a(&server, &laptop, &v).await;
    for round in 0..5u32 {
        let expected = Some(round + 1);
        let a = rotation(&server, &laptop, &v, &[&p], &VaultKey::generate(), expected).await;
        let b = rotation(&server, &phone, &v, &[&p], &VaultKey::generate(), expected).await;
        let (ra, rb) = tokio::join!(
            rotate(&server, &laptop, v.id, &a),
            rotate(&server, &phone, v.id, &b)
        );
        let mut statuses = [ra.status(), rb.status()];
        statuses.sort();
        assert_eq!(
            statuses,
            [StatusCode::OK, StatusCode::CONFLICT],
            "round {round}"
        );
        // The winner's wrap is the one stored, at the next generation.
        let (key, generation, _) = stored(&server, v.id).await;
        assert_eq!(generation, Some(i64::from(round + 2)));
        let winner = if ra.status() == StatusCode::OK {
            &a
        } else {
            &b
        };
        assert_eq!(key, winner.shared_key.as_bytes());
    }
}

/// F2 of the layer's re-check: a stage A wrap (`PUT /owner-wrap`) racing
/// the rotation of a vault that still has only its `0x20`. The wrap's
/// check that the key is still a `0x20` used to run before its write, and
/// the write only asked for no wrap yet, which holds again right after a
/// rotation: both answered `200` and left the new `0x09` beside a wrap of
/// the old key, a vault no device opens. Exactly one wins now, and the
/// vault never holds both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stage_a_wrap_racing_a_rotation_never_lands_beside_the_new_key() {
    // Six requests a round, at once: more than the default bursts allow.
    let server = TestServer::start_with(|c| {
        c.rate_limit.ip_burst = 10_000;
        c.rate_limit.account_burst = 10_000;
    })
    .await;
    let ana = server
        .login(&server.signup("ana@example.com", "pw").await, "laptop")
        .await;
    assert_eq!(report(&server, &ana, 2).await, StatusCode::NO_CONTENT);
    for round in 0..24 {
        let v = server.create_vault(&ana).await;
        let p = server.create_project(&ana, &v).await;
        let body = rotation(&server, &ana, &v, &[&p], &VaultKey::generate(), None).await;
        let (blob, sig) = wrapped(&ana, &ana.identity, v.id, &v.key, 1);
        let wrap = OwnerWrap {
            wrapped_key: Blob::new(blob),
            generation: 1,
            signature: Blob::new(sig),
        };
        let (rotated, stage_a) = tokio::join!(
            rotate(&server, &ana, v.id, &body),
            server
                .put_auth(&ana, &format!("/v1/vaults/{}/owner-wrap", v.id))
                .json(&wrap)
                .send()
        );
        let stage_a = stage_a.expect("request");
        let mut statuses = [rotated.status(), stage_a.status()];
        statuses.sort();
        assert_eq!(
            statuses,
            [StatusCode::OK, StatusCode::CONFLICT],
            "round {round}"
        );
        let (key, generation, beside) = stored(&server, v.id).await;
        if key[..2] == [0x01, 0x09] {
            assert_eq!(rotated.status(), StatusCode::OK, "round {round}");
            assert_eq!(generation, Some(1), "round {round}");
            assert!(
                beside.is_none(),
                "round {round}: a wrap of the old key beside the new one"
            );
        } else {
            assert_eq!(stage_a.status(), StatusCode::OK, "round {round}");
            assert_eq!(generation, None, "round {round}");
            assert_eq!(beside.as_deref(), Some(wrap.wrapped_key.as_bytes()));
        }
    }
}

/// What `agent` publishes as its v2 identity.
fn published(agent: &TestAgent) -> PublishIdentityV2 {
    let v2 = agent.keys.v2();
    let sig = v2::sign_identity_v2(&agent.keys, agent.id.as_bytes(), v2.public()).expect("sign");
    PublishIdentityV2 {
        public_identity_v2: Blob::new(v2.public().encode()),
        signature: Blob::new(sig.to_bytes().to_vec()),
    }
}

fn project_grant(
    s: &Session,
    agent: &TestAgent,
    version: u64,
    v: &TestVault,
    project: &TestProject,
    shared_key: Vec<u8>,
) -> SignedGrant {
    let payload = GrantPayload {
        v: GRANT_PAYLOAD_VERSION,
        account_id: s.account_id,
        agent_id: agent.id,
        version,
        issued_at: now_ms(),
        policy: Policy {
            rules: vec![Rule::new(Permission::Reveal, Effect::Allow)],
            expires_at: None,
        },
        projects: vec![GrantedProject {
            vault_id: v.id,
            owner_account_id: v.owner,
            project_id: project.id,
            shared_key: Blob::new(shared_key),
            labels: Blob::new(agent_crypto::seal_grant_labels(
                &project.key,
                &v.project_ctx(project.id),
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

async fn raise(server: &TestServer, s: &Session, floor: u32) -> reqwest::Response {
    server
        .put_auth(s, "/v1/account/format-floor")
        .json(&json!({ "format_version_floor": floor }))
        .send()
        .await
        .expect("request")
}

#[tokio::test]
async fn the_floor_waits_for_every_device_vault_and_grant_and_never_goes_down() {
    let server = TestServer::start().await;
    let creds = server.signup("ana@example.com", "pw").await;
    let ana = server.login(&creds, "laptop").await;
    let phone = server.login(&creds, "phone").await;
    let v = server.create_vault(&ana).await;
    let p = server.create_project(&ana, &v).await;
    let f = formats(&server, &ana).await;
    assert_eq!((f.format_version_floor, f.cutover_at), (1, None));

    // An active agent with a v1 key of the project.
    let agent = TestAgent::new();
    server
        .register_agent_ok(&agent, "ana@example.com", "bot")
        .await;
    let v1 = ShareRecipient::v1_only(agent.keys.public().clone())
        .share_project_key(&v.project_ctx(p.id), &p.key)
        .unwrap();
    let res = server
        .post_grant(
            &ana,
            &agent,
            &project_grant(&ana, &agent, 1, &v, &p, v1.clone()),
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);

    // 1. A device still at version 1.
    assert_eq!(report(&server, &ana, 2).await, StatusCode::NO_CONTENT);
    let (status, _, message) = status_and_code(raise(&server, &ana, 2).await).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(message.contains("device"), "{message}");
    assert_eq!(report(&server, &phone, 2).await, StatusCode::NO_CONTENT);
    // 2. A vault still holding a `0x20` (with or without the wrap beside).
    let (status, _, message) = status_and_code(raise(&server, &ana, 2).await).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(message.contains("0x20"), "{message}");
    stage_a(&server, &ana, &v).await;
    assert_eq!(raise(&server, &ana, 2).await.status(), StatusCode::CONFLICT);
    let body = rotation(&server, &ana, &v, &[&p], &VaultKey::generate(), Some(1)).await;
    assert_eq!(
        rotate(&server, &ana, v.id, &body).await.status(),
        StatusCode::OK
    );
    // 3. An active grant with a version-1 key.
    let (status, _, message) = status_and_code(raise(&server, &ana, 2).await).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(message.contains("agent"), "{message}");
    assert_eq!(
        server
            .agent_call(
                &agent,
                Method::PUT,
                AGENT_IDENTITY_V2_PATH,
                Some(&serde_json::to_value(published(&agent)).unwrap())
            )
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    let listed: AgentInfo = server
        .get_auth(&ana, &format!("/v1/agents/{}", agent.id))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let recipient = ShareRecipient::pinned(
        agent.keys.public().clone(),
        agent.id.as_bytes(),
        listed.public_identity_v2.as_ref().map(Blob::as_bytes),
        listed
            .public_identity_v2_signature
            .as_ref()
            .map(Blob::as_bytes),
    )
    .unwrap();
    let v2_key = recipient
        .share_project_key(&v.project_ctx(p.id), &p.key)
        .unwrap();
    assert_eq!(v2_key.len(), 1170);
    let res = server
        .post_grant(
            &ana,
            &agent,
            &project_grant(&ana, &agent, 2, &v, &p, v2_key.clone()),
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);

    // Out of range is 400; the floor itself goes up once.
    for bad in [0, 3, u32::MAX] {
        assert_eq!(
            raise(&server, &ana, bad).await.status(),
            StatusCode::BAD_REQUEST,
            "{bad}"
        );
    }
    let res = raise(&server, &ana, 2).await;
    assert_eq!(res.status(), StatusCode::OK);
    let state: FormatFloorState = res.json().await.unwrap();
    assert_eq!(state.format_version_floor, 2);
    let at = state.cutover_at.expect("cutover time");
    let f = formats(&server, &ana).await;
    assert_eq!((f.format_version_floor, f.cutover_at), (2, Some(at)));
    // The same floor again is a no-op; lower is refused.
    let again: FormatFloorState = raise(&server, &ana, 2).await.json().await.unwrap();
    assert_eq!(again, state);
    assert_eq!(raise(&server, &ana, 1).await.status(), StatusCode::CONFLICT);
    let db = server.raw_db().await;
    let stored_floor: i64 =
        sqlx::query_scalar("SELECT format_version_floor FROM accounts WHERE id = $1")
            .bind(ana.account_id.to_string())
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(stored_floor, 2);
    assert!(
        server
            .chain_of(&ana)
            .await
            .iter()
            .any(|e| e.action == "account.format_floor_raised"
                && e.outcome.as_deref() == Some("format version 2"))
    );

    // After the floor: no grant with a version-1 key again.
    let res = server
        .post_grant(&ana, &agent, &project_grant(&ana, &agent, 3, &v, &p, v1))
        .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let res = server
        .post_grant(
            &ana,
            &agent,
            &project_grant(&ana, &agent, 3, &v, &p, v2_key),
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn after_the_floor_vaults_are_0x09_only_and_older_devices_fail_closed() {
    let server = TestServer::start().await;
    let creds = server.signup("ana@example.com", "pw").await;
    let ana = server.login(&creds, "laptop").await;
    assert_eq!(report(&server, &ana, 2).await, StatusCode::NO_CONTENT);

    // Before the floor, a vault whose only key is an owner wrap is refused.
    let create_wrapped = |generation: u32, beside: bool| {
        let id = VaultId::generate();
        let key = VaultKey::generate();
        let (blob, sig) = wrapped(&ana, &ana.identity, id, &key, generation);
        CreateVault {
            id,
            meta: Blob::new(random::array::<48>().to_vec()),
            shared_key: Blob::new(blob.clone()),
            shared_key_signature: Blob::new(sig.clone()),
            shared_key_generation: Some(generation),
            owner_wrap: beside.then(|| OwnerWrap {
                wrapped_key: Blob::new(blob),
                generation,
                signature: Blob::new(sig),
            }),
        }
    };
    let res = server
        .post_auth(&ana, "/v1/vaults")
        .json(&create_wrapped(1, false))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(raise(&server, &ana, 2).await.status(), StatusCode::OK);

    // After it: a `0x20` is refused, with or without the wrap beside it.
    let id = VaultId::generate();
    let key = VaultKey::generate();
    let shared = share_vault_key(ana.identity.public(), &ctx(&ana, id), &key).unwrap();
    let shared_sig = sign_vault_key(&ana.identity, &ctx(&ana, id), &shared).unwrap();
    let (blob, sig) = wrapped(&ana, &ana.identity, id, &key, 1);
    for beside in [
        None,
        Some(OwnerWrap {
            wrapped_key: Blob::new(blob),
            generation: 1,
            signature: Blob::new(sig),
        }),
    ] {
        let res = server
            .post_auth(&ana, "/v1/vaults")
            .json(&CreateVault {
                id,
                meta: Blob::new(random::array::<48>().to_vec()),
                shared_key: Blob::new(shared.clone()),
                shared_key_signature: Blob::new(shared_sig.to_bytes().to_vec()),
                shared_key_generation: None,
                owner_wrap: beside,
            })
            .send()
            .await
            .unwrap();
        let (status, _, message) = status_and_code(res).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(message.contains("0x09"), "{message}");
    }
    // An owner wrap at another generation, or with a second one beside it,
    // is refused; at generation 1 alone it is created.
    for (generation, beside) in [(2, false), (1, true)] {
        let res = server
            .post_auth(&ana, "/v1/vaults")
            .json(&create_wrapped(generation, beside))
            .send()
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            StatusCode::BAD_REQUEST,
            "{generation} {beside}"
        );
    }
    let body = create_wrapped(1, false);
    let res = server
        .post_auth(&ana, "/v1/vaults")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let created: Vault = res.json().await.unwrap();
    assert_eq!(created.shared_key.as_bytes(), body.shared_key.as_bytes());
    assert_eq!(created.shared_key_generation, Some(1));
    assert_eq!(created.owner_wrap, None);

    // A device logging in now runs an older Klav until it reports version
    // 2: every route but the report and sign-out is `426 update_required`,
    // in words an older client shows.
    let old = server.login(&creds, "old laptop").await;
    for path in ["/v1/sync", "/v1/vaults", "/v1/devices", "/v1/account"] {
        let (status, code, message) =
            status_and_code(server.get_auth(&old, path).send().await.unwrap()).await;
        assert_eq!(status, StatusCode::UPGRADE_REQUIRED, "{path}");
        assert_eq!(code, Some(ErrorCode::UpdateRequired), "{path}");
        assert!(message.contains("Update Klav"), "{message}");
    }
    // Reporting version 1 is stored, so the account sees it, and refused.
    assert_eq!(report(&server, &old, 1).await, StatusCode::UPGRADE_REQUIRED);
    let f = formats(&server, &ana).await;
    assert_eq!((f.devices_to_update, f.format_version_floor), (1, 2));
    // Reporting 2 lifts it.
    assert_eq!(report(&server, &old, 2).await, StatusCode::NO_CONTENT);
    assert_eq!(
        server
            .get_auth(&old, "/v1/sync")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    // A device that goes back to 1 is refused at once, and can still sign
    // out.
    assert_eq!(report(&server, &ana, 1).await, StatusCode::UPGRADE_REQUIRED);
    assert_eq!(
        server
            .get_auth(&ana, "/v1/sync")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UPGRADE_REQUIRED
    );
    assert_eq!(
        server
            .post_auth(&ana, "/v1/auth/logout")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );
}

/// `POST /v1/vaults/{id}/projects` of a new project whose key is wrapped
/// with `key`, saying `sent` as the generation it was sealed with.
async fn new_project(
    server: &TestServer,
    s: &Session,
    v: &TestVault,
    key: &VaultKey,
    sent: Option<u32>,
) -> (reqwest::Response, TestProject) {
    let id = ProjectId::generate();
    let project_key = ProjectKey::generate();
    let res = server
        .post_auth(s, &format!("/v1/vaults/{}/projects", v.id))
        .json(&CreateProject {
            id,
            wrapped_key: Blob::new(wrap_project_key(key, &v.project_ctx(id), &project_key)),
            meta: Blob::new(random::array::<32>().to_vec()),
            vault_key_generation: sent,
        })
        .send()
        .await
        .expect("request");
    (
        res,
        TestProject {
            id,
            key: project_key,
        },
    )
}

/// Asserts a write was refused as sealed with a vault key the vault no
/// longer has.
async fn assert_stale(res: reqwest::Response, what: &str) {
    let (status, code, message) = status_and_code(res).await;
    assert_eq!(status, StatusCode::CONFLICT, "{what}: {message}");
    assert_eq!(code, Some(ErrorCode::StaleVaultKey), "{what}: {message}");
}

/// The vault's version, its live projects and the item's version, as
/// stored: a refused write changes none of them.
async fn footprint(server: &TestServer, v: VaultId, item: ItemId) -> (i64, i64, i64) {
    let db = server.raw_db().await;
    let version: i64 = sqlx::query_scalar("SELECT version FROM vaults WHERE id = $1")
        .bind(v.to_string())
        .fetch_one(&db)
        .await
        .expect("vault");
    let projects: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM projects WHERE vault_id = $1 AND deleted_at IS NULL",
    )
    .bind(v.to_string())
    .fetch_one(&db)
    .await
    .expect("projects");
    let item: i64 = sqlx::query_scalar("SELECT version FROM items WHERE id = $1")
        .bind(item.to_string())
        .fetch_one(&db)
        .await
        .expect("item");
    (version, projects, item)
}

/// A1 of the layer's review: a device that missed a rotation of the vault
/// key must not store what it sealed with the old key (`0x02`, `0x12`, an
/// item's `0x15`/`0x16`): the server cannot open it, and once stored no
/// device ever could. Every write that carries one says the generation it
/// sealed with; once the key is an owner wrap alone a stale or missing one
/// is `409 stale_vault_key`, under the same vault lock the rotation takes.
#[tokio::test]
async fn writes_sealed_with_a_replaced_vault_key_are_409_stale_vault_key() {
    let server = TestServer::start().await;
    let creds = server.signup("ana@example.com", "pw").await;
    let ana = server.login(&creds, "laptop").await;
    assert_eq!(report(&server, &ana, 2).await, StatusCode::NO_CONTENT);
    let v = server.create_vault(&ana).await;
    let p = server.create_project(&ana, &v).await;
    let item = login_item("Railway", "ana", "s3cret");
    let (item_key, _) = server.create_item(&ana, &v, &p, &item).await;
    stage_a(&server, &ana, &v).await;

    // Before any rotation the vault's key is the one its `0x20` holds:
    // an older build (no generation), the `0x20` (`0`) and stage A's wrap
    // (`1`) all seal with it. Any other generation is stale.
    let mut live = vec![p];
    for sent in [None, Some(0), Some(1)] {
        let (res, project) = new_project(&server, &ana, &v, &v.key, sent).await;
        assert_eq!(res.status(), StatusCode::CREATED, "{sent:?}");
        live.push(project);
    }
    assert_stale(
        new_project(&server, &ana, &v, &v.key, Some(2)).await.0,
        "a generation the vault never had",
    )
    .await;

    // The rotation: generation 2, the owner wrap alone.
    let new_key = VaultKey::generate();
    let open: Vec<&TestProject> = live.iter().collect();
    let body = rotation(&server, &ana, &v, &open, &new_key, Some(1)).await;
    assert_eq!(
        rotate(&server, &ana, v.id, &body).await.status(),
        StatusCode::OK
    );
    let rotated = TestVault {
        id: v.id,
        owner: v.owner,
        key: new_key,
    };
    let empty = &live[3];
    let before = footprint(&server, v.id, item.id()).await;

    // Every write that carries something sealed with the vault key, sealed
    // with the old one (no generation, `0`, `1`): refused, nothing stored.
    let vault_now = vault(&server, &ana, v.id).await;
    let projects_now = projects(&server, &ana, v.id).await;
    let p_now = projects_now
        .projects
        .iter()
        .find(|x| x.id == live[0].id)
        .unwrap();
    for sent in [None, Some(0), Some(1)] {
        assert_stale(
            new_project(&server, &ana, &v, &v.key, sent).await.0,
            "create_project",
        )
        .await;
        let res = server
            .put_auth(
                &ana,
                &format!("/v1/vaults/{}/projects/{}", v.id, live[0].id),
            )
            .json(&UpdateProject {
                version: p_now.version + 1,
                wrapped_key: Blob::new(wrap_project_key(
                    &v.key,
                    &v.project_ctx(live[0].id),
                    &live[0].key,
                )),
                meta: Blob::new(random::array::<32>().to_vec()),
                vault_key_generation: sent,
            })
            .send()
            .await
            .unwrap();
        assert_stale(res, "update_project").await;
        let res = server
            .put_auth(&ana, &format!("/v1/vaults/{}", v.id))
            .json(&UpdateVault {
                version: vault_now.version + 1,
                meta: Blob::new(random::array::<48>().to_vec()),
                vault_key_generation: sent,
            })
            .send()
            .await
            .unwrap();
        assert_stale(res, "update_vault").await;
        let res = server
            .post_auth(
                &ana,
                &format!("/v1/vaults/{}/projects/{}/rotate", v.id, empty.id),
            )
            .json(&RotateProject {
                version: 2,
                wrapped_key: Blob::new(wrap_project_key(
                    &v.key,
                    &v.project_ctx(empty.id),
                    &ProjectKey::generate(),
                )),
                meta: Blob::new(random::array::<32>().to_vec()),
                keys: Vec::new(),
                vault_key_generation: sent,
            })
            .send()
            .await
            .unwrap();
        assert_stale(res, "rotate a project's key").await;
        let fresh = login_item("Fresh", "ana", "x");
        let (_, mut create) = server.create_item_body(&ana, &v, &live[0], &fresh).await;
        create.vault_key_generation = sent;
        let res = server
            .post_auth(&ana, &format!("/v1/vaults/{}/items", v.id))
            .json(&create)
            .send()
            .await
            .unwrap();
        assert_stale(res, "create_item").await;
        let mut update = server
            .update_item_body(&ana, &v, &live[0], &item, &item_key, 2)
            .await;
        update.vault_key_generation = sent;
        let res = server
            .put_auth(&ana, &format!("/v1/vaults/{}/items/{}", v.id, item.id()))
            .json(&update)
            .send()
            .await
            .unwrap();
        assert_stale(res, "update_item").await;
        assert_eq!(
            footprint(&server, v.id, item.id()).await,
            before,
            "{sent:?}"
        );
    }

    // The same writes with the vault's generation are taken.
    let (res, _) = new_project(&server, &ana, &rotated, &rotated.key, Some(2)).await;
    assert_eq!(res.status(), StatusCode::CREATED);
    let res = server
        .put_auth(
            &ana,
            &format!("/v1/vaults/{}/projects/{}", v.id, live[0].id),
        )
        .json(&UpdateProject {
            version: p_now.version + 1,
            wrapped_key: Blob::new(wrap_project_key(
                &rotated.key,
                &v.project_ctx(live[0].id),
                &live[0].key,
            )),
            meta: Blob::new(random::array::<32>().to_vec()),
            vault_key_generation: Some(2),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let res = server
        .put_auth(&ana, &format!("/v1/vaults/{}", v.id))
        .json(&UpdateVault {
            version: vault_now.version + 1,
            meta: Blob::new(random::array::<48>().to_vec()),
            vault_key_generation: Some(2),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let res = server
        .post_auth(
            &ana,
            &format!("/v1/vaults/{}/projects/{}/rotate", v.id, empty.id),
        )
        .json(&RotateProject {
            version: 2,
            wrapped_key: Blob::new(wrap_project_key(
                &rotated.key,
                &v.project_ctx(empty.id),
                &ProjectKey::generate(),
            )),
            meta: Blob::new(random::array::<32>().to_vec()),
            keys: Vec::new(),
            vault_key_generation: Some(2),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let fresh = login_item("Fresh", "ana", "x");
    let (_, mut create) = server.create_item_body(&ana, &v, &live[0], &fresh).await;
    create.vault_key_generation = Some(2);
    let res = server
        .post_auth(&ana, &format!("/v1/vaults/{}/items", v.id))
        .json(&create)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let mut update = server
        .update_item_body(&ana, &v, &live[0], &item, &item_key, 2)
        .await;
    update.vault_key_generation = Some(2);
    let res = server
        .put_auth(&ana, &format!("/v1/vaults/{}/items/{}", v.id, item.id()))
        .json(&update)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // A later rotation makes generation 2 stale in turn.
    let all = projects(&server, &ana, v.id).await;
    assert!(all.projects.len() >= live.len());
    let body = rotation_of_listed(&server, &ana, &rotated, &VaultKey::generate(), 2).await;
    assert_eq!(
        rotate(&server, &ana, v.id, &body).await.status(),
        StatusCode::OK
    );
    let mut update = server
        .update_item_body(&ana, &v, &live[0], &item, &item_key, 3)
        .await;
    update.vault_key_generation = Some(2);
    let res = server
        .put_auth(&ana, &format!("/v1/vaults/{}/items/{}", v.id, item.id()))
        .json(&update)
        .send()
        .await
        .unwrap();
    assert_stale(res, "generation 2 after the rotation to 3").await;
}

/// A rotation of a vault whose project keys this test only knows wrapped
/// with `current` (every listed project re-wrapped from there) to
/// `new_key`, from `expected`.
async fn rotation_of_listed(
    server: &TestServer,
    s: &Session,
    current: &TestVault,
    new_key: &VaultKey,
    expected: u32,
) -> RotateVaultKey {
    let listed = projects(server, s, current.id).await;
    let open: Vec<TestProject> = listed
        .projects
        .iter()
        .map(|p| {
            TestServer::open_project(
                current,
                p.id,
                p.wrapped_key.as_ref().expect("live").as_bytes(),
            )
        })
        .collect();
    let refs: Vec<&TestProject> = open.iter().collect();
    rotation(server, s, current, &refs, new_key, Some(expected)).await
}

/// B2 of the layer's review: the rotation seals again what the account
/// already stores, so an account at its vault-data quota still leaves the
/// classical key behind (each re-sealed item's old version goes to the
/// history and keeps counting); only what an item grows past a re-seal's
/// slack counts, so an inflated rotation is `403 quota_exceeded`.
#[tokio::test]
async fn an_account_at_its_vault_data_quota_still_rotates_its_vault_key() {
    let server = TestServer::start_with(|c| {
        c.limits.max_account_vault_bytes = 30_000;
    })
    .await;
    let creds = server.signup("ana@example.com", "pw").await;
    let ana = server.login(&creds, "laptop").await;
    assert_eq!(report(&server, &ana, 2).await, StatusCode::NO_CONTENT);
    let v = server.create_vault(&ana).await;
    let p = server.create_project(&ana, &v).await;
    let mut stored = Vec::new();
    let mut full = false;
    for n in 0..12 {
        let item = login_item(&format!("item {n}"), "ana", &"p".repeat(4000));
        let (key, body) = server.create_item_body(&ana, &v, &p, &item).await;
        let res = server
            .post_auth(&ana, &format!("/v1/vaults/{}/items", v.id))
            .json(&body)
            .send()
            .await
            .unwrap();
        if res.status() == StatusCode::FORBIDDEN {
            let (_, code, _) = status_and_code(res).await;
            assert_eq!(code, Some(ErrorCode::QuotaExceeded));
            full = true;
            break;
        }
        assert_eq!(res.status(), StatusCode::CREATED);
        stored.push((item, key));
    }
    assert!(full, "the quota is reached");
    let new_key = VaultKey::generate();
    let mut body = rotation(&server, &ana, &v, &[&p], &new_key, None).await;
    let resealed = |item: &klav_core::model::Item, key: &klav_core::crypto::keys::ItemKey| {
        let resealed = seal(&v, &p, item, key, 2);
        ResealedItem {
            item_id: item.id(),
            version: 2,
            overview: Blob::new(resealed.sealed.overview),
            details: Blob::new(resealed.sealed.details),
        }
    };
    // A rotation is no way in for more data: items five times bigger than
    // what they stored (a client that pads them) count against the quota.
    let mut inflated = body.clone();
    inflated.items = stored
        .iter()
        .map(|(item, key)| {
            let mut big = item.clone();
            big.field_mut("password")
                .expect("password")
                .set_value(&"p".repeat(20_000))
                .expect("set");
            resealed(&big, key)
        })
        .collect();
    let (status, code, _) = status_and_code(rotate(&server, &ana, v.id, &inflated).await).await;
    assert_eq!(
        (status, code),
        (StatusCode::FORBIDDEN, Some(ErrorCode::QuotaExceeded))
    );
    assert_eq!(stored_generation(&server, v.id).await, None);
    // Every stored item sealed again as its next version, the same size:
    // far more than the room left, and taken.
    body.items = stored
        .iter()
        .map(|(item, key)| resealed(item, key))
        .collect();
    let res = rotate(&server, &ana, v.id, &body).await;
    let (status, _, message) = status_and_code(res).await;
    assert_eq!(status, StatusCode::OK, "{message}");
    assert_eq!(stored_generation(&server, v.id).await, Some(1));
}

async fn stored_generation(server: &TestServer, id: VaultId) -> Option<i64> {
    stored(server, id).await.1
}
