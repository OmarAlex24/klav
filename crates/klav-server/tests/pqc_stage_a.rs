//! ADR 0057 stage A on the server (layer 06): each device's coarse format
//! version and the account's oldest active one, the account's v2 identity,
//! and the owner's `0x09` wrap kept beside the `0x20`. Runs on SQLite, and
//! on Postgres with `KLAV_TEST_DATABASE_URL`, so migration `0031` is
//! exercised on both.

mod common;

use common::TestServer;
use common::client::Session;
use klav_core::crypto::context::{ProjectContext, VaultContext};
use klav_core::crypto::encoding::Kind;
use klav_core::crypto::identity::IdentityKeyPair;
use klav_core::crypto::keys::{AccountWrapKey, ProjectKey, VaultKey};
use klav_core::crypto::share::{open_shared_vault_key, share_vault_key, sign_vault_key};
use klav_core::crypto::v2;
use klav_core::crypto::wrap::{
    sign_owner_vault_key, unwrap_project_key, wrap_owner_vault_key, wrap_project_key,
};
use klav_core::ids::{ProjectId, VaultId};
use klav_proto::Blob;
use klav_proto::auth::{AccountInfo, DeviceFormat, DeviceList, PublishIdentityV2};
use klav_proto::sync::{AccountFormats, Changes, SyncState};
use klav_proto::vault::{CreateVault, OwnerWrap, SignVaultKey, Vault};
use reqwest::StatusCode;
use serde_json::json;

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

async fn devices(server: &TestServer, s: &Session) -> DeviceList {
    server
        .get_auth(s, "/v1/devices")
        .send()
        .await
        .expect("request")
        .json()
        .await
        .expect("devices")
}

async fn report(server: &TestServer, s: &Session, body: serde_json::Value) -> StatusCode {
    server
        .put_auth(s, "/v1/devices/current/format")
        .json(&body)
        .send()
        .await
        .expect("request")
        .status()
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

/// The owner wrap of `key` at `generation`, signed by `signer` at
/// `signed_at`.
fn owner_wrap(
    s: &Session,
    signer: &IdentityKeyPair,
    id: VaultId,
    key: &VaultKey,
    generation: u32,
    signed_at: u32,
) -> OwnerWrap {
    let ctx = VaultContext {
        account: s.account_id,
        vault: id,
    };
    let blob = wrap_owner_vault_key(
        &AccountWrapKey::derive(&s.identity, s.account_id),
        &ctx,
        generation,
        key,
    );
    let signature = sign_owner_vault_key(signer, &ctx, signed_at, &blob).expect("sign");
    OwnerWrap {
        wrapped_key: Blob::new(blob),
        generation,
        signature: Blob::new(signature.to_bytes().to_vec()),
    }
}

async fn put_wrap(server: &TestServer, s: &Session, id: VaultId, wrap: &OwnerWrap) -> StatusCode {
    server
        .put_auth(s, &format!("/v1/vaults/{id}/owner-wrap"))
        .json(wrap)
        .send()
        .await
        .expect("request")
        .status()
}

#[tokio::test]
async fn devices_report_their_format_and_the_account_tracks_the_oldest_active() {
    let server = TestServer::start().await;
    let creds = server.signup("ana@example.com", "pw").await;
    let laptop = server.login(&creds, "laptop").await;
    let phone = server.login(&creds, "phone").await;

    // Never inferred from silence: every device starts at 1.
    let list = devices(&server, &laptop).await;
    assert!(list.devices.iter().all(|d| d.format_version == 1));
    assert_eq!(list.oldest_format_version, Some(1));
    let f = formats(&server, &laptop).await;
    assert_eq!(
        (
            f.device_format_version,
            f.oldest_device_format_version,
            f.devices_to_update
        ),
        (1, 1, 2)
    );

    assert_eq!(
        report(&server, &laptop, json!({"format_version": 2})).await,
        StatusCode::NO_CONTENT
    );
    let f = formats(&server, &laptop).await;
    assert_eq!(
        (
            f.device_format_version,
            f.oldest_device_format_version,
            f.devices_to_update
        ),
        (2, 1, 1)
    );
    // The phone sees its own version, not the laptop's.
    assert_eq!(formats(&server, &phone).await.device_format_version, 1);
    let list = devices(&server, &phone).await;
    let laptop_row = list
        .devices
        .iter()
        .find(|d| d.id == laptop.device_id)
        .unwrap();
    assert_eq!(laptop_row.format_version, 2);
    assert_eq!(list.oldest_format_version, Some(1));

    // A revoked device no longer holds the account back.
    let res = server
        .delete_auth(&laptop, &format!("/v1/devices/{}", phone.device_id))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    let f = formats(&server, &laptop).await;
    assert_eq!(
        (f.oldest_device_format_version, f.devices_to_update),
        (2, 0)
    );
    assert_eq!(
        devices(&server, &laptop).await.oldest_format_version,
        Some(2)
    );

    // Out of range or malformed reports are refused; going down is not.
    for bad in [
        json!({"format_version": 0}),
        json!({"format_version": 256}),
        json!({"format_version": 2, "extra": true}),
        json!({}),
    ] {
        assert_eq!(
            report(&server, &laptop, bad.clone()).await,
            StatusCode::BAD_REQUEST,
            "{bad}"
        );
    }
    assert_eq!(
        report(
            &server,
            &laptop,
            serde_json::to_value(DeviceFormat { format_version: 1 }).unwrap()
        )
        .await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(formats(&server, &laptop).await.device_format_version, 1);
}

#[tokio::test]
async fn the_v2_identity_is_published_once_and_only_with_a_valid_cross_signature() {
    let server = TestServer::start().await;
    let creds = server.signup("ana@example.com", "pw").await;
    let ana = server.login(&creds, "laptop").await;
    let ours = ana.identity.v2();
    let subject = *ana.account_id.as_bytes();
    let signature = v2::sign_identity_v2(&ana.identity, &subject, ours.public()).unwrap();
    let body = |identity: Vec<u8>, signature: Vec<u8>| PublishIdentityV2 {
        public_identity_v2: Blob::new(identity),
        signature: Blob::new(signature),
    };
    let publish = |req: PublishIdentityV2| {
        let request = server.put_auth(&ana, "/v1/account/identity-v2").json(&req);
        async move { request.send().await.expect("request").status() }
    };
    assert_eq!(formats(&server, &ana).await.public_identity_v2, None);

    // Refused: another subject, a v2 identity with another Ed25519 key,
    // another X-Wing half, a bad length or header, filler X-Wing bytes, and
    // a short signature.
    let other_subject = v2::sign_identity_v2(&ana.identity, &[7; 16], ours.public()).unwrap();
    let stranger = IdentityKeyPair::generate();
    let foreign = stranger.v2();
    let foreign_sig = v2::sign_identity_v2(&stranger, &subject, foreign.public()).unwrap();
    let mut swapped = ours.public().encode();
    swapped[2..2 + v2::XWING_PUBLIC_KEY_LEN]
        .copy_from_slice(stranger.v2().public().xwing_public_key());
    let mut v1_header = ours.public().encode();
    v1_header[0] = 0x01;
    let filler = v2::PublicIdentityV2::new(
        Box::new([0xff; v2::XWING_PUBLIC_KEY_LEN]),
        *ana.identity.public().ed25519(),
    )
    .unwrap();
    let filler_sig = v2::sign_identity_v2(&ana.identity, &subject, &filler).unwrap();
    for (what, req) in [
        (
            "other subject",
            body(ours.public().encode(), other_subject.to_bytes().to_vec()),
        ),
        (
            "foreign identity",
            body(foreign.public().encode(), foreign_sig.to_bytes().to_vec()),
        ),
        (
            "swapped X-Wing half",
            body(swapped, signature.to_bytes().to_vec()),
        ),
        (
            "truncated",
            body(
                ours.public().encode()[..1249].to_vec(),
                signature.to_bytes().to_vec(),
            ),
        ),
        ("v1 header", body(v1_header, signature.to_bytes().to_vec())),
        (
            "filler X-Wing key",
            body(filler.encode(), filler_sig.to_bytes().to_vec()),
        ),
        (
            "short signature",
            body(ours.public().encode(), signature.to_bytes()[..63].to_vec()),
        ),
    ] {
        assert_eq!(publish(req).await, StatusCode::BAD_REQUEST, "{what}");
    }
    assert_eq!(formats(&server, &ana).await.public_identity_v2, None);

    // Published, then the same again is a no-op.
    let good = || body(ours.public().encode(), signature.to_bytes().to_vec());
    assert_eq!(publish(good()).await, StatusCode::NO_CONTENT);
    assert_eq!(publish(good()).await, StatusCode::NO_CONTENT);

    // Read back from the account and from the sync state, it verifies
    // against the v1 identity the client holds.
    let info: AccountInfo = server
        .get_auth(&ana, "/v1/account")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let listed = v2::PublicIdentityV2::decode(info.public_identity_v2.unwrap().as_bytes()).unwrap();
    let listed_sig: [u8; 64] = info
        .public_identity_v2_signature
        .unwrap()
        .as_bytes()
        .try_into()
        .unwrap();
    assert_eq!(
        v2::verify_identity_v2(
            ana.identity.public(),
            &subject,
            &listed,
            &klav_core::crypto::sign::Signature::from_bytes(listed_sig),
        ),
        Ok(())
    );
    assert_eq!(&listed, ours.public());
    let f = formats(&server, &ana).await;
    assert_eq!(
        f.public_identity_v2.map(Blob::into_bytes),
        Some(ours.public().encode())
    );

    // Another identity that would verify (another X-Wing key, signed by
    // this account) never replaces the stored one.
    let other = v2::PublicIdentityV2::new(
        Box::new(*stranger.v2().public().xwing_public_key()),
        *ana.identity.public().ed25519(),
    )
    .unwrap();
    let other_sig = v2::sign_identity_v2(&ana.identity, &subject, &other).unwrap();
    assert_eq!(
        publish(body(other.encode(), other_sig.to_bytes().to_vec())).await,
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn the_owner_wrap_is_checked_kept_beside_the_0x20_and_never_goes_back() {
    let server = TestServer::start().await;
    let creds = server.signup("ana@example.com", "pw").await;
    let ana = server.login(&creds, "laptop").await;
    let other_creds = server.signup("bea@example.com", "pw").await;
    let bea = server.login(&other_creds, "laptop").await;

    // Created with both: the `0x20` (for devices that do not read `0x09`)
    // and the owner wrap of the same key at generation 1.
    let id = VaultId::generate();
    let key = VaultKey::generate();
    let ctx = VaultContext {
        account: ana.account_id,
        vault: id,
    };
    let shared = share_vault_key(ana.identity.public(), &ctx, &key).unwrap();
    let shared_sig = sign_vault_key(&ana.identity, &ctx, &shared).unwrap();
    let wrap = owner_wrap(&ana, &ana.identity, id, &key, 1, 1);
    let create = |wrap: Option<OwnerWrap>| CreateVault {
        id,
        meta: Blob::new(vec![7; 48]),
        shared_key: Blob::new(shared.clone()),
        shared_key_signature: Blob::new(shared_sig.to_bytes().to_vec()),
        shared_key_generation: None,
        owner_wrap: wrap,
    };
    // A wrap signed at another generation is refused at creation too, and
    // so is one at any generation but stage A's 1, validly signed or not:
    // a first wrap at `u32::MAX` would leave stage B's rotations no room.
    for (generation, signed_at) in [(1, 2), (2, 2), (u32::MAX, u32::MAX)] {
        let res = server
            .post_auth(&ana, "/v1/vaults")
            .json(&create(Some(owner_wrap(
                &ana,
                &ana.identity,
                id,
                &key,
                generation,
                signed_at,
            ))))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{generation}");
    }
    let res = server
        .post_auth(&ana, "/v1/vaults")
        .json(&create(Some(wrap.clone())))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let created: Vault = res.json().await.unwrap();
    assert_eq!(created.owner_wrap.as_ref(), Some(&wrap));
    assert_eq!(created.shared_key.as_bytes(), shared.as_slice());
    assert_eq!(created.shared_key_generation, None);
    // The `0x20` still opens to the same key: a device that only reads
    // `0x20` is unaffected.
    let opened = open_shared_vault_key(&ana.identity, &ctx, created.shared_key.as_bytes()).unwrap();
    let project = ProjectContext {
        account: ana.account_id,
        vault: id,
        project: ProjectId::generate(),
    };
    let sealed = wrap_project_key(&key, &project, &ProjectKey::generate());
    assert!(unwrap_project_key(&opened, &project, &sealed).is_ok());
    // In the changes other devices fetch, too.
    let changes: Changes = server
        .get_auth(&ana, &format!("/v1/vaults/{id}/changes?since=0"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(changes.vault.unwrap().owner_wrap, Some(wrap.clone()));

    // The same wrap again is a no-op; another one is 409, and one at a
    // generation other than 1 is 400 (each with its own valid signature).
    assert_eq!(put_wrap(&server, &ana, id, &wrap).await, StatusCode::OK);
    let revision = vault(&server, &ana, id).await.revision;
    let fresh = owner_wrap(&ana, &ana.identity, id, &key, 1, 1);
    assert_ne!(fresh, wrap, "a new nonce");
    assert_eq!(
        put_wrap(&server, &ana, id, &fresh).await,
        StatusCode::CONFLICT
    );
    for generation in [2, u32::MAX] {
        assert_eq!(
            put_wrap(
                &server,
                &ana,
                id,
                &owner_wrap(&ana, &ana.identity, id, &key, generation, generation)
            )
            .await,
            StatusCode::BAD_REQUEST,
            "{generation}"
        );
    }
    assert_eq!(
        vault(&server, &ana, id).await.owner_wrap,
        Some(wrap.clone())
    );
    assert_eq!(vault(&server, &ana, id).await.revision, revision);

    // Signing the `0x20` (TOFU) and renaming the vault keep the wrap: no
    // route drops it.
    let res = server
        .put_auth(&ana, &format!("/v1/vaults/{id}/signature"))
        .json(&SignVaultKey {
            shared_key_signature: Blob::new(shared_sig.to_bytes().to_vec()),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let res = server
        .put_auth(&ana, &format!("/v1/vaults/{id}"))
        .json(&json!({"version": 2, "meta": Blob::new(vec![8; 48])}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        vault(&server, &ana, id).await.owner_wrap,
        Some(wrap.clone())
    );

    // A vault created without one (an older client) takes it later, at
    // generation 1 only, and bumps the revision so other devices see it.
    let legacy = server.create_vault(&ana).await;
    let before = vault(&server, &ana, legacy.id).await;
    assert_eq!(before.owner_wrap, None);
    let good = owner_wrap(&ana, &ana.identity, legacy.id, &legacy.key, 1, 1);
    let mut checks: Vec<(&str, OwnerWrap)> = Vec::new();
    // Any generation but 1, each validly signed at it: a first wrap at
    // `u32::MAX` would lock the vault out of stage B's rotations.
    for (what, generation) in [
        ("generation 0", 0),
        ("generation 2", 2),
        ("generation u32::MAX", u32::MAX),
    ] {
        checks.push((
            what,
            owner_wrap(
                &ana,
                &ana.identity,
                legacy.id,
                &legacy.key,
                generation,
                generation,
            ),
        ));
    }
    // Wrong length, version or kind.
    let mut long = good.clone();
    long.wrapped_key = Blob::new([good.wrapped_key.as_bytes(), &[0]].concat());
    checks.push(("75 bytes", long));
    let mut short = good.clone();
    short.wrapped_key = Blob::new(good.wrapped_key.as_bytes()[..73].to_vec());
    checks.push(("73 bytes", short));
    for (at, byte, what) in [
        (0, 0x02, "version 2"),
        (1, Kind::SharedVaultKey as u8, "kind 0x20"),
    ] {
        let mut b = good.wrapped_key.as_bytes().to_vec();
        b[at] = byte;
        let mut w = good.clone();
        w.wrapped_key = Blob::new(b);
        checks.push((what, w));
    }
    // Signatures: short, by another account, at another generation, over
    // another vault's wrap.
    let mut short_sig = good.clone();
    short_sig.signature = Blob::new(good.signature.as_bytes()[..63].to_vec());
    checks.push(("short signature", short_sig));
    checks.push((
        "signed by another identity",
        owner_wrap(&ana, &bea.identity, legacy.id, &legacy.key, 1, 1),
    ));
    checks.push((
        "signed at generation 2",
        owner_wrap(&ana, &ana.identity, legacy.id, &legacy.key, 1, 2),
    ));
    checks.push(("another vault's wrap", wrap.clone()));
    for (what, w) in checks {
        assert_eq!(
            put_wrap(&server, &ana, legacy.id, &w).await,
            StatusCode::BAD_REQUEST,
            "{what}"
        );
    }
    let unknown = server
        .put_auth(&ana, &format!("/v1/vaults/{}/owner-wrap", legacy.id))
        .json(&json!({
            "wrapped_key": good.wrapped_key,
            "generation": 1,
            "signature": good.signature,
            "extra": 1,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(unknown.status(), StatusCode::BAD_REQUEST);
    // Not the owner: another account cannot see the vault at all.
    let res = server
        .put_auth(&bea, &format!("/v1/vaults/{}/owner-wrap", legacy.id))
        .json(&good)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);

    assert_eq!(
        put_wrap(&server, &ana, legacy.id, &good).await,
        StatusCode::OK
    );
    let after = vault(&server, &ana, legacy.id).await;
    assert_eq!(after.owner_wrap, Some(good.clone()));
    assert_eq!(after.shared_key.as_bytes(), before.shared_key.as_bytes());
    assert_eq!(
        after.shared_key_signature.as_ref().map(Blob::as_bytes),
        before.shared_key_signature.as_ref().map(Blob::as_bytes)
    );
    assert!(after.revision > before.revision);
    let changes: Changes = server
        .get_auth(
            &ana,
            &format!("/v1/vaults/{}/changes?since={}", legacy.id, before.revision),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(changes.vault.unwrap().owner_wrap, Some(good));
}
