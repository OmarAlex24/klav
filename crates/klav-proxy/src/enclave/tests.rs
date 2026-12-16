//! Klav Cloud's enclave end to end (ADR 0051, layer 3), on any machine:
//! enclaves with a fake NSM (a test P-384 chain from `klav-core`'s
//! `nitro-testkit`), a mock of the repository's published manifests, and,
//! for the accounts, a real `klav-server`, the person's client and a real
//! `klav-forward`.
//!
//! The two "enclaves" of a hand-off are two [`Enclave`]s in this test
//! process, each with its own NSM, seed and API listener, talking over
//! loopback TCP exactly as two enclaves talk through their parents. No
//! build ever has a fake NSM outside a test.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use klav_client::issuers::IssuerSpec;
use klav_client::item_grants::ItemGrantRequest;
use klav_client::proxy_admin::PairingCheck;
use klav_client::{Home, SignupRequest, Unlocked, signup};
use klav_core::crypto::kdf::MasterPassword;
use klav_core::crypto::sandbox::{SandboxPackage, decode_package};
use klav_core::ids::{AccountId, AgentId, ItemId};
use klav_core::model::item::{Item, ItemKind};
use klav_core::nitro::fake::{FakeAttestation, FakeNitro, FakeReleaseKey, test_pcrs};
use klav_core::nitro::{Pcr, derive_account_keys, hosted_service_keys, sign_hosted_registration};
use klav_core::policy::{
    DomainPattern, Effect, HttpMethod, PathPrefix, Permission, Policy, Rule, Scope,
};
use klav_forward::forward::{LEGACY_SERVER_NAME, Proxy as Forwarder, server_name_for};
use klav_proto::Blob;
use klav_proto::agent::{
    AgentStatus, HostedProxyStatus, HostedRegistrationProof, OAuthEpoch, OAuthLeaseRequest,
    OAuthProfile, ProxyProfile, RegisterHostedAgent,
};
use klav_sdk::proxy::OAuthLeaseAnswer;
use klav_sdk::sandbox::{self as issuer_api, StartRequest};
use klav_sdk::{Agent, KeyStore, MemoryAgent, Registration};
use rustls::pki_types::ServerName;

use super::attest::FakeNsm;
use super::engine::{
    AttestAnswer, EnrollAnswer, EnrollRequest, HelloAnswer, HelloRequest, ManifestWire,
    SealRequest, StatusAnswer,
};
use super::registry::Enrollment;
use super::{Anchors, Enclave, EnclaveConfig, PublishedRepo, QuotaLimits, SignedManifest};
use crate::channel::ChannelLimits;
use crate::channel_e2e_tests::{Raw, claim_request, global_log, key, upstream_client};
use crate::e2e_tests::Upstream;
use crate::e2e_tests::common::ServerProcess;
use crate::transport::TcpAcceptor;

const ENDPOINT: &str = "proxy.klav.test";
const RELEASE: &str = "active";
const SECOND: Duration = Duration::from_secs(1);
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

fn now() -> u64 {
    super::now_ms()
}

// ------------------------------------------------------------- fixtures --

/// The PCR3 of Klav's instance role, in every approved manifest.
fn klav_role() -> Pcr {
    test_pcrs("klav instance role")[3]
}

/// An enclave image: its version and PCR0–3 (PCR3: the instance role it
/// runs under).
#[derive(Clone)]
struct Image {
    version: &'static str,
    pcrs: [Pcr; 4],
}

fn image(version: &'static str) -> Image {
    let mut pcrs = test_pcrs(&format!("image {version}"));
    pcrs[3] = klav_role();
    Image { version, pcrs }
}

fn hex(bytes: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(bytes)
}

/// A manifest in the ADR's field order, signed by `signer`, with `pad`
/// spaces at its end (two different byte strings for the same content).
fn manifest_with(
    seq: u64,
    images: &[(&Image, &str)],
    signer: &FakeReleaseKey,
    pad: usize,
) -> SignedManifest {
    manifest_at_epoch(seq, 0, images, signer, pad)
}

/// [`manifest_with`] with a `seed_epoch` (ADR 0051 §4.4, ADR 0057 §4.2).
fn manifest_at_epoch(
    seq: u64,
    seed_epoch: u32,
    images: &[(&Image, &str)],
    signer: &FakeReleaseKey,
    pad: usize,
) -> SignedManifest {
    let images: Vec<String> = images
        .iter()
        .map(|(img, status)| {
            format!(
                r#"{{"version":"{}","commit":"{}","arch":"aarch64","pcr0":"{}","pcr1":"{}","pcr2":"{}","status":"{status}"}}"#,
                img.version,
                hex(&img.pcrs[0][..20]),
                hex(&img.pcrs[0]),
                hex(&img.pcrs[1]),
                hex(&img.pcrs[2]),
            )
        })
        .collect();
    let json = format!(
        r#"{{"v":1,"seq":{seq},"seed_epoch":{seed_epoch},"issued_at_ms":{},"expires_at_ms":{},"endpoint":"{ENDPOINT}","server":"api.klav.dev","images":[{}],"parent_roles":["{}"],"egress":["203.0.113.10/32"]}}{}"#,
        now() - 60_000,
        now() + 20 * DAY_MS,
        images.join(","),
        hex(&klav_role()),
        " ".repeat(pad),
    );
    let bytes = json.into_bytes();
    SignedManifest {
        signature: signer.sign(&bytes),
        bytes,
    }
}

fn manifest(seq: u64, images: &[(&Image, &str)]) -> SignedManifest {
    manifest_with(seq, images, &FakeReleaseKey::new(RELEASE), 0)
}

/// The repository's files, by name.
type Files = Arc<Mutex<HashMap<String, Vec<u8>>>>;

/// A mock of `raw.githubusercontent.com/…/deploy/nitro/manifests/`.
struct Repo {
    base: String,
    files: Files,
}

impl Repo {
    async fn start() -> Self {
        use axum::extract::{Path, State};
        let files: Files = Arc::default();
        let app = axum::Router::new()
            .route(
                "/manifests/{name}",
                axum::routing::get(
                    |State(files): State<Files>, Path(name): Path<String>| async move {
                        match files.lock().expect("lock").get(&name) {
                            Some(bytes) => (axum::http::StatusCode::OK, bytes.clone()),
                            None => (axum::http::StatusCode::NOT_FOUND, Vec::new()),
                        }
                    },
                ),
            )
            .with_state(Arc::clone(&files));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self {
            base: format!("http://{addr}/manifests/"),
            files,
        }
    }

    /// Commits `m` as `<seq>.json` and `<seq>.json.sig`.
    fn publish(&self, seq: u64, m: &SignedManifest) {
        let mut files = self.files.lock().expect("lock");
        files.insert(format!("{seq}.json"), m.bytes.clone());
        files.insert(
            format!("{seq}.json.sig"),
            format!("{}\n", m.signature_hex()).into_bytes(),
        );
    }
}

/// AWS, as the tests see it: one fake root for every enclave.
struct World {
    nitro: Arc<FakeNitro>,
    repo: Repo,
}

impl World {
    async fn new() -> Self {
        Self {
            nitro: Arc::new(FakeNitro::new("aws", now())),
            repo: Repo::start().await,
        }
    }

    fn config(&self, server: &str, limits: QuotaLimits) -> EnclaveConfig {
        EnclaveConfig {
            server: server.to_owned(),
            endpoint: ENDPOINT.into(),
            server_http: reqwest::Client::new(),
            upstream: upstream_client(),
            tunnels: crate::tunnel_e2e_tests::tunnel_client(),
            pg_egress: None,
            limits,
            channel_limits: ChannelLimits::default(),
        }
    }

    /// An enclave running `img` under this world's root.
    fn enclave_with(&self, img: &Image, server: &str, limits: QuotaLimits) -> Arc<Enclave> {
        Enclave::new(
            self.config(server, limits),
            Arc::new(FakeNsm {
                nitro: Arc::clone(&self.nitro),
                pcrs: img.pcrs,
            }),
            Anchors::test(self.nitro.root(), &[FakeReleaseKey::new(RELEASE).public()]),
            Arc::new(PublishedRepo::new(&self.repo.base, reqwest::Client::new()).expect("repo")),
        )
        .expect("enclave")
    }

    fn enclave(&self, img: &Image) -> Arc<Enclave> {
        self.enclave_with(img, "http://127.0.0.1:9", QuotaLimits::default())
    }
}

/// Serves the enclave's API on loopback; returns its base URL.
async fn api(enclave: &Arc<Enclave>) -> String {
    let listener = TcpAcceptor(
        tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind"),
    );
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(Arc::clone(enclave).serve_api(Box::new(listener)));
    format!("http://{addr}")
}

/// Serves the enclave's channel on loopback.
async fn channel(enclave: &Arc<Enclave>) -> SocketAddr {
    let listener = TcpAcceptor(
        tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind"),
    );
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(Arc::clone(enclave).serve_channel(Box::new(listener)));
    addr
}

fn enrollment(n: u8) -> Enrollment {
    Enrollment {
        account_id: AccountId::from_bytes([n; 16]),
        agent_id: AgentId::from_bytes([n + 100; 16]),
        generation: 0,
        email: format!("person{n}@example.com"),
        account_public_identity: Blob::new(
            klav_core::crypto::identity::IdentityKeyPair::generate()
                .public()
                .encode()
                .to_vec(),
        ),
        enrolled_at_ms: now(),
    }
}

/// An attestation for `account` through the API, and its `user_data`.
async fn attested_binding(base: &str, account: AccountId, nitro: &FakeNitro) -> Vec<u8> {
    let nonce = data_encoding::BASE64URL_NOPAD.encode(&[7; 32]);
    let answer: AttestAnswer =
        reqwest::get(format!("{base}/v1/attest?account={account}&nonce={nonce}"))
            .await
            .expect("attest")
            .json()
            .await
            .expect("json");
    let doc = klav_core::nitro::fake::verify_document_with(
        answer.document.as_bytes(),
        nitro.root(),
        now(),
    )
    .expect("verifies");
    assert_eq!(doc.nonce(), Some(&[7u8; 32][..]));
    doc.user_data().expect("user_data").to_vec()
}

// ------------------------------------------------------------- hand-off --

/// ADR 0051 §4.2 and §7.4: the seed and the enrollments move from an older
/// holder to a newer joiner (a rolling upgrade), and the joiner then
/// attests the same per-account keys; the other way round (a downgrade),
/// an image on someone else's role, a revoked image and an image nobody
/// listed get nothing.
#[tokio::test(flavor = "multi_thread")]
async fn the_seed_moves_only_to_an_approved_image_never_down() {
    let world = World::new().await;
    let old = image("0.12.0");
    let new = image("0.13.0");
    let m7 = manifest(7, &[(&new, "current"), (&old, "draining")]);
    world.repo.publish(7, &m7);

    let holder = world.enclave(&old);
    holder.start_fresh().expect("seed");
    assert_eq!(holder.load_manifest(m7.clone()), Ok(7));
    for n in [1, 2] {
        holder.enroll_for_test(enrollment(n)).expect("enroll");
    }
    let holder_api = api(&holder).await;
    let client = reqwest::Client::new();

    // Upgrade: the new image joins the old holder.
    let joiner = world.enclave(&new);
    joiner.join(&holder_api, &client).await.expect("join");
    assert!(joiner.has_seed());
    let mut names = joiner.channel_names();
    names.sort();
    let mut expected = holder.channel_names();
    expected.sort();
    assert_eq!(names, expected);
    assert_eq!(names.len(), 2);
    let joiner_api = api(&joiner).await;
    for n in [1, 2] {
        let account = enrollment(n).account_id;
        assert_eq!(
            attested_binding(&holder_api, account, &world.nitro).await,
            attested_binding(&joiner_api, account, &world.nitro).await,
            "both enclaves attest the same keys for account {n}"
        );
    }
    // A second hand-off to an enclave that already holds a seed: refused
    // before anything is asked.
    assert!(joiner.join(&holder_api, &client).await.is_err());

    // Downgrade: the old image asks a new holder.
    let new_holder = world.enclave(&new);
    new_holder.start_fresh().expect("seed");
    new_holder.load_manifest(m7.clone()).expect("manifest");
    let new_api = api(&new_holder).await;
    let down = world.enclave(&old);
    let err = down.join(&new_api, &client).await.expect_err("downgrade");
    assert!(err.contains("downgrade"), "{err}");
    assert!(!down.has_seed());

    // The approved image on someone else's instance role (PCR3).
    let mut elsewhere = new.clone();
    elsewhere.pcrs[3] = test_pcrs("another account's role")[3];
    let rogue = world.enclave(&elsewhere);
    let err = rogue.join(&holder_api, &client).await.expect_err("role");
    assert!(err.contains("parent_role"), "{err}");
    assert!(!rogue.has_seed());

    // An image nobody listed refuses itself before asking.
    let unlisted = world.enclave(&image("9.9.9"));
    let err = unlisted
        .join(&holder_api, &client)
        .await
        .expect_err("unlisted");
    assert!(err.contains("image_not_listed"), "{err}");

    // A revoked image: the holder serves a later manifest that revokes it.
    let m8 = manifest(8, &[(&new, "current"), (&old, "revoked")]);
    world.repo.publish(8, &m8);
    let current = world.enclave(&new);
    current.start_fresh().expect("seed");
    current.load_manifest(m8.clone()).expect("manifest");
    let current_api = api(&current).await;
    let revoked = world.enclave(&old);
    let err = revoked
        .join(&current_api, &client)
        .await
        .expect_err("revoked");
    assert!(err.contains("image_revoked"), "{err}");
    // And a holder never goes back to an older manifest.
    assert_eq!(current.load_manifest(m7), Err("manifest_rollback"));
}

/// A v2 joiner's seal request against `holder`, with a document of `img`
/// and `manifest`; the refusal's `reason`, or `None` when it was sealed.
async fn seal_with(
    world: &World,
    holder_api: &str,
    img: &Image,
    manifest: &SignedManifest,
) -> Option<String> {
    let client = reqwest::Client::new();
    let hello: HelloAnswer = client
        .post(format!("{holder_api}/v1/handoff/hello"))
        .json(&HelloRequest {
            nonce: Blob::new(vec![3; 32]),
        })
        .send()
        .await
        .expect("hello")
        .json()
        .await
        .expect("json");
    let key = klav_core::nitro::JoinerHandoffKey::for_holder(2).expect("key");
    let document = world.nitro.attest(&FakeAttestation {
        pcrs: &img.pcrs,
        timestamp_ms: now(),
        public_key: Some(&key.attested_public_key()),
        user_data: None,
        nonce: Some(hello.nonce.as_bytes()),
    });
    let res = client
        .post(format!("{holder_api}/v1/handoff/seal"))
        .json(&SealRequest {
            session: hello.session,
            document: Blob::new(document),
            manifest: ManifestWire {
                manifest: String::from_utf8(manifest.bytes.clone()).expect("utf8"),
                signature: manifest.signature_hex(),
            },
            xwing_ek: key.xwing_ek().map(|ek| Blob::new(ek.to_vec())),
        })
        .send()
        .await
        .expect("seal");
    if res.status().is_success() {
        return None;
    }
    assert_eq!(res.status(), 403);
    let body: serde_json::Value = res.json().await.expect("json");
    assert_eq!(body["error"], "klav_handoff_refused");
    Some(body["reason"].as_str().expect("reason").to_owned())
}

// ------------------------------------------------------ hand-off v2 --

/// What a joiner's own seal request against `holder_api` gets: the sealed
/// `0x28` and the holder's nonce, or the refusal's status and reason. The
/// document attests `img`, the holder's nonce and `public_key`; `xwing_ek`
/// goes beside it (ADR 0057 §4.2). The joiner's nonce is `[3; 32]`.
async fn seal_raw(
    world: &World,
    holder_api: &str,
    img: &Image,
    manifest: &SignedManifest,
    public_key: &[u8],
    xwing_ek: Option<Vec<u8>>,
) -> Result<(Vec<u8>, Vec<u8>), (u16, String)> {
    let client = reqwest::Client::new();
    let hello: HelloAnswer = client
        .post(format!("{holder_api}/v1/handoff/hello"))
        .json(&HelloRequest {
            nonce: Blob::new(vec![3; 32]),
        })
        .send()
        .await
        .expect("hello")
        .json()
        .await
        .expect("json");
    let document = world.nitro.attest(&FakeAttestation {
        pcrs: &img.pcrs,
        timestamp_ms: now(),
        public_key: Some(public_key),
        user_data: None,
        nonce: Some(hello.nonce.as_bytes()),
    });
    let res = client
        .post(format!("{holder_api}/v1/handoff/seal"))
        .json(&SealRequest {
            session: hello.session,
            document: Blob::new(document),
            manifest: ManifestWire {
                manifest: String::from_utf8(manifest.bytes.clone()).expect("utf8"),
                signature: manifest.signature_hex(),
            },
            xwing_ek: xwing_ek.map(Blob::new),
        })
        .send()
        .await
        .expect("seal");
    let status = res.status().as_u16();
    if res.status().is_success() {
        let sealed: super::engine::SealAnswer = res.json().await.expect("sealed");
        return Ok((sealed.sealed.into_bytes(), hello.nonce.into_bytes()));
    }
    let body: serde_json::Value = res.json().await.unwrap_or_default();
    Err((status, body["reason"].as_str().unwrap_or("").to_owned()))
}

/// A holder with a seed, manifest 7 (both images) and two enrolled
/// accounts, serving its API.
async fn holder_of(world: &World, img: &Image, m: &SignedManifest) -> (Arc<Enclave>, String) {
    let holder = world.enclave(img);
    holder.start_fresh().expect("seed");
    holder.load_manifest(m.clone()).expect("manifest");
    for n in [1, 2] {
        holder.enroll_for_test(enrollment(n)).expect("enroll");
    }
    let holder_api = api(&holder).await;
    (holder, holder_api)
}

fn same_seed(a: &Enclave, b: &Enclave) -> bool {
    let seed =
        |e: &Enclave| klav_core::nitro::fake::seed_bytes(&e.seed_for_test().expect("a seed"));
    seed(a) == seed(b)
}

/// ADR 0057 §4.2: a v2 holder and a v2 joiner hand off through X-Wing. The
/// joiner attests the 34-byte commitment, sends its key beside the
/// document, and gets a `0x02 ‖ 0x28` whose seed and state are the
/// holder's.
#[tokio::test(flavor = "multi_thread")]
async fn a_v2_holder_hands_the_seed_to_a_v2_joiner_through_x_wing() {
    let world = World::new().await;
    let old = image("0.12.0");
    let new = image("0.13.0");
    let m7 = manifest(7, &[(&new, "current"), (&old, "draining")]);
    world.repo.publish(7, &m7);
    let (holder, holder_api) = holder_of(&world, &old, &m7).await;

    let joiner = world.enclave(&new);
    joiner
        .join(&holder_api, &reqwest::Client::new())
        .await
        .expect("join");
    assert!(same_seed(&holder, &joiner), "the same seed");
    let mut names = joiner.channel_names();
    names.sort();
    let mut expected = holder.channel_names();
    expected.sort();
    assert_eq!(names, expected, "the same accounts");
    assert_eq!(names.len(), 2);

    // The same exchange by hand: the blob is v2 and opens to the seed and
    // the state.
    let key = klav_core::nitro::JoinerHandoffKey::for_holder(2).expect("key");
    let (blob, holder_nonce) = seal_raw(
        &world,
        &holder_api,
        &new,
        &m7,
        &key.attested_public_key(),
        key.xwing_ek().map(|ek| ek.to_vec()),
    )
    .await
    .expect("sealed");
    assert_eq!(blob[..2], [0x02, 0x28]);
    let (seed, state) = key
        .open(&blob, &old.pcrs[0], &new.pcrs[0], &[3; 32], &holder_nonce)
        .expect("opens");
    assert_eq!(
        klav_core::nitro::fake::seed_bytes(&seed),
        klav_core::nitro::fake::seed_bytes(&holder.seed_for_test().expect("seed"))
    );
    let state = super::registry::SharedState::decode(&state).expect("state");
    assert_eq!(state.enrollments.len(), 2);
}

/// ADR 0057 §4.2, rolling deployment: the one v1 hand-off is an older
/// holder's (its hello has neither `user_data` nor `public_key`) to a new
/// joiner, which reads from that hello that it must not send an X-Wing
/// key. A v2 holder never hands off in v1: it refuses a joiner of an older
/// image (a 32-byte X25519 key), which never joins it legitimately anyway,
/// since a joiner's image is never older than its holder's.
#[tokio::test(flavor = "multi_thread")]
async fn only_an_older_holder_hands_off_in_v1() {
    let world = World::new().await;
    let old = image("0.12.0");
    let new = image("0.13.0");
    let m7 = manifest(7, &[(&new, "current"), (&old, "draining")]);
    world.repo.publish(7, &m7);
    let client = reqwest::Client::new();

    // An older holder, a new joiner (the first deployment of this layer).
    let (older_holder, older_api) = holder_of(&world, &old, &m7).await;
    older_holder.act_as_v1_image_for_test();
    let joiner = world.enclave(&new);
    joiner.join(&older_api, &client).await.expect("join");
    assert!(same_seed(&older_holder, &joiner));
    assert_eq!(joiner.channel_names().len(), 2);
    // The same exchange by hand: the blob is v1 and opens with the X25519
    // key.
    let v1 = klav_core::nitro::JoinerHandoffKey::for_holder(1).expect("key");
    let (blob, holder_nonce) = seal_raw(
        &world,
        &older_api,
        &new,
        &m7,
        &v1.attested_public_key(),
        None,
    )
    .await
    .expect("sealed");
    assert_eq!(blob[..2], [0x01, 0x28]);
    v1.open(&blob, &old.pcrs[0], &new.pcrs[0], &[3; 32], &holder_nonce)
        .expect("a v1 hand-off opens");

    // That older holder fails closed on a v2 joiner's request: its
    // unknown `xwing_ek` field, and a 34-byte commitment it would never
    // take for an X25519 key.
    let v2 = klav_core::nitro::JoinerHandoffKey::for_holder(2).expect("key");
    assert_eq!(
        seal_raw(
            &world,
            &older_api,
            &new,
            &m7,
            &v2.attested_public_key(),
            None
        )
        .await
        .err(),
        Some((403, "public_key".to_owned()))
    );
    assert_eq!(
        seal_raw(
            &world,
            &older_api,
            &new,
            &m7,
            &v2.attested_public_key(),
            v2.xwing_ek().map(|ek| ek.to_vec())
        )
        .await
        .err()
        .map(|(status, _)| status),
        Some(422)
    );

    // A v2 holder, an older joiner: refused, nothing sealed.
    let (_holder, holder_api) = holder_of(&world, &old, &m7).await;
    let older_joiner = world.enclave(&new);
    older_joiner.act_as_v1_image_for_test();
    let err = older_joiner
        .join(&holder_api, &client)
        .await
        .expect_err("a v2 holder never seals in v1");
    assert!(
        err.contains("(403): klav_handoff_refused public_key"),
        "{err}"
    );
    assert!(!older_joiner.has_seed());
    assert_eq!(
        seal_raw(
            &world,
            &holder_api,
            &new,
            &m7,
            &v1.attested_public_key(),
            None
        )
        .await
        .err(),
        Some((403, "public_key".to_owned()))
    );
}

/// ADR 0057 §4.2: a v2 holder seals nothing to a key the joiner's document
/// does not vouch for, nor to a malformed one.
#[tokio::test(flavor = "multi_thread")]
async fn a_v2_holder_refuses_a_swapped_missing_or_unexpected_x_wing_key() {
    let world = World::new().await;
    let old = image("0.12.0");
    let new = image("0.13.0");
    let m7 = manifest(7, &[(&new, "current"), (&old, "draining")]);
    world.repo.publish(7, &m7);
    let (_holder, holder_api) = holder_of(&world, &old, &m7).await;
    let v2 = klav_core::nitro::JoinerHandoffKey::for_holder(2).expect("key");
    let other = klav_core::nitro::JoinerHandoffKey::for_holder(2).expect("key");
    let commitment = v2.attested_public_key();
    let ek = |key: &klav_core::nitro::JoinerHandoffKey| key.xwing_ek().map(|ek| ek.to_vec());
    let refused = |r: Result<(Vec<u8>, Vec<u8>), (u16, String)>| r.err();
    // The parent swaps the X-Wing key beside the document.
    assert_eq!(
        refused(seal_raw(&world, &holder_api, &new, &m7, &commitment, ek(&other)).await),
        Some((403, "key_mismatch".to_owned()))
    );
    // Or drops it.
    assert_eq!(
        refused(seal_raw(&world, &holder_api, &new, &m7, &commitment, None).await),
        Some((403, "xwing_ek".to_owned()))
    );
    // A v1 key, alone or with an X-Wing key beside it: a v2 holder never
    // seals in v1.
    for xwing_ek in [None, ek(&v2)] {
        assert_eq!(
            refused(seal_raw(&world, &holder_api, &new, &m7, &[9; 32], xwing_ek).await),
            Some((403, "public_key".to_owned()))
        );
    }
    // An X-Wing key of the wrong length.
    assert_eq!(
        refused(
            seal_raw(
                &world,
                &holder_api,
                &new,
                &m7,
                &commitment,
                Some(vec![1; 1215])
            )
            .await
        ),
        Some((403, "xwing_ek".to_owned()))
    );
    // Another header or length in `public_key`.
    let mut v1_header = commitment.clone();
    v1_header[0] = 0x01;
    let mut other_kind = commitment.clone();
    other_kind[1] = 0x21;
    for bad in [
        v1_header,
        other_kind,
        vec![9; 33],
        commitment[..33].to_vec(),
    ] {
        assert_eq!(
            refused(seal_raw(&world, &holder_api, &new, &m7, &bad, ek(&v2)).await),
            Some((403, "public_key".to_owned()))
        );
    }
    // And the honest request seals.
    assert!(
        seal_raw(&world, &holder_api, &new, &m7, &commitment, ek(&v2))
            .await
            .is_ok()
    );
}

/// Forges a document for the joiner's nonce, as any enclave of a listed
/// image could sign one.
type ForgeHello = Arc<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;

/// How [`HandoffTamper`] changes the hand-off between a joiner and its holder.
#[derive(Clone)]
enum Tampering {
    /// Replace the hello's document with the holder's own `GET /v1/attest`
    /// document for this account and the joiner's nonce: signed by the
    /// holder's image, with the account's binding in `user_data`.
    HelloFromAttest(AccountId),
    /// Replace the hello's document with another one for the joiner's
    /// nonce.
    HelloDocument(ForgeHello),
    /// Flip the last byte of the sealed `0x28`.
    FlipSealed,
    /// Replace the joiner's `xwing_ek` with another key.
    SwapKey(Vec<u8>),
    /// Drop the joiner's `xwing_ek`.
    DropKey,
}

/// A parent in the middle of a hand-off (ADR 0051: the parent relays the
/// enclaves' bytes and is not trusted).
struct HandoffTamper {
    upstream: String,
    http: reqwest::Client,
    how: Tampering,
}

async fn tamper_handoff(
    axum::extract::State(t): axum::extract::State<Arc<HandoffTamper>>,
    req: axum::extract::Request,
) -> axum::response::Response {
    let (parts, body) = req.into_parts();
    let body = axum::body::to_bytes(body, 1 << 20).await.expect("body");
    let path = parts.uri.path().to_owned();
    let seal = path == "/v1/handoff/seal";
    let hello = path == "/v1/handoff/hello";
    let joiner_nonce = hello.then(|| {
        let request: HelloRequest = serde_json::from_slice(&body).expect("hello");
        request.nonce
    });
    let body = if seal {
        let mut json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        match &t.how {
            Tampering::SwapKey(key) => json["xwing_ek"] = Blob::new(key.clone()).to_text().into(),
            Tampering::DropKey => {
                json.as_object_mut().expect("object").remove("xwing_ek");
            }
            Tampering::FlipSealed | Tampering::HelloFromAttest(_) | Tampering::HelloDocument(_) => {
            }
        }
        serde_json::to_vec(&json).expect("json").into()
    } else {
        body
    };
    let res = t
        .http
        .post(format!("{}{path}", t.upstream))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .expect("forward");
    let status = res.status().as_u16();
    let mut bytes = res.bytes().await.expect("answer").to_vec();
    if seal && status == 200 && matches!(t.how, Tampering::FlipSealed) {
        let mut json: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        let mut sealed = Blob::from_text(json["sealed"].as_str().expect("sealed"))
            .expect("blob")
            .into_bytes();
        let last = sealed.len() - 1;
        sealed[last] ^= 1;
        json["sealed"] = Blob::new(sealed).to_text().into();
        bytes = serde_json::to_vec(&json).expect("json");
    }
    if let Some(nonce) = joiner_nonce.filter(|_| status == 200) {
        let document = match &t.how {
            Tampering::HelloFromAttest(account) => {
                let answer: AttestAnswer = t
                    .http
                    .get(format!(
                        "{}/v1/attest?account={account}&nonce={}",
                        t.upstream,
                        nonce.to_text()
                    ))
                    .send()
                    .await
                    .expect("attest")
                    .json()
                    .await
                    .expect("json");
                Some(answer.document)
            }
            Tampering::HelloDocument(forge) => Some(Blob::new(forge(nonce.as_bytes()))),
            _ => None,
        };
        if let Some(document) = document {
            let mut json: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
            json["document"] = document.to_text().into();
            bytes = serde_json::to_vec(&json).expect("json");
        }
    }
    axum::response::Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(bytes))
        .expect("response")
}

async fn handoff_parent(holder_api: &str, how: Tampering) -> String {
    let state = Arc::new(HandoffTamper {
        upstream: holder_api.to_owned(),
        http: reqwest::Client::new(),
        how,
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let app = axum::Router::new()
        .fallback(tamper_handoff)
        .with_state(state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

/// ADR 0057 §4.2 end to end, through a parent that tampers: a swapped or
/// dropped X-Wing key is refused by the holder, and a changed sealed blob
/// does not open on the joiner. The joiner never holds a seed.
#[tokio::test(flavor = "multi_thread")]
async fn a_tampering_parent_never_moves_the_seed_in_v2() {
    let world = World::new().await;
    let old = image("0.12.0");
    let new = image("0.13.0");
    let m7 = manifest(7, &[(&new, "current"), (&old, "draining")]);
    world.repo.publish(7, &m7);
    let (_holder, holder_api) = holder_of(&world, &old, &m7).await;
    let other = klav_core::nitro::JoinerHandoffKey::for_holder(2).expect("key");
    for (how, expected) in [
        (
            Tampering::SwapKey(other.xwing_ek().expect("ek").to_vec()),
            "key_mismatch",
        ),
        (Tampering::DropKey, "xwing_ek"),
        (Tampering::FlipSealed, "does not open"),
    ] {
        let parent = handoff_parent(&holder_api, how).await;
        let joiner = world.enclave(&new);
        let err = joiner
            .join(&parent, &reqwest::Client::new())
            .await
            .expect_err("tampered");
        assert!(err.contains(expected), "{err}");
        assert!(!joiner.has_seed());
    }
}

/// ADR 0057 §4.2, a parent that downgrades a hand-off between two v2
/// enclaves (review probe): it swaps the hello's document for the holder's
/// own `GET /v1/attest` document for the joiner's nonce, which the
/// holder's image signed but with an account's binding in `user_data`
/// instead of the v2 marker. The joiner refuses it as no hello; and the
/// holder, asked for a v1 hand-off through that same parent, refuses it:
/// nothing is ever sealed in v1.
#[tokio::test(flavor = "multi_thread")]
async fn a_parent_cannot_downgrade_a_hand_off_between_v2_enclaves() {
    let world = World::new().await;
    let old = image("0.12.0");
    let new = image("0.13.0");
    let m7 = manifest(7, &[(&new, "current"), (&old, "draining")]);
    world.repo.publish(7, &m7);
    let (_holder, holder_api) = holder_of(&world, &old, &m7).await;
    let parent = handoff_parent(
        &holder_api,
        Tampering::HelloFromAttest(enrollment(1).account_id),
    )
    .await;

    let joiner = world.enclave(&new);
    let err = joiner
        .join(&parent, &reqwest::Client::new())
        .await
        .expect_err("downgraded");
    assert!(err.contains("the holder: not_a_hello"), "{err}");
    assert!(!joiner.has_seed());

    // A joiner the parent did fool would send a 32-byte X25519 key and no
    // X-Wing key: the v2 holder refuses it.
    let v1 = klav_core::nitro::JoinerHandoffKey::for_holder(1).expect("key");
    assert_eq!(
        seal_raw(&world, &parent, &new, &m7, &v1.attested_public_key(), None)
            .await
            .err(),
        Some((403, "public_key".to_owned()))
    );
}

/// The second review probe: the parent swaps the hello's document for a
/// joiner-shaped one (a hand-off key in `public_key`, no `user_data`),
/// signed for the holder's image with the joiner's nonce. Neither a v2
/// commitment nor a v1 key passes for an older holder's hello.
#[tokio::test(flavor = "multi_thread")]
async fn a_joiner_shaped_document_is_no_holder_hello() {
    let world = World::new().await;
    let old = image("0.12.0");
    let new = image("0.13.0");
    let m7 = manifest(7, &[(&new, "current"), (&old, "draining")]);
    world.repo.publish(7, &m7);
    let (_holder, holder_api) = holder_of(&world, &old, &m7).await;
    let v2 = klav_core::nitro::JoinerHandoffKey::for_holder(2).expect("key");
    for public_key in [v2.attested_public_key(), vec![9; 32]] {
        let nitro = Arc::clone(&world.nitro);
        let pcrs = old.pcrs;
        let forge: ForgeHello = Arc::new(move |nonce: &[u8]| {
            nitro.attest(&FakeAttestation {
                pcrs: &pcrs,
                timestamp_ms: now(),
                public_key: Some(&public_key),
                user_data: None,
                nonce: Some(nonce),
            })
        });
        let parent = handoff_parent(&holder_api, Tampering::HelloDocument(forge)).await;
        let joiner = world.enclave(&new);
        let err = joiner
            .join(&parent, &reqwest::Client::new())
            .await
            .expect_err("not a hello");
        assert!(err.contains("the holder: not_a_hello"), "{err}");
        assert!(!joiner.has_seed());
    }
}

/// ADR 0057 §4.2 and the runbook's planned `seed_epoch + 1` rotation: a
/// manifest with the next `seed_epoch`, a genesis with a new seed, and the
/// standby joining it through the v2 hand-off. The rotated pair shares the
/// new seed (and service key), never the old one.
#[tokio::test(flavor = "multi_thread")]
async fn a_seed_epoch_rotation_moves_the_new_seed_through_v2() {
    let world = World::new().await;
    let img = image("0.13.0");
    let signer = FakeReleaseKey::new(RELEASE);
    let m7 = manifest_at_epoch(7, 0, &[(&img, "current")], &signer, 0);
    world.repo.publish(7, &m7);
    let client = reqwest::Client::new();
    let status = |base: String| {
        let client = client.clone();
        async move {
            let answer: StatusAnswer = client
                .get(format!("{base}/v1/status"))
                .send()
                .await
                .expect("status")
                .json()
                .await
                .expect("json");
            answer.service_key.expect("a service key")
        }
    };

    // Epoch 0: the zone in service and its standby.
    let (first, first_api) = holder_of(&world, &img, &m7).await;
    let standby = world.enclave(&img);
    standby.join(&first_api, &client).await.expect("join");
    assert!(same_seed(&first, &standby));
    let old_key = status(first_api.clone()).await;

    // The rotation: manifest 8 with seed_epoch 1, a genesis with a new
    // seed, and the standby re-joined from it, in v2.
    let m8 = manifest_at_epoch(8, 1, &[(&img, "current")], &signer, 0);
    world.repo.publish(8, &m8);
    let genesis = world.enclave(&img);
    genesis.start_fresh().expect("a new seed");
    genesis.load_manifest(m8.clone()).expect("manifest 8");
    let genesis_api = api(&genesis).await;
    let rejoined = world.enclave(&img);
    rejoined.join(&genesis_api, &client).await.expect("join");
    assert!(same_seed(&genesis, &rejoined));
    assert!(!same_seed(&first, &rejoined), "the old seed did not move");
    let rejoined_api = api(&rejoined).await;
    let new_key = status(rejoined_api.clone()).await;
    assert_eq!(new_key, status(genesis_api.clone()).await);
    assert_ne!(new_key, old_key, "a new seed is a new service key");
    let wire: ManifestWire = client
        .get(format!("{rejoined_api}/v1/manifest"))
        .send()
        .await
        .expect("manifest")
        .json()
        .await
        .expect("json");
    let served: serde_json::Value = serde_json::from_str(&wire.manifest).expect("manifest json");
    assert_eq!(served["seed_epoch"], 1);
    assert_eq!(served["seq"], 8);
    // The rotated seed moved in v2.
    let key = klav_core::nitro::JoinerHandoffKey::for_holder(2).expect("key");
    let (blob, _) = seal_raw(
        &world,
        &genesis_api,
        &img,
        &m8,
        &key.attested_public_key(),
        key.xwing_ek().map(|ek| ek.to_vec()),
    )
    .await
    .expect("sealed");
    assert_eq!(blob[..2], [0x02, 0x28]);
}

/// The largest v2 seal request (a 16 KiB document, a 64 KiB manifest whose
/// every byte JSON must escape, and the 1216-byte X-Wing key) fits the
/// hand-off body limit, which is above the API's.
#[test]
fn the_largest_v2_seal_request_fits_the_hand_off_body_limit() {
    use super::engine::{MAX_API_BODY, MAX_HANDOFF_BODY};
    let request = SealRequest {
        session: Blob::new(vec![1; 16]),
        document: Blob::new(vec![2; klav_core::nitro::MAX_DOCUMENT_LEN]),
        manifest: ManifestWire {
            manifest: "\"".repeat(klav_core::nitro::MAX_MANIFEST_LEN),
            signature: "a".repeat(128),
        },
        xwing_ek: Some(Blob::new(vec![
            3;
            klav_core::crypto::v2::XWING_PUBLIC_KEY_LEN
        ])),
    };
    let size = serde_json::to_vec(&request).expect("json").len();
    assert!(size > MAX_API_BODY, "{size}");
    assert!(size <= MAX_HANDOFF_BODY, "{size} > {MAX_HANDOFF_BODY}");
}

/// ADR 0051 §4.2 step 2: a manifest the release authority signed but did
/// not publish never moves the seed, nor one whose published copy differs
/// by a byte, nor a mutated one, nor an older one; the joiner refuses an
/// unpublished holder manifest too.
#[tokio::test(flavor = "multi_thread")]
async fn only_a_published_manifest_moves_the_seed() {
    let world = World::new().await;
    let old = image("0.12.0");
    let new = image("0.13.0");
    let m7 = manifest(7, &[(&new, "current"), (&old, "draining")]);
    world.repo.publish(7, &m7);
    let holder = world.enclave(&old);
    holder.start_fresh().expect("seed");
    holder.load_manifest(m7.clone()).expect("manifest");
    let holder_api = api(&holder).await;

    // The published one: sealed.
    assert_eq!(seal_with(&world, &holder_api, &new, &m7).await, None);

    // Signed, not published.
    let m9 = manifest(9, &[(&new, "current"), (&old, "draining")]);
    assert_eq!(
        seal_with(&world, &holder_api, &new, &m9).await.as_deref(),
        Some("unpublished")
    );
    // Published, but the repository's copy differs by a byte (both signed).
    let m10 = manifest_with(
        10,
        &[(&new, "current"), (&old, "draining")],
        &FakeReleaseKey::new(RELEASE),
        0,
    );
    let m10_other = manifest_with(
        10,
        &[(&new, "current"), (&old, "draining")],
        &FakeReleaseKey::new(RELEASE),
        1,
    );
    world.repo.publish(10, &m10_other);
    assert_eq!(
        seal_with(&world, &holder_api, &new, &m10).await.as_deref(),
        Some("unpublished")
    );
    // Mutated after signing.
    let mut mutated = m7.clone();
    let at = mutated.bytes.len() - 3;
    mutated.bytes[at] ^= 0x01;
    assert_eq!(
        seal_with(&world, &holder_api, &new, &mutated)
            .await
            .as_deref(),
        Some("manifest_signature")
    );
    // Signed by a key that is not the release authority's.
    let forged = manifest_with(11, &[(&new, "current")], &FakeReleaseKey::new("forger"), 0);
    world.repo.publish(11, &forged);
    assert_eq!(
        seal_with(&world, &holder_api, &new, &forged)
            .await
            .as_deref(),
        Some("manifest_signature")
    );
    // Older than the holder's own (a rollback), even if published.
    let m5 = manifest(5, &[(&new, "current"), (&old, "current")]);
    world.repo.publish(5, &m5);
    assert_eq!(
        seal_with(&world, &holder_api, &new, &m5).await.as_deref(),
        Some("manifest_rollback")
    );
    // A session serves one seal.
    let client = reqwest::Client::new();
    let res = client
        .post(format!("{holder_api}/v1/handoff/seal"))
        .json(&SealRequest {
            session: Blob::new(vec![0; 16]),
            document: Blob::new(vec![0; 8]),
            manifest: ManifestWire {
                manifest: String::from_utf8(m7.bytes.clone()).expect("utf8"),
                signature: m7.signature_hex(),
            },
            xwing_ek: None,
        })
        .send()
        .await
        .expect("seal");
    assert_eq!(res.status(), 403);

    // The joiner checks too: a holder serving an unpublished manifest.
    let m12 = manifest(12, &[(&new, "current"), (&old, "draining")]);
    let unpublished_holder = world.enclave(&old);
    unpublished_holder.start_fresh().expect("seed");
    unpublished_holder.load_manifest(m12).expect("manifest");
    let other_api = api(&unpublished_holder).await;
    let joiner = world.enclave(&new);
    let err = joiner
        .join(&other_api, &client)
        .await
        .expect_err("unpublished");
    assert!(err.contains("not published"), "{err}");
    assert!(!joiner.has_seed());
}

/// A manifest is served only when signed and listing the enclave's own
/// image; an attestation needs an enrolled account and a sane nonce.
#[tokio::test(flavor = "multi_thread")]
async fn the_api_serves_only_what_verifies() {
    let world = World::new().await;
    let img = image("0.12.0");
    let enclave = world.enclave(&img);
    let base = api(&enclave).await;
    let client = reqwest::Client::new();
    // No seed, no manifest yet.
    let res = client
        .get(format!("{base}/v1/manifest"))
        .send()
        .await
        .expect("get");
    assert_eq!(res.status(), 503);
    enclave.start_fresh().expect("seed");
    assert!(enclave.start_fresh().is_err(), "one seed per enclave");

    let push = |m: &SignedManifest| {
        let wire = ManifestWire {
            manifest: String::from_utf8(m.bytes.clone()).expect("utf8"),
            signature: m.signature_hex(),
        };
        let client = client.clone();
        let base = base.clone();
        async move {
            let res = client
                .post(format!("{base}/v1/manifest"))
                .json(&wire)
                .send()
                .await
                .expect("post");
            let status = res.status().as_u16();
            let body: serde_json::Value = res.json().await.expect("json");
            (status, body)
        }
    };
    let without_me = manifest(3, &[(&image("0.13.0"), "current")]);
    let (status, body) = push(&without_me).await;
    assert_eq!(
        (status, body["reason"].as_str()),
        (403, Some("image_not_listed"))
    );
    let forged = manifest_with(3, &[(&img, "current")], &FakeReleaseKey::new("forger"), 0);
    let (status, body) = push(&forged).await;
    assert_eq!(
        (status, body["reason"].as_str()),
        (403, Some("manifest_signature"))
    );
    let m3 = manifest(3, &[(&img, "current")]);
    assert_eq!(push(&m3).await, (200, serde_json::json!({ "seq": 3 })));
    let served: ManifestWire = client
        .get(format!("{base}/v1/manifest"))
        .send()
        .await
        .expect("get")
        .json()
        .await
        .expect("json");
    assert_eq!(served.manifest.as_bytes(), m3.bytes.as_slice());

    let unknown = AccountId::from_bytes([42; 16]);
    let nonce = data_encoding::BASE64URL_NOPAD.encode(&[1; 32]);
    let res = client
        .get(format!("{base}/v1/attest?account={unknown}&nonce={nonce}"))
        .send()
        .await
        .expect("attest");
    assert_eq!(res.status(), 404);
    assert_eq!(
        res.headers()
            .get("klav-error")
            .and_then(|v| v.to_str().ok()),
        Some("klav_hosted_not_enrolled")
    );
    enclave.enroll_for_test(enrollment(5)).expect("enroll");
    let account = enrollment(5).account_id;
    for bad in ["", "%%%", &data_encoding::BASE64URL_NOPAD.encode(&[0; 65])] {
        let res = client
            .get(format!("{base}/v1/attest?account={account}&nonce={bad}"))
            .send()
            .await
            .expect("attest");
        assert_eq!(res.status(), 400, "{bad:?}");
    }
    // The binding is the account's (spec §15.6), with its derived keys.
    let seed = enclave.seed_for_test().expect("seed");
    let e = enrollment(5);
    let keys = derive_account_keys(&seed, e.account_id, e.generation);
    assert_eq!(
        attested_binding(&base, account, &world.nitro).await,
        klav_core::nitro::enclave_binding(e.account_id, e.agent_id, keys.public(), e.generation)
    );
}

// -------------------------------------------------------------- accounts --

/// An account with a `Northflank` item holding `token`.
async fn account(
    server: &ServerProcess,
    dir: &tempfile::TempDir,
    email: &str,
    token: &str,
) -> Unlocked {
    let (mut person, _) = signup(
        &Home::at(dir.path().join(format!("device-{email}"))),
        SignupRequest {
            server: server.url.clone(),
            email: email.into(),
            password: MasterPassword::new("correct horse battery staple"),
            device_name: "laptop".into(),
            device_kind: klav_proto::auth::DeviceKind::Cli,
            invite: None,
        },
    )
    .await
    .expect("sign-up");
    let vault = person.find_vault("Personal").expect("vault");
    let project = person.find_project(vault, "General").expect("project");
    let mut item = Item::from_template(ItemKind::Login, "Northflank").expect("item");
    item.field_mut("password")
        .expect("password")
        .set_value(token)
        .expect("set");
    person
        .add_item(vault, project, &item)
        .await
        .expect("add item");
    person
}

/// Configures `server` with the Ed25519 half of `enclave`'s service key
/// (`[hosted_proxy] service_key`, what `KLAV_HOSTED_PROXY_SERVICE_KEY`
/// sets on `api.klav.dev`) and restarts it on the same port. Call it
/// before any account signs up.
fn key_server_for(server: &mut ServerProcess, enclave: &Enclave) {
    let seed = enclave.seed_for_test().expect("seed");
    let service = klav_core::nitro::hosted_service_keys(&seed);
    key_server_with(server, &hex(service.public().ed25519()));
}

/// Configures `server` with `service_key` (64 hex digits) as
/// `[hosted_proxy] service_key` and restarts it on the same port.
fn key_server_with(server: &mut ServerProcess, service_key: &str) {
    let path = server.dir.path().join("server.toml");
    let mut config = std::fs::read_to_string(&path).expect("config");
    config.push_str(&format!(
        "[hosted_proxy]\nservice_key = \"{service_key}\"\n"
    ));
    std::fs::write(&path, config).expect("config");
    server.restart();
}

/// `GET /v1/status` on the enclave at `api_base`: always `200`; its
/// `service_key`, and the raw body.
async fn status_of(api_base: &str) -> (Option<String>, String) {
    let res = reqwest::get(format!("{api_base}/v1/status"))
        .await
        .expect("status");
    assert_eq!(res.status().as_u16(), 200, "/v1/status answers 200");
    let body = res.text().await.expect("status body");
    let answer: StatusAnswer = serde_json::from_str(&body).unwrap_or_else(|_| panic!("{body}"));
    (answer.service_key, body)
}

/// `klav-server hosted-proxy <switch> <email>` against `server`'s database,
/// as the operator turns Klav Cloud's proxy on or off for an account (ADR
/// 0051 §8, Q6).
fn hosted_proxy_switch(server: &ServerProcess, switch: &str, email: &str) {
    let out = std::process::Command::new(crate::e2e_tests::common::server_binary())
        .args(["hosted-proxy", switch, email, "--config"])
        .arg(server.dir.path().join("server.toml"))
        .output()
        .expect("run klav-server hosted-proxy");
    assert!(
        out.status.success(),
        "klav-server hosted-proxy {switch} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Asks the enclave at `api_base` to enroll `person`'s account (§6.1 step
/// 2): the status, the `klav-error` code and the body.
async fn enroll(api_base: &str, person: &Unlocked, email: &str) -> (u16, Option<String>, String) {
    let signed = person.sign_hosted_proxy_enroll(0, now());
    let res = reqwest::Client::new()
        .post(format!("{api_base}/v1/enroll"))
        .json(&EnrollRequest {
            account_id: signed.account_id,
            email: email.into(),
            account_public_identity: signed.account_public_identity,
            generation: signed.generation,
            at_ms: signed.at_ms,
            signature: Blob::new(signed.signature.to_bytes().to_vec()),
        })
        .send()
        .await
        .expect("enroll");
    let status = res.status().as_u16();
    let code = res
        .headers()
        .get("klav-error")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    (status, code, res.text().await.expect("enroll answer"))
}

/// One account set up on the hosted proxy, with an issuer and a sandbox.
struct Hosted {
    person: Unlocked,
    account_id: AccountId,
    proxy_id: AgentId,
    channel: String,
    package: SandboxPackage,
    issuer: Agent,
    email: String,
    token: String,
}

/// Enrolls `person` in `enclave` (§6.1), approves its hosted agent as the
/// account's proxy with `Northflank` granted, adds `t3-code` as its
/// issuer, and starts a sandbox.
async fn enroll_and_start(
    server: &ServerProcess,
    dir: &tempfile::TempDir,
    enclave: &Arc<Enclave>,
    api_base: &str,
    email: &str,
    token: &str,
    upstream: &Upstream,
) -> Hosted {
    let mut h = enroll_issuer(server, dir, api_base, email, token, upstream).await;
    let port = enclave.issuer_port(h.account_id).await.expect("serving");
    let started = issuer_api::start(&mut h.issuer, port, &start("chat-1"))
        .await
        .expect("start");
    Hosted {
        person: h.person,
        account_id: h.account_id,
        proxy_id: h.agent_id,
        channel: h.channel,
        package: decode_package(&started.package).expect("package"),
        issuer: h.issuer,
        email: h.email,
        token: h.token,
    }
}

/// One account set up on the hosted proxy with an issuer, before any
/// sandbox (and before the enclave started the account's proxy).
struct Enrolled {
    person: Unlocked,
    account_id: AccountId,
    agent_id: AgentId,
    channel: String,
    issuer: Agent,
    email: String,
    token: String,
}

/// [`enroll_and_start`] without the start: nothing has asked the enclave
/// for the account's proxy yet.
async fn enroll_issuer(
    server: &ServerProcess,
    dir: &tempfile::TempDir,
    api_base: &str,
    email: &str,
    token: &str,
    upstream: &Upstream,
) -> Enrolled {
    let mut person = account(server, dir, email, token).await;
    hosted_proxy_switch(server, "enable", email);
    let signed = person.sign_hosted_proxy_enroll(0, now());
    let (status, _, answer) = enroll(api_base, &person, email).await;
    assert_eq!(status, 200, "{answer}");
    let answer: EnrollAnswer = serde_json::from_str(&answer).unwrap_or_else(|_| panic!("{answer}"));
    assert_eq!(
        answer.channel,
        super::channel_name(answer.agent_id, ENDPOINT)
    );
    let prepared = person
        .prepare_proxy_use(Some(super::engine::AGENT_NAME))
        .await
        .expect("use");
    person.commit_proxy_use(prepared).await.expect("use");
    let mut credential = crate::sandbox_e2e_tests::credential_at(
        "northflank",
        &format!("https://upstream.test:{}", upstream.port),
    );
    credential.methods = vec!["GET".into(), "POST".into()];
    let prepared = person
        .prepare_proxy_grant("Northflank", &credential, PairingCheck::InPrompt)
        .await
        .expect("grant");
    prepared.require_updated_devices(true).expect("ack");
    assert!(
        person
            .commit_proxy_change(prepared)
            .await
            .expect("grant")
            .complete()
    );
    let (issuer, _) = Agent::register(
        &Home::at(dir.path().join(format!("issuer-{email}"))),
        Registration {
            name: "t3-code".into(),
            server: server.url.clone(),
            email: email.into(),
            note: None,
            key_store: KeyStore::File {
                path: dir.path().join(format!("issuer-{email}.key")),
            },
        },
    )
    .await
    .expect("issuer");
    let prepared = person
        .prepare_issuer_add(
            "t3-code",
            &IssuerSpec {
                profiles: vec!["northflank".into()],
                url: format!("tls://{}:443", answer.channel),
                max_live: Some(5),
                ..IssuerSpec::default()
            },
            PairingCheck::InPrompt,
        )
        .await
        .expect("issuer add");
    prepared.require_updated_devices(true).expect("ack");
    assert!(
        person
            .commit_issuer_change(prepared)
            .await
            .expect("add")
            .complete()
    );
    Enrolled {
        person,
        account_id: signed.account_id,
        agent_id: answer.agent_id,
        channel: answer.channel,
        issuer,
        email: email.into(),
        token: token.into(),
    }
}

/// Replaces the hosted proxy's grant with one rotating OAuth profile and
/// returns its item. The manual lease test below needs no upstream call, so
/// the signed API and token endpoint only have to be well-formed.
async fn grant_hosted_oauth(hosted: &mut Hosted) -> klav_client::ItemLocation {
    hosted
        .person
        .turn_oauth_profiles_on()
        .await
        .expect("oauth switch");
    let vault = hosted.person.find_vault("Personal").expect("vault");
    let project = hosted
        .person
        .find_project(vault, "General")
        .expect("project");
    let mut item = crate::oauth_e2e_tests::oauth_item("client_secret_basic");
    item.field_mut("token_url")
        .expect("token_url")
        .set_value("https://upstream.test/oauth/token")
        .expect("set token url");
    let loc = hosted
        .person
        .add_item(vault, project, &item)
        .await
        .expect("oauth item");
    let proxy = hosted
        .person
        .agent(&hosted.proxy_id.to_string())
        .await
        .expect("hosted proxy");
    let token_url = "https://upstream.test/oauth/token";
    let profile = ProxyProfile {
        name: "oauth".into(),
        item_id: Some(loc.item),
        field: None,
        header: "authorization".into(),
        prefix: "Bearer ".into(),
        upstream: "https://upstream.test".into(),
        rate_per_minute: None,
        mcp: None,
        tunnel: None,
        pg: None,
        caller_only: false,
        oauth: Some(OAuthProfile {
            grant_type: klav_core::model::oauth::OAuthGrantType::RefreshToken,
            token_url: token_url.into(),
            token_bridge: None,
            token_auth_method: klav_core::model::oauth::OAuthTokenAuthMethod::ClientSecretBasic,
            rotating_refresh: true,
            extra_params: Default::default(),
            min_ttl_secs: 60,
            max_ttl_secs: 3600,
        }),
        auth_none: false,
        bridge: None,
        request_timeout_secs: None,
    };
    let rule = Rule {
        scope: Scope {
            items: vec![loc.item],
            domains: vec![DomainPattern::parse("upstream.test").expect("host")],
            methods: vec![HttpMethod::parse("GET").expect("method")],
            path_prefixes: vec![PathPrefix::parse("/v1").expect("path")],
            ..Scope::default()
        },
        ..Rule::new(Permission::Proxy, Effect::Allow)
    };
    let mut rules = vec![rule];
    rules.extend(
        [Permission::Reveal, Permission::Inject, Permission::Fill]
            .into_iter()
            .map(|permission| Rule::new(permission, Effect::Deny)),
    );
    let report = hosted
        .person
        .grant_items(
            hosted.proxy_id,
            ItemGrantRequest {
                items: vec![loc],
                profiles: vec![profile],
                policy: Policy {
                    rules,
                    expires_at: None,
                },
                issuers: Vec::new(),
                local_clients: Vec::new(),
                bridges: Vec::new(),
                callers: Vec::new(),
            },
            &proxy.pairing_code,
        )
        .await
        .expect("hosted oauth grant");
    assert!(report.complete());
    loc
}

/// Takes a real OAuth lease on `state` and returns the sealed commit that
/// lease would carry after the provider rotates to `refresh_token`. The
/// commit is deliberately not sent: handing this sealed value off is what
/// the test proves.
async fn leased_pending(
    state: &crate::proxy::ProxyState,
    item: ItemId,
    expected_seq: u64,
    refresh_token: &str,
) -> crate::oauth::PendingCommit {
    let session = state.session().await;
    let epoch = OAuthEpoch::parse(crate::oauth_e2e_tests::EPOCH).expect("epoch");
    let answer = session
        .oauth_lease(
            item,
            &OAuthLeaseRequest {
                oauth_epoch: epoch.clone(),
                expected_seq,
                ttl_secs: 30,
                current_access_expires_at: None,
            },
        )
        .await
        .expect("lease answer");
    let OAuthLeaseAnswer::Acquired(answer) = answer else {
        panic!("the lease was not acquired: {answer:?}");
    };
    assert_eq!(
        answer
            .current
            .as_ref()
            .map(|current| current.seq)
            .unwrap_or(0),
        expected_seq
    );
    let seq = expected_seq + 1;
    let plain = klav_core::crypto::oauth::OAuthTokenState::new(refresh_token, now(), None)
        .expect("token state");
    let key = session.grant().items.get(&item).expect("item key");
    let epoch_bytes = klav_core::crypto::oauth::parse_oauth_epoch(crate::oauth_e2e_tests::EPOCH)
        .expect("epoch bytes");
    let blob =
        klav_core::crypto::oauth::seal_token_state(&key.key, &key.ctx, &epoch_bytes, seq, &plain)
            .expect("seal");
    crate::oauth::PendingCommit {
        item_id: item,
        lease_id: answer.lease_id.expect("lease id"),
        oauth_epoch: epoch,
        seq,
        blob: Blob::new(blob),
        access_expires_at: i64::try_from(now() + 300_000).expect("time"),
    }
}

/// Commits `pending` through the proxy cache's own retry path.
async fn commit_now(
    state: Arc<crate::proxy::ProxyState>,
    server: &ServerProcess,
    pending: crate::oauth::PendingCommit,
) {
    let item = pending.item_id;
    let seq = pending.seq;
    state.oauth_cache.install_pending(vec![pending]);
    crate::oauth::retry_pending_commits(Arc::clone(&state)).await;
    eventually("the oauth commit", || {
        crate::oauth_e2e_tests::oauth_row_in(server, item)
            .is_some_and(|(seen, lease)| seen == seq && lease == "idle")
    })
    .await;
    eventually("the pending commit left RAM", || {
        state.oauth_cache.pending_count_for_test(item) == 0
    })
    .await;
}

fn start(label: &str) -> StartRequest {
    StartRequest {
        label: label.into(),
        profiles: vec!["northflank".into()],
        ttl_secs: None,
    }
}

fn sni(channel: &str) -> ServerName<'static> {
    server_name_for(&format!("{channel}:443"))
}

/// A real forwarder for `package`, reaching the enclave at `addr` and
/// sending `name` as SNI, relaying calls from a loopback port it returns.
async fn forwarder(
    package: &SandboxPackage,
    addr: SocketAddr,
    name: ServerName<'static>,
) -> (Arc<Forwarder>, u16) {
    let fwd = Arc::new(
        Forwarder::new(
            &format!("tls://{addr}"),
            package.proxy_pin,
            klav_core::crypto::channel::TlsSigner::channel_key(),
        )
        .expect("forwarder")
        .with_server_name(name),
    );
    let local = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = local.local_addr().expect("addr").port();
    tokio::spawn(klav_forward::forward::serve(local, Arc::clone(&fwd)));
    (fwd, port)
}

async fn call(port: u16, path: &str) -> (u16, String) {
    let res = reqwest::Client::new()
        .get(format!("http://127.0.0.1:{port}{path}"))
        .send()
        .await
        .expect("call");
    let status = res.status().as_u16();
    (status, res.text().await.unwrap_or_default())
}

/// ADR 0051 §3.1, §3.4 and §9, with a real server, two accounts on one
/// enclave and real forwarders:
/// - each account's sandbox reaches only its own credential, through the
///   key its SNI names;
/// - account A's package, pin and claim never reach account B's proxy,
///   grants or credential, whichever name or pin it tries;
/// - an older forwarder (the fixed name `klav-proxy`) fails closed as a
///   TLS handshake failure, never as a pin mismatch; the same forwarder
///   still works against a
///   self-hosted proxy (the channel tests of `klav-forward` and every
///   channel test of this crate, which send the fixed name);
/// - nothing secret is logged: not the seed, not an account's derived
///   private keys, not a provider token, not an e-mail.
#[tokio::test(flavor = "multi_thread")]
async fn accounts_are_isolated_and_an_old_forwarder_fails_closed() {
    let log = global_log();
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let img = image("0.12.0");
    let enclave = world.enclave_with(&img, &server.url, QuotaLimits::default());
    enclave.start_fresh().expect("seed");
    key_server_for(&mut server, &enclave);
    enclave
        .load_manifest(manifest(1, &[(&img, "current")]))
        .expect("manifest");
    let api_base = api(&enclave).await;
    let addr = channel(&enclave).await;
    let upstream = Upstream::start().await;

    let a = enroll_and_start(
        &server,
        &dir,
        &enclave,
        &api_base,
        "ana@example.com",
        "tok_live_account_a_0123456789abcdef",
        &upstream,
    )
    .await;
    let b = enroll_and_start(
        &server,
        &dir,
        &enclave,
        &api_base,
        "bo@example.com",
        "tok_live_account_b_fedcba9876543210",
        &upstream,
    )
    .await;
    assert_ne!(a.channel, b.channel);
    assert_ne!(a.package.proxy_pin, b.package.proxy_pin);

    // An older forwarder: the fixed name matches no account.
    let (legacy, _) = forwarder(
        &a.package,
        addr,
        ServerName::try_from(LEGACY_SERVER_NAME).expect("name"),
    )
    .await;
    let refused = legacy.claim(&a.package).await.expect_err("legacy");
    assert_eq!(refused.error, "klav_channel_tls_failed");
    // No SNI at all (an IP literal in the URL): the same.
    let (bare, _) = forwarder(&a.package, addr, server_name_for(&addr.to_string())).await;
    assert_eq!(
        bare.claim(&a.package).await.expect_err("no sni").error,
        "klav_channel_tls_failed"
    );
    // A's package with B's name: B's key is presented and A's pin refuses
    // it, before a byte of the claim leaves.
    let (crossed, _) = forwarder(&a.package, addr, sni(&b.channel)).await;
    assert_eq!(
        crossed.claim(&a.package).await.expect_err("crossed").error,
        "klav_channel_pin_mismatch"
    );

    // Each forwarder, with its own name: claimed, and its calls carry its
    // account's credential only.
    let (fwd_a, port_a) = forwarder(&a.package, addr, sni(&a.channel)).await;
    fwd_a.claim(&a.package).await.expect("claim A");
    let (fwd_b, port_b) = forwarder(&b.package, addr, sni(&b.channel)).await;
    fwd_b.claim(&b.package).await.expect("claim B");
    let (status, body) = call(port_a, "/northflank/v1/projects").await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = call(port_b, "/northflank/v1/projects").await;
    assert_eq!(status, 200, "{body}");
    let seen = upstream.requests();
    let auths: Vec<&str> = seen
        .iter()
        .filter_map(|s| s.header("authorization"))
        .collect();
    assert_eq!(
        auths,
        [
            format!("Bearer {}", a.token).as_str(),
            format!("Bearer {}", b.token).as_str()
        ]
    );

    // A's claim secret on a connection to B (with B's pin, which is no
    // secret): B's proxy has no such sandbox.
    let mut to_b = Raw::named(&key(b.package.proxy_pin), addr, sni(&b.channel))
        .await
        .expect("handshake with B");
    to_b.send(&claim_request(&a.package)).await.expect("send");
    let (status, body) = to_b.answer(5 * SECOND).await.expect("answer");
    assert_ne!(status, 200, "{body}");
    // A call on that connection is refused: its key is bound to nothing
    // in B's proxy, and B's credential never moves.
    to_b.send(b"GET /northflank/v1/projects HTTP/1.1\r\nhost: 127.0.0.1:8790\r\n\r\n")
        .await
        .expect("send");
    if let Some((status, _)) = to_b.answer(5 * SECOND).await {
        assert_ne!(status, 200);
    }
    // A raw connection that names A with A's pin, but never claimed: no
    // call either.
    let mut unbound = Raw::named(&key(a.package.proxy_pin), addr, sni(&a.channel))
        .await
        .expect("handshake with A");
    unbound
        .send(b"GET /northflank/v1/projects HTTP/1.1\r\nhost: 127.0.0.1:8790\r\n\r\n")
        .await
        .expect("send");
    let (status, _) = unbound.answer(5 * SECOND).await.expect("answer");
    assert_eq!(status, 401);
    assert_eq!(
        upstream.requests().len(),
        2,
        "no other call reached a provider"
    );

    // Each account's proxy is its own agent with its own grant.
    let state_a = enclave.state_of(a.account_id).await.expect("A");
    let state_b = enclave.state_of(b.account_id).await.expect("B");
    assert!(!Arc::ptr_eq(&state_a, &state_b));
    assert_ne!(state_a.proxy_id().await, state_b.proxy_id().await);

    // Nothing secret in any line logged meanwhile, in any encoding.
    let seed = enclave.seed_for_test().expect("seed");
    let mut secrets: Vec<Vec<u8>> = vec![
        klav_core::nitro::fake::seed_bytes(&seed).to_vec(),
        a.token.as_bytes().to_vec(),
        b.token.as_bytes().to_vec(),
    ];
    for h in [&a, &b] {
        let e_keys = derive_account_keys(&seed, h.account_id, 0);
        let both = klav_core::nitro::fake::secret_bytes(&e_keys);
        secrets.push(both[..32].to_vec());
        secrets.push(both[32..].to_vec());
    }
    let service =
        klav_core::nitro::fake::secret_bytes(&klav_core::nitro::hosted_service_keys(&seed));
    secrets.push(service[..32].to_vec());
    secrets.push(service[32..].to_vec());
    let text = log.text();
    assert!(!text.is_empty(), "the log captured something");
    for secret in &secrets {
        for encoded in [
            data_encoding::HEXLOWER.encode(secret),
            data_encoding::HEXUPPER.encode(secret),
            data_encoding::BASE64.encode(secret),
            data_encoding::BASE64URL_NOPAD.encode(secret),
            String::from_utf8_lossy(secret).into_owned(),
        ] {
            assert!(!text.contains(&encoded), "a secret reached the log");
        }
    }
    for email in [&a.email, &b.email] {
        assert!(!text.contains(email.as_str()), "an e-mail reached the log");
    }
    drop((a.person, a.issuer, b.person, b.issuer));
}

/// A cold account wake reads the account's switches and `gone_issuers`
/// before the account's proxy becomes reachable: the first session never
/// sees the fail-closed defaults for up to one grant-refresh interval.
#[tokio::test(flavor = "multi_thread")]
async fn a_waking_account_loads_switches_and_gone_issuers_before_serving() {
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let img = image("0.12.0");
    let enclave = world.enclave_with(&img, &server.url, QuotaLimits::default());
    enclave.start_fresh().expect("seed");
    key_server_for(&mut server, &enclave);
    enclave
        .load_manifest(manifest(1, &[(&img, "current")]))
        .expect("manifest");
    let api_base = api(&enclave).await;
    let upstream = Upstream::start().await;
    let mut h = enroll_issuer(
        &server,
        &dir,
        &api_base,
        "ana@example.com",
        "tok_cold_start_0123456789abcdef",
        &upstream,
    )
    .await;
    h.person.turn_mcp_gateway_on().await.expect("mcp switch");
    h.person
        .turn_proxy_tunnels_on()
        .await
        .expect("tunnels switch");
    h.person.turn_pg_guard_on().await.expect("pg switch");
    h.person
        .turn_sandbox_secret_requests_on()
        .await
        .expect("secret requests switch");
    let gone = h.issuer.id();
    h.person
        .revoke_agent(gone, false)
        .await
        .expect("revoke issuer");

    // Nothing has asked for the account's proxy yet. When the first wake
    // returns, the initial read has already finished: every switch the
    // server advertises is in memory, and the removed issuer is known.
    let state = enclave.state_of(h.account_id).await.expect("serving");
    assert!(state.mcp_gateway());
    assert!(state.tunnel_client().is_some());
    assert!(state.pg().guard_on());
    assert!(state.sandbox_secret_requests());
    assert_eq!(state.gone_issuers(), [gone]);
}

/// ADR 0051 §8 against layer 4's server: the enclave registers each
/// account's agent with its service key's mark in
/// `RegisterHostedAgent.hosted`, and a real `klav-server` holding that key
/// accepts it only for an entitled account:
/// - an entitled account enrolls, and its hosted agent reads
///   `hosted_proxy: {entitled: true}` in `GET /v1/agent/me`;
/// - an account the operator didn't turn on is refused with `403`
///   (`klav_hosted_not_entitled`), and enrolls once it is turned on;
/// - an enclave whose service key isn't the server's, and a mark tampered
///   with on the way, are refused with `403`; nothing is stored or served.
#[tokio::test(flavor = "multi_thread")]
async fn the_server_checks_the_registration_mark_and_the_entitlement() {
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let img = image("0.12.0");
    let enclave = world.enclave_with(&img, &server.url, QuotaLimits::default());
    enclave.start_fresh().expect("seed");
    enclave
        .load_manifest(manifest(1, &[(&img, "current")]))
        .expect("manifest");
    key_server_for(&mut server, &enclave);
    let api_base = api(&enclave).await;
    let seed = enclave.seed_for_test().expect("seed");

    // Entitled: registered, and the enclave's agent (its keys derived from
    // the same seed) reads the entitlement.
    let mut ana = account(&server, &dir, "ana@example.com", "tok_account_a").await;
    hosted_proxy_switch(&server, "enable", "ana@example.com");
    let (status, code, body) = enroll(&api_base, &ana, "ana@example.com").await;
    assert_eq!((status, code), (200, None), "{body}");
    let answer: EnrollAnswer = serde_json::from_str(&body).expect("answer");
    let signed = ana.sign_hosted_proxy_enroll(0, now());
    let mut hosted_agent = Agent::in_memory(
        MemoryAgent {
            name: super::engine::AGENT_NAME.into(),
            agent_id: answer.agent_id,
            server: server.url.clone(),
            email: "ana@example.com".into(),
            account_id: signed.account_id,
            account_public_identity: signed.account_public_identity,
            http: reqwest::Client::new(),
        },
        derive_account_keys(&seed, signed.account_id, 0),
    )
    .expect("the enclave's agent");
    let me = hosted_agent.me().await.expect("me");
    assert_eq!(me.status, AgentStatus::Pending);
    assert_eq!(me.hosted_proxy, Some(HostedProxyStatus::entitled(true)));
    assert_eq!(agent_ids(&mut ana).await, vec![answer.agent_id]);

    // Not entitled: the same enclave and key, refused, nothing stored or
    // served; turned on, the same account enrolls.
    let mut bo = account(&server, &dir, "bo@example.com", "tok_account_b").await;
    let bo_id = bo.sign_hosted_proxy_enroll(0, now()).account_id;
    let (status, code, body) = enroll(&api_base, &bo, "bo@example.com").await;
    assert_eq!(
        (status, code.as_deref()),
        (403, Some("klav_hosted_not_entitled")),
        "{body}"
    );
    assert!(agent_ids(&mut bo).await.is_empty());
    assert!(enclave.issuer_port(bo_id).await.is_err());
    hosted_proxy_switch(&server, "enable", "bo@example.com");
    let (status, _, body) = enroll(&api_base, &bo, "bo@example.com").await;
    assert_eq!(status, 200, "{body}");

    // Another enclave's service key (a seed the server wasn't given), for
    // an entitled account: refused, nothing stored or served.
    let impostor = world.enclave_with(&img, &server.url, QuotaLimits::default());
    impostor.start_fresh().expect("seed");
    impostor
        .load_manifest(manifest(1, &[(&img, "current")]))
        .expect("manifest");
    let impostor_base = api(&impostor).await;
    let mut cy = account(&server, &dir, "cy@example.com", "tok_account_c").await;
    hosted_proxy_switch(&server, "enable", "cy@example.com");
    let cy_id = cy.sign_hosted_proxy_enroll(0, now()).account_id;
    let (status, code, body) = enroll(&impostor_base, &cy, "cy@example.com").await;
    assert_eq!(
        (status, code.as_deref()),
        (403, Some("klav_hosted_not_entitled")),
        "{body}"
    );
    assert!(agent_ids(&mut cy).await.is_empty());
    assert!(impostor.issuer_port(cy_id).await.is_err());

    // A mark tampered with on the way, sent straight to the server: the
    // body the enclave sends for cy, marked with the real service key, is
    // accepted; the same body with another generation, or with a bit of
    // the signature flipped, is refused with 403 and stores nothing.
    let service = hosted_service_keys(&seed);
    let agent_keys = derive_account_keys(&seed, cy_id, 0);
    let body_for = |agent: AgentId, generation: u32, flip: bool| {
        let mut signature =
            sign_hosted_registration(&service, cy_id, agent, agent_keys.public(), 0).to_bytes();
        if flip {
            signature[0] ^= 1;
        }
        RegisterHostedAgent {
            id: agent,
            email: "cy@example.com".into(),
            name: super::engine::AGENT_NAME.into(),
            public_identity: Blob::new(agent_keys.public().encode().to_vec()),
            note: None,
            hosted: Some(HostedRegistrationProof {
                account_id: cy_id,
                generation,
                signature: Blob::new(signature.to_vec()),
            }),
        }
    };
    let register = |body: RegisterHostedAgent| {
        let url = format!("{}/v1/agents/register", server.url);
        async move {
            reqwest::Client::new()
                .post(url)
                .json(&body)
                .send()
                .await
                .expect("register")
                .status()
                .as_u16()
        }
    };
    assert_eq!(register(body_for(AgentId::generate(), 1, false)).await, 403);
    assert_eq!(register(body_for(AgentId::generate(), 0, true)).await, 403);
    assert!(agent_ids(&mut cy).await.is_empty());
    let untouched = AgentId::generate();
    assert_eq!(register(body_for(untouched, 0, false)).await, 202);
    assert_eq!(agent_ids(&mut cy).await, vec![untouched]);
    drop((ana, bo, cy));
}

/// The IDs of the agents `person`'s account has, pending ones included.
async fn agent_ids(person: &mut Unlocked) -> Vec<AgentId> {
    person
        .agents()
        .await
        .expect("agents")
        .into_iter()
        .map(|a| a.id)
        .collect()
}

/// ADR 0051 §3.3: each per-account quota trips with its code: live
/// sandboxes on start, calls per minute, the request body, and the day's
/// egress (the last through the same middleware, on a router of its own).
#[tokio::test(flavor = "multi_thread")]
async fn each_quota_trips_cleanly() {
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let img = image("0.12.0");
    let limits = QuotaLimits {
        live_sandboxes: 2,
        requests_per_minute: 3,
        max_body: 64,
        ..QuotaLimits::default()
    };
    let enclave = world.enclave_with(&img, &server.url, limits);
    enclave.start_fresh().expect("seed");
    key_server_for(&mut server, &enclave);
    enclave
        .load_manifest(manifest(1, &[(&img, "current")]))
        .expect("manifest");
    let api_base = api(&enclave).await;
    let addr = channel(&enclave).await;
    let upstream = Upstream::start().await;
    let mut h = enroll_and_start(
        &server,
        &dir,
        &enclave,
        &api_base,
        "ana@example.com",
        "tok_live_quota_0123456789abcdef",
        &upstream,
    )
    .await;

    // Live sandboxes: the issuer may have 5, the account 2.
    let port = enclave.issuer_port(h.account_id).await.expect("port");
    issuer_api::start(&mut h.issuer, port, &start("chat-2"))
        .await
        .expect("second");
    let Err(third) = issuer_api::start(&mut h.issuer, port, &start("chat-3")).await else {
        panic!("a third live sandbox started");
    };
    assert_eq!(third.code(), "klav_rate_limited");
    let issuer_api::SandboxError::Refused { message, next, .. } = &third else {
        panic!("the account-cap refusal keeps the proxy's message");
    };
    assert_eq!(
        message.as_str(),
        "This account already has as many live sandboxes as Klav Cloud allows (2)."
    );
    assert!(!message.contains("handling too many sandbox requests right now"));
    assert!(next.contains("klav sandbox stop"));

    // The body cap: refused before it reaches the proxy's state.
    let (fwd, local) = forwarder(&h.package, addr, sni(&h.channel)).await;
    fwd.claim(&h.package).await.expect("claim");
    let res = reqwest::Client::new()
        .post(format!("http://127.0.0.1:{local}/northflank/v1/upload"))
        .body(vec![b'x'; 65])
        .send()
        .await
        .expect("post");
    assert_eq!(res.status(), 413);
    assert_eq!(
        res.headers()
            .get("klav-error")
            .and_then(|v| v.to_str().ok()),
        Some("klav_upstream_blocked")
    );

    // Calls per minute: three, then `429` with `retry_after`.
    for _ in 0..3 {
        let (status, body) = call(local, "/northflank/v1/projects").await;
        assert_eq!(status, 200, "{body}");
    }
    let res = reqwest::Client::new()
        .get(format!("http://127.0.0.1:{local}/northflank/v1/projects"))
        .send()
        .await
        .expect("call");
    assert_eq!(res.status(), 429);
    let body: serde_json::Value = res.json().await.expect("json");
    assert_eq!(body["error"], "klav_rate_limited");
    assert!(
        body["retry_after"]
            .as_u64()
            .is_some_and(|s| (1..=60).contains(&s))
    );
    assert!(enclave.egress_today(h.account_id) > 0, "egress is counted");
    drop(h.person);
}

/// The middleware alone, on a router of its own: the day's egress and the
/// SSE cap, which refuses a stream over it and never closes an open one.
#[tokio::test]
async fn egress_and_stream_quotas_trip() {
    use axum::body::Body;
    use axum::routing::get;
    let quotas = Arc::new(super::quota::Quotas::new(QuotaLimits {
        egress_bytes_per_day: 2500,
        sse_streams: 1,
        ..QuotaLimits::default()
    }));
    let app = axum::Router::new()
        .route("/p/big", get(|| async { vec![b'x'; 1024] }))
        .route(
            "/p/sse",
            get(|| async {
                let ticks = futures_util::stream::unfold(0u32, |n| async move {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    Some((Ok::<_, std::io::Error>(format!("data: {n}\n\n")), n + 1))
                });
                axum::response::Response::builder()
                    .header("content-type", "text/event-stream")
                    .body(Body::from_stream(ticks))
                    .expect("response")
            }),
        )
        .layer(axum::middleware::from_fn_with_state(
            super::quota::Gate::new(Arc::clone(&quotas)),
            super::quota::enforce,
        ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let client = reqwest::Client::new();
    for _ in 0..3 {
        let res = client
            .get(format!("http://{addr}/p/big"))
            .send()
            .await
            .expect("get");
        assert_eq!(res.status(), 200);
        res.bytes().await.expect("body");
    }
    let res = client
        .get(format!("http://{addr}/p/big"))
        .send()
        .await
        .expect("get");
    assert_eq!(res.status(), 429);
    assert_eq!(
        res.headers()
            .get("klav-error")
            .and_then(|v| v.to_str().ok()),
        Some("klav_rate_limited")
    );

    let quotas = Arc::new(super::quota::Quotas::new(QuotaLimits {
        sse_streams: 1,
        ..QuotaLimits::default()
    }));
    // How many calls reached the stream's "provider".
    let reached = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = Arc::clone(&reached);
    let app = axum::Router::new()
        .route(
            "/p/sse",
            get(move || {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async {
                    let ticks = futures_util::stream::unfold(0u32, |n| async move {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        Some((Ok::<_, std::io::Error>(format!("data: {n}\n\n")), n + 1))
                    });
                    axum::response::Response::builder()
                        .header("content-type", "text/event-stream")
                        .body(Body::from_stream(ticks))
                        .expect("response")
                }
            }),
        )
        .layer(axum::middleware::from_fn_with_state(
            super::quota::Gate::new(Arc::clone(&quotas)),
            super::quota::enforce,
        ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let sse = |accept: Option<&'static str>| {
        let req = client.get(format!("http://{addr}/p/sse"));
        match accept {
            Some(a) => req.header("accept", a),
            None => req,
        }
        .send()
    };
    let mut first = sse(Some("text/event-stream")).await.expect("sse");
    assert!(first.chunk().await.expect("chunk").is_some());
    // A second stream over the cap (ADR 0058 §4, audit A16): refused
    // before its provider is called, and the first goes on.
    let second = sse(Some("text/event-stream")).await.expect("sse");
    assert_eq!(second.status(), 429);
    assert_eq!(
        second
            .headers()
            .get("klav-error")
            .and_then(|v| v.to_str().ok()),
        Some("klav_rate_limited")
    );
    assert_eq!(reached.load(std::sync::atomic::Ordering::SeqCst), 1);
    // A stream nobody asked for: its provider was called, the answer is
    // refused all the same.
    let unasked = sse(None).await.expect("sse");
    assert_eq!(unasked.status(), 429);
    assert_eq!(reached.load(std::sync::atomic::Ordering::SeqCst), 2);
    for _ in 0..5 {
        assert!(
            tokio::time::timeout(5 * SECOND, first.chunk())
                .await
                .expect("in time")
                .expect("not cut")
                .is_some(),
            "the open stream goes on"
        );
    }
    assert_eq!(quotas.open_streams(), 1);
    drop(first);
    let begun = std::time::Instant::now();
    while quotas.open_streams() > 0 && begun.elapsed() < 5 * SECOND {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(quotas.open_streams(), 0, "its slot came back");
}

// ------------------------------------------------------------ layer 3b --

/// A TCP hop in front of the enclaves, as the load balancer and the parents
/// are: [`Hop::switch`] sends new connections to another enclave and cuts
/// the open ones, as an enclave that stops does.
struct Hop {
    addr: SocketAddr,
    target: Arc<Mutex<SocketAddr>>,
    open: Arc<Mutex<Vec<tokio::task::AbortHandle>>>,
}

impl Hop {
    async fn to(target: SocketAddr) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let target = Arc::new(Mutex::new(target));
        let open: Arc<Mutex<Vec<tokio::task::AbortHandle>>> = Arc::default();
        let (t, o) = (Arc::clone(&target), Arc::clone(&open));
        tokio::spawn(async move {
            while let Ok((mut inbound, _)) = listener.accept().await {
                let to = *t.lock().expect("lock");
                let task = tokio::spawn(async move {
                    if let Ok(mut outbound) = tokio::net::TcpStream::connect(to).await {
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                    }
                });
                o.lock().expect("lock").push(task.abort_handle());
            }
        });
        Self { addr, target, open }
    }

    fn switch(&self, to: SocketAddr) {
        *self.target.lock().expect("lock") = to;
        for task in self.open.lock().expect("lock").drain(..) {
            task.abort();
        }
    }
}

/// Fails when any of `secrets`, in any usual encoding, or any of `emails`
/// is in `text`.
fn assert_nothing_secret(text: &str, secrets: &[Vec<u8>], emails: &[&str]) {
    assert!(!text.is_empty(), "the log captured something");
    for secret in secrets {
        for encoded in [
            data_encoding::HEXLOWER.encode(secret),
            data_encoding::HEXUPPER.encode(secret),
            data_encoding::BASE64.encode(secret),
            data_encoding::BASE64URL_NOPAD.encode(secret),
            String::from_utf8_lossy(secret).into_owned(),
        ] {
            assert!(!text.contains(&encoded), "a secret reached the log");
        }
    }
    for email in emails {
        assert!(!text.contains(email), "an e-mail reached the log");
    }
}

/// ADR 0051 §4.2, §4.3 and §7.4, a rolling upgrade with no failed call:
/// account A enrolls on enclave 1 and its sandbox is claimed and calling;
/// enclave 2, a newer image the published manifest lists, takes the seed
/// and every account's live state through the attested hand-off; enclave 1
/// stops. A's sandbox goes on calling through enclave 2 with the same
/// forwarder and channel key: no new claim, enrollment, approval or grant,
/// the same agent, the same store epoch. Account B, on the same enclaves,
/// stays apart. Nothing secret is logged at TRACE.
#[tokio::test(flavor = "multi_thread")]
async fn a_live_sandbox_goes_on_through_the_new_enclave_after_an_upgrade() {
    let log = global_log();
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let old = image("0.12.0");
    let new = image("0.13.0");
    let m1 = manifest(1, &[(&new, "current"), (&old, "draining")]);
    world.repo.publish(1, &m1);

    let first = world.enclave_with(&old, &server.url, QuotaLimits::default());
    first.start_fresh().expect("seed");
    key_server_for(&mut server, &first);
    first.load_manifest(m1).expect("manifest");
    let first_api = api(&first).await;
    let first_addr = channel(&first).await;
    let upstream = Upstream::start().await;
    let mut a = enroll_and_start(
        &server,
        &dir,
        &first,
        &first_api,
        "ana@example.com",
        "tok_live_upgrade_a_0123456789abcdef",
        &upstream,
    )
    .await;
    let mut b = enroll_and_start(
        &server,
        &dir,
        &first,
        &first_api,
        "bo@example.com",
        "tok_live_upgrade_b_fedcba9876543210",
        &upstream,
    )
    .await;

    // Both forwarders reach the enclaves through one hop, as through the
    // load balancer, and claim on enclave 1.
    let hop = Hop::to(first_addr).await;
    let (fwd_a, port_a) = forwarder(&a.package, hop.addr, sni(&a.channel)).await;
    fwd_a.claim(&a.package).await.expect("claim A");
    let (fwd_b, port_b) = forwarder(&b.package, hop.addr, sni(&b.channel)).await;
    fwd_b.claim(&b.package).await.expect("claim B");
    for port in [port_a, port_b] {
        let (status, body) = call(port, "/northflank/v1/projects").await;
        assert_eq!(status, 200, "{body}");
    }
    let state_a1 = first.state_of(a.account_id).await.expect("A on 1");
    let proxy_a = state_a1.proxy_id().await;
    let epoch_a = state_a1.heartbeats().epoch().await;
    let agents_a = agent_ids(&mut a.person).await;
    let agents_b = agent_ids(&mut b.person).await;
    drop(state_a1);

    // Enclave 2, the newer image, joins; then enclave 1 stops, and the hop
    // sends everything to enclave 2 and cuts what was open.
    let second = world.enclave_with(&new, &server.url, QuotaLimits::default());
    second
        .join(&first_api, &reqwest::Client::new())
        .await
        .expect("hand-off");
    let second_addr = channel(&second).await;
    first.stop_for_test().await;
    hop.switch(second_addr);
    // Enclave 1 is gone: straight to it, A's name presents no key.
    let (direct, _) = forwarder(&a.package, first_addr, sni(&a.channel)).await;
    assert_eq!(
        direct.claim(&a.package).await.expect_err("stopped").error,
        "klav_channel_tls_failed"
    );

    // A's sandbox goes on, through enclave 2, with the same forwarder.
    let seen_before = upstream.requests().len();
    for _ in 0..3 {
        let (status, body) = call(port_a, "/northflank/v1/projects").await;
        assert_eq!(status, 200, "{body}");
    }
    let (status, body) = call(port_b, "/northflank/v1/projects").await;
    assert_eq!(status, 200, "{body}");
    let auths: Vec<String> = upstream.requests()[seen_before..]
        .iter()
        .filter_map(|s| s.header("authorization").map(str::to_owned))
        .collect();
    let bearer_a = format!("Bearer {}", a.token);
    let bearer_b = format!("Bearer {}", b.token);
    assert_eq!(
        auths,
        [&bearer_a, &bearer_a, &bearer_a, &bearer_b].map(String::as_str),
        "each account's calls carry its own credential only"
    );
    assert!(
        second.egress_today(a.account_id) > 0,
        "the calls went through enclave 2"
    );
    let state_a2 = second.state_of(a.account_id).await.expect("A on 2");
    assert_eq!(state_a2.proxy_id().await, proxy_a, "the same agent");
    let views = state_a2.sandboxes().views().await;
    assert_eq!(views.len(), 1);
    assert_eq!(views[0].sandbox_id, a.package.sandbox_id);
    assert!(views[0].claimed, "still claimed: no new claim was needed");
    // The same store epoch, its reset already logged: no new reset, and
    // the heartbeat goes on from the holder's `seq`.
    let (epoch, logged, seq) = state_a2.heartbeats().epoch().await;
    assert_eq!(epoch, epoch_a.0, "the same store epoch");
    assert!(logged && epoch_a.1);
    assert!(seq >= epoch_a.2, "seq goes on: {} then {seq}", epoch_a.2);
    // No enrollment, approval or grant of the person in between.
    assert_eq!(agent_ids(&mut a.person).await, agents_a);
    assert_eq!(agent_ids(&mut b.person).await, agents_b);

    // B stays apart on enclave 2: A's package with B's name fails the pin,
    // and each account has its own proxy.
    let (crossed, _) = forwarder(&a.package, second_addr, sni(&b.channel)).await;
    assert_eq!(
        crossed.claim(&a.package).await.expect_err("crossed").error,
        "klav_channel_pin_mismatch"
    );
    let state_b2 = second.state_of(b.account_id).await.expect("B on 2");
    assert!(!Arc::ptr_eq(&state_a2, &state_b2));
    assert_ne!(state_b2.proxy_id().await, proxy_a);
    let views_b = state_b2.sandboxes().views().await;
    assert_eq!(views_b.len(), 1);
    assert_eq!(views_b[0].sandbox_id, b.package.sandbox_id);

    // Nothing secret in any line logged meanwhile.
    let seed = second.seed_for_test().expect("seed");
    let mut secrets: Vec<Vec<u8>> = vec![
        klav_core::nitro::fake::seed_bytes(&seed).to_vec(),
        a.token.as_bytes().to_vec(),
        b.token.as_bytes().to_vec(),
        a.package.secret.expose().to_vec(),
        b.package.secret.expose().to_vec(),
    ];
    for h in [&a, &b] {
        let both =
            klav_core::nitro::fake::secret_bytes(&derive_account_keys(&seed, h.account_id, 0));
        secrets.push(both[..32].to_vec());
        secrets.push(both[32..].to_vec());
    }
    let service = klav_core::nitro::fake::secret_bytes(&hosted_service_keys(&seed));
    secrets.push(service[..32].to_vec());
    secrets.push(service[32..].to_vec());
    assert_nothing_secret(&log.text(), &secrets, &[&a.email, &b.email]);
    drop((a.person, a.issuer, b.person, b.issuer));
}

/// ADR 0051 §18, blocker 2: the operator reads the service key's public
/// half from the enclave and sets it as `KLAV_HOSTED_PROXY_SERVICE_KEY`.
/// Before a seed, `GET /v1/status` answers `service_key: null`; after
/// genesis, 64 lowercase hex digits, and a real `klav-server` configured
/// with exactly that string accepts the enclave's registration marks. A
/// newer enclave that takes the seed through the hand-off serves the same
/// key, and the server accepts its marks too. The key is logged once per
/// enclave; no private key, seed, token or e-mail reaches the log at
/// TRACE or the status answer.
#[tokio::test(flavor = "multi_thread")]
async fn the_service_key_is_served_and_logged_and_only_its_public_half() {
    let log = global_log();
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let old = image("0.12.0");
    let new = image("0.13.0");
    let m1 = manifest(1, &[(&new, "current"), (&old, "draining")]);
    world.repo.publish(1, &m1);

    // Genesis: no key before the seed, then the key.
    let first = world.enclave_with(&old, &server.url, QuotaLimits::default());
    let first_api = api(&first).await;
    assert_eq!(status_of(&first_api).await.0, None, "no seed, no key");
    assert_eq!(first.service_key(), None);
    first.start_fresh().expect("seed");
    first.load_manifest(m1).expect("manifest");
    let (served, first_body) = status_of(&first_api).await;
    let key = served.expect("a seeded enclave serves its service key");
    assert_eq!(key.len(), 64, "{key}");
    assert!(
        key.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "lowercase hex: {key}"
    );
    assert_eq!(first.service_key(), Some(key.as_str()));

    // The server takes exactly the served string, and accepts the marks.
    key_server_with(&mut server, &key);
    let ana = account(
        &server,
        &dir,
        "ana@example.com",
        "tok_service_key_a_0123456789",
    )
    .await;
    hosted_proxy_switch(&server, "enable", "ana@example.com");
    let (status, code, body) = enroll(&first_api, &ana, "ana@example.com").await;
    assert_eq!((status, code), (200, None), "{body}");

    // A newer enclave joins: no key before the hand-off, the same after.
    let second = world.enclave_with(&new, &server.url, QuotaLimits::default());
    let second_api = api(&second).await;
    assert_eq!(status_of(&second_api).await.0, None, "no seed, no key");
    second
        .join(&first_api, &reqwest::Client::new())
        .await
        .expect("hand-off");
    let (served, second_body) = status_of(&second_api).await;
    assert_eq!(
        served.as_deref(),
        Some(key.as_str()),
        "the same seed, the same key"
    );
    // Its marks pass the same server configuration.
    let bo = account(
        &server,
        &dir,
        "bo@example.com",
        "tok_service_key_b_9876543210",
    )
    .await;
    hosted_proxy_switch(&server, "enable", "bo@example.com");
    let (status, code, body) = enroll(&second_api, &bo, "bo@example.com").await;
    assert_eq!((status, code), (200, None), "{body}");

    // Logged, public half only.
    let text = log.text();
    assert!(text.contains(&key), "the service key is logged");
    let seed = second.seed_for_test().expect("seed");
    let mut secrets: Vec<Vec<u8>> = vec![
        klav_core::nitro::fake::seed_bytes(&seed).to_vec(),
        b"tok_service_key_a_0123456789".to_vec(),
        b"tok_service_key_b_9876543210".to_vec(),
    ];
    let service = klav_core::nitro::fake::secret_bytes(&hosted_service_keys(&seed));
    secrets.push(service[..32].to_vec());
    secrets.push(service[32..].to_vec());
    for person in [&ana, &bo] {
        let id = person.sign_hosted_proxy_enroll(0, now()).account_id;
        let both = klav_core::nitro::fake::secret_bytes(&derive_account_keys(&seed, id, 0));
        secrets.push(both[..32].to_vec());
        secrets.push(both[32..].to_vec());
    }
    assert_nothing_secret(&text, &secrets, &["ana@example.com", "bo@example.com"]);
    for body in [&first_body, &second_body] {
        assert_nothing_secret(body, &secrets, &["ana@example.com", "bo@example.com"]);
    }
    drop((ana, bo));
}

/// `klav-proxy enclave` as the image starts it, over loopback instead of
/// vsock and with a fake NSM: genesis serves the published manifest it
/// names, the hand-off only on the peer port; a joiner takes the seed and
/// the accounts from it; a joiner that finds no holder, and a genesis
/// whose manifest isn't published, give up with the reason.
#[tokio::test(flavor = "multi_thread")]
async fn the_enclave_command_starts_fresh_or_joins_a_peer() {
    use super::run::{Plan, Startup, loopback, serve};
    let world = World::new().await;
    let img = image("0.12.0");
    let m3 = manifest(3, &[(&img, "current")]);
    world.repo.publish(3, &m3);
    let startup = |plan: Plan| async {
        let (channel, _) = loopback().await;
        let (api, api_addr) = loopback().await;
        let (peer, peer_addr) = loopback().await;
        let startup = Startup {
            plan,
            config: world.config("http://127.0.0.1:9", QuotaLimits::default()),
            channel,
            api,
            peer: Some(peer),
            published: Arc::new(
                PublishedRepo::new(&world.repo.base, reqwest::Client::new()).expect("repo"),
            ),
            peer_client: reqwest::Client::new(),
            join_retry: Duration::from_millis(50),
        };
        (startup, api_addr, peer_addr)
    };
    let nsm = || -> Arc<FakeNsm> {
        Arc::new(FakeNsm {
            nitro: Arc::clone(&world.nitro),
            pcrs: img.pcrs,
        })
    };
    let anchors = || Anchors::test(world.nitro.root(), &[FakeReleaseKey::new(RELEASE).public()]);

    // Genesis, serving manifest 3.
    let (s, api_g, peer_g) = startup(Plan::Genesis {
        manifest_seq: Some(3),
    })
    .await;
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(serve(s, nsm(), anchors(), Some(tx)));
    let genesis = rx.await.expect("genesis ready");
    assert!(genesis.has_seed());
    let served: ManifestWire = reqwest::get(format!("http://{api_g}/v1/manifest"))
        .await
        .expect("manifest")
        .json()
        .await
        .expect("json");
    assert_eq!(served.manifest.as_bytes(), &m3.bytes[..]);
    // The hand-off is on the peer port only.
    let hello = |addr: SocketAddr| async move {
        reqwest::Client::new()
            .post(format!("http://{addr}/v1/handoff/hello"))
            .json(&HelloRequest {
                nonce: Blob::new(vec![1; 32]),
            })
            .send()
            .await
            .expect("hello")
            .status()
            .as_u16()
    };
    assert_eq!(hello(api_g).await, 404);
    assert_eq!(hello(peer_g).await, 200);
    for n in [1, 2] {
        genesis.enroll_for_test(enrollment(n)).expect("enroll");
    }

    // A joiner takes the seed and both accounts.
    let (s, _, _) = startup(Plan::Join {
        holder: format!("http://{peer_g}"),
        attempts: 3,
    })
    .await;
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(serve(s, nsm(), anchors(), Some(tx)));
    let joiner = rx.await.expect("joiner ready");
    assert!(joiner.has_seed());
    assert!(genesis.service_key().is_some());
    assert_eq!(joiner.service_key(), genesis.service_key());
    let mut names = joiner.channel_names();
    names.sort();
    let mut expected = genesis.channel_names();
    expected.sort();
    assert_eq!(names, expected);

    // No holder answers: it gives up after its attempts.
    let (s, _, _) = startup(Plan::Join {
        holder: "http://127.0.0.1:9".into(),
        attempts: 2,
    })
    .await;
    let err = serve(s, nsm(), anchors(), None)
        .await
        .expect_err("no holder");
    assert!(err.contains("no hand-off after 2 attempts"), "{err}");
    // A genesis whose manifest isn't published doesn't start.
    let (s, _, _) = startup(Plan::Genesis {
        manifest_seq: Some(99),
    })
    .await;
    let err = serve(s, nsm(), anchors(), None)
        .await
        .expect_err("unpublished");
    assert!(err.contains("manifest 99"), "{err}");
}

/// Writes `head` and then each of `chunks` as one HTTP chunk to `port`.
async fn chunked(port: u16, path: &str, chunks: &[Vec<u8>], end: bool) -> tokio::net::TcpStream {
    use tokio::io::AsyncWriteExt;
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let head = format!(
        "POST {path} HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\ncontent-type: application/octet-stream\r\ntransfer-encoding: chunked\r\n\r\n"
    );
    s.write_all(head.as_bytes()).await.expect("head");
    for c in chunks {
        // The proxy may answer and close before every chunk is in.
        if s.write_all(format!("{:x}\r\n", c.len()).as_bytes())
            .await
            .is_err()
            || s.write_all(c).await.is_err()
            || s.write_all(b"\r\n").await.is_err()
        {
            break;
        }
    }
    if end {
        let _ = s.write_all(b"0\r\n\r\n").await;
    }
    s
}

/// The status and the `klav-error` of the answer on `s`.
async fn answer_of(s: &mut tokio::net::TcpStream) -> (u16, Option<String>) {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(10 * SECOND, async {
        while !buf.ends_with(b"\r\n\r\n") {
            if s.read(&mut byte).await.expect("read") == 0 {
                break;
            }
            buf.push(byte[0]);
        }
    })
    .await;
    assert!(read.is_ok(), "an answer came");
    let head = String::from_utf8_lossy(&buf).to_ascii_lowercase();
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let code = head
        .split("\r\n")
        .find_map(|l| l.strip_prefix("klav-error: "))
        .map(str::to_owned);
    (status, code)
}

/// Polls `check` until it holds (at most 5 s).
async fn eventually(what: &str, check: impl Fn() -> bool) {
    let begun = std::time::Instant::now();
    while !check() {
        assert!(begun.elapsed() < 5 * SECOND, "{what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// ADR 0051 §3.3: the per-account cap on calls to providers at once and on
/// request bodies held in memory each trip with `503 klav_proxy_backlog`,
/// a call waits its turn while a slot frees up, and both give back what
/// they hold when the answer ends or the caller goes away mid-body; a body
/// sent in chunks without `Content-Length` past the body limit is cut and
/// refused with `413 klav_upstream_blocked`, and reaches no provider.
#[tokio::test(flavor = "multi_thread")]
async fn the_account_caps_trip_deterministically_and_release() {
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let img = image("0.12.0");
    let limits = QuotaLimits {
        upstream_calls: 2,
        queue_wait: 2 * SECOND,
        buffer_bytes: 1000,
        max_body: 512,
        // Not the state's own one hour: the account's proxy takes it.
        sse_max: 42 * 60 * SECOND,
        ..QuotaLimits::default()
    };
    let enclave = world.enclave_with(&img, &server.url, limits);
    enclave.start_fresh().expect("seed");
    key_server_for(&mut server, &enclave);
    enclave
        .load_manifest(manifest(1, &[(&img, "current")]))
        .expect("manifest");
    let api_base = api(&enclave).await;
    let addr = channel(&enclave).await;
    let upstream = Upstream::start().await;
    let h = enroll_and_start(
        &server,
        &dir,
        &enclave,
        &api_base,
        "ana@example.com",
        "tok_live_caps_0123456789abcdef",
        &upstream,
    )
    .await;
    let (fwd, local) = forwarder(&h.package, addr, sni(&h.channel)).await;
    fwd.claim(&h.package).await.expect("claim");
    let state = enclave.state_of(h.account_id).await.expect("state");
    assert_eq!((state.free_slots(), state.free_buffer()), (2, 1000));
    // A stream lives as long as the account's quota says (ADR 0058 §4).
    assert_eq!(state.stream_limits().0, limits.sse_max);

    // Calls at once: both of the account's slots held, as by two calls in
    // flight. A third waits its turn, then gets `503` with `retry_after`.
    let one = state
        .take_slots(crate::proxy::SlotOwner::Local)
        .await
        .expect("one");
    let two = state
        .take_slots(crate::proxy::SlotOwner::Local)
        .await
        .expect("two");
    let res = reqwest::get(format!("http://127.0.0.1:{local}/northflank/v1/projects"))
        .await
        .expect("call");
    assert_eq!(res.status(), 503);
    assert_eq!(
        res.headers()
            .get("klav-error")
            .and_then(|v| v.to_str().ok()),
        Some("klav_proxy_backlog")
    );
    assert_eq!(
        res.headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );
    let body: serde_json::Value = res.json().await.expect("json");
    assert_eq!(body["retry_after"], 1);
    // While one waits its turn, a slot frees up: it goes through.
    let waiting = tokio::spawn(call(local, "/northflank/v1/projects"));
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(one);
    let (status, body) = waiting.await.expect("waited");
    assert_eq!(status, 200, "{body}");
    drop(two);
    eventually("every call slot came back", || state.free_slots() == 2).await;

    // Bodies held at once: 900 of the 1000 bytes held; a 200-byte body
    // doesn't fit, and fits once they are given back.
    let budget = Arc::clone(state.body_budget());
    let held = Arc::clone(&budget)
        .try_acquire_many_owned(900)
        .expect("held");
    let post = || async {
        reqwest::Client::new()
            .post(format!("http://127.0.0.1:{local}/northflank/v1/upload"))
            .body(vec![b'x'; 200])
            .send()
            .await
            .expect("post")
    };
    let res = post().await;
    assert_eq!(res.status(), 503);
    assert_eq!(
        res.headers()
            .get("klav-error")
            .and_then(|v| v.to_str().ok()),
        Some("klav_proxy_backlog")
    );
    drop(held);
    let res = post().await;
    assert_eq!(res.status(), 200);
    eventually("the body's bytes came back", || state.free_buffer() == 1000).await;

    // A body that stops on the way holds its bytes only while its caller
    // is there.
    let stalled = chunked(local, "/northflank/v1/upload", &[vec![b'y'; 300]], false).await;
    eventually("the stalled body holds its bytes", || {
        state.free_buffer() == 700
    })
    .await;
    assert_eq!(state.free_slots(), 1);
    drop(stalled);
    eventually("the caller went away: its bytes and slot came back", || {
        state.free_buffer() == 1000 && state.free_slots() == 2
    })
    .await;

    // Chunked, no `Content-Length`, past the 512-byte limit: cut and
    // refused, nothing reaches the provider.
    let seen = upstream.requests().len();
    let mut over = chunked(
        local,
        "/northflank/v1/upload",
        &[vec![b'z'; 300], vec![b'z'; 300]],
        true,
    )
    .await;
    assert_eq!(
        answer_of(&mut over).await,
        (413, Some("klav_upstream_blocked".to_owned()))
    );
    assert_eq!(
        upstream.requests().len(),
        seen,
        "nothing reached the provider"
    );
    // A chunked body within the limit still goes through.
    let mut within = chunked(
        local,
        "/northflank/v1/upload",
        &[vec![b'z'; 100], vec![b'z'; 100]],
        true,
    )
    .await;
    assert_eq!(answer_of(&mut within).await.0, 200);
    eventually("everything came back", || {
        state.free_buffer() == 1000 && state.free_slots() == 2
    })
    .await;
    drop(h.person);
}

/// Review of layer 4, N1, on Klav Cloud: the account's body budget counts
/// a body its provider answered without reading, until the provider reads
/// it or the caller leaves; a provider that reads first never holds it
/// for its stream ([`crate::e2e_tests::an_unread_body_stays_counted`],
/// through the sandbox's forwarder).
#[tokio::test(flavor = "multi_thread")]
async fn an_unread_body_holds_the_accounts_budget_until_it_is_sent() {
    const BUDGET: usize = 32 * 1024 * 1024;
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let img = image("0.12.0");
    let limits = QuotaLimits {
        buffer_bytes: BUDGET,
        max_body: BUDGET,
        ..QuotaLimits::default()
    };
    let enclave = world.enclave_with(&img, &server.url, limits);
    enclave.start_fresh().expect("seed");
    key_server_for(&mut server, &enclave);
    enclave
        .load_manifest(manifest(1, &[(&img, "current")]))
        .expect("manifest");
    let api_base = api(&enclave).await;
    let addr = channel(&enclave).await;
    let upstream = Upstream::start().await;
    let h = enroll_and_start(
        &server,
        &dir,
        &enclave,
        &api_base,
        "ana@example.com",
        "tok_live_unread_0123456789abcdef",
        &upstream,
    )
    .await;
    let (fwd, local) = forwarder(&h.package, addr, sni(&h.channel)).await;
    fwd.claim(&h.package).await.expect("claim");
    let state = enclave.state_of(h.account_id).await.expect("state");
    assert_eq!(state.free_buffer(), BUDGET);
    crate::e2e_tests::an_unread_body_stays_counted(
        &format!("http://127.0.0.1:{local}/northflank"),
        &upstream,
        &state,
        BUDGET,
        45 * SECOND,
    )
    .await;
    eventually("every call slot came back", || {
        state.free_slots() == QuotaLimits::default().upstream_calls
    })
    .await;
    drop(h.person);
}

// ----------------------------------------------------- the person's side --

/// A manifest like [`manifest_with`], for the accounts of `server` (a
/// host name), valid from `issued` for `days`.
fn manifest_for(
    seq: u64,
    images: &[(&Image, &str)],
    signer: &FakeReleaseKey,
    server: &str,
    issued: u64,
    days: u64,
) -> SignedManifest {
    let images: Vec<String> = images
        .iter()
        .map(|(img, status)| {
            format!(
                r#"{{"version":"{}","commit":"{}","arch":"aarch64","pcr0":"{}","pcr1":"{}","pcr2":"{}","status":"{status}"}}"#,
                img.version,
                hex(&img.pcrs[0][..20]),
                hex(&img.pcrs[0]),
                hex(&img.pcrs[1]),
                hex(&img.pcrs[2]),
            )
        })
        .collect();
    let json = format!(
        r#"{{"v":1,"seq":{seq},"seed_epoch":0,"issued_at_ms":{issued},"expires_at_ms":{},"endpoint":"{ENDPOINT}","server":"{server}","images":[{}],"parent_roles":["{}"],"egress":["203.0.113.10/32"]}}"#,
        issued + days * DAY_MS,
        images.join(","),
        hex(&klav_role()),
    );
    let bytes = json.into_bytes();
    SignedManifest {
        signature: signer.sign(&bytes),
        bytes,
    }
}

/// What a parent in front of the enclave does to the person's requests.
#[derive(Default)]
struct Tamper {
    /// Serve this manifest instead of the enclave's.
    manifest: Option<ManifestWire>,
    /// Flip a bit of every attestation document.
    document: bool,
}

/// A parent host between the person's device and the enclave's API that
/// can lie (ADR 0051 §1.1, T276): it serves another manifest, or alters
/// the attestation. Returns its base URL.
async fn tampering_parent(enclave_api: String, tamper: Arc<Mutex<Tamper>>) -> String {
    use axum::extract::{RawQuery, State};
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    type S = (String, Arc<Mutex<Tamper>>);
    async fn relay(res: reqwest::Response) -> axum::response::Response {
        let status = StatusCode::from_u16(res.status().as_u16()).expect("status");
        (status, res.bytes().await.expect("body").to_vec()).into_response()
    }
    let app = axum::Router::new()
        .route(
            "/v1/manifest",
            axum::routing::get(|State((base, t)): State<S>| async move {
                let forged = t.lock().expect("lock").manifest.clone();
                match forged {
                    Some(m) => axum::Json(m).into_response(),
                    None => {
                        relay(
                            reqwest::get(format!("{base}/v1/manifest"))
                                .await
                                .expect("enclave"),
                        )
                        .await
                    }
                }
            }),
        )
        .route(
            "/v1/attest",
            axum::routing::get(
                |State((base, t)): State<S>, RawQuery(q): RawQuery| async move {
                    let res = reqwest::get(format!("{base}/v1/attest?{}", q.unwrap_or_default()))
                        .await
                        .expect("enclave");
                    if !res.status().is_success() || !t.lock().expect("lock").document {
                        return relay(res).await;
                    }
                    let mut answer: AttestAnswer = res.json().await.expect("answer");
                    let mut bytes = answer.document.as_bytes().to_vec();
                    let at = bytes.len() / 2;
                    bytes[at] ^= 1;
                    answer.document = Blob::new(bytes);
                    axum::Json(answer).into_response()
                },
            ),
        )
        .route(
            "/v1/enroll",
            axum::routing::post(
                |State((base, _)): State<S>, body: axum::body::Bytes| async move {
                    relay(
                        reqwest::Client::new()
                            .post(format!("{base}/v1/enroll"))
                            .header("content-type", "application/json")
                            .body(body.to_vec())
                            .send()
                            .await
                            .expect("enclave"),
                    )
                    .await
                },
            ),
        )
        .with_state((enclave_api, tamper));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

fn wire(m: &SignedManifest) -> ManifestWire {
    ManifestWire {
        manifest: String::from_utf8(m.bytes.clone()).expect("utf-8"),
        signature: m.signature_hex(),
    }
}

/// Grants `item` to the account's proxy with the `northflank` profile.
async fn grant(
    person: &mut Unlocked,
    item: &str,
    upstream: &Upstream,
) -> klav_client::ClientResult<klav_client::item_grants::ItemGrantReport> {
    let mut credential = crate::sandbox_e2e_tests::credential_at(
        &item.to_ascii_lowercase(),
        &format!("https://upstream.test:{}", upstream.port),
    );
    credential.methods = vec!["GET".into()];
    let prepared = person
        .prepare_proxy_grant(item, &credential, PairingCheck::Typed(None))
        .await?;
    assert!(
        !prepared.view().first,
        "Klav Cloud's proxy has no words to compare"
    );
    prepared.require_updated_devices(true)?;
    person.commit_proxy_change(prepared).await
}

async fn add_item(person: &mut Unlocked, title: &str, value: &str) {
    let vault = person.find_vault("Personal").expect("vault");
    let project = person.find_project(vault, "General").expect("project");
    let mut item = Item::from_template(ItemKind::Login, title).expect("item");
    item.field_mut("password")
        .expect("password")
        .set_value(value)
        .expect("set");
    person
        .add_item(vault, project, &item)
        .await
        .expect("add item");
}

/// ADR 0051 layer 5, the person's device against layers 3 and 4: a real
/// `klav-server` with the enclave's service key, the enclave (fake NSM),
/// and a parent that can lie in front of its API.
///
/// - `use klav` refuses an account that isn't entitled, then enrolls,
///   verifies the attestation against the keys the server shows, and
///   writes `{mode: "klav", agent_id}`;
/// - a grant needs no words and goes out only after a fresh attestation;
/// - a forged manifest, a rolled-back one, an expired one, a revoked image
///   and an altered document each block the next grant, and the status
///   says it couldn't be verified; reading and what it holds stay;
/// - a reset enrolls generation 1, a new agent, moves the credentials to
///   it and revokes the old one;
/// - «Stop using it» revokes the agent, sets the proxy to none, and no grant
///   reaches the revoked agent afterwards.
#[tokio::test(flavor = "multi_thread")]
async fn the_person_verifies_the_enclave_before_every_wrap() {
    use klav_client::hosted_proxy::HostedState;
    use klav_core::model::preferences::ProxyMode;

    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let img = image("0.12.0");
    let enclave = world.enclave_with(&img, &server.url, QuotaLimits::default());
    enclave.start_fresh().expect("seed");
    key_server_for(&mut server, &enclave);
    let host = reqwest::Url::parse(&server.url)
        .expect("url")
        .host_str()
        .expect("host")
        .to_owned();
    let release = FakeReleaseKey::new(RELEASE);
    let seq1 = manifest_for(1, &[(&img, "current")], &release, &host, now() - 60_000, 20);
    enclave.load_manifest(seq1.clone()).expect("manifest");
    let tamper = Arc::new(Mutex::new(Tamper::default()));
    let parent = tampering_parent(api(&enclave).await, Arc::clone(&tamper)).await;
    let upstream = Upstream::start().await;

    let email = "cam@example.com";
    let mut person = account(&server, &dir, email, "tok_live_cam_0123456789abcdef").await;
    add_item(&mut person, "Second", "tok_live_cam_second_0123456789").await;
    add_item(&mut person, "Third", "tok_live_cam_third_0123456789").await;
    person
        .set_hosted_proxy_endpoint(Some(&parent))
        .expect("endpoint");
    person.set_hosted_proxy_test_anchors(world.nitro.root(), &[release.public()]);

    // Not entitled yet: nothing is enrolled or written.
    let refused = person
        .prepare_hosted_proxy_use()
        .await
        .expect_err("not entitled");
    assert!(refused.to_string().contains("isn't entitled"), "{refused}");
    assert_eq!(
        person.preferences().expect("prefs").proxy().mode,
        ProxyMode::None
    );
    hosted_proxy_switch(&server, "enable", email);

    // `use klav`: enrolled and verified, then written after "presence".
    let prepared = person.prepare_hosted_proxy_use().await.expect("prepare");
    assert_eq!(prepared.view.state, HostedState::Verified);
    let image_view = prepared.view.image.clone().expect("image");
    assert_eq!(image_view.version, "0.12.0");
    assert_eq!(image_view.pcr0, hex(&img.pcrs[0]));
    assert_eq!(prepared.view.generation, Some(0));
    let first_agent = prepared.agent_id;
    person
        .commit_hosted_proxy_use(prepared)
        .await
        .expect("commit");
    let setting = person.preferences().expect("prefs").proxy();
    assert_eq!(setting.mode, ProxyMode::Klav);
    assert_eq!(setting.agent_id, Some(first_agent));
    let status = person.proxy_status().await.expect("status");
    assert_eq!(status.agent_id, Some(first_agent));
    assert!(status.problems.is_empty(), "{:?}", status.problems);
    assert!(status.lost.is_empty());
    let hosted = status.hosted.expect("hosted view");
    assert_eq!(hosted.state, HostedState::Verified, "{}", hosted.message);
    assert_eq!(
        hosted.channel.as_deref(),
        Some(super::channel_name(first_agent, ENDPOINT).as_str())
    );

    // The first grant: no words, after a fresh attestation.
    assert!(
        grant(&mut person, "Northflank", &upstream)
            .await
            .expect("grant")
            .complete()
    );

    // Each lie of the parent blocks the next wrap, and only that.
    let other = FakeReleaseKey::new("not the release authority");
    let seq2 = manifest_for(2, &[(&img, "current")], &release, &host, now() - 60_000, 20);
    enclave.load_manifest(seq2).expect("seq 2");
    // This device now verifies seq 2: its watermark moves.
    assert_eq!(
        person
            .proxy_status()
            .await
            .expect("status")
            .hosted
            .expect("view")
            .manifest_seq,
        Some(2)
    );
    let lies: Vec<(&str, Tamper)> = vec![
        (
            "manifest_signature",
            Tamper {
                manifest: Some(wire(&manifest_for(
                    3,
                    &[(&img, "current")],
                    &other,
                    &host,
                    now() - 60_000,
                    20,
                ))),
                document: false,
            },
        ),
        (
            "manifest_rollback",
            Tamper {
                manifest: Some(wire(&seq1)),
                document: false,
            },
        ),
        (
            "manifest_expired",
            Tamper {
                manifest: Some(wire(&manifest_for(
                    4,
                    &[(&img, "current")],
                    &release,
                    &host,
                    now() - 25 * DAY_MS,
                    20,
                ))),
                document: false,
            },
        ),
        (
            "image_revoked",
            Tamper {
                manifest: Some(wire(&manifest_for(
                    5,
                    &[(&img, "revoked"), (&image("0.13.0"), "current")],
                    &release,
                    &host,
                    now() - 60_000,
                    20,
                ))),
                document: false,
            },
        ),
        (
            "other_server",
            Tamper {
                manifest: Some(wire(&manifest_for(
                    6,
                    &[(&img, "current")],
                    &release,
                    "api.klav.dev",
                    now() - 60_000,
                    20,
                ))),
                document: false,
            },
        ),
        (
            "signature",
            Tamper {
                manifest: None,
                document: true,
            },
        ),
    ];
    for (reason, lie) in lies {
        *tamper.lock().expect("lock") = lie;
        let refused = grant(&mut person, "Second", &upstream)
            .await
            .expect_err(reason);
        assert!(
            matches!(refused, klav_client::ClientError::Security(_)),
            "{reason}: {refused}"
        );
        let status = person.proxy_status().await.expect("status still reads");
        let view = status.hosted.expect("view");
        assert_eq!(view.state, HostedState::Unverified, "{reason}");
        assert!(view.state.needs_attention());
        if reason != "signature" {
            assert_eq!(view.reason.as_deref(), Some(reason));
        }
        // What it holds stays until the person acts (§6.3).
        assert_eq!(status.credentials.len(), 1, "{reason}");
    }
    // The revoked image's manifest (seq 5) was the highest verified: the
    // enclave's seq 2 is now a rollback for this device. The release
    // authority publishes a newer one, and the enclave serves it.
    *tamper.lock().expect("lock") = Tamper::default();
    let seq7 = manifest_for(7, &[(&img, "current")], &release, &host, now() - 60_000, 20);
    enclave.load_manifest(seq7).expect("seq 7");
    assert!(
        grant(&mut person, "Second", &upstream)
            .await
            .expect("an honest parent again")
            .complete()
    );

    // Reset: generation 1, a new agent, the credentials move, the old one
    // is revoked.
    let reset = person.prepare_hosted_proxy_reset().await.expect("reset");
    assert_eq!(reset.old_agent_id, Some(first_agent));
    assert_eq!(reset.new.view.generation, Some(1));
    assert_ne!(reset.new.agent_id, first_agent);
    assert_eq!(reset.credentials.len(), 2);
    let second_agent = reset.new.agent_id;
    let done = person
        .commit_hosted_proxy_reset(reset)
        .await
        .expect("reset commit");
    assert_eq!(done.share_failed, None);
    assert_eq!(done.shared.len(), 2);
    assert!(done.revoked.is_some());
    let status = person.proxy_status().await.expect("status");
    assert_eq!(status.agent_id, Some(second_agent));
    assert_eq!(status.credentials.len(), 2);
    let agents = person.agents().await.expect("agents");
    let old = agents.iter().find(|a| a.id == first_agent).expect("old");
    assert_eq!(old.status, AgentStatus::Revoked);

    // «Stop using it».
    let stopped = person.stop_hosted_proxy().await.expect("stop");
    assert!(stopped.revoked.is_some());
    assert_eq!(stopped.rotate_at_provider.len(), 2);
    assert_eq!(
        person.preferences().expect("prefs").proxy().mode,
        ProxyMode::None
    );
    let agents = person.agents().await.expect("agents");
    let gone = agents.iter().find(|a| a.id == second_agent).expect("agent");
    assert_eq!(gone.status, AgentStatus::Revoked);
    // A grant can't reach it any more: no proxy, and it was revoked here.
    assert!(grant(&mut person, "Third", &upstream).await.is_err());
}

/// Q5 (a): the person's own proxy stays beside Klav Cloud's. `use klav`
/// with an own proxy that holds a credential warns instead of refusing,
/// and the own proxy keeps its agent and its grant (it goes on serving the
/// local agents of its machine); new grants go to the hosted proxy.
#[tokio::test(flavor = "multi_thread")]
async fn the_own_proxy_keeps_its_credentials_beside_klav_cloud() {
    use klav_client::hosted_proxy::HostedState;
    use klav_core::model::preferences::ProxyMode;

    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let img = image("0.12.0");
    let enclave = world.enclave_with(&img, &server.url, QuotaLimits::default());
    enclave.start_fresh().expect("seed");
    key_server_for(&mut server, &enclave);
    let host = reqwest::Url::parse(&server.url)
        .expect("url")
        .host_str()
        .expect("host")
        .to_owned();
    let release = FakeReleaseKey::new(RELEASE);
    let seq1 = manifest_for(1, &[(&img, "current")], &release, &host, now() - 60_000, 20);
    enclave.load_manifest(seq1).expect("manifest");
    let parent =
        tampering_parent(api(&enclave).await, Arc::new(Mutex::new(Tamper::default()))).await;
    let upstream = Upstream::start().await;

    let email = "dee@example.com";
    let mut person = account(&server, &dir, email, "tok_live_dee_0123456789abcdef").await;
    add_item(&mut person, "Second", "tok_live_dee_second_0123456789").await;
    person
        .set_hosted_proxy_endpoint(Some(&parent))
        .expect("endpoint");
    person.set_hosted_proxy_test_anchors(world.nitro.root(), &[release.public()]);

    // The person's own proxy, holding Northflank.
    let own = Agent::register(
        &Home::at(dir.path().join("agent-own")),
        Registration {
            name: "own-proxy".into(),
            server: server.url.clone(),
            email: email.into(),
            note: None,
            key_store: KeyStore::File {
                path: dir.path().join("own.key"),
            },
        },
    )
    .await
    .expect("register")
    .0;
    let prepared = person
        .prepare_proxy_use(Some("own-proxy"))
        .await
        .expect("use own");
    person.commit_proxy_use(prepared).await.expect("use own");
    let mut credential = crate::sandbox_e2e_tests::credential_at(
        "northflank",
        &format!("https://upstream.test:{}", upstream.port),
    );
    credential.methods = vec!["GET".into()];
    let prepared = person
        .prepare_proxy_grant("Northflank", &credential, PairingCheck::InPrompt)
        .await
        .expect("grant own");
    prepared.require_updated_devices(true).expect("ack");
    assert!(
        person
            .commit_proxy_change(prepared)
            .await
            .expect("grant own")
            .complete()
    );
    hosted_proxy_switch(&server, "enable", email);

    // `use klav`: a warning, not a refusal.
    let prepared = person.prepare_hosted_proxy_use().await.expect("prepare");
    assert_eq!(prepared.view.state, HostedState::Verified);
    assert!(
        prepared
            .warnings
            .iter()
            .any(|w| w.contains("own-proxy") && w.contains("keeps its credentials")),
        "{:?}",
        prepared.warnings
    );
    let hosted = prepared.agent_id;
    person
        .commit_hosted_proxy_use(prepared)
        .await
        .expect("commit");
    let setting = person.preferences().expect("prefs").proxy();
    assert_eq!(
        (setting.mode, setting.agent_id),
        (ProxyMode::Klav, Some(hosted))
    );

    // The own proxy is untouched: active, with Northflank in its grant.
    let own_view = person
        .agents()
        .await
        .expect("agents")
        .into_iter()
        .find(|a| a.id == own.id())
        .expect("own proxy listed");
    assert_eq!(own_view.status, AgentStatus::Active);
    let items = own_view.grant.expect("grant").items;
    assert_eq!(items.len(), 1, "{items:?}");

    // New grants go to Klav Cloud's proxy, after its check.
    assert!(
        grant(&mut person, "Second", &upstream)
            .await
            .expect("grant")
            .complete()
    );
    let status = person.proxy_status().await.expect("status");
    assert_eq!(status.agent_id, Some(hosted));
    assert_eq!(
        status.credentials.len(),
        1,
        "only Second, on the hosted proxy"
    );
}

// ------------------------------------------- the issuer API on the channel --

/// The bytes that cross the parent: what the enclave's channel receives
/// (`up`) and sends (`down`), as `klav-nitro-parent` relays them.
#[derive(Clone, Default)]
struct Tap {
    up: Arc<Mutex<Vec<u8>>>,
    down: Arc<Mutex<Vec<u8>>>,
}

impl Tap {
    fn bytes(&self) -> Vec<u8> {
        let mut all = self.up.lock().expect("lock").clone();
        all.extend_from_slice(&self.down.lock().expect("lock"));
        all
    }
}

/// The parent's connection to the enclave, recording every byte.
struct Tapped {
    io: tokio::net::TcpStream,
    tap: Tap,
}

impl tokio::io::AsyncRead for Tapped {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let polled = std::pin::Pin::new(&mut self.io).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &polled {
            self.tap
                .down
                .lock()
                .expect("lock")
                .extend_from_slice(&buf.filled()[before..]);
        }
        polled
    }
}

impl tokio::io::AsyncWrite for Tapped {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let polled = std::pin::Pin::new(&mut self.io).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = &polled {
            self.tap
                .up
                .lock()
                .expect("lock")
                .extend_from_slice(&buf[..*n]);
        }
        polled
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// The parent's way to the enclave's channel, through [`Tapped`].
struct TapTo {
    target: SocketAddr,
    tap: Tap,
}

impl crate::transport::Connector for TapTo {
    fn connect(
        &self,
    ) -> futures_util::future::BoxFuture<'_, std::io::Result<crate::transport::BoxIo>> {
        Box::pin(async move {
            let io = tokio::net::TcpStream::connect(self.target).await?;
            io.set_nodelay(true)?;
            Ok(Box::new(Tapped {
                io,
                tap: self.tap.clone(),
            }) as crate::transport::BoxIo)
        })
    }
}

/// The real `klav-nitro-parent` inbound relay in front of the enclave's
/// channel at `channel`, recording what crosses it in `tap`.
#[cfg(feature = "nitro-parent")]
async fn parent_in_front(channel: SocketAddr, tap: Tap) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(crate::parent::serve_inbound(
        listener,
        Arc::new(TapTo {
            target: channel,
            tap,
        }),
        Arc::new(crate::parent::PerIpLimiter::new(100_000)),
    ));
    addr
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Fails when `secret`, raw or in any usual encoding, is in `wire`.
#[track_caller]
fn never_on_wire(wire: &[u8], secret: &[u8], what: &str) {
    for encoded in [
        secret.to_vec(),
        data_encoding::HEXLOWER.encode(secret).into_bytes(),
        data_encoding::HEXUPPER.encode(secret).into_bytes(),
        data_encoding::BASE64.encode(secret).into_bytes(),
        data_encoding::BASE64URL_NOPAD.encode(secret).into_bytes(),
    ] {
        assert!(!contains(wire, &encoded), "{what} crossed the parent");
    }
}

/// The signature headers of `agent` for `method path` with no body.
fn signed(agent: &Agent, method: &reqwest::Method, path: &str) -> Vec<(&'static str, String)> {
    let proof = agent.sign_request(method, path, b"");
    vec![
        (klav_proto::agent::HEADER_AGENT, agent.id().to_string()),
        (
            klav_proto::agent::HEADER_TIMESTAMP,
            proof.timestamp_ms.to_string(),
        ),
        (klav_proto::agent::HEADER_NONCE, proof.nonce.to_text()),
        (
            klav_proto::agent::HEADER_SIGNATURE,
            proof.signature.to_text(),
        ),
    ]
}

/// One request on an account's channel at `address`, with `name` as SNI
/// and `Host`, pinned to `pin`: the status and the `error` code.
async fn on_channel(
    address: &str,
    name: &str,
    pin: [u8; 32],
    method: &str,
    path: &str,
    headers: &[(&str, String)],
) -> (u16, String) {
    let answer = klav_forward::issuer::send(&klav_forward::issuer::IssuerRequest {
        address,
        name,
        pin,
        method,
        path,
        headers,
        body: b"",
        wait: 10 * SECOND,
    })
    .await
    .unwrap_or_else(|e| panic!("{path}: {e:?}"));
    let code = serde_json::from_slice::<serde_json::Value>(&answer.body)
        .ok()
        .and_then(|v| v["error"].as_str().map(str::to_owned))
        .unwrap_or_default();
    (answer.status, code)
}

/// A raw request on a new channel connection with a fresh key: the status.
async fn raw_on_channel(addr: SocketAddr, name: &str, pin: [u8; 32], request: &[u8]) -> u16 {
    let mut raw = Raw::named(&key(pin), addr, sni(name))
        .await
        .expect("handshake");
    raw.send(request).await.expect("send");
    raw.answer(5 * SECOND).await.expect("answer").0
}

fn head_with(
    method: &str,
    path: &str,
    host: &str,
    headers: &[(&str, String)],
    extra: &str,
) -> Vec<u8> {
    let mut head =
        format!("{method} {path} HTTP/1.1\r\nhost: {host}\r\ncontent-length: 0\r\n{extra}");
    for (n, v) in headers {
        head.push_str(&format!("{n}: {v}\r\n"));
    }
    head.push_str("\r\n");
    head.into_bytes()
}

/// ADR 0051 §6.4 and threat T276, end to end with a real server, the real
/// parent relay, a real `klav-forward` and an upstream:
/// - an issuer starts a sandbox of an account the enclave was not serving
///   yet over the account's pinned TLS 1.3 channel, through
///   `klav-nitro-parent`'s inbound relay, and the bytes that cross the
///   parent carry the account's channel name (SNI) and never the one-time
///   secret, the package, the provider token, the issuer API's path or a
///   signature header;
/// - the forwarder claims it by SNI and its call carries the credential;
/// - it is listed on the channel and on the loopback listener alike: one
///   proxy state behind both;
/// - a signed request taken twice is refused the second time; the channel
///   name is in the signed query, so the same issuer's valid signature for
///   another channel, for a port, or for none is refused, and so is a
///   request signed for the channel on the loopback listener;
/// - another `Host`, or a browser's header, is refused;
/// - an issuer's connection never reaches a provider through the
///   channel's fallback, signed or not, and a sandbox's own connection
///   cannot use the issuer API;
/// - a stopped sandbox's forwarder gets nothing more;
/// - in a pause, `ls` and `stop` keep working on the channel and `start`
///   is refused;
/// - nothing secret is logged.
#[cfg(feature = "nitro-parent")]
#[tokio::test(flavor = "multi_thread")]
async fn the_issuer_api_runs_on_the_pinned_channel_and_the_parent_sees_no_secret() {
    use klav_sdk::sandbox::ProxyRoute;
    let log = global_log();
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let img = image("0.12.0");
    let enclave = world.enclave_with(&img, &server.url, QuotaLimits::default());
    enclave.start_fresh().expect("seed");
    key_server_for(&mut server, &enclave);
    enclave
        .load_manifest(manifest(1, &[(&img, "current")]))
        .expect("manifest");
    let api_base = api(&enclave).await;
    let channel_addr = channel(&enclave).await;
    let tap = Tap::default();
    let parent = parent_in_front(channel_addr, tap.clone()).await;
    let parent_text = parent.to_string();
    let upstream = Upstream::start().await;
    let mut a = enroll_issuer(
        &server,
        &dir,
        &api_base,
        "ana@example.com",
        "tok_live_issuer_channel_0123456789abcdef",
        &upstream,
    )
    .await;
    assert_eq!(a.channel, super::channel_name(a.agent_id, ENDPOINT));

    // A cold account: nothing asked for its proxy yet. The issuer starts
    // over the channel, through the parent; `--proxy-port` is ignored.
    let started = issuer_api::start_routed(&mut a.issuer, 9, Some(&parent_text), &start("chat-1"))
        .await
        .unwrap_or_else(|e| panic!("start on the channel: {} {e}", e.code()));
    let route = started.route.clone();
    let ProxyRoute::Hosted(hosted) = &route else {
        panic!("the grant names Klav Cloud's channel");
    };
    assert_eq!(hosted.name, a.channel);
    assert_eq!(hosted.address, parent_text);
    let package_text = started.package.clone();
    let package = decode_package(&started.package).expect("package");
    assert_eq!(package.url, format!("tls://{}:443", a.channel));
    assert_eq!(hosted.pin, package.proxy_pin);
    drop(started);

    // The forwarder claims it by SNI through the parent too.
    let (fwd, fwd_port) = forwarder(&package, parent, sni(&a.channel)).await;
    fwd.claim(&package).await.expect("claim");
    let (status, body) = call(fwd_port, "/northflank/v1/projects").await;
    assert_eq!(status, 200, "{body}");
    let seen = upstream.requests();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].header("authorization"),
        Some(format!("Bearer {}", a.token).as_str())
    );

    // One state behind the channel and the loopback listener.
    let listed = issuer_api::list_at(&a.issuer, &route).await.expect("list");
    assert_eq!(
        listed.iter().map(|s| s.sandbox_id).collect::<Vec<_>>(),
        [package.sandbox_id]
    );
    assert!(listed[0].claimed);
    let port = enclave.issuer_port(a.account_id).await.expect("serving");
    let local = issuer_api::list(&a.issuer, port)
        .await
        .expect("loopback list");
    assert_eq!(
        local.iter().map(|s| s.sandbox_id).collect::<Vec<_>>(),
        [package.sandbox_id]
    );

    // What crossed the parent: the account's name, and nothing readable.
    let wire = tap.bytes();
    assert!(wire.len() > 1024, "the tap saw the traffic");
    assert!(
        contains(&wire, a.channel.as_bytes()),
        "the SNI names the account (§1.1): the tap reads the ClientHello"
    );
    assert!(
        !contains(&wire, b"/_klav/sandboxes"),
        "the request is in TLS"
    );
    assert!(!contains(&wire, b"/_klav/claim"), "the claim is in TLS");
    assert!(
        !contains(&wire, klav_proto::agent::HEADER_SIGNATURE.as_bytes()),
        "the signature headers are in TLS"
    );
    never_on_wire(&wire, package.secret.expose(), "the one-time secret");
    never_on_wire(&wire, package_text.as_bytes(), "the package");
    never_on_wire(&wire, a.token.as_bytes(), "the provider token");

    // A signed request taken twice: the second is a replay.
    let path = format!("/_klav/sandboxes?channel={}", a.channel);
    let headers = signed(&a.issuer, &reqwest::Method::GET, &path);
    let pin = package.proxy_pin;
    assert_eq!(
        on_channel(&parent_text, &a.channel, pin, "GET", &path, &headers).await,
        (200, String::new())
    );
    assert_eq!(
        on_channel(&parent_text, &a.channel, pin, "GET", &path, &headers).await,
        (401, "klav_not_allowed".into())
    );

    // The channel's name is signed: the same issuer's valid signature for
    // another channel, for a port, or with no query is refused.
    let other = format!("a{}.{ENDPOINT}", "00".repeat(16));
    for query in [
        format!("?channel={other}"),
        format!("?port={port}"),
        format!("?channel={}&port={port}", a.channel),
        format!("?channel={}", a.channel.to_ascii_uppercase()),
        String::new(),
    ] {
        let path = format!("/_klav/sandboxes{query}");
        let headers = signed(&a.issuer, &reqwest::Method::GET, &path);
        assert_eq!(
            on_channel(&parent_text, &a.channel, pin, "GET", &path, &headers).await,
            (403, "klav_not_allowed".into()),
            "{query}"
        );
    }
    // A request signed for the channel, on the loopback listener.
    let headers = signed(&a.issuer, &reqwest::Method::GET, &path);
    let mut req = reqwest::Client::new().get(format!("http://127.0.0.1:{port}{path}"));
    for (n, v) in &headers {
        req = req.header(*n, v);
    }
    assert_eq!(req.send().await.expect("loopback").status().as_u16(), 403);

    // Another `Host`, or a browser's header: refused.
    for (host, extra) in [
        ("evil.example", ""),
        (other.as_str(), ""),
        (a.channel.as_str(), "origin: https://evil.example\r\n"),
        (a.channel.as_str(), "sec-fetch-site: cross-site\r\n"),
    ] {
        let headers = signed(&a.issuer, &reqwest::Method::GET, &path);
        let request = head_with("GET", &path, host, &headers, extra);
        assert_eq!(
            raw_on_channel(parent, &a.channel, pin, &request).await,
            403,
            "{host} {extra}"
        );
    }

    // The fallback: an issuer's connection never reaches a provider.
    let before = upstream.requests().len();
    for (path, signed_too) in [
        ("/northflank/v1/projects".to_owned(), false),
        (
            format!("/northflank/v1/projects?channel={}", a.channel),
            true,
        ),
        ("/_klav/sandboxes/x/y".to_owned(), true),
    ] {
        let headers = if signed_too {
            signed(&a.issuer, &reqwest::Method::GET, &path)
        } else {
            Vec::new()
        };
        let request = head_with("GET", &path, &a.channel, &headers, "");
        let status = raw_on_channel(parent, &a.channel, pin, &request).await;
        assert!(status == 401 || status == 404, "{path}: {status}");
    }
    assert_eq!(upstream.requests().len(), before, "no provider was called");

    // A sandbox's own connection cannot use the issuer API.
    let second = issuer_api::start_routed(&mut a.issuer, 9, Some(&parent_text), &start("chat-2"))
        .await
        .expect("second start");
    let second = decode_package(&second.package).expect("package");
    let mut bound = Raw::named(&key(pin), parent, sni(&a.channel))
        .await
        .expect("handshake");
    bound.send(&claim_request(&second)).await.expect("claim");
    let (status, body) = bound.answer(10 * SECOND).await.expect("claim answer");
    assert_eq!(status, 200, "{body}");
    let headers = signed(&a.issuer, &reqwest::Method::GET, &path);
    bound
        .send(&head_with("GET", &path, &a.channel, &headers, ""))
        .await
        .expect("send");
    let (status, body) = bound.answer(5 * SECOND).await.expect("answer");
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("klav_not_allowed"), "{body}");

    // Stopped on the channel: its forwarder gets nothing more.
    assert!(
        issuer_api::stop_at(&a.issuer, &route, package.sandbox_id)
            .await
            .expect("stop")
    );
    let before = upstream.requests().len();
    let (status, _) = call(fwd_port, "/northflank/v1/projects").await;
    assert_ne!(status, 200);
    assert_eq!(upstream.requests().len(), before);

    // A pause: start is refused, ls and stop keep working on the channel.
    let until = i64::try_from(now() + 60 * 60 * 1000).expect("time");
    a.person.pause_agents(None, until).await.expect("pause");
    let refused = issuer_api::start_routed(&mut a.issuer, 9, Some(&parent_text), &start("chat-3"))
        .await
        .err()
        .expect("start in a pause");
    assert_eq!(refused.code(), "klav_agents_paused");
    assert_eq!(
        issuer_api::route(&mut a.issuer, 9, Some(&parent_text)).await,
        route,
        "the route is read in a pause"
    );
    let listed = issuer_api::list_at(&a.issuer, &route)
        .await
        .expect("list in a pause");
    assert_eq!(
        listed.iter().map(|s| s.sandbox_id).collect::<Vec<_>>(),
        [second.sandbox_id]
    );
    issuer_api::stop_at(&a.issuer, &route, second.sandbox_id)
        .await
        .expect("stop in a pause");
    assert!(
        issuer_api::list_at(&a.issuer, &route)
            .await
            .expect("list")
            .is_empty()
    );
    a.person.resume_agents(None).await.expect("resume");

    // Still nothing readable on the wire, the second sandbox included.
    let wire = tap.bytes();
    never_on_wire(&wire, second.secret.expose(), "the second one-time secret");
    never_on_wire(&wire, package.secret.expose(), "the one-time secret");
    never_on_wire(&wire, a.token.as_bytes(), "the provider token");

    // Nothing secret reached the log.
    let text = log.text();
    for secret in [
        package.secret.expose().to_vec(),
        second.secret.expose().to_vec(),
        package_text.as_bytes().to_vec(),
        a.token.as_bytes().to_vec(),
    ] {
        never_on_wire(text.as_bytes(), &secret, "a secret (in the log)");
    }
    drop((a.person, a.issuer, fwd));
}

/// ADR 0051 §3.1 and §6.4: account A's issuer never reaches account B's
/// sandboxes, whatever name, pin or signed channel it tries.
#[tokio::test(flavor = "multi_thread")]
async fn one_accounts_issuer_never_reaches_another_accounts_channel() {
    use klav_sdk::sandbox::{HostedChannel, ProxyRoute, SandboxError};
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let img = image("0.12.0");
    let enclave = world.enclave_with(&img, &server.url, QuotaLimits::default());
    enclave.start_fresh().expect("seed");
    key_server_for(&mut server, &enclave);
    enclave
        .load_manifest(manifest(1, &[(&img, "current")]))
        .expect("manifest");
    let api_base = api(&enclave).await;
    let addr = channel(&enclave).await.to_string();
    let upstream = Upstream::start().await;
    let mut a = enroll_issuer(
        &server,
        &dir,
        &api_base,
        "ana@example.com",
        "tok_a_0123456789",
        &upstream,
    )
    .await;
    let mut b = enroll_issuer(
        &server,
        &dir,
        &api_base,
        "bo@example.com",
        "tok_b_0123456789",
        &upstream,
    )
    .await;
    let started_a = issuer_api::start_routed(&mut a.issuer, 9, Some(&addr), &start("a-1"))
        .await
        .expect("A starts");
    let started_b = issuer_api::start_routed(&mut b.issuer, 9, Some(&addr), &start("b-1"))
        .await
        .expect("B starts");
    let (ProxyRoute::Hosted(ha), ProxyRoute::Hosted(hb)) = (&started_a.route, &started_b.route)
    else {
        panic!("both hosted");
    };
    assert_ne!(ha.name, hb.name);
    assert_ne!(ha.pin, hb.pin);
    let route = |name: &str, pin: [u8; 32]| {
        ProxyRoute::Hosted(HostedChannel {
            name: name.to_owned(),
            address: addr.clone(),
            pin,
        })
    };

    // A's issuer on B's channel with B's pin: not an issuer of B's proxy.
    match issuer_api::list_at(&a.issuer, &route(&hb.name, hb.pin)).await {
        Err(SandboxError::Refused { code, .. }) => assert_eq!(code, "klav_not_allowed"),
        other => panic!(
            "{:?}",
            other.map(|l| l.len()).map_err(|e| e.code().to_owned())
        ),
    }
    // B's name with A's pin, or A's name with B's pin: the handshake fails
    // before a byte of the request leaves.
    for wrong in [route(&hb.name, ha.pin), route(&ha.name, hb.pin)] {
        match issuer_api::list_at(&a.issuer, &wrong).await {
            Err(SandboxError::ChannelDial(e)) => {
                assert_eq!(e.kind().refusal_code(), "klav_channel_pin_mismatch")
            }
            other => panic!(
                "{:?}",
                other.map(|l| l.len()).map_err(|e| e.code().to_owned())
            ),
        }
    }
    // A request A signed for B's channel, sent on A's own channel.
    let path = format!("/_klav/sandboxes?channel={}", hb.name);
    let headers = signed(&a.issuer, &reqwest::Method::GET, &path);
    assert_eq!(
        on_channel(&addr, &ha.name, ha.pin, "GET", &path, &headers).await,
        (403, "klav_not_allowed".into())
    );
    // Each lists only its own; A cannot stop B's sandbox.
    let own = |l: Vec<klav_sdk::sandbox::LiveSandbox>| {
        l.into_iter().map(|s| s.sandbox_id).collect::<Vec<_>>()
    };
    assert_eq!(
        own(issuer_api::list_at(&a.issuer, &started_a.route)
            .await
            .expect("A")),
        [started_a.sandbox_id]
    );
    assert_eq!(
        own(issuer_api::list_at(&b.issuer, &started_b.route)
            .await
            .expect("B")),
        [started_b.sandbox_id]
    );
    match issuer_api::stop_at(&a.issuer, &started_a.route, started_b.sandbox_id).await {
        Err(SandboxError::Refused { code, .. }) => assert_eq!(code, "klav_sandbox_not_found"),
        other => panic!("{:?}", other.map_err(|e| e.code().to_owned())),
    }
    assert_eq!(
        own(issuer_api::list_at(&b.issuer, &started_b.route)
            .await
            .expect("B")),
        [started_b.sandbox_id]
    );
    drop((a.person, a.issuer, b.person, b.issuer, started_a, started_b));
}

/// ADR 0051 §6.4: a connection that names an account asks the enclave to
/// start that account's proxy (a session and a heartbeat on the server);
/// a proxy that cannot start is asked again at most
/// [`super::engine::SERVES_PER_MINUTE`] times a minute.
#[tokio::test(flavor = "multi_thread")]
async fn an_accounts_proxy_is_started_at_most_so_often() {
    let world = World::new().await;
    let img = image("0.12.0");
    // A server that never answers: every start fails at the session.
    let enclave = world.enclave(&img);
    enclave.start_fresh().expect("seed");
    let e = enrollment(7);
    let account = e.account_id;
    enclave.enroll_for_test(e).expect("enroll");
    for _ in 0..super::engine::SERVES_PER_MINUTE {
        let refused = enclave.issuer_port(account).await.expect_err("no server");
        assert!(!refused.contains("too many"), "{refused}");
    }
    let refused = enclave.issuer_port(account).await.expect_err("limited");
    assert!(refused.contains("too many starts"), "{refused}");
}

/// The proxy an issuer's grant names, as the server lists it.
async fn issuer_names(person: &mut Unlocked, issuer: AgentId) -> Option<AgentId> {
    person
        .agents()
        .await
        .expect("agents")
        .into_iter()
        .find(|a| a.id == issuer)
        .expect("issuer listed")
        .grant
        .and_then(|g| g.sandbox)
        .and_then(|s| s.proxy)
        .map(|p| p.agent_id)
}

/// Registers `name` and makes it an issuer of the account's current proxy,
/// reached at `url`, for `profile`.
async fn add_issuer(
    person: &mut Unlocked,
    server: &ServerProcess,
    dir: &tempfile::TempDir,
    email: &str,
    name: &str,
    url: String,
    profile: &str,
) -> AgentId {
    let (issuer, _) = Agent::register(
        &Home::at(dir.path().join(format!("issuer-{name}"))),
        Registration {
            name: name.into(),
            server: server.url.clone(),
            email: email.into(),
            note: None,
            key_store: KeyStore::File {
                path: dir.path().join(format!("issuer-{name}.key")),
            },
        },
    )
    .await
    .expect("register issuer");
    let prepared = person
        .prepare_issuer_add(
            name,
            &IssuerSpec {
                profiles: vec![profile.into()],
                url,
                max_live: Some(2),
                ..IssuerSpec::default()
            },
            PairingCheck::InPrompt,
        )
        .await
        .expect("issuer add");
    prepared.require_updated_devices(true).expect("ack");
    assert!(
        person
            .commit_issuer_change(prepared)
            .await
            .expect("issuer add")
            .complete()
    );
    issuer.id()
}

/// Q5 (a), the live bug: `klav proxy cloud stop` cleared every issuer on
/// the account, Boat's `sandbox-issuer` of the person's own proxy too.
/// `use klav`, `reset` and `stop` re-sign only the issuers of the hosted
/// agent they replace or revoke; an issuer of the own proxy keeps it.
#[tokio::test(flavor = "multi_thread")]
async fn cloud_stop_keeps_the_issuers_of_the_own_proxy() {
    use klav_core::model::preferences::ProxyMode;

    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let img = image("0.12.0");
    let enclave = world.enclave_with(&img, &server.url, QuotaLimits::default());
    enclave.start_fresh().expect("seed");
    key_server_for(&mut server, &enclave);
    let host = reqwest::Url::parse(&server.url)
        .expect("url")
        .host_str()
        .expect("host")
        .to_owned();
    let release = FakeReleaseKey::new(RELEASE);
    let seq1 = manifest_for(1, &[(&img, "current")], &release, &host, now() - 60_000, 20);
    enclave.load_manifest(seq1).expect("manifest");
    let parent =
        tampering_parent(api(&enclave).await, Arc::new(Mutex::new(Tamper::default()))).await;
    let upstream = Upstream::start().await;

    let email = "eve@example.com";
    let mut person = account(&server, &dir, email, "tok_live_eve_0123456789abcdef").await;
    add_item(&mut person, "Second", "tok_live_eve_second_0123456789").await;
    person
        .set_hosted_proxy_endpoint(Some(&parent))
        .expect("endpoint");
    person.set_hosted_proxy_test_anchors(world.nitro.root(), &[release.public()]);

    // P_own, holding Northflank, with Boat's issuer I_boat.
    let own = Agent::register(
        &Home::at(dir.path().join("agent-own")),
        Registration {
            name: "own-proxy".into(),
            server: server.url.clone(),
            email: email.into(),
            note: None,
            key_store: KeyStore::File {
                path: dir.path().join("own.key"),
            },
        },
    )
    .await
    .expect("register")
    .0;
    let prepared = person
        .prepare_proxy_use(Some("own-proxy"))
        .await
        .expect("use own");
    person.commit_proxy_use(prepared).await.expect("use own");
    let mut credential = crate::sandbox_e2e_tests::credential_at(
        "northflank",
        &format!("https://upstream.test:{}", upstream.port),
    );
    credential.methods = vec!["GET".into()];
    let prepared = person
        .prepare_proxy_grant("Northflank", &credential, PairingCheck::InPrompt)
        .await
        .expect("grant own");
    prepared.require_updated_devices(true).expect("ack");
    assert!(
        person
            .commit_proxy_change(prepared)
            .await
            .expect("grant own")
            .complete()
    );
    let boat = add_issuer(
        &mut person,
        &server,
        &dir,
        email,
        "sandbox-issuer",
        "tls://own-proxy.example.com:8443".into(),
        "northflank",
    )
    .await;
    assert_eq!(issuer_names(&mut person, boat).await, Some(own.id()));

    // `use klav` (P_cloud): I_boat keeps P_own.
    hosted_proxy_switch(&server, "enable", email);
    let prepared = person.prepare_hosted_proxy_use().await.expect("prepare");
    let cloud = prepared.agent_id;
    let channel = prepared.view.channel.clone().expect("channel");
    let resigned = person
        .commit_hosted_proxy_use(prepared)
        .await
        .expect("commit");
    assert!(resigned.done.is_empty(), "{resigned:?}");
    assert!(resigned.failed.is_empty(), "{resigned:?}");
    assert_eq!(issuer_names(&mut person, boat).await, Some(own.id()));

    // I_cloud, an issuer of P_cloud.
    assert!(
        grant(&mut person, "Second", &upstream)
            .await
            .expect("grant")
            .complete()
    );
    let t3 = add_issuer(
        &mut person,
        &server,
        &dir,
        email,
        "t3-code",
        format!("tls://{channel}:443"),
        "second",
    )
    .await;
    assert_eq!(issuer_names(&mut person, t3).await, Some(cloud));

    // `reset`: the old hosted agent's issuer is cleared, I_boat is not.
    let reset = person.prepare_hosted_proxy_reset().await.expect("reset");
    let cloud = reset.new.agent_id;
    let channel = reset.new.view.channel.clone().expect("channel");
    let done = person
        .commit_hosted_proxy_reset(reset)
        .await
        .expect("reset commit");
    assert_eq!(done.share_failed, None);
    assert_eq!(done.issuers.done, vec!["t3-code".to_owned()]);
    assert_eq!(issuer_names(&mut person, t3).await, None);
    assert_eq!(issuer_names(&mut person, boat).await, Some(own.id()));
    // The person makes it an issuer of the new hosted agent.
    let prepared = person
        .prepare_issuer_add(
            "t3-code",
            &IssuerSpec {
                profiles: vec!["second".into()],
                url: format!("tls://{channel}:443"),
                max_live: Some(2),
                ..IssuerSpec::default()
            },
            PairingCheck::InPrompt,
        )
        .await
        .expect("issuer add again");
    prepared.require_updated_devices(true).expect("ack");
    assert!(
        person
            .commit_issuer_change(prepared)
            .await
            .expect("issuer add again")
            .complete()
    );
    assert_eq!(issuer_names(&mut person, t3).await, Some(cloud));

    // `klav proxy cloud stop`: P_cloud revoked, I_cloud cleared, I_boat
    // untouched.
    let stopped = person.stop_hosted_proxy().await.expect("stop");
    assert!(stopped.revoked.is_some());
    assert_eq!(stopped.issuers.done, vec!["t3-code".to_owned()]);
    assert!(stopped.issuers.failed.is_empty(), "{:?}", stopped.issuers);
    assert_eq!(
        person.preferences().expect("prefs").proxy().mode,
        ProxyMode::None
    );
    let agents = person.agents().await.expect("agents");
    let status = |id: AgentId| agents.iter().find(|a| a.id == id).expect("listed").status;
    assert_eq!(status(cloud), AgentStatus::Revoked);
    assert_eq!(status(own.id()), AgentStatus::Active);
    assert_eq!(status(boat), AgentStatus::Active);
    assert_eq!(issuer_names(&mut person, t3).await, None);
    assert_eq!(issuer_names(&mut person, boat).await, Some(own.id()));
}

/// `use klav` after `klav proxy cloud stop` (the enclave still holds the
/// stopped generation's agent, which the server shows revoked) enrolls the
/// next generation and verifies its new agent, on the device that stopped
/// it and on another one whose `hosted-proxy.bin` never saw a generation
/// (it asks the enclave which one it serves first). The own proxy's issuer
/// keeps it throughout (Q5 (a)).
#[tokio::test(flavor = "multi_thread")]
async fn use_klav_after_cloud_stop_enrolls_the_next_generation() {
    use klav_client::hosted_proxy::HostedState;
    use klav_client::{LoginRequest, login};
    use klav_core::crypto::secret_key::SecretKey;
    use klav_core::model::preferences::ProxyMode;
    use secrecy::ExposeSecret;

    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let img = image("0.12.0");
    let enclave = world.enclave_with(&img, &server.url, QuotaLimits::default());
    enclave.start_fresh().expect("seed");
    key_server_for(&mut server, &enclave);
    let host = reqwest::Url::parse(&server.url)
        .expect("url")
        .host_str()
        .expect("host")
        .to_owned();
    let release = FakeReleaseKey::new(RELEASE);
    let seq1 = manifest_for(1, &[(&img, "current")], &release, &host, now() - 60_000, 20);
    enclave.load_manifest(seq1).expect("manifest");
    let parent =
        tampering_parent(api(&enclave).await, Arc::new(Mutex::new(Tamper::default()))).await;
    let upstream = Upstream::start().await;

    let email = "fay@example.com";
    let password = "correct horse battery staple";
    let (mut laptop, kit) = signup(
        &Home::at(dir.path().join("device-laptop")),
        SignupRequest {
            server: server.url.clone(),
            email: email.into(),
            password: MasterPassword::new(password),
            device_name: "laptop".into(),
            device_kind: klav_proto::auth::DeviceKind::Cli,
            invite: None,
        },
    )
    .await
    .expect("sign-up");
    add_item(&mut laptop, "Northflank", "tok_live_fay_0123456789abcdef").await;
    add_item(&mut laptop, "Second", "tok_live_fay_second_0123456789").await;
    add_item(&mut laptop, "Third", "tok_live_fay_third_0123456789").await;
    laptop
        .set_hosted_proxy_endpoint(Some(&parent))
        .expect("endpoint");
    laptop.set_hosted_proxy_test_anchors(world.nitro.root(), &[release.public()]);

    // P_own, holding Northflank, with Boat's issuer I_boat.
    let own = Agent::register(
        &Home::at(dir.path().join("agent-own")),
        Registration {
            name: "own-proxy".into(),
            server: server.url.clone(),
            email: email.into(),
            note: None,
            key_store: KeyStore::File {
                path: dir.path().join("own.key"),
            },
        },
    )
    .await
    .expect("register")
    .0;
    let prepared = laptop
        .prepare_proxy_use(Some("own-proxy"))
        .await
        .expect("use own");
    laptop.commit_proxy_use(prepared).await.expect("use own");
    let mut credential = crate::sandbox_e2e_tests::credential_at(
        "northflank",
        &format!("https://upstream.test:{}", upstream.port),
    );
    credential.methods = vec!["GET".into()];
    let prepared = laptop
        .prepare_proxy_grant("Northflank", &credential, PairingCheck::InPrompt)
        .await
        .expect("grant own");
    prepared.require_updated_devices(true).expect("ack");
    assert!(
        laptop
            .commit_proxy_change(prepared)
            .await
            .expect("grant own")
            .complete()
    );
    let boat = add_issuer(
        &mut laptop,
        &server,
        &dir,
        email,
        "sandbox-issuer",
        "tls://own-proxy.example.com:8443".into(),
        "northflank",
    )
    .await;
    assert_eq!(issuer_names(&mut laptop, boat).await, Some(own.id()));

    // `use klav` at generation 0, then `cloud stop`.
    hosted_proxy_switch(&server, "enable", email);
    let prepared = laptop.prepare_hosted_proxy_use().await.expect("prepare");
    assert_eq!(prepared.view.generation, Some(0));
    let first = prepared.agent_id;
    laptop
        .commit_hosted_proxy_use(prepared)
        .await
        .expect("commit");
    assert!(
        grant(&mut laptop, "Second", &upstream)
            .await
            .expect("grant")
            .complete()
    );
    let stopped = laptop.stop_hosted_proxy().await.expect("stop");
    assert!(stopped.revoked.is_some());
    assert_eq!(
        laptop.preferences().expect("prefs").proxy().mode,
        ProxyMode::None
    );

    // a) `use klav` again on the same device: the enclave still answers
    // generation 0 with the revoked agent, so it enrolls generation 1.
    let prepared = laptop
        .prepare_hosted_proxy_use()
        .await
        .expect("use klav after stop");
    let second = prepared.agent_id;
    assert_ne!(second, first);
    assert_eq!(prepared.view.state, HostedState::Verified);
    assert_eq!(prepared.view.generation, Some(1));
    let resigned = laptop
        .commit_hosted_proxy_use(prepared)
        .await
        .expect("commit after stop");
    assert!(resigned.done.is_empty(), "{resigned:?}");
    assert!(resigned.failed.is_empty(), "{resigned:?}");
    let setting = laptop.preferences().expect("prefs").proxy();
    assert_eq!(setting.mode, ProxyMode::Klav);
    assert_eq!(setting.agent_id, Some(second));
    let status = laptop
        .hosted_proxy_status()
        .await
        .expect("status")
        .expect("klav");
    assert_eq!(status.state, HostedState::Verified, "{status:?}");
    assert_eq!(status.generation, Some(1));
    assert_eq!(issuer_names(&mut laptop, boat).await, Some(own.id()));
    // A grant reaches the new agent after a fresh attestation.
    assert!(
        grant(&mut laptop, "Third", &upstream)
            .await
            .expect("grant to the new agent")
            .complete()
    );

    // b) Stopped again; another device that never enrolled (its file says
    // generation 0, the enclave serves 1) sets it up.
    let stopped = laptop.stop_hosted_proxy().await.expect("stop again");
    assert!(stopped.revoked.is_some());
    let mut phone = login(
        &Home::at(dir.path().join("device-phone")),
        LoginRequest {
            server: server.url.clone(),
            email: email.into(),
            password: MasterPassword::new(password),
            secret_key: SecretKey::parse(kit.secret_key().to_text().expose_secret())
                .expect("secret key"),
            device_name: "phone".into(),
            device_kind: klav_proto::auth::DeviceKind::Cli,
        },
    )
    .await
    .expect("login");
    phone
        .set_hosted_proxy_endpoint(Some(&parent))
        .expect("endpoint");
    phone.set_hosted_proxy_test_anchors(world.nitro.root(), &[release.public()]);
    let prepared = phone
        .prepare_hosted_proxy_use()
        .await
        .expect("use klav from another device");
    let third = prepared.agent_id;
    assert!(third != first && third != second);
    assert_eq!(prepared.view.state, HostedState::Verified);
    assert_eq!(prepared.view.generation, Some(2));
    phone
        .commit_hosted_proxy_use(prepared)
        .await
        .expect("commit from another device");
    let setting = phone.preferences().expect("prefs").proxy();
    assert_eq!(setting.mode, ProxyMode::Klav);
    assert_eq!(setting.agent_id, Some(third));
    assert_eq!(issuer_names(&mut phone, boat).await, Some(own.id()));
    let agents = phone.agents().await.expect("agents");
    let status = |id: AgentId| agents.iter().find(|a| a.id == id).expect("listed").status;
    assert_eq!(status(first), AgentStatus::Revoked);
    assert_eq!(status(second), AgentStatus::Revoked);
    assert_eq!(status(own.id()), AgentStatus::Active);
    assert_eq!(status(boat), AgentStatus::Active);
}

/// ADR 0053 §8 (layer 5): Klav Cloud's enclave serves each sandbox its own
/// view on the account's channel router, through a real `klav-forward`
/// relaying the bytes as it does today. Two accounts on one enclave: each
/// view names only its own sandbox and profile, and nothing of the other
/// account, its sandbox or its token. A page's request is refused, and
/// the view reaches no provider.
#[tokio::test(flavor = "multi_thread")]
async fn the_enclave_serves_each_sandbox_its_own_view() {
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let img = image("0.12.0");
    let enclave = world.enclave_with(&img, &server.url, QuotaLimits::default());
    enclave.start_fresh().expect("seed");
    key_server_for(&mut server, &enclave);
    enclave
        .load_manifest(manifest(1, &[(&img, "current")]))
        .expect("manifest");
    let api_base = api(&enclave).await;
    let addr = channel(&enclave).await;
    let upstream = Upstream::start().await;
    let a = enroll_and_start(
        &server,
        &dir,
        &enclave,
        &api_base,
        "ana@example.com",
        "tok_live_account_a_0123456789abcdef",
        &upstream,
    )
    .await;
    let b = enroll_and_start(
        &server,
        &dir,
        &enclave,
        &api_base,
        "bo@example.com",
        "tok_live_account_b_fedcba9876543210",
        &upstream,
    )
    .await;
    let (fwd_a, port_a) = forwarder(&a.package, addr, sni(&a.channel)).await;
    fwd_a.claim(&a.package).await.expect("claim A");
    let (fwd_b, port_b) = forwarder(&b.package, addr, sni(&b.channel)).await;
    fwd_b.claim(&b.package).await.expect("claim B");

    for (mine, theirs, port) in [(&a, &b, port_a), (&b, &a, port_b)] {
        let (status, body) = call(port, crate::view::ROUTE).await;
        assert_eq!(status, 200, "{body}");
        let view: serde_json::Value = serde_json::from_str(&body).expect("json");
        assert_eq!(view["sandbox_id"], mine.package.sandbox_id.to_string());
        assert_eq!(view["label"], "chat-1");
        let profiles = view["profiles"].as_array().expect("profiles");
        assert_eq!(profiles.len(), 1, "{view}");
        assert_eq!(profiles[0]["name"], "northflank");
        assert_eq!(profiles[0]["kind"], "http");
        assert_eq!(profiles[0]["local_path"], "/northflank");
        assert_eq!(
            profiles[0]["upstream_host"],
            format!("upstream.test:{}", upstream.port)
        );
        for word in [
            theirs.package.sandbox_id.to_string(),
            theirs.account_id.to_string(),
            mine.account_id.to_string(),
            theirs.token.clone(),
            mine.token.clone(),
            theirs.email.clone(),
            mine.email.clone(),
            "Northflank".to_owned(),
            mine.issuer.id().to_string(),
        ] {
            assert!(!body.contains(&word), "{word:?} in {body}");
        }
        // A page in the sandbox, through the same forwarder: refused.
        let res = reqwest::Client::new()
            .get(format!("http://127.0.0.1:{port}{}", crate::view::ROUTE))
            .header("origin", "http://evil.example")
            .send()
            .await
            .expect("call");
        assert_eq!(res.status().as_u16(), 403);
        assert_eq!(
            res.headers()
                .get("klav-error")
                .and_then(|v| v.to_str().ok()),
            Some("klav_not_allowed")
        );
    }
    assert!(
        upstream.requests().is_empty(),
        "the view reaches no provider"
    );
    drop((a.person, a.issuer, b.person, b.issuer));
}

/// ADR 0053 Q3 (a) on Klav Cloud's proxy: the account's switch on, and
/// `t3-code`'s sandboxes allowed to ask (grant `v: 6`).
async fn let_sandboxes_ask(person: &mut Unlocked, channel: &str) {
    assert!(
        person
            .turn_sandbox_secret_requests_on()
            .await
            .expect("switch")
            .sandbox_secret_requests
    );
    let prepared = person
        .prepare_issuer_add(
            "t3-code",
            &IssuerSpec {
                profiles: vec!["northflank".into()],
                url: format!("tls://{channel}:443"),
                max_live: Some(5),
                secret_requests: Some(true),
                ..IssuerSpec::default()
            },
            PairingCheck::InPrompt,
        )
        .await
        .expect("issuer change");
    prepared.require_updated_devices(true).expect("ack");
    assert!(
        person
            .commit_issuer_change(prepared)
            .await
            .expect("issuer change")
            .complete()
    );
}

/// What a sandbox's agent sends through its forwarder: the status and the
/// JSON.
async fn on_forwarder(
    port: u16,
    method: reqwest::Method,
    path: &str,
    body: Option<&serde_json::Value>,
) -> (u16, serde_json::Value) {
    let mut req = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client")
        .request(method, format!("http://127.0.0.1:{port}{path}"));
    if let Some(body) = body {
        req = req.json(body);
    }
    let res = req.send().await.expect("send");
    let status = res.status().as_u16();
    let text = res.text().await.unwrap_or_default();
    (status, serde_json::from_str(&text).unwrap_or_default())
}

/// The markers of a sandbox's request: none may cross the parent.
const ASK_TITLE: &str = "Marker Title Qx7 Hosted";
const ASK_REASON: &str = "Marker reason Zy9 for the hosted proxy";
const ASK_SETUP: &str = "https://marker-setup-k3.example.com/keys";
const ASK_PLACEHOLDER: &str = "mkph_k3";
const ASK_FIELD: &str = "marker_field_k3";
const ASK_PROFILE: &str = "markerprofk3";
const ASK_VALUE: &str = "tok_hosted_attached_0123456789abcdef";

fn ask_body(upstream: &Upstream) -> serde_json::Value {
    serde_json::json!({
        "reason": ASK_REASON,
        "proposal": {
            "mode": "create",
            "kind": "api_key",
            "title": ASK_TITLE,
            "field": ASK_FIELD,
            "placeholder": ASK_PLACEHOLDER,
            "setup_url": ASK_SETUP,
            "proxy_proposal": {
                "profile": ASK_PROFILE,
                "upstream": format!("https://upstream.test:{}", upstream.port),
                "header": "authorization",
                "prefix": "Bearer ",
                "methods": ["GET"],
                "path_prefixes": ["/v1"]
            }
        }
    })
}

/// Raises the request through the forwarder on `port`, has the person
/// fulfill it with the proxy grant and the attach, and reads the outcome:
/// it is attached. With `wait_first`, the sandbox first waits that long on
/// the still pending request, and gets `pending` after the whole wait.
async fn ask_and_attach(
    port: u16,
    person: &mut Unlocked,
    upstream: &Upstream,
    wait_first: Option<u64>,
) -> String {
    let route = crate::sandbox_requests::ROUTE;
    let (status, raised) = on_forwarder(
        port,
        reqwest::Method::POST,
        route,
        Some(&ask_body(upstream)),
    )
    .await;
    assert_eq!(status, 200, "{raised}");
    let id = raised["request_id"].as_str().expect("id").to_owned();
    if let Some(wait) = wait_first {
        let asked = std::time::Instant::now();
        let (status, pending) = on_forwarder(
            port,
            reqwest::Method::GET,
            &format!("{route}/{id}?wait={wait}"),
            None,
        )
        .await;
        assert_eq!(status, 200, "{pending}");
        assert_eq!(pending["status"], "pending", "{pending}");
        assert!(
            asked.elapsed() >= Duration::from_secs(wait.saturating_sub(1)),
            "it waited the whole {wait} s"
        );
    }
    let card = person.secret_request(&id).await.expect("card");
    assert!(card.from_sandbox());
    assert!(card.attach_available, "{:?}", card.proposal_error);
    let input: klav_client::secret_requests::FulfillSecretRequest =
        serde_json::from_value(serde_json::json!({
            "digest": card.proposal_digest,
            "secret": ASK_VALUE,
            "grant_proxy": true,
            "attach_sandbox": true,
            "every_device_updated": true,
        }))
        .expect("input");
    let done = person
        .fulfill_secret_request(id.parse().expect("id"), &input)
        .await
        .expect("fulfill");
    assert!(done.attached_sandbox.is_some());
    let (status, outcome) = on_forwarder(
        port,
        reqwest::Method::GET,
        &format!("{route}/{id}?wait=5"),
        None,
    )
    .await;
    assert_eq!(status, 200, "{outcome}");
    assert_eq!(outcome["status"], "fulfilled");
    assert_eq!(outcome["attached"], true, "{outcome}");
    id
}

/// ADR 0053 §8 and its layer 7 stop rule, through the real
/// `klav-nitro-parent` inbound relay with a tap: a sandbox of Klav Cloud's
/// proxy asks for a key, the person fulfills it with the attach, and the
/// sandbox calls the new profile at once. The parent saw the account's
/// channel name and bytes, and none of the proposal's title, reason, URLs,
/// placeholder or field, the profile's name, the request's routes or the
/// value.
#[cfg(feature = "nitro-parent")]
#[tokio::test(flavor = "multi_thread")]
async fn a_sandbox_asks_through_the_parent_and_the_parent_sees_none_of_it() {
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let img = image("0.12.0");
    let enclave = world.enclave_with(&img, &server.url, QuotaLimits::default());
    enclave.start_fresh().expect("seed");
    key_server_for(&mut server, &enclave);
    enclave
        .load_manifest(manifest(1, &[(&img, "current")]))
        .expect("manifest");
    let api_base = api(&enclave).await;
    let channel_addr = channel(&enclave).await;
    let tap = Tap::default();
    let parent = parent_in_front(channel_addr, tap.clone()).await;
    let upstream = Upstream::start().await;
    let mut a = enroll_issuer(
        &server,
        &dir,
        &api_base,
        "ana@example.com",
        "tok_live_asks_0123456789abcdef",
        &upstream,
    )
    .await;
    let_sandboxes_ask(&mut a.person, &a.channel).await;
    let port = enclave.issuer_port(a.account_id).await.expect("serving");
    let started = issuer_api::start(&mut a.issuer, port, &start("chat-1"))
        .await
        .expect("start");
    let package = decode_package(&started.package).expect("package");
    let state = enclave.state_of(a.account_id).await.expect("state");
    state.refresh().await.expect("refresh");
    assert!(state.sandbox_secret_requests());

    let (fwd, fwd_port) = forwarder(&package, parent, sni(&a.channel)).await;
    fwd.claim(&package).await.expect("claim");
    // The longest wait the route takes (ADR 0053 §13), through the parent's
    // relay, before the person answers.
    ask_and_attach(
        fwd_port,
        &mut a.person,
        &upstream,
        Some(crate::sandbox_requests::MAX_WAIT_SECS),
    )
    .await;
    let (status, body) = call(fwd_port, &format!("/{ASK_PROFILE}/v1/projects")).await;
    assert_eq!(status, 200, "{body}");
    let last = upstream.requests().pop().expect("the call");
    assert_eq!(
        last.header("authorization"),
        Some(format!("Bearer {ASK_VALUE}").as_str())
    );

    let wire = tap.bytes();
    assert!(wire.len() > 1024, "the tap saw the traffic");
    assert!(contains(&wire, a.channel.as_bytes()), "the SNI is in clear");
    for (marker, what) in [
        (ASK_TITLE, "the title"),
        (ASK_REASON, "the reason"),
        (ASK_SETUP, "the setup URL"),
        ("marker-setup-k3", "the setup host"),
        (ASK_PLACEHOLDER, "the placeholder"),
        (ASK_FIELD, "the field"),
        (ASK_PROFILE, "the profile name"),
        (ASK_VALUE, "the value"),
        ("/_klav/secret-requests", "the route"),
        ("upstream.test", "the upstream"),
    ] {
        never_on_wire(&wire, marker.as_bytes(), what);
    }
    drop((a.person, a.issuer, fwd));
}

/// ADR 0053 §13, "the enclave's per-account state keeps the attached
/// profiles across a hand-off": a sandbox of account A gets a profile
/// attached on enclave 1; enclave 2 joins and takes the hand-off; enclave 1
/// stops; the same forwarder, with no new claim, calls the attached profile
/// through enclave 2, and reads its request there as attached.
#[tokio::test(flavor = "multi_thread")]
async fn an_attached_profile_goes_on_through_the_new_enclave_after_a_hand_off() {
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let old = image("0.12.0");
    let new = image("0.13.0");
    let m1 = manifest(1, &[(&new, "current"), (&old, "draining")]);
    world.repo.publish(1, &m1);
    let first = world.enclave_with(&old, &server.url, QuotaLimits::default());
    first.start_fresh().expect("seed");
    key_server_for(&mut server, &first);
    first.load_manifest(m1).expect("manifest");
    let first_api = api(&first).await;
    let first_addr = channel(&first).await;
    let upstream = Upstream::start().await;
    let mut a = enroll_and_start(
        &server,
        &dir,
        &first,
        &first_api,
        "ana@example.com",
        "tok_live_handoff_0123456789abcdef",
        &upstream,
    )
    .await;
    let_sandboxes_ask(&mut a.person, &a.channel).await;
    first
        .state_of(a.account_id)
        .await
        .expect("A on 1")
        .refresh()
        .await
        .expect("refresh");
    let hop = Hop::to(first_addr).await;
    let (fwd, port) = forwarder(&a.package, hop.addr, sni(&a.channel)).await;
    fwd.claim(&a.package).await.expect("claim");
    let id = ask_and_attach(port, &mut a.person, &upstream, None).await;
    let path = format!("/{ASK_PROFILE}/v1/projects");
    assert_eq!(call(port, &path).await.0, 200);

    let second = world.enclave_with(&new, &server.url, QuotaLimits::default());
    second
        .join(&first_api, &reqwest::Client::new())
        .await
        .expect("hand-off");
    let second_addr = channel(&second).await;
    first.stop_for_test().await;
    hop.switch(second_addr);

    let before = upstream.requests().len();
    let (status, body) = call(port, &path).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(upstream.requests().len(), before + 1);
    assert!(second.egress_today(a.account_id) > 0, "through enclave 2");
    let state = second.state_of(a.account_id).await.expect("A on 2");
    assert_eq!(
        state
            .sandboxes()
            .store
            .lock()
            .await
            .requests
            .attached_to(a.package.sandbox_id),
        [ASK_PROFILE]
    );
    let (status, outcome) = on_forwarder(
        port,
        reqwest::Method::GET,
        &format!("{}/{id}", crate::sandbox_requests::ROUTE),
        None,
    )
    .await;
    assert_eq!(status, 200, "{outcome}");
    assert_eq!(outcome["attached"], true);
    drop((a.person, a.issuer, fwd));
}

/// ADR 0053 §8: the sandbox's view and its secret requests count toward
/// the account's requests per minute; the claim does not.
#[tokio::test(flavor = "multi_thread")]
async fn the_view_and_secret_requests_count_toward_the_accounts_rate() {
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let img = image("0.12.0");
    let limits = QuotaLimits {
        requests_per_minute: 3,
        ..QuotaLimits::default()
    };
    let enclave = world.enclave_with(&img, &server.url, limits);
    enclave.start_fresh().expect("seed");
    key_server_for(&mut server, &enclave);
    enclave
        .load_manifest(manifest(1, &[(&img, "current")]))
        .expect("manifest");
    let api_base = api(&enclave).await;
    let addr = channel(&enclave).await;
    let upstream = Upstream::start().await;
    let a = enroll_and_start(
        &server,
        &dir,
        &enclave,
        &api_base,
        "ana@example.com",
        "tok_live_rate_0123456789abcdef",
        &upstream,
    )
    .await;
    let (fwd, port) = forwarder(&a.package, addr, sni(&a.channel)).await;
    fwd.claim(&a.package).await.expect("claim");
    let unknown = format!(
        "{}/{}",
        crate::sandbox_requests::ROUTE,
        klav_core::ids::SecretRequestId::generate()
    );
    assert_eq!(call(port, crate::view::ROUTE).await.0, 200);
    assert_eq!(call(port, crate::view::ROUTE).await.0, 200);
    assert_eq!(call(port, &unknown).await.0, 404);
    let (status, body) = call(port, crate::view::ROUTE).await;
    assert_eq!(status, 429, "{body}");
    assert!(body.contains("klav_rate_limited"), "{body}");
    assert_eq!(call(port, &unknown).await.0, 429);
    drop((a.person, a.issuer, fwd));
}

#[cfg(feature = "nitro-parent")]
mod bridges;

/// ADR 0059 §3.4 with ADR 0051 §4.2: OAuth anti-rollback watermarks and a
/// sealed `sync_pending` commit move in the version-3 hand-off. The joiner,
/// not a caller trying again, completes that commit against the real server.
#[tokio::test(flavor = "multi_thread")]
async fn oauth_watermarks_and_sync_pending_move_and_complete_on_the_joiner() {
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let old = image("0.12.0");
    let new = image("0.13.0");
    let manifest = manifest(1, &[(&new, "current"), (&old, "draining")]);
    world.repo.publish(1, &manifest);

    let first = world.enclave_with(&old, &server.url, QuotaLimits::default());
    first.start_fresh().expect("seed");
    key_server_for(&mut server, &first);
    first.load_manifest(manifest).expect("manifest");
    let first_api = api(&first).await;
    let upstream = Upstream::start().await;
    let mut hosted = enroll_and_start(
        &server,
        &dir,
        &first,
        &first_api,
        "oauth-handoff@example.com",
        "tok_oauth_handoff_0123456789abcdef",
        &upstream,
    )
    .await;
    let item = grant_hosted_oauth(&mut hosted).await.item;
    let first_state = first
        .state_of(hosted.account_id)
        .await
        .expect("first proxy state");
    first_state.refresh().await.expect("oauth grant refresh");
    first_state
        .oauth_cache
        .set_retry_backoff_ms_for_test(&[50, 100, 200]);

    // Establish a real seq=1 state through the proxy's own pending-commit
    // recovery path, so the hand-off has a real watermark to carry.
    let first_commit = leased_pending(&first_state, item, 0, "rt-handoff-1").await;
    commit_now(Arc::clone(&first_state), &server, first_commit).await;
    assert_eq!(
        first_state
            .oauth_cache
            .watermarks_snapshot()
            .get(&item)
            .map(|(_, seq)| *seq),
        Some(1)
    );

    // Seq=2 is leased and sealed but never committed on the old enclave.
    let carried = leased_pending(&first_state, item, 1, "rt-handoff-2").await;
    first_state.oauth_cache.install_pending(vec![carried]);
    assert_eq!(first_state.oauth_cache.pending_count_for_test(item), 1);

    let second = world.enclave_with(&new, &server.url, QuotaLimits::default());
    second
        .join(&first_api, &reqwest::Client::new())
        .await
        .expect("hand-off");
    let second_state = second
        .state_of(hosted.account_id)
        .await
        .expect("joiner proxy state");

    eventually("the joiner committed the carried seq", || {
        crate::oauth_e2e_tests::oauth_row_in(&server, item)
            .is_some_and(|(seq, lease)| seq == 2 && lease == "idle")
    })
    .await;
    eventually("the joiner dropped the finished pending commit", || {
        second_state.oauth_cache.pending_count_for_test(item) == 0
    })
    .await;
    assert_eq!(
        second_state
            .oauth_cache
            .watermarks_snapshot()
            .get(&item)
            .map(|(_, seq)| *seq),
        Some(2),
        "the watermark crossed the hand-off and advanced only by the commit"
    );
}

/// Enrolls `email` on the enclave's API and grants the account's hosted
/// proxy its `northflank` profile with a fresh orchestrator caller among
/// its callers — before the account's proxy first starts, so the caller
/// is in the first grant the proxy loads. The issuer's place in the
/// grant stays.
async fn enroll_with_caller(
    server: &ServerProcess,
    dir: &tempfile::TempDir,
    api_base: &str,
    email: &str,
    token: &str,
    upstream: &Upstream,
) -> (Enrolled, crate::caller_e2e_tests::MockCaller) {
    let mut h = enroll_issuer(server, dir, api_base, email, token, upstream).await;
    h.person
        .turn_proxy_callers_on()
        .await
        .expect("callers switch");
    let caller =
        crate::caller_e2e_tests::MockCaller::register(server, &mut h.person, "orchestrator").await;
    let loc = h.person.find_item("Northflank").expect("the item");
    let proxy = h
        .person
        .agent(&h.agent_id.to_string())
        .await
        .expect("the proxy");
    let signed = ItemGrantRequest {
        items: vec![loc],
        profiles: vec![ProxyProfile {
            name: "northflank".into(),
            item_id: Some(loc.item),
            field: None,
            header: "authorization".into(),
            prefix: "Bearer ".into(),
            upstream: format!("https://upstream.test:{}", upstream.port),
            rate_per_minute: None,
            mcp: None,
            tunnel: None,
            pg: None,
            caller_only: false,
            oauth: None,
            auth_none: false,
            bridge: None,
            request_timeout_secs: None,
        }],
        policy: Policy {
            rules: vec![
                Rule {
                    scope: Scope {
                        items: vec![loc.item],
                        domains: vec![DomainPattern::parse("upstream.test").expect("host")],
                        methods: vec![
                            HttpMethod::parse("GET").expect("method"),
                            HttpMethod::parse("POST").expect("method"),
                        ],
                        path_prefixes: vec![PathPrefix::parse("/v1").expect("path")],
                        ..Scope::default()
                    },
                    ..Rule::new(Permission::Proxy, Effect::Allow)
                },
                Rule::new(Permission::Reveal, Effect::Deny),
                Rule::new(Permission::Inject, Effect::Deny),
                Rule::new(Permission::Fill, Effect::Deny),
            ],
            expires_at: None,
        },
        issuers: proxy.grant.map(|g| g.issuers).unwrap_or_default(),
        local_clients: Vec::new(),
        bridges: Vec::new(),
        callers: vec![caller.entry(&["northflank"], 1200)],
    };
    let report = h
        .person
        .grant_items(h.agent_id, signed, &proxy.pairing_code)
        .await
        .expect("grant with the caller");
    assert!(report.complete());
    (h, caller)
}

/// Starts the account's proxy by starting one sandbox of its issuer, and
/// probes the account's channel routing through `dial_addr` (the parent's
/// relay, when there is one) until it takes a handshake: the start answer
/// came back through the issuer API, not the channel.
async fn start_and_probe(
    enclave: &Arc<Enclave>,
    h: &mut Enrolled,
    dial_addr: SocketAddr,
) -> SandboxPackage {
    let port = enclave.issuer_port(h.account_id).await.expect("serving");
    let started = issuer_api::start(&mut h.issuer, port, &start("chat-1"))
        .await
        .expect("start");
    let package = decode_package(&started.package).expect("package");
    let probe = key(package.proxy_pin);
    let mut tries = 0;
    loop {
        tries += 1;
        if Raw::named(&probe, dial_addr, sni(&h.channel))
            .await
            .is_some()
        {
            break;
        }
        assert!(tries < 50, "the channel never took the caller's handshake");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    package
}

/// The dial of the account's channel as a caller sees it.
fn caller_dial(h: &Enrolled, addr: SocketAddr, pin: [u8; 32]) -> crate::bridge_e2e_tests::Dial {
    crate::bridge_e2e_tests::Dial {
        addr,
        name: h.channel.clone(),
        pin,
        account: h.account_id,
        proxy: h.agent_id,
    }
}

/// ADR 0059 §5.2 (audit A8) and §11, end to end through the real
/// `klav-nitro-parent` inbound relay with a tap: an orchestrator caller's
/// calls through the enclave are metered exactly as a sandbox's — the
/// account's per-minute rate, its SSE stream slots, its body cap and its
/// day's egress all apply to `/_klav/caller/<profile>/*`, while the
/// attach itself is never metered. The parent sees the channel's name
/// and ciphertext, never a path, a token or a key.
#[cfg(feature = "nitro-parent")]
#[tokio::test(flavor = "multi_thread")]
async fn a_callers_calls_obey_the_enclaves_quotas() {
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let img = image("0.12.0");
    // The minute's rate is 3, one SSE stream at a time, a body of at most
    // 2 KiB, and a day's egress the test's own calls can actually spend:
    // the two big POSTs and the open stream's pings cross it inside the
    // test, so the day's `429` really trips.
    let egress_cap = 3800;
    let limits = QuotaLimits {
        requests_per_minute: 3,
        max_body: 2048,
        egress_bytes_per_day: egress_cap,
        sse_streams: 1,
        ..QuotaLimits::default()
    };
    let enclave = world.enclave_with(&img, &server.url, limits);
    enclave.start_fresh().expect("seed");
    key_server_for(&mut server, &enclave);
    enclave
        .load_manifest(manifest(1, &[(&img, "current")]))
        .expect("manifest");
    let api_base = api(&enclave).await;
    let channel_addr = channel(&enclave).await;
    let tap = Tap::default();
    let parent = parent_in_front(channel_addr, tap.clone()).await;
    let upstream = Upstream::start().await;
    let (mut h, caller) = enroll_with_caller(
        &server,
        &dir,
        &api_base,
        "ana@example.com",
        "tok_live_caller_quota_0123456789ab",
        &upstream,
    )
    .await;

    // The account's proxy starts (with the caller already in its grant).
    let package = start_and_probe(&enclave, &mut h, parent).await;
    let dial = caller_dial(&h, parent, package.proxy_pin);

    // The caller attaches through the parent — unmetered — then opens a
    // server-sent stream (its first of the minute's three) and keeps it
    // open: its pings go on counting toward the day's egress.
    let (_conn, key, status, _) = caller.attach(&dial).await;
    assert_eq!(status, 200);
    assert_eq!(
        enclave.egress_today(h.account_id),
        0,
        "the attach itself is never metered"
    );
    let name = sni(&h.channel);
    let mut stream = Raw::named(&key.0, parent, name).await.expect("handshake");
    stream
        .send(
            b"GET /_klav/caller/northflank/v1/sse HTTP/1.1\r\nhost: 127.0.0.1:8792\r\naccept: text/event-stream\r\n\r\n",
        )
        .await
        .expect("send");
    let first = stream
        .read_some(5 * SECOND)
        .await
        .expect("the stream opened");
    assert!(
        first.windows(b"200".len()).any(|w| w == b"200"),
        "the stream's answer: {}",
        String::from_utf8_lossy(&first)
    );
    assert_eq!(upstream.requests().len(), 1, "the stream's upstream call");

    // The one stream slot is taken: a second stream is `429` before its
    // provider is called, and it spends nothing of the minute's rate.
    let (status, _, body) = caller
        .call_with(
            &dial,
            &key,
            "GET /_klav/caller/northflank/v1/sse HTTP/1.1\r\nhost: 127.0.0.1:8792\r\naccept: text/event-stream\r\n\r\n",
        )
        .await;
    assert_eq!(status, 429, "{body}");
    assert!(
        body.contains("as many streams open"),
        "the stream-slot answer: {body}"
    );
    assert_eq!(
        upstream.requests().len(),
        1,
        "the refused stream never reached the upstream"
    );

    // Two big POSTs fill the rest of the minute (and most of the day's
    // egress); the fourth call of the minute is the enclave's `429` — the
    // grant's own rates are far above, so only the enclave's cap can trip.
    for i in 0..2 {
        let post = format!(
            "POST /_klav/caller/northflank/v1/upload HTTP/1.1\r\nhost: 127.0.0.1:8792\r\ncontent-length: 1500\r\n\r\n{}",
            "x".repeat(1500)
        );
        let (status, _, body) = caller.call_with(&dial, &key, &post).await;
        assert_eq!(status, 200, "post {i}: {body}");
    }
    let (status, _, body) = caller
        .get_with(&dial, &key, "/_klav/caller/northflank/v1/projects")
        .await;
    assert_eq!(status, 429, "{body}");
    assert!(
        body.contains("Too many calls this minute"),
        "the minute's answer: {body}"
    );
    assert!(
        enclave.egress_today(h.account_id) > 0,
        "the caller's calls count toward the account's egress"
    );
    // The egress counted exactly the caller's calls: no sandbox called.
    assert_eq!(upstream.requests().len(), 3);

    // The body cap is checked before the minute's rate: even with the
    // minute spent, an oversized call is `413` and nothing reaches the
    // upstream.
    let big = format!(
        "POST /_klav/caller/northflank/v1/upload HTTP/1.1\r\nhost: 127.0.0.1:8792\r\ncontent-length: 2049\r\n\r\n{}",
        "x".repeat(2049)
    );
    let (status, _, _) = caller.call_with(&dial, &key, &big).await;
    assert_eq!(status, 413, "the body cap");
    assert_eq!(
        upstream.requests().len(),
        3,
        "the oversized call never reached the upstream"
    );

    // The open stream's pings spend the rest of the day's egress; once it
    // is gone, the next call is the day's own `429` — checked before the
    // minute's rate, with its own message.
    let mut waited = Duration::ZERO;
    while enclave.egress_today(h.account_id) < egress_cap {
        assert!(waited < 20 * SECOND, "the day's egress never spent");
        tokio::time::sleep(Duration::from_millis(100)).await;
        waited += Duration::from_millis(100);
    }
    let (status, _, body) = caller
        .get_with(&dial, &key, "/_klav/caller/northflank/v1/projects")
        .await;
    assert_eq!(status, 429, "{body}");
    assert!(
        body.contains("used its traffic for today"),
        "the day's own answer, not the minute's: {body}"
    );
    assert_eq!(
        upstream.requests().len(),
        3,
        "the day's refusal never reached the upstream"
    );
    drop(stream);

    // Through the parent's tap: the channel name is in clear (the SNI),
    // but no path, no token and no key material ever crosses.
    let wire = tap.bytes();
    assert!(wire.len() > 1024, "the tap saw the traffic");
    assert!(contains(&wire, h.channel.as_bytes()), "the SNI is in clear");
    for (marker, what) in [
        ("/_klav/caller", "the caller's routes"),
        ("northflank/v1", "the profile path"),
        ("tok_live_caller_quota_0123456789ab", "the provider token"),
    ] {
        never_on_wire(&wire, marker.as_bytes(), what);
    }
    drop(h.person);
}

/// ADR 0059 §5.1 and §11, end to end through the real `klav-nitro-parent`
/// inbound relay with a tap: an orchestrator caller's key reaches only
/// its own routes on Klav Cloud's proxy (never the sandbox fallback or a
/// profile outside its entry), a paused caller is `423` and resumes
/// cleanly, and a revoked caller is `403 klav_caller_revoked`.
#[cfg(feature = "nitro-parent")]
#[tokio::test(flavor = "multi_thread")]
async fn a_caller_through_the_enclave_is_isolated_paused_and_revoked() {
    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let img = image("0.12.0");
    let enclave = world.enclave_with(&img, &server.url, QuotaLimits::default());
    enclave.start_fresh().expect("seed");
    key_server_for(&mut server, &enclave);
    enclave
        .load_manifest(manifest(1, &[(&img, "current")]))
        .expect("manifest");
    let api_base = api(&enclave).await;
    let channel_addr = channel(&enclave).await;
    let tap = Tap::default();
    let parent = parent_in_front(channel_addr, tap.clone()).await;
    let upstream = Upstream::start().await;
    let (mut h, caller) = enroll_with_caller(
        &server,
        &dir,
        &api_base,
        "ana@example.com",
        "tok_live_caller_isolation_0123456789",
        &upstream,
    )
    .await;
    let package = start_and_probe(&enclave, &mut h, parent).await;
    let dial = caller_dial(&h, parent, package.proxy_pin);
    let state = enclave.state_of(h.account_id).await.expect("state");

    let (_conn, key, status, _) = caller.attach(&dial).await;
    assert_eq!(status, 200);
    let (status, _, body) = caller
        .get_with(&dial, &key, "/_klav/caller/northflank/v1/projects")
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(upstream.requests().len(), 1);

    // Default-deny, both ways: the sandbox-fallback form of the very
    // profile the caller may use, and a profile that is not in its entry,
    // are refused and never reach the upstream.
    for path in [
        "/northflank/v1/projects",
        "/_klav/caller/evil/v1/projects",
        "/_klav/sandbox",
    ] {
        let (status, head, body) = caller.get_with(&dial, &key, path).await;
        assert_eq!(
            (status, head.contains("klav-error: klav_not_allowed")),
            (403, true),
            "{path}: {body}"
        );
    }
    assert_eq!(
        upstream.requests().len(),
        1,
        "none of the refused calls reached the upstream"
    );

    // Pausing the caller answers `423` (never a call upstream), and the
    // resume takes the caller back to exactly where it was.
    h.person
        .pause_agents(Some(caller.id), 0)
        .await
        .expect("pause");
    state.refresh().await.expect("refresh");
    let (status, head, body) = caller
        .get_with(&dial, &key, "/_klav/caller/northflank/v1/projects")
        .await;
    assert_eq!(
        (status, head.contains("klav-error: klav_agents_paused")),
        (423, true),
        "{body}"
    );
    assert_eq!(
        upstream.requests().len(),
        1,
        "the paused call reached upstream"
    );
    h.person
        .resume_agents(Some(caller.id))
        .await
        .expect("resume");
    state.refresh().await.expect("refresh");
    let (status, _, body) = caller
        .get_with(&dial, &key, "/_klav/caller/northflank/v1/projects")
        .await;
    assert_eq!(status, 200, "resumed: {body}");
    assert_eq!(upstream.requests().len(), 2);

    // Revoking the caller on the server ends its access with the exact
    // halt signal Layer 5 waits for.
    let revoked = h
        .person
        .revoke_agent(caller.id, false)
        .await
        .expect("revoke");
    assert!(revoked.complete(), "{revoked:?}");
    state.refresh().await.expect("refresh");
    let (status, head, body) = caller
        .get_with(&dial, &key, "/_klav/caller/northflank/v1/projects")
        .await;
    assert_eq!(
        (status, head.contains("klav-error: klav_caller_revoked")),
        (403, true),
        "{body}"
    );
    assert_eq!(upstream.requests().len(), 2);

    // The tap: the channel's name in clear, never a path or a token.
    let wire = tap.bytes();
    assert!(wire.len() > 1024, "the tap saw the traffic");
    assert!(contains(&wire, h.channel.as_bytes()), "the SNI is in clear");
    for (marker, what) in [
        ("/_klav/caller", "the caller's routes"),
        ("tok_live_caller_isolation_0123456789", "the provider token"),
    ] {
        never_on_wire(&wire, marker.as_bytes(), what);
    }
    drop(h.person);
}

/// The enclave-only attach guard (`callers.rs`, `state.channel_name()`
/// against the connection's SNI), negative, through the parent's relay:
/// an attach that is in every other way valid — signature, Host, query,
/// nonce, hybrid key exchange — is `403 klav_not_allowed` when it arrives
/// on a channel connection whose SNI is not the account's own channel
/// name. The enclave's SNI demultiplexer can never route such a
/// connection to the wrong account, so no real path can produce the
/// mismatch: the guard is defense in depth against exactly that
/// misrouting, and the test injects the mismatch into the proxy's state
/// to prove the guard holds (without it, this same attach succeeds).
#[cfg(feature = "nitro-parent")]
#[tokio::test(flavor = "multi_thread")]
async fn a_caller_attach_on_another_accounts_channel_is_refused() {
    let w = crate::caller_e2e_tests::world(crate::caller_e2e_tests::Setup {
        own_channel: Some("a0.other-account.proxy.klav.test".into()),
        ..Default::default()
    })
    .await;
    let tap = Tap::default();
    let parent = parent_in_front(w.addr, tap.clone()).await;
    let dial = crate::bridge_e2e_tests::Dial {
        addr: parent,
        name: w.dial.name.clone(),
        pin: w.dial.pin,
        account: w.dial.account,
        proxy: w.dial.proxy,
    };
    let (_conn, _key, status, code) = w.caller.attach(&dial).await;
    assert_eq!(
        (status, code.as_str()),
        (403, "klav_not_allowed"),
        "an attach on another account's channel never enters, however valid"
    );
    let wire = tap.bytes();
    assert!(
        wire.len() > 512,
        "the tap saw the handshake and the refusal"
    );
    never_on_wire(&wire, b"/_klav/caller/attach", "the attach route");
}

/// Sets `[hosted_proxy.daily_traffic]` in `server`'s configuration to
/// `entries` (TOML lines; empty removes the table) and restarts it on the
/// same port, as the operator does with `KLAV_HOSTED_PROXY_DAILY_TRAFFIC`
/// (ADR 0063 §1). The table is always the file's last.
fn daily_traffic_for(server: &mut ServerProcess, entries: &str) {
    const TABLE: &str = "[hosted_proxy.daily_traffic]\n";
    let path = server.dir.path().join("server.toml");
    let config = std::fs::read_to_string(&path).expect("config");
    let mut kept = config.split(TABLE).next().unwrap_or_default().to_owned();
    if !entries.is_empty() {
        kept.push_str(TABLE);
        kept.push_str(entries);
        kept.push('\n');
    }
    std::fs::write(&path, kept).expect("config");
    server.restart();
}

/// ADR 0063 end to end, with a real `klav-server` and real forwarders:
/// - the operator's `unlimited` reaches only the account it names, before
///   that account's proxy serves; the other account keeps the default;
/// - the unlimited account is still counted, and the other is refused at
///   the default with the day's `429`;
/// - each account's usage report reaches the server bound to its account
///   and agent, and each person's device reads only its own;
/// - with the override removed, the next refresh restores the default.
#[tokio::test(flavor = "multi_thread")]
async fn the_operators_daily_limit_and_the_usage_report() {
    use klav_client::hosted_proxy::{TrafficWarning, current_traffic};
    use klav_proto::hosted_traffic::HostedTrafficLimit;

    let mut server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let world = World::new().await;
    let img = image("0.12.0");
    // A default of one byte: the first call is admitted, every later one
    // is over it, unless the operator lifted it.
    let limits = QuotaLimits {
        egress_bytes_per_day: 1,
        ..QuotaLimits::default()
    };
    let enclave = world.enclave_with(&img, &server.url, limits);
    enclave.start_fresh().expect("seed");
    key_server_for(&mut server, &enclave);
    enclave
        .load_manifest(manifest(1, &[(&img, "current")]))
        .expect("manifest");
    let api_base = api(&enclave).await;
    let addr = channel(&enclave).await;
    let upstream = Upstream::start().await;
    // Both enrolled; neither account's proxy is serving yet.
    let mut ana = enroll_issuer(
        &server,
        &dir,
        &api_base,
        "ana@example.com",
        "tok_live_traffic_ana_0123456789ab",
        &upstream,
    )
    .await;
    let mut bo = enroll_issuer(
        &server,
        &dir,
        &api_base,
        "bo@example.com",
        "tok_live_traffic_bo_0123456789abc",
        &upstream,
    )
    .await;
    daily_traffic_for(
        &mut server,
        &format!("\"{}\" = \"unlimited\"", ana.account_id),
    );

    // Each proxy reads `me` before it serves: the limit is in force before
    // the first call.
    let ana_port = enclave.issuer_port(ana.account_id).await.expect("ana");
    let bo_port = enclave.issuer_port(bo.account_id).await.expect("bo");
    assert_eq!(
        enclave.daily_traffic(ana.account_id),
        Some(HostedTrafficLimit::Unlimited)
    );
    assert_eq!(
        enclave.daily_traffic(bo.account_id),
        Some(HostedTrafficLimit::Bytes(1))
    );

    let sandbox = |h: &Enrolled, started: klav_sdk::sandbox::Started| {
        (
            decode_package(&started.package).expect("package"),
            sni(&h.channel),
        )
    };
    let started = issuer_api::start(&mut ana.issuer, ana_port, &start("chat-a"))
        .await
        .expect("start");
    let (ana_package, ana_name) = sandbox(&ana, started);
    let started = issuer_api::start(&mut bo.issuer, bo_port, &start("chat-b"))
        .await
        .expect("start");
    let (bo_package, bo_name) = sandbox(&bo, started);
    let (ana_fwd, ana_local) = forwarder(&ana_package, addr, ana_name).await;
    ana_fwd.claim(&ana_package).await.expect("claim");
    let (bo_fwd, bo_local) = forwarder(&bo_package, addr, bo_name).await;
    bo_fwd.claim(&bo_package).await.expect("claim");

    // Ana: unlimited, and every byte still counted.
    for i in 0..5 {
        let (status, body) = call(ana_local, "/northflank/v1/projects").await;
        assert_eq!(status, 200, "call {i}: {body}");
    }
    let ana_used = enclave.egress_today(ana.account_id);
    assert!(ana_used > 1, "the unlimited account is counted: {ana_used}");
    // Bo: the first call is admitted, the next is the day's `429`.
    let (status, body) = call(bo_local, "/northflank/v1/projects").await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = call(bo_local, "/northflank/v1/projects").await;
    assert_eq!(status, 429, "{body}");
    assert!(body.contains("used its traffic for today"), "{body}");
    let bo_used = enclave.egress_today(bo.account_id);

    // The reports, as the refresh task sends them, and what each person's
    // device reads back.
    enclave.report_traffic(ana.account_id).await.expect("ana");
    enclave.report_traffic(bo.account_id).await.expect("bo");
    let now = i64::try_from(now()).expect("time");
    let ana_status = ana
        .person
        .hosted_proxy_account()
        .await
        .expect("status")
        .expect("a server with the route");
    assert!(ana_status.entitled);
    assert_eq!(
        ana_status.daily_traffic, None,
        "devices never read the policy"
    );
    assert_eq!(ana_status.traffic.len(), 1);
    let report = &ana_status.traffic[0];
    assert_eq!(
        (report.account_id, report.proxy_id),
        (ana.account_id, ana.agent_id)
    );
    assert_eq!(report.limit(), Some(HostedTrafficLimit::Unlimited));
    assert_eq!(report.used_bytes, ana_used);
    let shown =
        current_traffic(&ana_status.traffic, ana.account_id, ana.agent_id, now).expect("current");
    assert_eq!(shown.limit_bytes, None);
    assert_eq!(shown.warning(), None);
    // Bo's device: his own report only, spent.
    let bo_status = bo
        .person
        .hosted_proxy_account()
        .await
        .expect("status")
        .expect("a server with the route");
    assert_eq!(bo_status.traffic.len(), 1);
    assert_eq!(
        (
            bo_status.traffic[0].account_id,
            bo_status.traffic[0].proxy_id
        ),
        (bo.account_id, bo.agent_id)
    );
    let shown =
        current_traffic(&bo_status.traffic, bo.account_id, bo.agent_id, now).expect("current");
    assert_eq!(shown.limit_bytes, Some(1));
    assert_eq!(shown.used_bytes, bo_used);
    assert_eq!(shown.warning(), Some(TrafficWarning::Spent));
    // Neither account's report shows on the other's device.
    assert_eq!(
        current_traffic(&bo_status.traffic, ana.account_id, ana.agent_id, now),
        None
    );
    // The operator removes the override: at the next refresh Ana is back
    // to the default, counted from the same window, and refused.
    daily_traffic_for(&mut server, "");
    let state = enclave.state_of(ana.account_id).await.expect("state");
    state.refresh().await.expect("refresh");
    assert_eq!(
        enclave.daily_traffic(ana.account_id),
        Some(HostedTrafficLimit::Bytes(1))
    );
    let (status, body) = call(ana_local, "/northflank/v1/projects").await;
    assert_eq!(status, 429, "{body}");
    drop(ana.person);
    drop(bo.person);
}
