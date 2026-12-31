//! Test vectors in `docs/vectores/` (spec §11).
//!
//! Each file holds cases with *inputs* and *outputs*. [`vectors_match_spec`]
//! recomputes every output from the inputs and also runs the decryption /
//! verification path on the stored outputs. Run with `KLAV_REGEN_VECTORS=1`
//! to rewrite the files after an intentional format change.

use std::convert::Infallible;
use std::path::PathBuf;

use hpke::rand_core::{TryCryptoRng, TryRng};
use secrecy::ExposeSecret;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::attachment;
use super::context::{AttachmentContext, ItemContext, ProjectContext, VaultContext};
use super::encoding::{Kind, aad};
use super::identity::{self, IdentityKeyPair, PublicIdentity};
use super::item::{self, Section};
use super::kdf::{self, KdfParams, MasterPassword};
use super::keys::{
    self, AccountWrapKey, AttachmentKey, ItemKey, Kek, LocalKey, ProjectKey, VaultKey,
    sealed::Sealed,
};
use super::secret_key::SecretKey;
use super::{
    CryptoError, aead, agent, caller, device, encoding, hosted, keystore, local, meta, oauth,
    passkey, record, sandbox, share, sign, v2, wrap,
};
use crate::ids::{
    AccountId, AgentId, ApprovalId, AttachmentId, DeviceId, ItemId, ProjectId, SandboxId, TaskId,
    VaultId,
};
use crate::policy::Permission;
use crate::task;

// ---------------------------------------------------------------- helpers --

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/vectores")
}

/// Deterministic pseudo-random bytes for vector inputs: SHA-256 chain of a label.
fn det<const N: usize>(label: &str) -> [u8; N] {
    let mut out = [0u8; N];
    let mut block = Sha256::digest(format!("klav test vector: {label}").as_bytes());
    for chunk in out.chunks_mut(32) {
        chunk.copy_from_slice(&block[..chunk.len()]);
        block = Sha256::digest(block);
    }
    out
}

fn hx(bytes: &[u8]) -> Value {
    Value::String(hex::encode(bytes))
}

fn bytes(case: &Value, key: &str) -> Vec<u8> {
    let s = case[key]
        .as_str()
        .unwrap_or_else(|| panic!("missing hex field {key}"));
    hex::decode(s).unwrap_or_else(|_| panic!("field {key} is not hex"))
}

fn array<const N: usize>(case: &Value, key: &str) -> [u8; N] {
    bytes(case, key)
        .try_into()
        .unwrap_or_else(|_| panic!("field {key} must be {N} bytes"))
}

fn text<'a>(case: &'a Value, key: &str) -> &'a str {
    case[key]
        .as_str()
        .unwrap_or_else(|| panic!("missing string field {key}"))
}

fn number(case: &Value, key: &str) -> u64 {
    case[key]
        .as_u64()
        .unwrap_or_else(|| panic!("missing number field {key}"))
}

fn item_ctx(case: &Value) -> ItemContext {
    ItemContext {
        account: AccountId::from_bytes(array(case, "account_id")),
        vault: VaultId::from_bytes(array(case, "vault_id")),
        project: ProjectId::from_bytes(array(case, "project_id")),
        item: ItemId::from_bytes(array(case, "item_id")),
    }
}

/// An RNG that replays fixed bytes, used to make HPKE encapsulation
/// deterministic (the ephemeral key is `DeriveKeyPair(ikmE)`).
pub(crate) struct FixedRng(pub(crate) Vec<u8>);

impl TryRng for FixedRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        assert!(dst.len() <= self.0.len(), "FixedRng exhausted");
        let rest = self.0.split_off(dst.len());
        dst.copy_from_slice(&self.0);
        self.0 = rest;
        Ok(())
    }
}

impl TryCryptoRng for FixedRng {}

/// Merges `outputs` into a copy of `inputs`.
fn with_outputs(inputs: &Value, outputs: Value) -> Value {
    let mut case = inputs.clone();
    for (k, v) in outputs.as_object().expect("outputs object") {
        case[k] = v.clone();
    }
    case
}

/// A vector file: metadata, the case inputs, how to compute outputs, and the
/// extra checks (decryption, verification) to run on stored cases.
struct VectorFile {
    name: &'static str,
    description: &'static str,
    spec: &'static str,
    inputs: fn() -> Vec<Value>,
    compute: fn(&Value) -> Value,
    check: fn(&Value),
}

// -------------------------------------------------------------- secret key --

fn secret_key_inputs() -> Vec<Value> {
    vec![
        json!({"name": "zeros", "key": hx(&[0u8; 16])}),
        json!({"name": "ones", "key": hx(&[0xFFu8; 16])}),
        json!({"name": "pseudo-random", "key": hx(&det::<16>("secret-key"))}),
    ]
}

fn secret_key_compute(case: &Value) -> Value {
    let key = SecretKey::from_bytes(array(case, "key"));
    let mut tuple = super::encoding::Tuple::new(super::secret_key::CHECKSUM_LABEL);
    tuple.push(key.bytes());
    let checksum = &Sha256::digest(tuple.as_bytes())[..4];
    json!({"checksum": hx(checksum), "text": key.to_text().expose_secret()})
}

fn secret_key_check(case: &Value) {
    let parsed = SecretKey::parse(text(case, "text")).expect("stored Secret Key parses");
    assert_eq!(parsed.bytes(), &array::<16>(case, "key"));
}

// --------------------------------------------------------------------- kdf --

fn kdf_inputs() -> Vec<Value> {
    let sk_text = SecretKey::from_bytes(det("kdf secret key"))
        .to_text()
        .expose_secret()
        .to_string();
    vec![
        json!({
            "name": "reduced-params-ascii",
            "note": "Parámetros reducidos (solo pruebas): m=64 KiB, t=1, p=1.",
            "password": "correct horse battery staple",
            "secret_key_text": sk_text,
            "m_kib": 64, "t": 1, "p": 1,
            "salt": hx(&det::<16>("kdf salt 1")),
        }),
        json!({
            "name": "reduced-params-nfkd",
            "note": "Contraseña con é precompuesta (U+00E9) y ligadura ﬁ (U+FB01); NFKD las descompone.",
            "password": "caf\u{e9} \u{fb01}esta",
            "secret_key_text": sk_text,
            "m_kib": 128, "t": 2, "p": 2,
            "salt": hx(&det::<16>("kdf salt 2")),
        }),
        json!({
            "name": "production-params",
            "note": "Parámetros de producción v1: m=256 MiB, t=3, p=4.",
            "password": "correct horse battery staple",
            "secret_key_text": sk_text,
            "m_kib": KdfParams::DEFAULT_M_KIB, "t": KdfParams::DEFAULT_T, "p": KdfParams::DEFAULT_P,
            "salt": hx(&det::<16>("kdf salt 3")),
        }),
    ]
}

fn kdf_params(case: &Value) -> KdfParams {
    let n = |k| u32::try_from(number(case, k)).expect("u32");
    KdfParams::insecure_for_tests(n("m_kib"), n("t"), n("p"), array(case, "salt"))
}

fn kdf_compute(case: &Value) -> Value {
    let params = kdf_params(case);
    let password = MasterPassword::new(text(case, "password"));
    let sk = SecretKey::parse(text(case, "secret_key_text")).expect("valid Secret Key");
    let parts = kdf::derive_parts(&password, &sk, &params).expect("KDF runs");
    use unicode_normalization::UnicodeNormalization;
    let nfkd: String = text(case, "password").nfkd().collect();
    json!({
        "secret_key": hx(sk.bytes()),
        "password_nfkd_utf8": hx(nfkd.as_bytes()),
        "params_encoded": hx(&params.encode()),
        "argon2id": hx(parts.argon2.as_ref()),
        "secret_key_hkdf": hx(parts.secret_key.as_ref()),
        "kek": hx(parts.kek.as_ref()),
        "opaque_input": hx(parts.opaque.as_ref()),
    })
}

fn kdf_check(case: &Value) {
    let decoded = KdfParams::decode_insecure_for_tests(&bytes(case, "params_encoded"))
        .expect("params decode");
    assert_eq!(decoded, kdf_params(case));
    let production = KdfParams::decode(&bytes(case, "params_encoded"));
    assert_eq!(
        production.is_ok(),
        text(case, "name") == "production-params"
    );
}

// ---------------------------------------------------------------- identity --

fn identity_inputs() -> Vec<Value> {
    vec![json!({
        "name": "account-identity",
        "x25519_seed": hx(&det::<32>("identity x25519")),
        "ed25519_seed": hx(&det::<32>("identity ed25519")),
        "account_id": hx(&det::<16>("account")),
        "kek": hx(&det::<32>("kek")),
        "nonce": hx(&det::<24>("identity nonce")),
    })]
}

fn identity_compute(case: &Value) -> Value {
    let keys = IdentityKeyPair::from_secret_bytes(
        &array(case, "x25519_seed"),
        &array(case, "ed25519_seed"),
    );
    let account = AccountId::from_bytes(array(case, "account_id"));
    let kek = Kek::from_bytes(array(case, "kek"));
    let public = keys.public().encode();
    let mut tuple = super::encoding::Tuple::new(identity::LABEL_SECRETS);
    tuple.push(account.as_bytes()).push(&public);
    json!({
        "x25519_private_clamped": hx(&keys.hpke_private_key_bytes()),
        "public_identity": hx(&public),
        "fingerprint": hx(&keys.public().fingerprint()),
        "aad": hx(&aad(&Kind::IdentitySecrets.header(), &tuple)),
        "sealed": hx(&identity::seal_identity_with_nonce(&kek, account, &keys, &array(case, "nonce"))),
    })
}

fn identity_check(case: &Value) {
    let public =
        PublicIdentity::decode(&bytes(case, "public_identity")).expect("public identity decodes");
    let kek = Kek::from_bytes(array(case, "kek"));
    let account = AccountId::from_bytes(array(case, "account_id"));
    let keys = identity::open_identity(&kek, account, &public, &bytes(case, "sealed"))
        .expect("identity opens");
    assert_eq!(keys.public(), &public);
}

// -------------------------------------------------------------------- wrap --

fn wrap_inputs() -> Vec<Value> {
    let ids = json!({
        "account_id": hx(&det::<16>("account")),
        "vault_id": hx(&det::<16>("vault")),
        "project_id": hx(&det::<16>("project")),
        "item_id": hx(&det::<16>("item")),
        "attachment_id": hx(&det::<16>("attachment")),
    });
    ["project-key", "item-key", "attachment-key"]
        .into_iter()
        .map(|kind| {
            with_outputs(
                &ids,
                json!({
                    "name": kind,
                    "wrapping_key": hx(&det::<32>(&format!("{kind} wrapping key"))),
                    "key": hx(&det::<32>(&format!("{kind} key"))),
                    "nonce": hx(&det::<24>(&format!("{kind} nonce"))),
                }),
            )
        })
        .collect()
}

fn wrap_parts(case: &Value) -> (Kind, super::encoding::Tuple) {
    let ctx = item_ctx(case);
    match text(case, "name") {
        "project-key" => (
            Kind::ProjectKeyWrap,
            wrap::project_tuple(&ctx.project_context()),
        ),
        "item-key" => (Kind::ItemKeyWrap, wrap::item_tuple(&ctx)),
        "attachment-key" => (
            Kind::AttachmentKeyWrap,
            wrap::attachment_tuple(
                &ctx.attachment(AttachmentId::from_bytes(array(case, "attachment_id"))),
            ),
        ),
        other => panic!("unknown wrap case {other}"),
    }
}

fn wrap_compute(case: &Value) -> Value {
    let (kind, tuple) = wrap_parts(case);
    let blob = aead::seal_with_nonce(
        &array(case, "wrapping_key"),
        kind,
        &tuple,
        &array(case, "nonce"),
        &bytes(case, "key"),
    );
    json!({"aad": hx(&aad(&kind.header(), &tuple)), "wrapped": hx(&blob)})
}

fn wrap_check(case: &Value) {
    let ctx = item_ctx(case);
    let blob = bytes(case, "wrapped");
    let wrapping = array::<32>(case, "wrapping_key");
    let unwrapped: [u8; 32] = match text(case, "name") {
        "project-key" => *wrap::unwrap_project_key(
            &VaultKey::from_bytes(wrapping),
            &ctx.project_context(),
            &blob,
        )
        .expect("unwraps")
        .secret_bytes(),
        "item-key" => *wrap::unwrap_item_key(&ProjectKey::from_bytes(wrapping), &ctx, &blob)
            .expect("unwraps")
            .secret_bytes(),
        _ => *wrap::unwrap_attachment_key(
            &ItemKey::from_bytes(wrapping),
            &ctx.attachment(AttachmentId::from_bytes(array(case, "attachment_id"))),
            &blob,
        )
        .expect("unwraps")
        .secret_bytes(),
    };
    assert_eq!(unwrapped, array::<32>(case, "key"));
}

// -------------------------------------------------------------------- item --

fn item_inputs() -> Vec<Value> {
    let base = json!({
        "account_id": hx(&det::<16>("account")),
        "vault_id": hx(&det::<16>("vault")),
        "project_id": hx(&det::<16>("project")),
        "item_id": hx(&det::<16>("item")),
        "item_key": hx(&det::<32>("item key")),
    });
    vec![
        with_outputs(
            &base,
            json!({
                "name": "overview-v1",
                "section": "overview",
                "version": 1,
                "nonce": hx(&det::<24>("overview nonce")),
                "plaintext": r#"{"v":1,"kind":"login","title":"GitHub","urls":["https://github.com"],"username":"omar"}"#,
            }),
        ),
        with_outputs(
            &base,
            json!({
                "name": "details-v7",
                "section": "details",
                "version": 7,
                "nonce": hx(&det::<24>("details nonce")),
                "plaintext": format!(
                    r#"{{"v":1,"kind":"login","fields":[{{"id":"{}","name":"password","label":"Password","type":"password","value":"hunter2"}}]}}"#,
                    crate::ids::FieldId::from_bytes(det("field"))
                ),
            }),
        ),
        with_outputs(
            &base,
            json!({
                "name": "database-overview-v1",
                "section": "overview",
                "version": 1,
                "nonce": hx(&det::<24>("database overview nonce")),
                "plaintext": r#"{"v":1,"kind":"database","title":"Production Postgres","username":"app_readwrite","urls":[],"tags":["prod"]}"#,
            }),
        ),
        with_outputs(
            &base,
            json!({
                "name": "database-details-v1",
                "section": "details",
                "version": 1,
                "nonce": hx(&det::<24>("database details nonce")),
                "plaintext": format!(
                    r#"{{"v":1,"kind":"database","fields":[{{"id":"{}","name":"url","label":"Connection URL","type":"concealed","value":"postgresql://app_readwrite:db-secret@db.example.com:5432/app?sslmode=require"}},{{"id":"{}","name":"engine","label":"Engine","type":"text","value":"postgres"}},{{"id":"{}","name":"host","label":"Host","type":"text","value":"db.example.com"}},{{"id":"{}","name":"port","label":"Port","type":"text","value":"5432"}},{{"id":"{}","name":"database","label":"Database","type":"text","value":"app"}},{{"id":"{}","name":"username","label":"Username","type":"username","value":"app_readwrite"}},{{"id":"{}","name":"password","label":"Password","type":"password","value":"db-secret"}},{{"id":"{}","name":"ssl_mode","label":"SSL mode","type":"text","value":"require"}}]}}"#,
                    crate::ids::FieldId::from_bytes(det("database url field")),
                    crate::ids::FieldId::from_bytes(det("database engine field")),
                    crate::ids::FieldId::from_bytes(det("database host field")),
                    crate::ids::FieldId::from_bytes(det("database port field")),
                    crate::ids::FieldId::from_bytes(det("database name field")),
                    crate::ids::FieldId::from_bytes(det("database username field")),
                    crate::ids::FieldId::from_bytes(det("database password field")),
                    crate::ids::FieldId::from_bytes(det("database ssl mode field")),
                ),
            }),
        ),
    ]
}

fn section(case: &Value) -> Section {
    match text(case, "section") {
        "overview" => Section::Overview,
        "details" => Section::Details,
        other => panic!("unknown section {other}"),
    }
}

fn item_compute(case: &Value) -> Value {
    let key = ItemKey::from_bytes(array(case, "item_key"));
    let ctx = item_ctx(case);
    let version = number(case, "version");
    let tuple = item::item_tuple(section(case), &ctx, version);
    let kind = match section(case) {
        Section::Overview => Kind::ItemOverview,
        Section::Details => Kind::ItemDetails,
    };
    let blob = item::encrypt_item_section_with_nonce(
        &key,
        &ctx,
        version,
        section(case),
        &array(case, "nonce"),
        text(case, "plaintext").as_bytes(),
    );
    json!({"aad": hx(&aad(&kind.header(), &tuple)), "ciphertext": hx(&blob)})
}

fn item_check(case: &Value) {
    let key = ItemKey::from_bytes(array(case, "item_key"));
    let version = number(case, "version");
    let blob = bytes(case, "ciphertext");
    let plain = item::decrypt_item_section(&key, &item_ctx(case), version, section(case), &blob)
        .expect("decrypts");
    assert_eq!(&**plain, text(case, "plaintext").as_bytes());
    assert!(
        item::decrypt_item_section(&key, &item_ctx(case), version + 1, section(case), &blob)
            .is_err()
    );
}

// ------------------------------------------------------------------ device --

/// Device-link offers, words, signatures and HPKE packages (ADR 0029, spec §16).
fn device_inputs() -> Vec<Value> {
    let base = json!({
        "fetch_key": hx(&det::<32>("device fetch key")),
        "recipient_x25519_seed": hx(&det::<32>("device recipient x25519")),
        "account_x25519_seed": hx(&det::<32>("identity x25519")),
        "account_ed25519_seed": hx(&det::<32>("identity ed25519")),
        "account_id": hx(&det::<16>("account")),
        "approved_by_device_id": hx(&det::<16>("approver device")),
        "device_name": "Mac de Omar",
        "email": "person@example.com",
        "secret_key": hx(&det::<16>("device secret key")),
        "issued_at_ms": 1_800_000_000_000u64,
    });
    let mode_a = with_outputs(
        &base,
        json!({
            "name": "mode-a",
            "mode": "A",
            "server": "https://api.klav.dev",
            "expires_at_ms": 1_800_000_300_000u64,
            "now_ms": 1_800_000_001_000u64,
            "ikm_e": hx(&det::<32>("device mode A ikmE")),
        }),
    );
    let mode_b = with_outputs(
        &base,
        json!({
            "name": "mode-b",
            "mode": "B",
            "link_id": hx(&det::<16>("device mode B link id")),
            "qr_nonce": hx(&det::<16>("device mode B qr nonce")),
            "server": "https://links.example.com/base",
            "expires_at_ms": 1_800_000_300_000u64,
            "now_ms": 1_800_000_001_000u64,
            "ikm_e": hx(&det::<32>("device mode B ikmE")),
        }),
    );
    let wrong_link = with_outputs(
        &mode_a,
        json!({
            "name": "rejected-wrong-link-id",
            "payload_link_id": hx(&det::<16>("device wrong link id")),
            "ikm_e": hx(&det::<32>("device wrong link ikmE")),
        }),
    );
    let expired = with_outputs(
        &mode_a,
        json!({
            "name": "rejected-expired",
            "expires_at_ms": 1_800_000_060_000u64,
            "now_ms": 1_800_000_060_000u64,
            "ikm_e": hx(&det::<32>("device expired ikmE")),
        }),
    );
    vec![mode_a, mode_b, wrong_link, expired]
}

struct DeviceCase {
    recipient: device::DeviceLinkKeyPair,
    account: IdentityKeyPair,
    offer: device::DeviceLinkOffer,
    payload: device::DeviceLinkPayload,
    payload_link_id: device::LinkId,
    server: String,
    now_ms: u64,
}

fn device_parts(case: &Value) -> DeviceCase {
    let recipient = device::DeviceLinkKeyPair::from_seed(&array(case, "recipient_x25519_seed"));
    let account = IdentityKeyPair::from_secret_bytes(
        &array(case, "account_x25519_seed"),
        &array(case, "account_ed25519_seed"),
    );
    let server = text(case, "server").to_owned();
    let fetch_key = device::FetchKey::from_bytes(array(case, "fetch_key"));
    let offer_link_id = if text(case, "mode") == "A" {
        device::link_id_from_fetch_key(&fetch_key)
    } else {
        device::LinkId::from_bytes(array(case, "link_id"))
    };
    let offer = if text(case, "mode") == "A" {
        device::DeviceLinkOffer::A(
            device::DeviceLinkOfferA::for_server(offer_link_id, *recipient.public_key(), &server)
                .expect("server"),
        )
    } else {
        device::DeviceLinkOffer::B(
            device::DeviceLinkOfferB::new(offer_link_id, array(case, "qr_nonce"), &server)
                .expect("server"),
        )
    };
    let payload_link_id = case
        .get("payload_link_id")
        .map(|_| device::LinkId::from_bytes(array(case, "payload_link_id")))
        .unwrap_or(offer_link_id);
    let account_id = AccountId::from_bytes(array(case, "account_id"));
    let approver = DeviceId::from_bytes(array(case, "approved_by_device_id"));
    let issued_at_ms = number(case, "issued_at_ms");
    let signature = device::sign_device_link(
        &account,
        account_id,
        payload_link_id,
        recipient.public_key(),
        approver,
        &server,
        issued_at_ms,
    )
    .expect("signature");
    let payload = device::DeviceLinkPayload::new(
        payload_link_id,
        &server,
        text(case, "email").to_owned(),
        account_id,
        SecretKey::from_bytes(array(case, "secret_key")),
        device::ApprovedBy::new(approver, text(case, "device_name").to_owned()).expect("name"),
        issued_at_ms,
        number(case, "expires_at_ms"),
        signature,
    )
    .expect("payload");
    DeviceCase {
        recipient,
        account,
        offer,
        payload,
        payload_link_id,
        server,
        now_ms: number(case, "now_ms"),
    }
}

fn device_seal_unchecked(parts: &DeviceCase, ikm_e: Vec<u8>) -> Vec<u8> {
    let header = Kind::LinkPayload.header();
    let info = device::payload_info(
        parts.offer.link_id(),
        &parts.offer.digest(),
        parts.recipient.public_key(),
    );
    let plaintext = parts.payload.plaintext().expect("payload serializes");
    let (enc, ciphertext) = share::hpke_seal(
        parts.recipient.public_key(),
        info.as_bytes(),
        &header,
        &plaintext,
        &mut FixedRng(ikm_e),
    )
    .expect("HPKE seals");
    let mut blob = header.to_vec();
    blob.extend_from_slice(&enc);
    blob.extend_from_slice(&ciphertext);
    blob
}

fn device_open_error(parts: &DeviceCase, blob: &[u8]) -> Option<&'static str> {
    match device::open_device_link_payload(
        &parts.recipient,
        &parts.offer,
        blob,
        &parts.server,
        parts.now_ms,
    ) {
        Ok(_) => None,
        Err(super::CryptoError::DeviceLinkMismatch("link_id")) => Some("link_id"),
        Err(super::CryptoError::DeviceLinkExpired) => Some("expired"),
        Err(_) => Some("other"),
    }
}

fn device_compute(case: &Value) -> Value {
    let parts = device_parts(case);
    let offer_bytes = parts.offer.encode();
    let words = device::verification_words(&parts.offer, parts.recipient.public_key());
    let info = device::payload_info(
        parts.offer.link_id(),
        &parts.offer.digest(),
        parts.recipient.public_key(),
    );
    let plaintext = parts.payload.plaintext().expect("payload serializes");
    let signature_message = device::device_link_signature_message(
        parts.payload.account_id(),
        parts.payload_link_id,
        parts.recipient.public_key(),
        parts.payload.approved_by().device_id(),
        &parts.server,
        parts.payload.issued_at_ms(),
    )
    .expect("signature message");
    let mismatched = parts.payload_link_id != parts.offer.link_id();
    let blob = if mismatched {
        device_seal_unchecked(&parts, bytes(case, "ikm_e"))
    } else {
        device::seal_payload_with_rng(
            &parts.payload,
            parts.recipient.public_key(),
            &parts.offer,
            &mut FixedRng(bytes(case, "ikm_e")),
        )
        .expect("HPKE seals")
    };
    let open_error = device_open_error(&parts, &blob);
    let fetch_key = device::FetchKey::from_bytes(array(case, "fetch_key"));
    json!({
        "link_id": hx(parts.offer.link_id().as_bytes()),
        "claim_hash": hx(device::link_id_from_fetch_key(&fetch_key).as_bytes()),
        "server_hash": hx(&device::server_hash(&parts.server).expect("server")),
        "offer": hx(&offer_bytes),
        "offer_digest": hx(&parts.offer.digest()),
        "qr_text": parts.offer.to_qr_text(),
        "text": parts.offer.to_text(),
        "words_digest": hx(&device::words_digest(&parts.offer, parts.recipient.public_key())),
        "words": words,
        "payload_plaintext": hx(plaintext.as_slice()),
        "signature_message": hx(&signature_message),
        "signature": hx(&parts.payload.signature().to_bytes()),
        "info": hx(info.as_bytes()),
        "aad": hx(&Kind::LinkPayload.header()),
        "payload": hx(&blob),
        "open_error": open_error.unwrap_or(""),
    })
}

fn device_check(case: &Value) {
    let parts = device_parts(case);
    let offer_bytes = bytes(case, "offer");
    let offer = device::DeviceLinkOffer::decode(&offer_bytes).expect("offer decodes");
    assert_eq!(offer, parts.offer);
    assert_eq!(
        device::DeviceLinkOffer::parse(text(case, "text")).expect("text parses"),
        offer
    );
    assert_eq!(
        device::DeviceLinkOffer::parse(text(case, "qr_text")).expect("QR text parses"),
        offer
    );
    assert!(offer.matches_server(&parts.server).expect("server"));
    assert_eq!(&bytes(case, "payload")[..2], &[0x01, 0x22]);
    let plaintext: Value = serde_json::from_slice(&bytes(case, "payload_plaintext")).expect("JSON");
    assert_eq!(plaintext["v"], 1);
    assert_eq!(
        plaintext["email"],
        Value::String(text(case, "email").to_owned())
    );
    assert_eq!(
        plaintext["secret_key"],
        Value::String(
            parts
                .payload
                .secret_key()
                .to_text()
                .expose_secret()
                .to_owned()
        )
    );
    let result = device::open_device_link_payload(
        &parts.recipient,
        &offer,
        &bytes(case, "payload"),
        &parts.server,
        parts.now_ms,
    );
    match text(case, "open_error") {
        "" => {
            let opened = result.expect("payload opens");
            assert_eq!(opened.link_id(), offer.link_id());
            assert_eq!(opened.server(), parts.server);
            assert_eq!(opened.email(), text(case, "email"));
            assert_eq!(
                opened.secret_key().bytes(),
                &array::<16>(case, "secret_key")
            );
            device::verify_device_link_payload(
                &opened,
                parts.account.public(),
                parts.recipient.public_key(),
            )
            .expect("signature verifies");
        }
        "link_id" => assert!(matches!(
            result,
            Err(super::CryptoError::DeviceLinkMismatch("link_id"))
        )),
        "expired" => assert!(matches!(result, Err(super::CryptoError::DeviceLinkExpired))),
        other => panic!("unexpected open_error {other}"),
    }
}

// --------------------------------------------------------------- temporal --

const TEMPORAL_EXPIRES_AT_MS: i64 = 1_800_003_600_000;

fn temporal_inputs() -> Vec<Value> {
    let crypto = |name: &str, temporary: bool| {
        let mut case = json!({
            "name": name,
            "account_id": hx(&det::<16>("temporal account")),
            "vault_id": hx(&det::<16>("temporal vault")),
            "project_id": hx(&det::<16>("temporal project")),
            "item_id": hx(&det::<16>("temporal item")),
            "item_key": hx(&det::<32>("temporal item key")),
            "version": 3,
            "overview_nonce": hx(&det::<24>(&format!("{name} overview nonce"))),
            "details_nonce": hx(&det::<24>(&format!("{name} details nonce"))),
            "title": "Deploy token",
            "tag": "deploy",
            "field_id": hx(&det::<16>("temporal api key field")),
            "field_value": "vck_test_vector",
        });
        if temporary {
            case["expires_at_ms"] = json!(TEMPORAL_EXPIRES_AT_MS);
        }
        case
    };
    vec![
        json!({
            "name": "ttl-valid",
            "texts": ["30m", "1h", "8h", "24h", "7d", "1d12h", "90s"],
        }),
        json!({
            "name": "ttl-invalid",
            "texts": ["", "0", "1", "h", "1w", "1.5h", "1h30", "30s", "59s", "366d"],
        }),
        json!({
            "name": "expiry-validation",
            "entries": [
                {"expires_at_ms": TEMPORAL_EXPIRES_AT_MS, "now_ms": TEMPORAL_EXPIRES_AT_MS - 60_000},
                {"expires_at_ms": TEMPORAL_EXPIRES_AT_MS, "now_ms": TEMPORAL_EXPIRES_AT_MS - crate::model::MAX_ITEM_TTL_MS},
                {"expires_at_ms": TEMPORAL_EXPIRES_AT_MS, "now_ms": TEMPORAL_EXPIRES_AT_MS},
                {"expires_at_ms": TEMPORAL_EXPIRES_AT_MS - 1, "now_ms": TEMPORAL_EXPIRES_AT_MS},
                {"expires_at_ms": TEMPORAL_EXPIRES_AT_MS, "now_ms": TEMPORAL_EXPIRES_AT_MS - 59_999},
                {"expires_at_ms": TEMPORAL_EXPIRES_AT_MS, "now_ms": TEMPORAL_EXPIRES_AT_MS - crate::model::MAX_ITEM_TTL_MS - 1},
            ],
        }),
        json!({
            "name": "expiry-boundary",
            "expires_at_ms": TEMPORAL_EXPIRES_AT_MS,
        }),
        json!({
            "name": "server-consistency",
            "pairs": [
                {"authenticated": TEMPORAL_EXPIRES_AT_MS, "server_reported": TEMPORAL_EXPIRES_AT_MS},
                {"authenticated": null, "server_reported": null},
                {"authenticated": TEMPORAL_EXPIRES_AT_MS, "server_reported": null},
                {"authenticated": TEMPORAL_EXPIRES_AT_MS, "server_reported": TEMPORAL_EXPIRES_AT_MS + 1},
                {"authenticated": null, "server_reported": TEMPORAL_EXPIRES_AT_MS},
            ],
        }),
        crypto("api-key-temporary-v3", true),
        crypto("api-key-permanent-v3", false),
    ]
}

fn temporal_error(error: crate::model::ItemExpiryError) -> &'static str {
    match error {
        crate::model::ItemExpiryError::Ttl(_) => "ttl",
        crate::model::ItemExpiryError::TtlRange => "ttl_range",
        crate::model::ItemExpiryError::NotInFuture => "not_in_future",
        crate::model::ItemExpiryError::ServerMismatch { .. } => "server_mismatch",
    }
}

fn temporal_item(case: &Value) -> crate::model::Item {
    use crate::model::item::{Field, FieldKind, Item, ItemKind};

    let mut item = Item::new(ItemKind::ApiKey, text(case, "title")).expect("valid item");
    item.set_expires_at_ms(case.get("expires_at_ms").and_then(Value::as_i64));
    item.add_tag(text(case, "tag")).expect("valid tag");
    item.add_field(
        Field::with_id(
            crate::ids::FieldId::from_bytes(array(case, "field_id")),
            "api_key",
            "API key",
            FieldKind::Concealed,
            text(case, "field_value"),
        )
        .expect("valid field"),
    )
    .expect("field fits");
    item
}

fn temporal_crypto_compute(case: &Value) -> Value {
    let item = temporal_item(case);
    let (overview, details) = item.encode_sections();
    let key = ItemKey::from_bytes(array(case, "item_key"));
    let ctx = item_ctx(case);
    let version = number(case, "version");
    let encrypt = |section, nonce_key: &str, plaintext: &[u8]| {
        item::encrypt_item_section_with_nonce(
            &key,
            &ctx,
            version,
            section,
            &array(case, nonce_key),
            plaintext,
        )
    };
    let overview_blob = encrypt(Section::Overview, "overview_nonce", &overview);
    let details_blob = encrypt(Section::Details, "details_nonce", &details);
    let overview_tuple = item::item_tuple(Section::Overview, &ctx, version);
    let details_tuple = item::item_tuple(Section::Details, &ctx, version);
    json!({
        "overview_plaintext": String::from_utf8(overview).expect("utf8"),
        "details_plaintext": String::from_utf8(details.to_vec()).expect("utf8"),
        "overview_aad": hx(&aad(&Kind::ItemOverview.header(), &overview_tuple)),
        "details_aad": hx(&aad(&Kind::ItemDetails.header(), &details_tuple)),
        "overview_ciphertext": hx(&overview_blob),
        "details_ciphertext": hx(&details_blob),
    })
}

fn temporal_compute(case: &Value) -> Value {
    match text(case, "name") {
        "ttl-valid" => json!({
            "milliseconds": case["texts"].as_array().expect("texts").iter().map(|text| {
                crate::model::parse_ttl_ms(text.as_str().expect("text")).expect("valid ttl")
            }).collect::<Vec<_>>(),
        }),
        "ttl-invalid" => json!({
            "errors": case["texts"].as_array().expect("texts").iter().map(|text| {
                temporal_error(
                    crate::model::parse_ttl_ms(text.as_str().expect("text")).expect_err("invalid ttl"),
                )
            }).collect::<Vec<_>>(),
        }),
        "expiry-validation" => json!({
            "results": case["entries"].as_array().expect("entries").iter().map(|entry| {
                match crate::model::validate_item_expiry(
                    entry["expires_at_ms"].as_i64().expect("expires"),
                    entry["now_ms"].as_i64().expect("now"),
                ) {
                    Ok(()) => "ok",
                    Err(error) => temporal_error(error),
                }
            }).collect::<Vec<_>>(),
        }),
        "expiry-boundary" => {
            let expires = case["expires_at_ms"].as_i64().expect("expires");
            json!({
                "before": crate::model::is_expired(Some(expires), expires - 1),
                "at": crate::model::is_expired(Some(expires), expires),
                "after": crate::model::is_expired(Some(expires), expires + 1),
                "permanent": crate::model::is_expired(None, i64::MAX),
            })
        }
        "server-consistency" => json!({
            "results": case["pairs"].as_array().expect("pairs").iter().map(|pair| {
                let authenticated = pair["authenticated"].as_i64();
                let server_reported = pair["server_reported"].as_i64();
                match crate::model::check_server_expiry(authenticated, server_reported) {
                    Ok(()) => "ok",
                    Err(error) => temporal_error(error),
                }
            }).collect::<Vec<_>>(),
        }),
        _ => temporal_crypto_compute(case),
    }
}

fn temporal_check(case: &Value) {
    if !text(case, "name").starts_with("api-key-") {
        return;
    }
    let key = ItemKey::from_bytes(array(case, "item_key"));
    let ctx = item_ctx(case);
    let version = number(case, "version");
    let overview = item::decrypt_item_section(
        &key,
        &ctx,
        version,
        Section::Overview,
        &bytes(case, "overview_ciphertext"),
    )
    .expect("overview decrypts");
    let details = item::decrypt_item_section(
        &key,
        &ctx,
        version,
        Section::Details,
        &bytes(case, "details_ciphertext"),
    )
    .expect("details decrypts");
    assert_eq!(&**overview, text(case, "overview_plaintext").as_bytes());
    assert_eq!(&**details, text(case, "details_plaintext").as_bytes());
    let decoded = crate::model::Item::decode_sections(ctx.item, &overview, &details)
        .expect("sections decode");
    let (roundtrip_overview, roundtrip_details) = decoded.encode_sections();
    assert_eq!(
        roundtrip_overview,
        text(case, "overview_plaintext").as_bytes()
    );
    assert_eq!(
        roundtrip_details.as_slice(),
        text(case, "details_plaintext").as_bytes()
    );
    let temporary = text(case, "name") == "api-key-temporary-v3";
    assert_eq!(decoded.expires_at_ms().is_some(), temporary);
    let overview_text = text(case, "overview_plaintext");
    assert_eq!(overview_text.contains("expires_at_ms"), temporary);
    if temporary {
        assert!(!decoded.is_expired(TEMPORAL_EXPIRES_AT_MS - 1));
        assert!(decoded.is_expired(TEMPORAL_EXPIRES_AT_MS));
        assert!(decoded.is_expired(TEMPORAL_EXPIRES_AT_MS + 1));
    }
    assert!(
        item::decrypt_item_section(
            &key,
            &ctx,
            version + 1,
            Section::Details,
            &bytes(case, "details_ciphertext"),
        )
        .is_err()
    );
}

// ------------------------------------------------------------------- share --

fn share_inputs() -> Vec<Value> {
    let base = json!({
        "account_id": hx(&det::<16>("account")),
        "vault_id": hx(&det::<16>("vault")),
        "project_id": hx(&det::<16>("project")),
        "recipient_x25519_seed": hx(&det::<32>("agent x25519")),
        "recipient_ed25519_seed": hx(&det::<32>("agent ed25519")),
    });
    vec![
        with_outputs(
            &base,
            json!({
                "name": "vault-key",
                "key": hx(&det::<32>("shared vault key")),
                "ikm_e": hx(&det::<32>("vault ikmE")),
            }),
        ),
        with_outputs(
            &base,
            json!({
                "name": "project-key",
                "key": hx(&det::<32>("shared project key")),
                "ikm_e": hx(&det::<32>("project ikmE")),
            }),
        ),
    ]
}

fn share_recipient(case: &Value) -> IdentityKeyPair {
    IdentityKeyPair::from_secret_bytes(
        &array(case, "recipient_x25519_seed"),
        &array(case, "recipient_ed25519_seed"),
    )
}

fn share_parts(case: &Value, recipient: &PublicIdentity) -> (Kind, super::encoding::Tuple) {
    let project = ProjectContext {
        account: AccountId::from_bytes(array(case, "account_id")),
        vault: VaultId::from_bytes(array(case, "vault_id")),
        project: ProjectId::from_bytes(array(case, "project_id")),
    };
    match text(case, "name") {
        "vault-key" => (
            Kind::SharedVaultKey,
            share::vault_info(&project.vault_context(), recipient),
        ),
        _ => (
            Kind::SharedProjectKey,
            share::project_info(&project, recipient),
        ),
    }
}

fn share_compute(case: &Value) -> Value {
    let recipient = share_recipient(case);
    let (kind, info) = share_parts(case, recipient.public());
    let blob = share::seal_with_rng(
        recipient.public(),
        kind,
        &info,
        &array(case, "key"),
        &mut FixedRng(bytes(case, "ikm_e")),
    )
    .expect("HPKE seals");
    json!({
        "recipient_public_identity": hx(&recipient.public().encode()),
        "info": hx(info.as_bytes()),
        "aad": hx(&kind.header()),
        "shared": hx(&blob),
    })
}

fn share_check(case: &Value) {
    let recipient = share_recipient(case);
    let blob = bytes(case, "shared");
    let account = AccountId::from_bytes(array(case, "account_id"));
    let vault = VaultId::from_bytes(array(case, "vault_id"));
    let opened: [u8; 32] = if text(case, "name") == "vault-key" {
        *share::open_shared_vault_key(&recipient, &VaultContext { account, vault }, &blob)
            .expect("opens")
            .secret_bytes()
    } else {
        let ctx = ProjectContext {
            account,
            vault,
            project: ProjectId::from_bytes(array(case, "project_id")),
        };
        *share::open_shared_project_key(&recipient, &ctx, &blob)
            .expect("opens")
            .secret_bytes()
    };
    assert_eq!(opened, array::<32>(case, "key"));
}

// -------------------------------------------------------------- item grant --

/// The item key of a per-item grant (kind `0x23`, spec §8.2) and a signed
/// `v: 2` grant that carries it (spec §13.4, ADR 0036 §2).
fn item_grant_inputs() -> Vec<Value> {
    let ctx = ItemContext {
        account: AccountId::from_bytes(det::<16>("account")),
        vault: VaultId::from_bytes(det::<16>("vault")),
        project: ProjectId::from_bytes(det::<16>("project")),
        item: ItemId::from_bytes(det::<16>("item")),
    };
    let recipient =
        IdentityKeyPair::from_secret_bytes(&det::<32>("proxy x25519"), &det::<32>("proxy ed25519"));
    let key = det::<32>("shared item key");
    let ikm_e = det::<32>("item ikmE");
    let shared = share::seal_with_rng(
        recipient.public(),
        Kind::SharedItemKey,
        &share::item_info(&ctx, recipient.public()),
        &key,
        &mut FixedRng(ikm_e.to_vec()),
    )
    .expect("HPKE seals");
    let agent_id = det::<16>("proxy agent id");
    let item = ctx.item.to_string();
    let payload = json!({
        "v": 2,
        "account_id": ctx.account.to_string(),
        "agent_id": AgentId::from_bytes(agent_id).to_string(),
        "version": 1,
        "issued_at": 1_800_000_000_000u64,
        "policy": {
            "rules": [
                {
                    "permission": "proxy",
                    "effect": "allow",
                    "scope": {
                        "domains": ["backboard.railway.app"],
                        "items": [item],
                        "methods": ["POST"],
                        "path_prefixes": ["/graphql"]
                    }
                },
                { "permission": "reveal", "effect": "deny" },
                { "permission": "inject", "effect": "deny" },
                { "permission": "fill", "effect": "deny" }
            ]
        },
        "projects": [],
        "items": [{
            "vault_id": ctx.vault.to_string(),
            "owner_account_id": ctx.account.to_string(),
            "project_id": ctx.project.to_string(),
            "item_id": item,
            "shared_key": data_encoding::BASE64URL_NOPAD.encode(&shared),
        }],
        "profiles": [{
            "name": "railway",
            "item_id": item,
            "field": "password",
            "header": "authorization",
            "prefix": "Bearer ",
            "upstream": "https://backboard.railway.app",
            "rate_per_minute": 30
        }]
    });
    vec![json!({
        "name": "item-grant",
        "account_id": hx(ctx.account.as_bytes()),
        "vault_id": hx(ctx.vault.as_bytes()),
        "project_id": hx(ctx.project.as_bytes()),
        "item_id": hx(ctx.item.as_bytes()),
        "agent_id": hx(&agent_id),
        "recipient_x25519_seed": hx(&det::<32>("proxy x25519")),
        "recipient_ed25519_seed": hx(&det::<32>("proxy ed25519")),
        "account_x25519_seed": hx(&det::<32>("identity x25519")),
        "account_ed25519_seed": hx(&det::<32>("identity ed25519")),
        "key": hx(&key),
        "ikm_e": hx(&ikm_e),
        "grant_payload": serde_json::to_string(&payload).expect("serializes"),
    })]
}

fn item_grant_parts(case: &Value) -> (IdentityKeyPair, IdentityKeyPair, ItemContext) {
    (
        IdentityKeyPair::from_secret_bytes(
            &array(case, "recipient_x25519_seed"),
            &array(case, "recipient_ed25519_seed"),
        ),
        agent_keys(case, "account"),
        item_ctx(case),
    )
}

fn item_grant_compute(case: &Value) -> Value {
    let (recipient, account, ctx) = item_grant_parts(case);
    let info = share::item_info(&ctx, recipient.public());
    let blob = share::seal_with_rng(
        recipient.public(),
        Kind::SharedItemKey,
        &info,
        &array(case, "key"),
        &mut FixedRng(bytes(case, "ikm_e")),
    )
    .expect("HPKE seals");
    let grant = agent::GrantToSign {
        account: ctx.account,
        agent: AgentId::from_bytes(array(case, "agent_id")),
        agent_public: recipient.public(),
        payload: text(case, "grant_payload").as_bytes(),
    };
    json!({
        "recipient_public_identity": hx(&recipient.public().encode()),
        "account_public_identity": hx(&account.public().encode()),
        "info": hx(info.as_bytes()),
        "aad": hx(&Kind::SharedItemKey.header()),
        "shared": hx(&blob),
        "grant_message": hx(
            &sign::signed_message(agent::LABEL_GRANT, &agent::refs(&grant.fields()))
                .expect("valid label"),
        ),
        "grant_signature": hx(&agent::sign_grant(&account, &grant).to_bytes()),
    })
}

fn item_grant_check(case: &Value) {
    let (recipient, account, ctx) = item_grant_parts(case);
    let blob = bytes(case, "shared");
    assert_eq!(blob.len(), 82);
    assert_eq!(&blob[..2], &[0x01, 0x23]);
    let opened = share::open_shared_item_key(&recipient, &ctx, &blob).expect("opens");
    assert_eq!(opened.secret_bytes(), &array::<32>(case, "key"));
    // Only for this item, and never read as a project key.
    let other = ItemContext {
        item: ItemId::from_bytes(det::<16>("another item")),
        ..ctx
    };
    assert!(share::open_shared_item_key(&recipient, &other, &blob).is_err());
    assert!(
        share::open_shared_project_key(
            &recipient,
            &ProjectContext {
                account: ctx.account,
                vault: ctx.vault,
                project: ctx.project,
            },
            &blob
        )
        .is_err()
    );
    // The payload carries this very blob, and the account signed it.
    let payload: Value = serde_json::from_str(text(case, "grant_payload")).expect("payload");
    assert_eq!(payload["v"], 2);
    assert_eq!(
        payload["items"][0]["shared_key"],
        Value::String(data_encoding::BASE64URL_NOPAD.encode(&blob))
    );
    let grant = agent::GrantToSign {
        account: ctx.account,
        agent: AgentId::from_bytes(array(case, "agent_id")),
        agent_public: recipient.public(),
        payload: text(case, "grant_payload").as_bytes(),
    };
    agent::verify_grant(
        account.public(),
        &grant,
        &sign::Signature::from_bytes(array(case, "grant_signature")),
    )
    .expect("grant");
}

// ---------------------------------------------------------- sandbox grant --

/// Grants `v: 3` (spec §13.4, ADR 0036 §3–§4): the proxy's, with an issuer
/// in `issuers`, and the issuer's, with `sandbox` and no projects. Both
/// signed by the account like any grant. Then the proxy's `v: 6` (ADR 0053
/// §9, Q3 (a)): the same issuer with `secret_requests`, the issuer opt-in.
fn sandbox_grant_inputs() -> Vec<Value> {
    let account = AccountId::from_bytes(det::<16>("account"));
    let proxy_id = AgentId::from_bytes(det::<16>("proxy agent id"));
    let issuer_id = AgentId::from_bytes(det::<16>("issuer agent id"));
    let public = |who: &str| {
        IdentityKeyPair::from_secret_bytes(
            &det::<32>(&format!("{who} x25519")),
            &det::<32>(&format!("{who} ed25519")),
        )
        .public()
        .encode()
    };
    let b64 = |b: &[u8]| data_encoding::BASE64URL_NOPAD.encode(b);
    let item = ItemId::from_bytes(det::<16>("item")).to_string();
    let proxy_payload = json!({
        "v": 3,
        "account_id": account.to_string(),
        "agent_id": proxy_id.to_string(),
        "version": 2,
        "issued_at": 1_800_000_060_000u64,
        "policy": {
            "rules": [
                {
                    "permission": "proxy",
                    "effect": "allow",
                    "scope": {
                        "domains": ["backboard.railway.app"],
                        "items": [item],
                        "methods": ["POST"],
                        "path_prefixes": ["/graphql"]
                    }
                },
                { "permission": "reveal", "effect": "deny" },
                { "permission": "inject", "effect": "deny" },
                { "permission": "fill", "effect": "deny" }
            ]
        },
        "projects": [],
        "items": [{
            "vault_id": VaultId::from_bytes(det::<16>("vault")).to_string(),
            "owner_account_id": account.to_string(),
            "project_id": ProjectId::from_bytes(det::<16>("project")).to_string(),
            "item_id": item,
            "shared_key": b64(&det::<82>("a shared item key blob")),
        }],
        "profiles": [{
            "name": "railway",
            "item_id": item,
            "header": "authorization",
            "prefix": "Bearer ",
            "upstream": "https://backboard.railway.app"
        }],
        "issuers": [{
            "agent_id": issuer_id.to_string(),
            "public_identity": b64(&public("issuer")),
            "profiles": ["railway"],
            "max_ttl_secs": 28_800,
            "max_live": 3
        }]
    });
    let issuer_payload = json!({
        "v": 3,
        "account_id": account.to_string(),
        "agent_id": issuer_id.to_string(),
        "version": 1,
        "issued_at": 1_800_000_000_000u64,
        "policy": { "rules": [] },
        "projects": [],
        "sandbox": {
            "proxy": {
                "agent_id": proxy_id.to_string(),
                "public_identity": b64(&public("proxy")),
                "url": "tls://proxy.example.com:8443"
            }
        }
    });
    let mut proxy_secret_requests = proxy_payload.clone();
    proxy_secret_requests["v"] = json!(6);
    proxy_secret_requests["version"] = json!(3);
    proxy_secret_requests["issued_at"] = json!(1_800_000_120_000u64);
    proxy_secret_requests["issuers"][0]["secret_requests"] = json!(true);
    [
        ("proxy-with-issuer", "proxy", proxy_id, proxy_payload),
        ("issuer", "issuer", issuer_id, issuer_payload),
        (
            "proxy-with-issuer-secret-requests",
            "proxy",
            proxy_id,
            proxy_secret_requests,
        ),
    ]
    .into_iter()
    .map(|(name, who, id, payload)| {
        json!({
            "name": name,
            "account_id": hx(account.as_bytes()),
            "agent_id": hx(id.as_bytes()),
            "agent_x25519_seed": hx(&det::<32>(&format!("{who} x25519"))),
            "agent_ed25519_seed": hx(&det::<32>(&format!("{who} ed25519"))),
            "account_x25519_seed": hx(&det::<32>("identity x25519")),
            "account_ed25519_seed": hx(&det::<32>("identity ed25519")),
            "grant_payload": serde_json::to_string(&payload).expect("serializes"),
        })
    })
    .collect()
}

fn sandbox_grant_parts(case: &Value) -> (IdentityKeyPair, IdentityKeyPair, AccountId, AgentId) {
    (
        agent_keys(case, "agent"),
        agent_keys(case, "account"),
        AccountId::from_bytes(array(case, "account_id")),
        AgentId::from_bytes(array(case, "agent_id")),
    )
}

fn sandbox_grant_compute(case: &Value) -> Value {
    let (agent_keys, account_keys, account, agent) = sandbox_grant_parts(case);
    let grant = agent::GrantToSign {
        account,
        agent,
        agent_public: agent_keys.public(),
        payload: text(case, "grant_payload").as_bytes(),
    };
    json!({
        "agent_public_identity": hx(&agent_keys.public().encode()),
        "account_public_identity": hx(&account_keys.public().encode()),
        "grant_message": hx(
            &sign::signed_message(agent::LABEL_GRANT, &agent::refs(&grant.fields()))
                .expect("valid label"),
        ),
        "grant_signature": hx(&agent::sign_grant(&account_keys, &grant).to_bytes()),
    })
}

fn sandbox_grant_check(case: &Value) {
    let (agent_keys, account_keys, account, agent) = sandbox_grant_parts(case);
    let payload: Value = serde_json::from_str(text(case, "grant_payload")).expect("payload");
    match payload["v"].as_u64() {
        Some(3) => {
            assert!(payload.get("issuers").is_some() || payload.get("sandbox").is_some());
        }
        // ADR 0053 §9: `v: 6` only with an issuer's opt-in.
        Some(6) => assert!(
            payload["issuers"]
                .as_array()
                .expect("issuers")
                .iter()
                .any(|i| i["secret_requests"] == true)
        ),
        v => panic!("unexpected sandbox grant version {v:?}"),
    }
    let grant = agent::GrantToSign {
        account,
        agent,
        agent_public: agent_keys.public(),
        payload: text(case, "grant_payload").as_bytes(),
    };
    agent::verify_grant(
        account_keys.public(),
        &grant,
        &sign::Signature::from_bytes(array(case, "grant_signature")),
    )
    .expect("grant");
    // Bound to its agent: the same bytes for another agent do not verify.
    let other = agent::GrantToSign {
        agent: AgentId::from_bytes(det::<16>("another agent")),
        ..grant
    };
    assert!(
        agent::verify_grant(
            account_keys.public(),
            &other,
            &sign::Signature::from_bytes(array(case, "grant_signature")),
        )
        .is_err()
    );
}

// ---------------------------------------------------------- sandbox events --

/// The proxy's requests for a sandbox's life (ADR 0036 §9, E3.3, spec
/// §13.3 and §13.7): `sandbox.issued`, `sandbox.claimed` and
/// `sandbox.revoked`. Each is an ordinary signed agent request whose body
/// the log keeps; `channel_key_sha256` is `channel_key_digest` of the
/// channel's Ed25519 key.
fn sandbox_event_inputs() -> Vec<Value> {
    let sandbox = crate::ids::SandboxId::from_bytes(det::<16>("sandbox id"));
    let issuer = AgentId::from_bytes(det::<16>("issuer agent id"));
    let channel = IdentityKeyPair::from_secret_bytes(
        &det::<32>("channel x25519"),
        &det::<32>("channel ed25519"),
    );
    let channel_digest = sandbox::channel_key_digest(channel.public().ed25519());
    let b64 = |b: &[u8]| data_encoding::BASE64URL_NOPAD.encode(b);
    let issued = json!({
        "sandbox_id": sandbox.to_string(),
        "issuer_id": issuer.to_string(),
        "label": "chat-123",
        "profiles": ["railway"],
        "expires_at": 1_800_028_800_000u64,
    });
    let claimed = json!({ "channel_key_sha256": b64(&channel_digest) });
    let revoked = json!({ "reason": "stop" });
    [
        (
            "issued",
            "/v1/agent/sandboxes".to_owned(),
            issued,
            1_800_000_000_000u64,
        ),
        (
            "claimed",
            format!("/v1/agent/sandboxes/{sandbox}/claimed"),
            claimed,
            1_800_000_060_000,
        ),
        (
            "revoked",
            format!("/v1/agent/sandboxes/{sandbox}/revoked"),
            revoked,
            1_800_000_120_000,
        ),
    ]
    .into_iter()
    .map(|(name, path, body, ts)| {
        json!({
            "name": name,
            "proxy_agent_id": hx(&det::<16>("proxy agent id")),
            "proxy_x25519_seed": hx(&det::<32>("proxy x25519")),
            "proxy_ed25519_seed": hx(&det::<32>("proxy ed25519")),
            "channel_ed25519_public": hx(channel.public().ed25519()),
            "method": "POST",
            "path": path,
            "timestamp_ms": ts,
            "nonce": hx(&det::<16>(&format!("sandbox {name} nonce"))),
            "body": serde_json::to_string(&body).expect("serializes"),
        })
    })
    .collect()
}

fn sandbox_event_parts(case: &Value) -> (IdentityKeyPair, AgentId, [u8; 16], [u8; 32]) {
    (
        agent_keys(case, "proxy"),
        AgentId::from_bytes(array(case, "proxy_agent_id")),
        array(case, "nonce"),
        agent::body_digest(text(case, "body").as_bytes()),
    )
}

fn sandbox_event_request<'a>(
    case: &'a Value,
    proxy: AgentId,
    nonce: &'a [u8; 16],
    digest: &'a [u8; 32],
) -> agent::SignedRequest<'a> {
    agent::SignedRequest {
        agent: proxy,
        method: text(case, "method"),
        path: text(case, "path"),
        timestamp_ms: case["timestamp_ms"].as_u64().expect("timestamp"),
        nonce,
        body_digest: digest,
    }
}

fn sandbox_event_compute(case: &Value) -> Value {
    let (keys, proxy, nonce, digest) = sandbox_event_parts(case);
    let request = sandbox_event_request(case, proxy, &nonce, &digest);
    json!({
        "proxy_public_identity": hx(&keys.public().encode()),
        "channel_key_sha256": hx(&sandbox::channel_key_digest(
            &array(case, "channel_ed25519_public"),
        )),
        "body_sha256": hx(&digest),
        "request_message": hx(
            &sign::signed_message(agent::LABEL_REQUEST, &agent::refs(&request.fields()))
                .expect("valid label"),
        ),
        "request_signature": hx(&agent::sign_request(&keys, &request).to_bytes()),
    })
}

fn sandbox_event_check(case: &Value) {
    let (keys, proxy, nonce, digest) = sandbox_event_parts(case);
    let request = sandbox_event_request(case, proxy, &nonce, &digest);
    let sig = sign::Signature::from_bytes(array(case, "request_signature"));
    agent::verify_request(keys.public(), &request, &sig).expect("request");
    // The body is covered: another reason does not verify.
    let other = agent::body_digest(br#"{"reason":"theft"}"#);
    let moved = agent::SignedRequest {
        body_digest: &other,
        ..request
    };
    assert!(agent::verify_request(keys.public(), &moved, &sig).is_err());
    // The digest of the channel key is the one the claim's body carries.
    let body: Value = serde_json::from_str(text(case, "body")).expect("body");
    if let Some(sent) = body.get("channel_key_sha256") {
        let sent = data_encoding::BASE64URL_NOPAD
            .decode(sent.as_str().expect("text").as_bytes())
            .expect("base64url");
        assert_eq!(
            sent,
            hex::decode(text(case, "channel_key_sha256")).expect("hex")
        );
    }
}

// ------------------------------------------------------ sandbox heartbeat --

/// The proxy's new store epoch (`sandbox.store_reset`) and its heartbeat
/// (ADR 0036 E3.3, spec §13.12): two more signed requests (§13.3), with
/// their bodies. The heartbeat carries the epoch the reset logged.
fn sandbox_heartbeat_inputs() -> Vec<Value> {
    let b64 = |b: &[u8]| data_encoding::BASE64URL_NOPAD.encode(b);
    let epoch = det::<16>("store epoch");
    let sandbox = crate::ids::SandboxId::from_bytes(det::<16>("sandbox id"));
    let reset = json!({ "store_epoch": b64(&epoch) });
    let heartbeat = json!({
        "v": 1,
        "store_epoch": b64(&epoch),
        "seq": 1,
        "sent_at_ms": 1_800_000_300_000u64,
        "sandboxes": [
            { "id": sandbox.to_string(), "connected": true, "last_seen_at": 1_800_000_290_000u64 }
        ],
    });
    [
        (
            "store_reset",
            "POST",
            "/v1/agent/sandboxes/epochs",
            reset,
            1_800_000_240_000u64,
        ),
        (
            "heartbeat",
            "PUT",
            "/v1/agent/sandboxes/state",
            heartbeat,
            1_800_000_300_000,
        ),
    ]
    .into_iter()
    .map(|(name, method, path, body, ts)| {
        json!({
            "name": name,
            "proxy_agent_id": hx(&det::<16>("proxy agent id")),
            "proxy_x25519_seed": hx(&det::<32>("proxy x25519")),
            "proxy_ed25519_seed": hx(&det::<32>("proxy ed25519")),
            "method": method,
            "path": path,
            "timestamp_ms": ts,
            "nonce": hx(&det::<16>(&format!("sandbox {name} nonce"))),
            "body": serde_json::to_string(&body).expect("serializes"),
        })
    })
    .collect()
}

fn sandbox_heartbeat_compute(case: &Value) -> Value {
    let (keys, proxy, nonce, digest) = sandbox_event_parts(case);
    let request = sandbox_event_request(case, proxy, &nonce, &digest);
    json!({
        "proxy_public_identity": hx(&keys.public().encode()),
        "body_sha256": hx(&digest),
        "request_message": hx(
            &sign::signed_message(agent::LABEL_REQUEST, &agent::refs(&request.fields()))
                .expect("valid label"),
        ),
        "request_signature": hx(&agent::sign_request(&keys, &request).to_bytes()),
    })
}

fn sandbox_heartbeat_check(case: &Value) {
    let (keys, proxy, nonce, digest) = sandbox_event_parts(case);
    let request = sandbox_event_request(case, proxy, &nonce, &digest);
    let sig = sign::Signature::from_bytes(array(case, "request_signature"));
    agent::verify_request(keys.public(), &request, &sig).expect("request");
    // The body is covered: another epoch or `seq` does not verify.
    let other = agent::body_digest(
        text(case, "body")
            .replace("\"seq\":1", "\"seq\":2")
            .as_bytes(),
    );
    let other = if other == digest {
        agent::body_digest(b"{}")
    } else {
        other
    };
    let moved = agent::SignedRequest {
        body_digest: &other,
        ..request
    };
    assert!(agent::verify_request(keys.public(), &moved, &sig).is_err());
    // So is the method: the same body under another verb does not verify.
    let moved = agent::SignedRequest {
        method: if text(case, "method") == "PUT" {
            "POST"
        } else {
            "PUT"
        },
        ..request
    };
    assert!(agent::verify_request(keys.public(), &moved, &sig).is_err());
}

// ----------------------------------------------------------------- sandbox --

/// The sandbox package (`ksb1_`, spec §13.10, ADR 0036 §4), the proxy pin
/// and the digest the proxy keeps instead of the secret.
fn sandbox_inputs() -> Vec<Value> {
    vec![json!({
        "name": "sandbox-package",
        "proxy_x25519_seed": hx(&det::<32>("proxy x25519")),
        "proxy_ed25519_seed": hx(&det::<32>("proxy ed25519")),
        "sandbox_id": hx(&det::<16>("sandbox id")),
        "secret": hx(&det::<32>("sandbox secret")),
        "expires_at_ms": 1_800_028_800_000u64,
        "url": "tls://proxy.example.com:8443",
    })]
}

fn sandbox_parts(case: &Value) -> (IdentityKeyPair, sandbox::SandboxPackage) {
    let proxy = IdentityKeyPair::from_secret_bytes(
        &array(case, "proxy_x25519_seed"),
        &array(case, "proxy_ed25519_seed"),
    );
    let package = sandbox::SandboxPackage {
        sandbox_id: SandboxId::from_bytes(array(case, "sandbox_id")),
        secret: sandbox::SandboxSecret::from_bytes(&array(case, "secret")),
        expires_at_ms: number(case, "expires_at_ms"),
        proxy_pin: sandbox::proxy_pin(proxy.public()),
        url: text(case, "url").to_owned(),
    };
    (proxy, package)
}

fn sandbox_compute(case: &Value) -> Value {
    let (proxy, package) = sandbox_parts(case);
    let text = sandbox::encode_package(&package).expect("encodes");
    let raw = data_encoding::BASE64URL_NOPAD
        .decode(
            text.strip_prefix(sandbox::PACKAGE_PREFIX)
                .expect("prefix")
                .as_bytes(),
        )
        .expect("base64url");
    let mut digest_input = super::encoding::Tuple::new(sandbox::LABEL_SECRET_DIGEST);
    digest_input
        .push(package.sandbox_id.as_bytes())
        .push(package.secret.expose());
    let enc = |b: &[u8]| {
        format!(
            "{}{}",
            sandbox::PACKAGE_PREFIX,
            data_encoding::BASE64URL_NOPAD.encode(b)
        )
    };
    let mut other_version = raw.clone();
    other_version[0] = 0x02;
    let mut trailing = raw.clone();
    trailing.push(0x00);
    let mut zero_expiry = raw.clone();
    zero_expiry[49..57].copy_from_slice(&[0; 8]);
    let mut long_len = raw.clone();
    long_len[89..93].copy_from_slice(&u32::MAX.to_be_bytes());
    let mut bad_scheme = raw[..89].to_vec();
    let https = b"https://proxy.example.com:8443";
    bad_scheme.extend_from_slice(&u32::try_from(https.len()).expect("short").to_be_bytes());
    bad_scheme.extend_from_slice(https);
    json!({
        "proxy_public_identity": hx(&proxy.public().encode()),
        "proxy_spki": hx(&sandbox::ed25519_spki(proxy.public())),
        "proxy_pin": hx(&package.proxy_pin),
        "package_bytes": hx(&raw),
        "package": text.as_str(),
        "secret_digest_input": hx(digest_input.as_bytes()),
        "secret_digest": hx(&sandbox::secret_digest(package.sandbox_id, &package.secret)),
        "negative": [
            { "why": "another prefix", "package": format!("ksb2_{}", text.strip_prefix(sandbox::PACKAGE_PREFIX).expect("prefix")) },
            { "why": "another version", "package": enc(&other_version) },
            { "why": "trailing byte", "package": enc(&trailing) },
            { "why": "one byte short", "package": enc(&raw[..raw.len() - 1]) },
            { "why": "expiry 0", "package": enc(&zero_expiry) },
            { "why": "address length past the end", "package": enc(&long_len) },
            { "why": "address with another scheme", "package": enc(&bad_scheme) },
        ],
    })
}

fn sandbox_check(case: &Value) {
    let (proxy, _) = sandbox_parts(case);
    assert_eq!(
        sandbox::ed25519_spki(proxy.public()).to_vec(),
        bytes(case, "proxy_spki")
    );
    let package = sandbox::decode_package(text(case, "package")).expect("decodes");
    assert_eq!(
        package.sandbox_id.as_bytes(),
        &array::<16>(case, "sandbox_id")
    );
    assert_eq!(package.secret.expose(), &array::<32>(case, "secret"));
    assert_eq!(package.expires_at_ms, number(case, "expires_at_ms"));
    assert_eq!(package.proxy_pin, array::<32>(case, "proxy_pin"));
    assert_eq!(package.url, text(case, "url"));
    assert!(sandbox::secret_matches(
        &array(case, "secret_digest"),
        package.sandbox_id,
        &package.secret
    ));
    for bad in case["negative"].as_array().expect("negative cases") {
        assert!(
            sandbox::decode_package(text(bad, "package")).is_err(),
            "{}",
            text(bad, "why")
        );
    }
}

// ----------------------------------------------------- sandbox revocation --

/// The person's revocation of sandboxes (spec §13.11, ADR 0036 E3.3): one
/// sandbox, and every sandbox of the proxy.
fn sandbox_revoke_inputs() -> Vec<Value> {
    let base = json!({
        "account_x25519_seed": hx(&det::<32>("identity x25519")),
        "account_ed25519_seed": hx(&det::<32>("identity ed25519")),
        "account_id": hx(&det::<16>("account")),
        "proxy_agent_id": hx(&det::<16>("proxy agent id")),
        "at_ms": 1_800_000_000_000u64,
    });
    let with = |name: &str, scope: &str| {
        let mut case = base.clone();
        case["name"] = json!(name);
        case["scope"] = json!(scope);
        case
    };
    vec![
        with(
            "one-sandbox",
            hx(&det::<16>("sandbox id")).as_str().expect("hex"),
        ),
        with("all", "all"),
    ]
}

fn sandbox_revoke_parts(case: &Value) -> (IdentityKeyPair, sandbox::RevokeToSign) {
    let account = IdentityKeyPair::from_secret_bytes(
        &array(case, "account_x25519_seed"),
        &array(case, "account_ed25519_seed"),
    );
    let scope = match text(case, "scope") {
        "all" => sandbox::RevokeScope::All,
        _ => sandbox::RevokeScope::Sandbox(SandboxId::from_bytes(array(case, "scope"))),
    };
    let revoke = sandbox::RevokeToSign {
        account: AccountId::from_bytes(array(case, "account_id")),
        proxy: AgentId::from_bytes(array(case, "proxy_agent_id")),
        scope,
        at_ms: number(case, "at_ms"),
    };
    (account, revoke)
}

fn sandbox_revoke_compute(case: &Value) -> Value {
    let (account, revoke) = sandbox_revoke_parts(case);
    json!({
        "account_public_identity": hx(&account.public().encode()),
        "message": hx(&revoke.message()),
        "signature": hx(&sandbox::sign_revoke(&account, &revoke).to_bytes()),
    })
}

fn sandbox_revoke_check(case: &Value) {
    let (account, revoke) = sandbox_revoke_parts(case);
    let signature = sign::Signature::from_bytes(array(case, "signature"));
    sandbox::verify_revoke(account.public(), &revoke, &signature).expect("verifies");
    let other_scope = sandbox::RevokeToSign {
        scope: match revoke.scope {
            sandbox::RevokeScope::All => {
                sandbox::RevokeScope::Sandbox(SandboxId::from_bytes(det("sandbox id")))
            }
            sandbox::RevokeScope::Sandbox(_) => sandbox::RevokeScope::All,
        },
        ..revoke
    };
    assert!(sandbox::verify_revoke(account.public(), &other_scope, &signature).is_err());
    let later = sandbox::RevokeToSign {
        at_ms: revoke.at_ms + 1,
        ..revoke
    };
    assert!(sandbox::verify_revoke(account.public(), &later, &signature).is_err());
}

// ------------------------------------------------------------ egress pin --

/// The signed egress pin of an agent (spec §13.13, ADR 0044 §2.1):
/// IPv4, IPv6, a mixed list, the empty list (pin removal), the maximum of
/// 16 entries, and one case carrying the rejected non-canonical forms.
fn egress_inputs() -> Vec<Value> {
    let base = json!({
        "account_x25519_seed": hx(&det::<32>("identity x25519")),
        "account_ed25519_seed": hx(&det::<32>("identity ed25519")),
        "account_id": hx(&det::<16>("account")),
        "agent_id": hx(&det::<16>("agent id")),
        "at_ms": 1_800_000_000_000u64,
    });
    let case = |name: &str, networks: Vec<String>| {
        let mut case = base.clone();
        case["name"] = json!(name);
        case["networks"] = json!(networks);
        case
    };
    let sixteen: Vec<String> = (0..16).map(|i| format!("10.0.{i}.0/24")).collect();
    let mut negative = case("negative", vec!["203.0.113.7/32".into()]);
    negative["reject"] = json!([
        {"name": "host-bits-v4", "networks": ["203.0.113.7/24"]},
        {"name": "host-bits-v6", "networks": ["2001:db8::1/64"]},
        {"name": "prefix-v4-low", "networks": ["203.0.113.0/15"]},
        {"name": "prefix-v4-high", "networks": ["203.0.113.0/33"]},
        {"name": "prefix-v6-low", "networks": ["2001:db8::/31"]},
        {"name": "prefix-v6-high", "networks": ["2001:db8::/129"]},
        {"name": "unsorted", "networks": ["203.0.114.0/24", "203.0.113.0/24"]},
        {"name": "duplicate", "networks": ["203.0.113.0/24", "203.0.113.0/24"]},
        {"name": "seventeen", "networks": (0..=16).map(|i| format!("10.0.{i}.0/24")).collect::<Vec<_>>()},
    ]);
    vec![
        case("ipv4-host", vec!["203.0.113.7/32".into()]),
        case("ipv6-network", vec!["2001:db8::/64".into()]),
        case(
            "mixed",
            vec![
                "203.0.113.0/24".into(),
                "203.0.113.7/32".into(),
                "2001:db8::/64".into(),
                "2001:db8::1/128".into(),
            ],
        ),
        case("empty", Vec::new()),
        case("sixteen", sixteen),
        negative,
    ]
}

fn egress_networks(case: &Value) -> Vec<agent::EgressNetwork> {
    case["networks"]
        .as_array()
        .expect("networks")
        .iter()
        .map(|network| {
            network
                .as_str()
                .expect("network string")
                .parse()
                .expect("vector network is canonical")
        })
        .collect()
}

fn egress_parts(
    case: &Value,
) -> (
    IdentityKeyPair,
    AccountId,
    AgentId,
    u64,
    Vec<agent::EgressNetwork>,
) {
    let account = IdentityKeyPair::from_secret_bytes(
        &array(case, "account_x25519_seed"),
        &array(case, "account_ed25519_seed"),
    );
    (
        account,
        AccountId::from_bytes(array(case, "account_id")),
        AgentId::from_bytes(array(case, "agent_id")),
        number(case, "at_ms"),
        egress_networks(case),
    )
}

fn egress_message(
    account_id: AccountId,
    agent_id: AgentId,
    at_ms: u64,
    networks: &[agent::EgressNetwork],
) -> Vec<u8> {
    let networks = agent::encode_egress_networks(networks).expect("canonical networks");
    let at = at_ms.to_be_bytes();
    sign::signed_message(
        agent::LABEL_AGENT_EGRESS,
        &[account_id.as_bytes(), agent_id.as_bytes(), &at, &networks],
    )
    .expect("valid label")
}

fn egress_compute(case: &Value) -> Value {
    let (account, account_id, agent_id, at_ms, networks) = egress_parts(case);
    let signature = agent::sign_egress(&account, account_id, agent_id, at_ms, &networks)
        .expect("canonical vector signs");
    let mut tampered = signature.to_bytes();
    tampered[10] ^= 1;
    json!({
        "account_public_identity": hx(&account.public().encode()),
        "networks_bytes": hx(&agent::encode_egress_networks(&networks).expect("canonical")),
        "message": hx(&egress_message(account_id, agent_id, at_ms, &networks)),
        "signature": hx(&signature.to_bytes()),
        "tampered_signature": hx(&tampered),
    })
}

fn egress_check(case: &Value) {
    let (account, account_id, agent_id, at_ms, networks) = egress_parts(case);
    assert_eq!(
        agent::decode_egress_networks(&bytes(case, "networks_bytes")).expect("canonical bytes"),
        networks
    );
    assert_eq!(
        bytes(case, "message"),
        egress_message(account_id, agent_id, at_ms, &networks)
    );
    let signature = sign::Signature::from_bytes(array(case, "signature"));
    agent::verify_egress(
        account.public(),
        account_id,
        agent_id,
        at_ms,
        &networks,
        &signature,
    )
    .expect("verifies");
    let tampered = sign::Signature::from_bytes(array(case, "tampered_signature"));
    assert!(
        agent::verify_egress(
            account.public(),
            account_id,
            agent_id,
            at_ms,
            &networks,
            &tampered,
        )
        .is_err()
    );
    assert!(
        agent::verify_egress(
            account.public(),
            AccountId::from_bytes(det("other account")),
            agent_id,
            at_ms,
            &networks,
            &signature,
        )
        .is_err()
    );
    assert!(
        agent::verify_egress(
            account.public(),
            account_id,
            AgentId::from_bytes(det("other agent")),
            at_ms,
            &networks,
            &signature,
        )
        .is_err()
    );
    assert!(
        agent::verify_egress(
            account.public(),
            account_id,
            agent_id,
            at_ms + 1,
            &networks,
            &signature,
        )
        .is_err()
    );
    let changed_networks = if networks.is_empty() {
        vec!["203.0.113.7/32".parse().expect("canonical")]
    } else {
        Vec::new()
    };
    assert!(
        agent::verify_egress(
            account.public(),
            account_id,
            agent_id,
            at_ms,
            &changed_networks,
            &signature,
        )
        .is_err()
    );
    if let Some(reject) = case.get("reject").and_then(Value::as_array) {
        for bad in reject {
            let parsed: Vec<_> = bad["networks"]
                .as_array()
                .expect("networks")
                .iter()
                .map(|network| {
                    network
                        .as_str()
                        .expect("network string")
                        .parse::<agent::EgressNetwork>()
                })
                .collect();
            let mut valid = Vec::new();
            let mut parse_error = false;
            for network in parsed {
                match network {
                    Ok(network) => valid.push(network),
                    Err(_) => parse_error = true,
                }
            }
            let rejected = parse_error || agent::validate_egress_networks(&valid).is_err();
            assert!(rejected, "{}", text(bad, "name"));
        }
    }
}

// --------------------------------------------------------- secret requests --

fn secret_request_inputs() -> Vec<Value> {
    let vault_id = VaultId::from_bytes(det("vault"));
    let project_id = ProjectId::from_bytes(det("project"));
    let item_id = ItemId::from_bytes(det("item"));
    let request_create = crate::ids::SecretRequestId::from_bytes(det("secret request create"));
    let request_outside = crate::ids::SecretRequestId::from_bytes(det("secret request outside"));
    let request_update = crate::ids::SecretRequestId::from_bytes(det("secret request update"));
    let agent_id = AgentId::from_bytes(det("agent id"));

    let create_proposal = serde_json::to_string(&crate::secret_request::SecretRequestProposal {
        v: 1,
        mode: crate::secret_request::SecretRequestMode::Create,
        kind: Some(crate::model::item::ItemKind::ApiKey),
        title: Some("Vercel AI Gateway".into()),
        vault_id: Some(vault_id),
        project_id: Some(project_id),
        target_item_id: None,
        field: "api_key".into(),
        placeholder: Some("vck_…".into()),
        setup_url: Some("https://vercel.com/dashboard/ai-gateway".into()),
        base_url: Some("https://ai-gateway.vercel.sh".into()),
        urls: Vec::new(),
        notes: Some("Used to generate narration".into()),
        proxy_proposal: Some(crate::secret_request::ProxyProposal {
            preset: None,
            profile: "vercel-ai".into(),
            upstream: "https://ai-gateway.vercel.sh".into(),
            header: "authorization".into(),
            prefix: "Bearer ".into(),
            methods: vec!["POST".into()],
            ask_methods: Vec::new(),
            path_prefixes: vec!["/v1".into()],
            rate_per_minute: Some(60),
        }),
        env_link: None,
        sandbox_id: None,
    })
    .expect("proposal json");

    let create_decision_in_grant =
        serde_json::to_string(&crate::secret_request::SecretRequestDecision {
            v: 1,
            request_id: request_create,
            agent_id,
            status: crate::secret_request::SecretRequestStatus::Fulfilled,
            in_grant: true,
            vault_id: Some(vault_id),
            project_id: Some(project_id),
            item_id: Some(item_id),
            field: Some("api_key".into()),
            proxy_profile: Some("vercel-ai".into()),
            env_linked: None,
            attach_sandbox: None,
        })
        .expect("decision json");

    let create_decision_outside_grant =
        serde_json::to_string(&crate::secret_request::SecretRequestDecision {
            v: 1,
            request_id: request_outside,
            agent_id,
            status: crate::secret_request::SecretRequestStatus::Fulfilled,
            in_grant: false,
            vault_id: None,
            project_id: None,
            item_id: None,
            field: Some("api_key".into()),
            proxy_profile: Some("vercel-ai".into()),
            env_linked: None,
            attach_sandbox: None,
        })
        .expect("decision json");

    let update_proposal = serde_json::to_string(&crate::secret_request::SecretRequestProposal {
        v: 1,
        mode: crate::secret_request::SecretRequestMode::Update,
        kind: None,
        title: None,
        vault_id: None,
        project_id: None,
        target_item_id: Some(item_id),
        field: "api_key".into(),
        placeholder: None,
        setup_url: None,
        base_url: None,
        urls: Vec::new(),
        notes: None,
        proxy_proposal: None,
        env_link: None,
        sandbox_id: None,
    })
    .expect("proposal json");

    let update_decision_denied =
        serde_json::to_string(&crate::secret_request::SecretRequestDecision {
            v: 1,
            request_id: request_update,
            agent_id,
            status: crate::secret_request::SecretRequestStatus::Denied,
            in_grant: false,
            vault_id: None,
            project_id: None,
            item_id: None,
            field: None,
            proxy_profile: None,
            env_linked: None,
            attach_sandbox: None,
        })
        .expect("decision json");

    let request_database = crate::ids::SecretRequestId::from_bytes(det("secret request database"));
    let database_proposal = serde_json::to_string(&crate::secret_request::SecretRequestProposal {
        v: 1,
        mode: crate::secret_request::SecretRequestMode::Create,
        kind: Some(crate::model::item::ItemKind::Database),
        title: Some("Production Postgres".into()),
        vault_id: Some(vault_id),
        project_id: Some(project_id),
        target_item_id: None,
        field: "url".into(),
        placeholder: Some("postgresql://…".into()),
        setup_url: None,
        base_url: None,
        urls: Vec::new(),
        notes: Some("Primary database connection".into()),
        proxy_proposal: None,
        env_link: Some(crate::secret_request::EnvLinkProposal {
            environment: "development".into(),
            variable: "DATABASE_URL".into(),
        }),
        sandbox_id: None,
    })
    .expect("proposal json");
    let database_decision = serde_json::to_string(&crate::secret_request::SecretRequestDecision {
        v: 1,
        request_id: request_database,
        agent_id,
        status: crate::secret_request::SecretRequestStatus::Fulfilled,
        in_grant: true,
        vault_id: Some(vault_id),
        project_id: Some(project_id),
        item_id: Some(item_id),
        field: Some("url".into()),
        proxy_profile: None,
        env_linked: Some(crate::secret_request::EnvLinkDecision {
            environment: "development".into(),
            variable: "DATABASE_URL".into(),
        }),
        attach_sandbox: None,
    })
    .expect("decision json");

    let base = json!({
        "account_x25519_seed": hx(&det::<32>("identity x25519")),
        "account_ed25519_seed": hx(&det::<32>("identity ed25519")),
        "account_id": hx(&det::<16>("account")),
        "agent_id": hx(agent_id.as_bytes()),
        "decided_at_ms": 1_800_000_000_500u64,
    });
    let make = |name: &str,
                req: crate::ids::SecretRequestId,
                ikm_label: &str,
                proposal: &str,
                decision: &str| {
        let mut c = base.clone();
        c["name"] = json!(name);
        c["request_id"] = json!(hx(req.as_bytes()));
        c["ikm_e"] = json!(hx(&det::<32>(ikm_label)));
        c["proposal"] = json!(proposal);
        c["decision"] = json!(decision);
        c
    };
    vec![
        make(
            "create-api-key-fulfilled-in-grant",
            request_create,
            "secret request ikm_e create",
            &create_proposal,
            &create_decision_in_grant,
        ),
        make(
            "create-api-key-fulfilled-outside-grant",
            request_outside,
            "secret request ikm_e outside",
            &create_proposal,
            &create_decision_outside_grant,
        ),
        make(
            "update-field-denied",
            request_update,
            "secret request ikm_e update",
            &update_proposal,
            &update_decision_denied,
        ),
        make(
            "create-database-fulfilled-env-linked",
            request_database,
            "secret request ikm_e database",
            &database_proposal,
            &database_decision,
        ),
        sandbox_secret_request_case(&base, false),
        sandbox_secret_request_case(&base, true),
        permission_request_case(&base),
    ]
}

/// ADR 0067: a permission request travels as a secret request whose sealed
/// JSON has `mode: "permissions"`. Same envelope and same decision format,
/// which names no item: what the agent got is in its next signed grant.
fn permission_request_case(base: &Value) -> Value {
    use crate::permission_request::{
        PERMISSIONS_DECISION_FIELD, PermissionRequestProposal, WantedPermission, WantedProject,
    };
    let request_id = crate::ids::SecretRequestId::from_bytes(det("permission request"));
    let agent_id = AgentId::from_bytes(det("agent id"));
    let proposal = serde_json::to_string(&PermissionRequestProposal {
        projects: vec![WantedProject {
            vault: Some("Personal".into()),
            project: "Atlas".into(),
        }],
        permissions: vec![WantedPermission {
            permission: Permission::Reveal,
            effect: crate::policy::Effect::Ask,
        }],
        fill_sites: vec!["*.example.com".parse().expect("site")],
        any_hour: true,
        extend_days: Some(30),
        ..PermissionRequestProposal::default()
    })
    .expect("proposal json");
    let decision = serde_json::to_string(&crate::secret_request::SecretRequestDecision {
        v: 1,
        request_id,
        agent_id,
        status: crate::secret_request::SecretRequestStatus::Fulfilled,
        in_grant: false,
        vault_id: None,
        project_id: None,
        item_id: None,
        field: Some(PERMISSIONS_DECISION_FIELD.into()),
        proxy_profile: None,
        env_linked: None,
        attach_sandbox: None,
    })
    .expect("decision json");
    let mut c = base.clone();
    c["name"] = json!("permission-request-fulfilled");
    c["request_id"] = json!(hx(request_id.as_bytes()));
    c["ikm_e"] = json!(hx(&det::<32>("secret request ikm_e permissions")));
    c["proposal"] = json!(proposal);
    c["decision"] = json!(decision);
    c
}

/// ADR 0053 §3 and §5: a credential proxy seals a sandbox's proposal (no
/// `vault_id` or `project_id`) with its own `agent_id`, and the person's
/// decision attaches the new base-URL profile to that sandbox
/// (`attach_sandbox`). The case names the request's `sandbox_id`, which the
/// decision is checked against.
///
/// With `bound` (ADR 0053 layer 4), the sealed proposal names that sandbox
/// too (`sandbox_id`), which a device checks against the request's. The
/// case without it is layer 2's, kept byte for byte: its proposal is now
/// refused for a sandbox's request.
fn sandbox_secret_request_case(base: &Value, bound: bool) -> Value {
    let (request_label, ikm_label, name) = if bound {
        (
            "secret request sandbox bound",
            "secret request ikm_e sandbox bound",
            "sandbox-create-fulfilled-attach-bound",
        )
    } else {
        (
            "secret request sandbox",
            "secret request ikm_e sandbox",
            "sandbox-create-fulfilled-attach",
        )
    };
    let request = crate::ids::SecretRequestId::from_bytes(det(request_label));
    let proxy_id = AgentId::from_bytes(det("proxy agent id"));
    let sandbox = SandboxId::from_bytes(det("sandbox id"));
    let proposal = serde_json::to_string(&crate::secret_request::SecretRequestProposal {
        v: 1,
        mode: crate::secret_request::SecretRequestMode::Create,
        kind: Some(crate::model::item::ItemKind::ApiKey),
        title: Some("Maple API".into()),
        vault_id: None,
        project_id: None,
        target_item_id: None,
        field: "api_key".into(),
        placeholder: Some("mpl_…".into()),
        setup_url: Some("https://app.maple.dev/settings/api-keys".into()),
        base_url: Some("https://api.maple.dev".into()),
        urls: Vec::new(),
        notes: None,
        proxy_proposal: Some(crate::secret_request::ProxyProposal {
            preset: None,
            profile: "maple-api".into(),
            upstream: "https://api.maple.dev".into(),
            header: "authorization".into(),
            prefix: "Bearer ".into(),
            methods: vec!["GET".into()],
            ask_methods: vec!["POST".into()],
            path_prefixes: vec!["/v1".into()],
            rate_per_minute: Some(60),
        }),
        env_link: None,
        sandbox_id: bound.then_some(sandbox),
    })
    .expect("proposal json");
    let decision = serde_json::to_string(&crate::secret_request::SecretRequestDecision {
        v: 1,
        request_id: request,
        agent_id: proxy_id,
        status: crate::secret_request::SecretRequestStatus::Fulfilled,
        in_grant: false,
        vault_id: None,
        project_id: None,
        item_id: None,
        field: Some("api_key".into()),
        proxy_profile: Some("maple-api".into()),
        env_linked: None,
        attach_sandbox: Some(sandbox),
    })
    .expect("decision json");
    let mut c = base.clone();
    c["name"] = json!(name);
    c["agent_id"] = json!(hx(proxy_id.as_bytes()));
    c["sandbox_id"] = json!(hx(sandbox.as_bytes()));
    c["request_id"] = json!(hx(request.as_bytes()));
    c["ikm_e"] = json!(hx(&det::<32>(ikm_label)));
    c["proposal"] = json!(proposal);
    c["decision"] = json!(decision);
    c
}

fn secret_request_parts(
    case: &Value,
) -> (
    IdentityKeyPair,
    AccountId,
    AgentId,
    crate::ids::SecretRequestId,
) {
    let account = IdentityKeyPair::from_secret_bytes(
        &array(case, "account_x25519_seed"),
        &array(case, "account_ed25519_seed"),
    );
    let account_id = AccountId::from_bytes(array(case, "account_id"));
    let agent_id = AgentId::from_bytes(array(case, "agent_id"));
    let request_id = crate::ids::SecretRequestId::from_bytes(array(case, "request_id"));
    (account, account_id, agent_id, request_id)
}

fn secret_request_compute(case: &Value) -> Value {
    let (account, account_id, agent_id, request_id) = secret_request_parts(case);
    let proposal_bytes = text(case, "proposal").as_bytes();
    let decision_bytes = text(case, "decision").as_bytes();
    let digest = agent::body_digest(proposal_bytes);
    let blob = agent::seal_secret_request_with_rng(
        account.public(),
        account_id,
        agent_id,
        request_id,
        proposal_bytes,
        &mut FixedRng(bytes(case, "ikm_e")),
    )
    .expect("seal");
    let to_sign = agent::SecretRequestDecisionToSign {
        request: request_id,
        agent: agent_id,
        proposal_digest: &digest,
        decision: decision_bytes,
        decided_at_ms: number(case, "decided_at_ms"),
    };
    let sig = agent::sign_secret_request_decision(&account, &to_sign);
    json!({
        "account_public_identity": hx(&account.public().encode()),
        "proposal_digest": hx(&digest),
        "proposal_blob": hx(&blob),
        "decision_message": hx(&to_sign.message()),
        "decision_signature": hx(&sig.to_bytes()),
    })
}

fn secret_request_check(case: &Value) {
    let (account, account_id, agent_id, request_id) = secret_request_parts(case);
    let proposal_str = text(case, "proposal");
    let decision_str = text(case, "decision");
    let parsed_decision: crate::secret_request::SecretRequestDecision =
        serde_json::from_str(decision_str).expect("valid decision json");
    if crate::permission_request::PermissionRequestProposal::is(proposal_str.as_bytes()) {
        // ADR 0067: only its own reader takes it; the decision is a plain
        // secret-request decision that names no item.
        crate::permission_request::PermissionRequestProposal::from_plaintext(
            proposal_str.as_bytes(),
        )
        .expect("valid permission request");
        assert!(
            serde_json::from_str::<crate::secret_request::SecretRequestProposal>(proposal_str)
                .is_err()
        );
        parsed_decision.validate().expect("valid decision");
        assert!(!parsed_decision.in_grant && parsed_decision.item_id.is_none());
    } else if case.get("sandbox_id").is_some() {
        let parsed_proposal: crate::secret_request::SecretRequestProposal =
            serde_json::from_str(proposal_str).expect("valid proposal json");
        // ADR 0053: a sandbox's request, checked against its sandbox; a
        // reader that doesn't know the sandbox refuses `attach_sandbox`.
        let sandbox = SandboxId::from_bytes(array(case, "sandbox_id"));
        let other = SandboxId::from_bytes(det("another sandbox"));
        if parsed_proposal.sandbox_id.is_some() {
            // Layer 4: the sealed proposal names the request's sandbox,
            // and only that one.
            parsed_proposal
                .validate_for_sandbox(sandbox)
                .expect("valid sandbox proposal");
            assert!(parsed_proposal.validate().is_err());
            assert!(parsed_proposal.validate_for_sandbox(other).is_err());
        } else {
            // Layer 2's case: a proposal that doesn't name its sandbox is
            // refused for a sandbox's request since layer 4.
            assert!(parsed_proposal.validate_for_sandbox(sandbox).is_err());
        }
        parsed_decision
            .validate_for(Some(sandbox))
            .expect("valid sandbox decision");
        assert_eq!(parsed_decision.attach_sandbox, Some(sandbox));
        assert!(parsed_decision.validate().is_err());
        assert!(
            parsed_decision
                .validate_for(Some(SandboxId::from_bytes(det("another sandbox"))))
                .is_err()
        );
    } else {
        let parsed_proposal: crate::secret_request::SecretRequestProposal =
            serde_json::from_str(proposal_str).expect("valid proposal json");
        parsed_proposal.validate().expect("valid proposal");
        parsed_decision.validate().expect("valid decision");
        assert!(parsed_decision.attach_sandbox.is_none());
    }

    let blob = bytes(case, "proposal_blob");
    let opened = agent::open_secret_request(&account, account_id, agent_id, request_id, &blob)
        .expect("opens");
    assert_eq!(opened.as_slice(), proposal_str.as_bytes());
    let digest = array::<32>(case, "proposal_digest");
    assert_eq!(agent::body_digest(&opened), digest);

    // Tampering with the blob or context fails to open.
    let mut flipped = blob.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 0x01;
    assert!(
        agent::open_secret_request(&account, account_id, agent_id, request_id, &flipped).is_err()
    );
    assert!(
        agent::open_secret_request(
            &account,
            account_id,
            agent_id,
            crate::ids::SecretRequestId::from_bytes(det("other request")),
            &blob
        )
        .is_err()
    );

    let to_sign = agent::SecretRequestDecisionToSign {
        request: request_id,
        agent: agent_id,
        proposal_digest: &digest,
        decision: decision_str.as_bytes(),
        decided_at_ms: number(case, "decided_at_ms"),
    };
    let sig = sign::Signature::from_bytes(array(case, "decision_signature"));
    agent::verify_secret_request_decision(account.public(), &to_sign, &sig).expect("verifies");

    // Tampering with digest or timestamp fails verification.
    let mut bad_digest = digest;
    bad_digest[0] ^= 0x80;
    assert!(
        agent::verify_secret_request_decision(
            account.public(),
            &agent::SecretRequestDecisionToSign {
                proposal_digest: &bad_digest,
                ..to_sign
            },
            &sig,
        )
        .is_err()
    );
    assert!(
        agent::verify_secret_request_decision(
            account.public(),
            &agent::SecretRequestDecisionToSign {
                decided_at_ms: to_sign.decided_at_ms + 1,
                ..to_sign
            },
            &sig,
        )
        .is_err()
    );
}

// --------------------------------------------------------- vault-key sig --

fn vault_key_signature_inputs() -> Vec<Value> {
    vec![json!({
        "name": "owner-signs-shared-vault-key",
        "account_id": hx(&det::<16>("account")),
        "vault_id": hx(&det::<16>("vault")),
        "account_x25519_seed": hx(&det::<32>("account x25519")),
        "account_ed25519_seed": hx(&det::<32>("account ed25519")),
        "key": hx(&det::<32>("signed vault key")),
        "ikm_e": hx(&det::<32>("signed vault ikmE")),
    })]
}

fn vault_key_signature_parts(case: &Value) -> (IdentityKeyPair, VaultContext) {
    let account = IdentityKeyPair::from_secret_bytes(
        &array(case, "account_x25519_seed"),
        &array(case, "account_ed25519_seed"),
    );
    let ctx = VaultContext {
        account: AccountId::from_bytes(array(case, "account_id")),
        vault: VaultId::from_bytes(array(case, "vault_id")),
    };
    (account, ctx)
}

fn vault_key_signature_compute(case: &Value) -> Value {
    let (account, ctx) = vault_key_signature_parts(case);
    let shared = share::seal_with_rng(
        account.public(),
        Kind::SharedVaultKey,
        &share::vault_info(&ctx, account.public()),
        &array(case, "key"),
        &mut FixedRng(bytes(case, "ikm_e")),
    )
    .expect("HPKE seals");
    let message = sign::signed_message(
        share::LABEL_VAULT_KEY_SIGNATURE,
        &[ctx.account.as_bytes(), ctx.vault.as_bytes(), &shared],
    )
    .expect("label");
    let signature = share::sign_vault_key(&account, &ctx, &shared).expect("signs");
    json!({
        "account_public_identity": hx(&account.public().encode()),
        "shared": hx(&shared),
        "message": hx(&message),
        "signature": hx(&signature.to_bytes()),
    })
}

fn vault_key_signature_check(case: &Value) {
    let (account, ctx) = vault_key_signature_parts(case);
    let public = PublicIdentity::decode(&bytes(case, "account_public_identity")).expect("decodes");
    let shared = bytes(case, "shared");
    let sig = sign::Signature::from_bytes(array(case, "signature"));
    share::verify_vault_key(&public, &ctx, &shared, &sig).expect("verifies");
    let opened = share::open_shared_vault_key(&account, &ctx, &shared).expect("opens");
    assert_eq!(*opened.secret_bytes(), array::<32>(case, "key"));
    // Any other blob for the same account and vault does not verify.
    let mut other = shared.clone();
    other[40] ^= 1;
    assert!(share::verify_vault_key(&public, &ctx, &other, &sig).is_err());
}

// ------------------------------------------------------------ RFC 9180 A.2 --

fn rfc9180_inputs() -> Vec<Value> {
    vec![json!({
        "name": "RFC 9180 A.2.1 (base), sequence 0",
        "ikm_e": "909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b",
        "pk_rm": "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a",
        "sk_rm": "8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb",
        "info": "4f6465206f6e2061204772656369616e2055726e",
        "pt": "4265617574792069732074727574682c20747275746820626561757479",
        "aad": "436f756e742d30",
    })]
}

fn rfc9180_compute(case: &Value) -> Value {
    let (enc, ct) = share::hpke_seal(
        &array(case, "pk_rm"),
        &bytes(case, "info"),
        &bytes(case, "aad"),
        &bytes(case, "pt"),
        &mut FixedRng(bytes(case, "ikm_e")),
    )
    .expect("HPKE seals");
    json!({"enc": hx(&enc), "ct": hx(&ct)})
}

fn rfc9180_check(case: &Value) {
    // Values copied from RFC 9180 (not generated by this code).
    assert_eq!(
        text(case, "enc"),
        "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a"
    );
    assert_eq!(
        text(case, "ct"),
        "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28"
    );
    use hpke::Deserializable;
    let sk = share::HpkePrivateKey::from_bytes(&bytes(case, "sk_rm")).expect("sk");
    let pt = share::hpke_open(
        &sk,
        &bytes(case, "enc"),
        &bytes(case, "info"),
        &bytes(case, "aad"),
        &bytes(case, "ct"),
    )
    .expect("opens");
    assert_eq!(*pt, bytes(case, "pt"));
}

// -------------------------------------------------------------- attachment --

fn attachment_inputs() -> Vec<Value> {
    let base = json!({
        "account_id": hx(&det::<16>("account")),
        "vault_id": hx(&det::<16>("vault")),
        "project_id": hx(&det::<16>("project")),
        "item_id": hx(&det::<16>("item")),
        "attachment_id": hx(&det::<16>("attachment")),
        "attachment_key": hx(&det::<32>("attachment key")),
        "chunk_size": 64,
    });
    [0usize, 64, 150]
        .into_iter()
        .map(|len| {
            let plaintext: Vec<u8> = (0..len).map(|i| i as u8).collect();
            with_outputs(
                &base,
                json!({
                    "name": format!("{len}-bytes"),
                    "nonce_prefix": hx(&det::<19>(&format!("attachment prefix {len}"))),
                    "plaintext": hx(&plaintext),
                }),
            )
        })
        .collect()
}

fn attachment_ctx(case: &Value) -> AttachmentContext {
    item_ctx(case).attachment(AttachmentId::from_bytes(array(case, "attachment_id")))
}

fn attachment_compute(case: &Value) -> Value {
    let key = AttachmentKey::from_bytes(array(case, "attachment_key"));
    let ctx = attachment_ctx(case);
    let chunk_size = u32::try_from(number(case, "chunk_size")).expect("u32");
    let mut blob = Vec::new();
    attachment::encrypt_with(
        &key,
        &ctx,
        chunk_size,
        &array(case, "nonce_prefix"),
        &bytes(case, "plaintext")[..],
        &mut blob,
    )
    .expect("encrypts");
    let header: [u8; attachment::HEADER_LEN] =
        blob[..attachment::HEADER_LEN].try_into().expect("header");
    let mut tuple = super::encoding::Tuple::new(attachment::LABEL_ATTACHMENT);
    for id in [
        "account_id",
        "vault_id",
        "project_id",
        "item_id",
        "attachment_id",
    ] {
        tuple.push(&bytes(case, id));
    }
    json!({"aad": hx(&aad(&header, &tuple)), "ciphertext": hx(&blob)})
}

fn attachment_check(case: &Value) {
    let key = AttachmentKey::from_bytes(array(case, "attachment_key"));
    let plain = attachment::decrypt_attachment_bytes(
        &key,
        &attachment_ctx(case),
        &bytes(case, "ciphertext"),
    )
    .expect("decrypts");
    assert_eq!(*plain, bytes(case, "plaintext"));
}

// --------------------------------------------------------------- signature --

fn signature_inputs() -> Vec<Value> {
    vec![json!({
        "name": "two-fields",
        "x25519_seed": hx(&det::<32>("signer x25519")),
        "ed25519_seed": hx(&det::<32>("signer ed25519")),
        "label": "klav/v1/sig/test-vector",
        "fields": [hx(b"first field"), hx(&[0u8; 0]), hx(&det::<16>("signed id"))],
    })]
}

fn signature_fields(case: &Value) -> Vec<Vec<u8>> {
    case["fields"]
        .as_array()
        .expect("fields array")
        .iter()
        .map(|f| hex::decode(f.as_str().expect("hex")).expect("hex"))
        .collect()
}

fn signature_compute(case: &Value) -> Value {
    let keys = IdentityKeyPair::from_secret_bytes(
        &array(case, "x25519_seed"),
        &array(case, "ed25519_seed"),
    );
    let fields = signature_fields(case);
    let refs: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
    let message = sign::signed_message(text(case, "label"), &refs).expect("label");
    let signature = sign::sign(&keys, text(case, "label"), &refs).expect("signs");
    json!({
        "public_identity": hx(&keys.public().encode()),
        "message": hx(&message),
        "signature": hx(&signature.to_bytes()),
    })
}

fn signature_check(case: &Value) {
    let public = PublicIdentity::decode(&bytes(case, "public_identity")).expect("decodes");
    let fields = signature_fields(case);
    let refs: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
    let sig = sign::Signature::from_bytes(array(case, "signature"));
    sign::verify(&public, text(case, "label"), &refs, &sig).expect("verifies");
}

// ----------------------------------------------- hosted proxy registration --

fn hosted_registration_inputs() -> Vec<Value> {
    let base = json!({
        "service_x25519_seed": hx(&det::<32>("hosted service x25519")),
        "service_ed25519_seed": hx(&det::<32>("hosted service ed25519")),
        "account_id": hx(&det::<16>("account")),
        "agent_id": hx(&det::<16>("agent id")),
        "agent_x25519_seed": hx(&det::<32>("agent x25519")),
        "agent_ed25519_seed": hx(&det::<32>("agent ed25519")),
        "generation": 0,
        "signed_generation": 0,
    });
    let mut later = base.clone();
    later["name"] = json!("generation 3");
    later["generation"] = json!(3);
    later["signed_generation"] = json!(3);
    let mut other = base.clone();
    other["name"] = json!("signed for generation 3, checked as generation 4: refused");
    other["generation"] = json!(4);
    other["signed_generation"] = json!(3);
    let mut valid = base;
    valid["name"] = json!("registration");
    vec![valid, later, other]
}

fn hosted_registration_parts(case: &Value) -> (IdentityKeyPair, IdentityKeyPair) {
    (
        IdentityKeyPair::from_secret_bytes(
            &array(case, "service_x25519_seed"),
            &array(case, "service_ed25519_seed"),
        ),
        IdentityKeyPair::from_secret_bytes(
            &array(case, "agent_x25519_seed"),
            &array(case, "agent_ed25519_seed"),
        ),
    )
}

fn hosted_registration<'a>(
    case: &Value,
    agent_keys: &'a PublicIdentity,
    generation_key: &str,
) -> hosted::HostedRegistration<'a> {
    hosted::HostedRegistration {
        account: AccountId::from_bytes(array(case, "account_id")),
        agent: AgentId::from_bytes(array(case, "agent_id")),
        agent_keys,
        generation: u32::try_from(number(case, generation_key)).expect("u32"),
    }
}

fn hosted_registration_compute(case: &Value) -> Value {
    let (service, agent) = hosted_registration_parts(case);
    let signed = hosted_registration(case, agent.public(), "signed_generation");
    let signature = hosted::sign_registration(&service, &signed);
    json!({
        "service_public_key": hx(service.public().ed25519()),
        "agent_public_identity": hx(&agent.public().encode()),
        "message": hx(&signed.message()),
        "signature": hx(&signature.to_bytes()),
    })
}

fn hosted_registration_check(case: &Value) {
    let service = hosted::HostedServicePublic::from_bytes(&bytes(case, "service_public_key"))
        .expect("service key");
    let agent = PublicIdentity::decode(&bytes(case, "agent_public_identity")).expect("decodes");
    let registration = hosted_registration(case, &agent, "generation");
    let sig = sign::Signature::from_bytes(array(case, "signature"));
    let verified = service.verify_registration(&registration, &sig);
    if number(case, "generation") == number(case, "signed_generation") {
        verified.expect("verifies");
    } else {
        assert_eq!(verified, Err(super::CryptoError::Signature));
    }
}

// -------------------------------------------------------------------- meta --

fn meta_inputs() -> Vec<Value> {
    let ids = json!({
        "account_id": hx(&det::<16>("account")),
        "vault_id": hx(&det::<16>("vault")),
        "project_id": hx(&det::<16>("project")),
    });
    [
        ("vault-meta", r#"{"v":1,"name":"Trabajo"}"#, 1u64),
        (
            "project-meta",
            r#"{"v":1,"name":"acme-api","description":"API de Acme"}"#,
            2,
        ),
    ]
    .into_iter()
    .map(|(name, plaintext, version)| {
        with_outputs(
            &ids,
            json!({
                "name": name,
                "key": hx(&det::<32>(&format!("{name} key"))),
                "nonce": hx(&det::<24>(&format!("{name} nonce"))),
                "version": version,
                "plaintext": plaintext,
            }),
        )
    })
    .collect()
}

fn meta_parts(case: &Value) -> (Kind, super::encoding::Tuple) {
    let ctx = ProjectContext {
        account: AccountId::from_bytes(array(case, "account_id")),
        vault: VaultId::from_bytes(array(case, "vault_id")),
        project: ProjectId::from_bytes(array(case, "project_id")),
    };
    let version = number(case, "version");
    match text(case, "name") {
        "vault-meta" => (
            Kind::VaultMeta,
            meta::vault_tuple(&ctx.vault_context(), version),
        ),
        "project-meta" => (Kind::ProjectMeta, meta::project_tuple(&ctx, version)),
        other => panic!("unknown meta case {other}"),
    }
}

fn meta_compute(case: &Value) -> Value {
    let (kind, tuple) = meta_parts(case);
    let blob = aead::seal_with_nonce(
        &array(case, "key"),
        kind,
        &tuple,
        &array(case, "nonce"),
        text(case, "plaintext").as_bytes(),
    );
    json!({"aad": hx(&aad(&kind.header(), &tuple)), "ciphertext": hx(&blob)})
}

fn meta_check(case: &Value) {
    let ctx = ProjectContext {
        account: AccountId::from_bytes(array(case, "account_id")),
        vault: VaultId::from_bytes(array(case, "vault_id")),
        project: ProjectId::from_bytes(array(case, "project_id")),
    };
    let version = number(case, "version");
    let blob = bytes(case, "ciphertext");
    let plain = match text(case, "name") {
        "vault-meta" => meta::decrypt_vault_meta(
            &VaultKey::from_bytes(array(case, "key")),
            &ctx.vault_context(),
            version,
            &blob,
        ),
        _ => meta::decrypt_project_meta(
            &ProjectKey::from_bytes(array(case, "key")),
            &ctx,
            version,
            &blob,
        ),
    }
    .expect("metadata opens");
    assert_eq!(&*plain, text(case, "plaintext").as_bytes());
    crate::model::meta::Meta::decode(&plain).expect("valid metadata JSON");
}

// --------------------------------------------------------- password record --

fn record_inputs() -> Vec<Value> {
    vec![
        json!({
            "name": "password-record",
            "account_id": hx(&det::<16>("account")),
            "vault_id": hx(&det::<16>("vault")),
            "item_id": hx(&det::<16>("item")),
            "key": hx(&det::<32>("vault key")),
            "nonce": hx(&det::<24>("password record nonce")),
            "plaintext": r#"{"v":1,"history":[{"field":"password","value":"correct horse","from_ms":1800000000000,"to_ms":1800000500000}]}"#,
        }),
        json!({
            "name": "password-record-rotation",
            "account_id": hx(&det::<16>("account")),
            "vault_id": hx(&det::<16>("vault")),
            "item_id": hx(&det::<16>("item")),
            "key": hx(&det::<32>("vault key")),
            "nonce": hx(&det::<24>("password record rotation nonce")),
            "plaintext": r#"{"v":2,"history":[{"field":"password","value":"correct horse","from_ms":1800000000000,"to_ms":1800000500000},{"field":"password","value":"x7#Lq9vR2mWt8Kp4Zs1B","from_ms":1800000600000,"to_ms":1800000660000,"unconfirmed":true}],"pending":{"field":"password","value":"Hn3$Vd8qPz2Rk7Lw5Tb9","created_at_ms":1800000700000,"task_id":"0193c2a4-5b6d-4e7f-8a9b-0c1d2e3f4a5b","rotation_id":"0193c2a4-6c7d-4e8f-9a0b-1c2d3e4f5a6b"}}"#,
        }),
        json!({
            "name": "system-project",
            "vault_id": hx(&det::<16>("vault")),
        }),
    ]
}

fn record_compute(case: &Value) -> Value {
    if text(case, "name") == "system-project" {
        let vault = VaultId::from_bytes(array(case, "vault_id"));
        let id = crate::model::history::system_project_id(vault);
        return json!({"project_id": hx(id.as_bytes())});
    }
    let ctx = VaultContext {
        account: AccountId::from_bytes(array(case, "account_id")),
        vault: VaultId::from_bytes(array(case, "vault_id")),
    };
    let item = ItemId::from_bytes(array(case, "item_id"));
    let tuple = record::record_tuple(&ctx, item);
    let blob = aead::seal_with_nonce(
        &array(case, "key"),
        Kind::PasswordRecord,
        &tuple,
        &array(case, "nonce"),
        text(case, "plaintext").as_bytes(),
    );
    json!({"aad": hx(&aad(&Kind::PasswordRecord.header(), &tuple)), "ciphertext": hx(&blob)})
}

fn record_check(case: &Value) {
    if text(case, "name") == "system-project" {
        return;
    }
    let ctx = VaultContext {
        account: AccountId::from_bytes(array(case, "account_id")),
        vault: VaultId::from_bytes(array(case, "vault_id")),
    };
    let item = ItemId::from_bytes(array(case, "item_id"));
    let key = VaultKey::from_bytes(array(case, "key"));
    let blob = bytes(case, "ciphertext");
    let plain = record::decrypt_password_record(&key, &ctx, item, &blob).expect("record opens");
    assert_eq!(&*plain, text(case, "plaintext").as_bytes());
    let parsed = crate::model::record::PasswordRecord::decode(&plain).expect("valid record JSON");
    // The record reads back to the same bytes (version 1 stays version 1).
    assert_eq!(&*parsed.encode(), text(case, "plaintext").as_bytes());
    if text(case, "name") == "password-record-rotation" {
        assert_eq!(parsed.history().len(), 2);
        assert!(parsed.history()[1].unconfirmed);
        assert!(
            parsed
                .pending()
                .and_then(|p| p.rotation_id.as_ref())
                .is_some()
        );
    } else {
        assert_eq!(parsed.history().len(), 1);
    }
}

// ----------------------------------------------------------------- passkey --

fn passkey_inputs() -> Vec<Value> {
    vec![
        json!({
            "name": "passkey-key",
            "account_id": hx(&det::<16>("account")),
            "vault_id": hx(&det::<16>("vault")),
            "item_id": hx(&det::<16>("item")),
            "vault_key": hx(&det::<32>("vault key")),
            "nonce": hx(&det::<24>("passkey key nonce")),
            "scalar": hx(&det::<32>("passkey scalar")),
            "credential_id": hx(&det::<16>("passkey credential")),
            "rp_id": "example.com",
            "user_handle": hx(b"klav-user-0001"),
            "message": hx(b"klav test vector: message signed by a passkey"),
        }),
        json!({
            "name": "webauthn",
            "scalar": hx(&det::<32>("passkey scalar")),
            "credential_id": hx(&det::<16>("passkey credential")),
            "rp_id": "example.com",
            "origin": "https://login.example.com",
            "create_challenge": hx(&det::<32>("passkey create challenge")),
            "get_challenge": hx(&det::<32>("passkey get challenge")),
        }),
    ]
}

fn webauthn_compute(case: &Value) -> Value {
    use crate::passkey::webauthn;
    let key = passkey::PasskeyPrivateKey::from_scalar(&array(case, "scalar")).expect("in range");
    let rp_id = text(case, "rp_id");
    let origin = text(case, "origin");
    let reg = webauthn::register(&key, rp_id, &bytes(case, "credential_id"), true).expect("valid");
    let create_cdj = webauthn::client_data_json(
        webauthn::Ceremony::Create,
        &bytes(case, "create_challenge"),
        origin,
    );
    let get_cdj = webauthn::client_data_json(
        webauthn::Ceremony::Get,
        &bytes(case, "get_challenge"),
        origin,
    );
    let assertion = webauthn::assert(
        &key,
        rp_id,
        true,
        &webauthn::client_data_hash(get_cdj.as_bytes()),
    );
    json!({
        "aaguid": hx(&passkey::AAGUID),
        "public_key_cose": hx(&reg.public_key_cose),
        "create_client_data_json": create_cdj,
        "create_auth_data": hx(&reg.auth_data),
        "attestation_object": hx(&reg.attestation_object),
        "get_client_data_json": get_cdj,
        "get_auth_data": hx(&assertion.authenticator_data),
        "get_signature": hx(&assertion.signature),
    })
}

fn passkey_parts(case: &Value) -> (VaultContext, ItemId, Vec<u8>, Vec<u8>) {
    (
        VaultContext {
            account: AccountId::from_bytes(array(case, "account_id")),
            vault: VaultId::from_bytes(array(case, "vault_id")),
        },
        ItemId::from_bytes(array(case, "item_id")),
        bytes(case, "credential_id"),
        bytes(case, "user_handle"),
    )
}

fn passkey_compute(case: &Value) -> Value {
    if text(case, "name") == "webauthn" {
        return webauthn_compute(case);
    }
    let (ctx, item, credential, user) = passkey_parts(case);
    let binding = passkey::PasskeyBinding {
        credential_id: &credential,
        rp_id: text(case, "rp_id"),
        user_handle: &user,
    };
    let key = passkey::PasskeyPrivateKey::from_scalar(&array(case, "scalar")).expect("in range");
    let (blob, tuple) = passkey::seal_passkey_key_with_nonce(
        &VaultKey::from_bytes(array(case, "vault_key")),
        &ctx,
        item,
        &binding,
        &key,
        &array(case, "nonce"),
    );
    json!({
        "aad": hx(&aad(&Kind::PasskeyKey.header(), &tuple)),
        "sealed_key": hx(&blob),
        "public_key": hx(&key.public_key()),
        "public_key_spki": hx(&key.public_key_spki_der()),
        "signature": hx(&key.sign(&bytes(case, "message"))),
    })
}

fn passkey_check(case: &Value) {
    if text(case, "name") == "webauthn" {
        let key =
            passkey::PasskeyPrivateKey::from_scalar(&array(case, "scalar")).expect("in range");
        let mut message = bytes(case, "get_auth_data");
        message.extend_from_slice(&Sha256::digest(
            text(case, "get_client_data_json").as_bytes(),
        ));
        passkey::verify_es256(&key.public_key(), &message, &bytes(case, "get_signature"))
            .expect("assertion verifies");
        assert_eq!(bytes(case, "create_auth_data")[32], 0x5d);
        assert_eq!(bytes(case, "get_auth_data")[32], 0x1d);
        return;
    }
    let (ctx, item, credential, user) = passkey_parts(case);
    let binding = passkey::PasskeyBinding {
        credential_id: &credential,
        rp_id: text(case, "rp_id"),
        user_handle: &user,
    };
    let vault_key = VaultKey::from_bytes(array(case, "vault_key"));
    let blob = bytes(case, "sealed_key");
    assert_eq!(blob.len(), passkey::PASSKEY_KEY_BLOB_LEN);
    let key = passkey::open_passkey_key(&vault_key, &ctx, item, &binding, &blob).expect("opens");
    assert_eq!(*key.scalar(), array::<32>(case, "scalar"));
    passkey::verify_es256(
        &bytes(case, "public_key"),
        &bytes(case, "message"),
        &bytes(case, "signature"),
    )
    .expect("signature verifies");
    let other = passkey::PasskeyBinding {
        rp_id: "example.org",
        ..binding
    };
    assert!(passkey::open_passkey_key(&vault_key, &ctx, item, &other, &blob).is_err());
}

// ------------------------------------------------------------------- local --

fn local_inputs() -> Vec<Value> {
    let base = json!({
        "account_id": hx(&det::<16>("account")),
        "device_id": hx(&det::<16>("device")),
        "kek": hx(&det::<32>("kek")),
    });
    vec![
        with_outputs(
            &base,
            json!({
                "name": "local-identity",
                "x25519_seed": hx(&det::<32>("identity x25519")),
                "ed25519_seed": hx(&det::<32>("identity ed25519")),
                "nonce": hx(&det::<24>("local identity nonce")),
            }),
        ),
        with_outputs(
            &base,
            json!({
                "name": "local-data",
                "purpose": "session",
                "plaintext": "{\"refresh_token\":\"krt_example\"}",
                "nonce": hx(&det::<24>("local data nonce")),
            }),
        ),
        with_outputs(
            &base,
            json!({
                "name": "local-outbox",
                "plaintext": "{\"v\":1,\"generated\":[{\"value\":\"Zoologist-Goofiness-Tingling7\",\"created_at\":1800000000000,\"host\":\"github.com\"}]}",
                "nonce": hx(&det::<24>("local outbox nonce")),
            }),
        ),
    ]
}

fn local_ctx(case: &Value) -> local::LocalContext {
    local::LocalContext {
        account: AccountId::from_bytes(array(case, "account_id")),
        device: DeviceId::from_bytes(array(case, "device_id")),
    }
}

fn local_compute(case: &Value) -> Value {
    let ctx = local_ctx(case);
    let key = local::derive_bytes(&array(case, "kek"), &ctx);
    let info = local::key_info(&ctx);
    let (kind, tuple, plaintext): (Kind, _, Vec<u8>) = match text(case, "name") {
        "local-identity" => {
            let keys = IdentityKeyPair::from_secret_bytes(
                &array(case, "x25519_seed"),
                &array(case, "ed25519_seed"),
            );
            let mut plain = keys.hpke_private_key_bytes().to_vec();
            plain.extend_from_slice(&array::<32>(case, "ed25519_seed"));
            (
                Kind::LocalIdentity,
                local::identity_tuple(&ctx, keys.public()),
                plain,
            )
        }
        "local-data" => (
            Kind::LocalData,
            local::data_tuple(&ctx, text(case, "purpose")),
            text(case, "plaintext").as_bytes().to_vec(),
        ),
        "local-outbox" => (
            Kind::LocalOutbox,
            local::outbox_tuple(&ctx),
            text(case, "plaintext").as_bytes().to_vec(),
        ),
        other => panic!("unknown local case {other}"),
    };
    let blob = aead::seal_with_nonce(&key, kind, &tuple, &array(case, "nonce"), &plaintext);
    json!({
        "local_key_info": hx(info.as_bytes()),
        "local_key": hx(key.as_ref()),
        "aad": hx(&aad(&kind.header(), &tuple)),
        "sealed": hx(&blob),
    })
}

fn local_check(case: &Value) {
    let ctx = local_ctx(case);
    let key = local::derive_local_key(&Kek::from_bytes(array(case, "kek")), &ctx);
    assert_eq!(key.secret_bytes(), &array::<32>(case, "local_key"));
    let key = LocalKey::from_bytes(array(case, "local_key"));
    let blob = bytes(case, "sealed");
    match text(case, "name") {
        "local-identity" => {
            let keys = IdentityKeyPair::from_secret_bytes(
                &array(case, "x25519_seed"),
                &array(case, "ed25519_seed"),
            );
            local::open_local_identity(&key, &ctx, keys.public(), &blob)
                .expect("local identity opens");
        }
        "local-outbox" => {
            let plain = local::open_local_outbox(&key, &ctx, &blob).expect("local outbox opens");
            assert_eq!(&*plain, text(case, "plaintext").as_bytes());
        }
        _ => {
            let plain = local::open_local_data(&key, &ctx, text(case, "purpose"), &blob)
                .expect("local data opens");
            assert_eq!(&*plain, text(case, "plaintext").as_bytes());
        }
    }
}

// ---------------------------------------------------------------- keystore --

fn point(label: &str) -> [u8; keystore::P256_POINT_LEN] {
    let mut p = [0u8; keystore::P256_POINT_LEN];
    p[0] = 0x04;
    p[1..].copy_from_slice(&det::<64>(label));
    p
}

fn keystore_inputs() -> Vec<Value> {
    vec![json!({
        "name": "keystore-wrap",
        "account_id": hx(&det::<16>("account")),
        "device_id": hx(&det::<16>("device")),
        "keystore_public": hx(&point("keystore public")),
        "ephemeral_public": hx(&point("ephemeral public")),
        "shared_secret": hx(&det::<32>("keystore shared secret")),
        "password_at_ms": 1_793_600_000_000u64,
        "boot_time_s": 1_793_500_000u64,
        "local_key": hx(&det::<32>("local key")),
        "nonce": hx(&det::<24>("keystore wrap nonce")),
    })]
}

fn keystore_binding<'a>(
    case: &Value,
    ks: &'a [u8],
    eph: &'a [u8],
) -> keystore::KeystoreBinding<'a> {
    keystore::KeystoreBinding {
        ctx: local_ctx(case),
        keystore_public: ks,
        ephemeral_public: eph,
        password_at_ms: number(case, "password_at_ms"),
        boot_time_s: number(case, "boot_time_s"),
    }
}

fn keystore_compute(case: &Value) -> Value {
    let (ks, eph) = (
        bytes(case, "keystore_public"),
        bytes(case, "ephemeral_public"),
    );
    let binding = keystore_binding(case, &ks, &eph);
    let wrap_key = keystore::wrapping_key(&array(case, "shared_secret"), &binding);
    let tuple = keystore::wrap_tuple(&binding);
    let blob = aead::seal_with_nonce(
        &wrap_key,
        Kind::KeystoreWrap,
        &tuple,
        &array(case, "nonce"),
        &array::<32>(case, "local_key"),
    );
    json!({
        "wrap_key_info": hx(keystore::key_info(&binding).as_bytes()),
        "wrap_key": hx(wrap_key.as_ref()),
        "aad": hx(&aad(&Kind::KeystoreWrap.header(), &tuple)),
        "sealed": hx(&blob),
    })
}

fn keystore_check(case: &Value) {
    let (ks, eph) = (
        bytes(case, "keystore_public"),
        bytes(case, "ephemeral_public"),
    );
    let binding = keystore_binding(case, &ks, &eph);
    let key = keystore::unwrap_local_key(
        &array(case, "shared_secret"),
        &binding,
        &bytes(case, "sealed"),
    )
    .expect("keystore wrap opens");
    assert_eq!(key.secret_bytes(), &array::<32>(case, "local_key"));
}

// ---------------------------------------------------- pqc v2 framing --

/// What a decoder answered, as a stable code: the vectors pin the error a
/// reader must give, not its wording.
fn outcome(result: Result<(), CryptoError>) -> String {
    match result {
        Ok(()) => "ok".into(),
        Err(CryptoError::UnsupportedVersion(v)) => format!("unsupported_version:{v:#04x}"),
        Err(CryptoError::Malformed(_)) => "malformed".into(),
        Err(CryptoError::UnexpectedKind { .. }) => "unexpected_kind".into(),
        Err(CryptoError::Signature) => "signature".into(),
        Err(CryptoError::KeyMismatch) => "key_mismatch".into(),
        Err(CryptoError::DeviceLinkMismatch(_)) => "device_link_mismatch".into(),
        Err(CryptoError::InvalidPublicKey) => "invalid_public_key".into(),
        Err(CryptoError::Decryption) => "decryption".into(),
        Err(CryptoError::DeviceLinkExpired) => "device_link_expired".into(),
        Err(e) => panic!("no vector code for {e:?}"),
    }
}

/// The account identity of the v2 cases.
fn pqc_account(case: &Value) -> IdentityKeyPair {
    IdentityKeyPair::from_secret_bytes(
        &array(case, "account_x25519_seed"),
        &array(case, "account_ed25519_seed"),
    )
}

fn pqc_v2_identity(case: &Value, account: &IdentityKeyPair) -> v2::PublicIdentityV2 {
    v2::PublicIdentityV2::new(
        Box::new(array(case, "xwing_public_key")),
        *account.public().ed25519(),
    )
    .expect("v2 identity")
}

/// A blob of `kind` in format v2, `len` bytes long: the header and
/// deterministic filler. The readers below must refuse it on the header,
/// before its length or any key.
fn v2_blob(kind: Kind, len: usize, label: &str) -> Vec<u8> {
    let mut out = Kind::header_for(kind, encoding::FORMAT_VERSION_V2).to_vec();
    let mut block = Sha256::digest(format!("klav test vector: {label}").as_bytes());
    while out.len() < len {
        let take = (len - out.len()).min(32);
        out.extend_from_slice(&block[..take]);
        block = Sha256::digest(block);
    }
    out
}

/// One v1 reader on `blob`, with arbitrary keys and contexts: each case
/// fails on the header before it uses them.
fn v1_reader(reader: &str, blob: &[u8]) -> Result<(), CryptoError> {
    let account = IdentityKeyPair::from_secret_bytes(&[1; 32], &[2; 32]);
    let account_id = AccountId::from_bytes([3; 16]);
    let vault = VaultContext {
        account: account_id,
        vault: VaultId::from_bytes([4; 16]),
    };
    let project = ProjectContext {
        account: account_id,
        vault: vault.vault,
        project: ProjectId::from_bytes([5; 16]),
    };
    let item = ItemContext {
        account: account_id,
        vault: vault.vault,
        project: project.project,
        item: ItemId::from_bytes([6; 16]),
    };
    match reader {
        "public_identity" => PublicIdentity::decode(blob).map(drop),
        "kdf_params" => KdfParams::decode(blob).map(drop),
        "agent_secret" => {
            let text = format!("kag1_{}", data_encoding::BASE64URL_NOPAD.encode(blob));
            agent::decode_agent_secret(&text).map(drop)
        }
        "identity_secrets" => identity::open_identity(
            &Kek::from_bytes([7; 32]),
            account_id,
            account.public(),
            blob,
        )
        .map(drop),
        "project_key_wrap" => {
            wrap::unwrap_project_key(&VaultKey::from_bytes([8; 32]), &project, blob).map(drop)
        }
        "item_overview" => item::decrypt_item_section(
            &ItemKey::from_bytes([9; 32]),
            &item,
            1,
            Section::Overview,
            blob,
        )
        .map(drop),
        "passkey_key" => passkey::check_sealed_passkey_key(blob),
        "keystore_wrap" => {
            let point = |b: u8| {
                let mut p = [b; 65];
                p[0] = 0x04;
                p
            };
            let (keystore_public, ephemeral_public) = (point(16), point(17));
            keystore::unwrap_local_key(
                &[18; 32],
                &keystore::KeystoreBinding {
                    ctx: local::LocalContext {
                        account: account_id,
                        device: DeviceId::from_bytes([19; 16]),
                    },
                    keystore_public: &keystore_public,
                    ephemeral_public: &ephemeral_public,
                    password_at_ms: 0,
                    boot_time_s: 0,
                },
                blob,
            )
            .map(drop)
        }
        "password_record" => {
            let mut item =
                crate::model::item::Item::new(crate::model::item::ItemKind::Login, "vector")
                    .expect("item");
            match item.set_password_record(Some(blob.to_vec())) {
                Ok(()) => Ok(()),
                Err(crate::model::ModelError::Crypto(e)) => Err(e),
                Err(_) => Err(CryptoError::Malformed("password record")),
            }
        }
        "attachment" => attachment::decrypt_attachment_bytes(
            &AttachmentKey::from_bytes([10; 32]),
            &AttachmentContext {
                account: account_id,
                vault: vault.vault,
                project: project.project,
                item: item.item,
                attachment: AttachmentId::from_bytes([11; 16]),
            },
            blob,
        )
        .map(drop),
        "shared_vault_key" => share::open_shared_vault_key(&account, &vault, blob).map(drop),
        "shared_project_key" => share::open_shared_project_key(&account, &project, blob).map(drop),
        "shared_item_key" => share::open_shared_item_key(&account, &item, blob).map(drop),
        "link_offer" => device::DeviceLinkOffer::decode(blob).map(drop),
        "link_payload" => {
            let recipient = device::DeviceLinkKeyPair::from_seed(&[12; 32]);
            let offer = device::DeviceLinkOffer::A(
                device::DeviceLinkOfferA::for_server(
                    device::LinkId::from_bytes([13; 16]),
                    *recipient.public_key(),
                    "https://api.klav.dev",
                )
                .expect("offer"),
            );
            device::open_device_link_payload(&recipient, &offer, blob, "https://api.klav.dev", 0)
                .map(drop)
        }
        "secret_request_proposal" => agent::open_secret_request(
            &account,
            account_id,
            AgentId::from_bytes([14; 16]),
            crate::ids::SecretRequestId::from_bytes([15; 16]),
            blob,
        )
        .map(drop),
        "pg_statement" => super::pg::open_pg_statement(
            &account,
            account_id,
            AgentId::from_bytes([14; 16]),
            item.item,
            blob,
        )
        .map(drop),
        other => panic!("unknown reader {other}"),
    }
}

/// `(case name, reader, blob)`: what a v1 reader must answer to v2 blobs
/// of the ADR 0057 sizes, to a future version, and to what is too short to
/// carry a version.
fn unsupported_version_blobs() -> Vec<(&'static str, &'static str, Vec<u8>)> {
    let identity_case = pqc_identity_inputs();
    let account = pqc_account(&identity_case);
    let identity_v2 = pqc_v2_identity(&identity_case, &account).encode();
    let mut future = account.public().encode().to_vec();
    future[0] = 0x03;
    let v1_short = account.public().encode()[..65].to_vec();
    let offer = v2::DeviceLinkOfferAV2::for_server(
        device::LinkId::from_bytes(det("pqc link id")),
        &det("pqc pk_N"),
        "https://api.klav.dev",
    )
    .expect("offer")
    .encode()
    .to_vec();
    vec![
        ("public-identity-v2", "public_identity", identity_v2),
        ("public-identity-v3", "public_identity", future),
        ("public-identity-v1-short", "public_identity", v1_short),
        ("empty", "public_identity", Vec::new()),
        ("one-byte", "public_identity", vec![0x02]),
        (
            "kdf-params",
            "kdf_params",
            v2_blob(Kind::KdfParams, 30, "pqc kdf"),
        ),
        (
            "agent-secret",
            "agent_secret",
            v2_blob(Kind::AgentSecret, 66, "pqc agent"),
        ),
        (
            "identity-secrets",
            "identity_secrets",
            v2_blob(Kind::IdentitySecrets, 106, "pqc identity secrets"),
        ),
        (
            "project-key-wrap",
            "project_key_wrap",
            v2_blob(Kind::ProjectKeyWrap, 74, "pqc project wrap"),
        ),
        (
            "item-overview",
            "item_overview",
            v2_blob(Kind::ItemOverview, 80, "pqc overview"),
        ),
        (
            "passkey-key",
            "passkey_key",
            v2_blob(Kind::PasskeyKey, 74, "pqc passkey"),
        ),
        (
            "keystore-wrap",
            "keystore_wrap",
            v2_blob(Kind::KeystoreWrap, 74, "pqc keystore wrap"),
        ),
        (
            "password-record",
            "password_record",
            v2_blob(Kind::PasswordRecord, 80, "pqc password record"),
        ),
        (
            "attachment-header",
            "attachment",
            v2_blob(Kind::Attachment, 2, "pqc attachment"),
        ),
        (
            "shared-vault-key",
            "shared_vault_key",
            v2_blob(Kind::SharedVaultKey, v2::SHARED_KEY_V2_LEN, "pqc 0x20"),
        ),
        (
            "shared-project-key",
            "shared_project_key",
            v2_blob(Kind::SharedProjectKey, v2::SHARED_KEY_V2_LEN, "pqc 0x21"),
        ),
        (
            "shared-item-key",
            "shared_item_key",
            v2_blob(Kind::SharedItemKey, v2::SHARED_KEY_V2_LEN, "pqc 0x23"),
        ),
        ("link-offer-a", "link_offer", offer),
        (
            "link-payload",
            "link_payload",
            v2_blob(
                Kind::LinkPayload,
                v2::LINK_PAYLOAD_V2_OVERHEAD + 64,
                "pqc 0x22",
            ),
        ),
        (
            "secret-request-proposal",
            "secret_request_proposal",
            v2_blob(
                Kind::SecretRequestProposal,
                v2::SECRET_REQUEST_V2_OVERHEAD + 64,
                "pqc 0x25",
            ),
        ),
        (
            "pg-statement",
            "pg_statement",
            v2_blob(
                Kind::PgStatement,
                v2::PG_STATEMENT_V2_OVERHEAD + 64,
                "pqc 0x29",
            ),
        ),
    ]
}

/// The account and its v2 public identity, shared by several cases.
fn pqc_identity_inputs() -> Value {
    json!({
        "name": "public-identity-v2",
        "account_x25519_seed": hx(&det::<32>("pqc account x25519")),
        "account_ed25519_seed": hx(&det::<32>("pqc account ed25519")),
        "xwing_public_key": hx(&det::<{ v2::XWING_PUBLIC_KEY_LEN }>(
            "pqc account x-wing public key",
        )),
    })
}

fn pqc_v2_inputs() -> Vec<Value> {
    let identity = pqc_identity_inputs();
    let account_x = identity["account_x25519_seed"].clone();
    let account_ed = identity["account_ed25519_seed"].clone();
    let xwing = identity["xwing_public_key"].clone();
    vec![
        json!({
            "name": "kem-seed",
            "account_x25519_seed": account_x,
            "account_ed25519_seed": account_ed,
        }),
        identity,
        json!({
            "name": "identity-cross-signature",
            "account_x25519_seed": account_x,
            "account_ed25519_seed": account_ed,
            "xwing_public_key": xwing,
            "subject_id": hx(&det::<16>("pqc account id")),
            "other_subject_id": hx(&det::<16>("pqc other account id")),
            "other_x25519_seed": hx(&det::<32>("pqc other x25519")),
            "other_ed25519_seed": hx(&det::<32>("pqc other ed25519")),
        }),
        json!({
            "name": "link-offer-a-v2",
            "fetch_key": hx(&det::<32>("pqc fetch key")),
            "pk_n": hx(&det::<{ v2::XWING_PUBLIC_KEY_LEN }>("pqc pk_N")),
            "other_pk_n": hx(&det::<{ v2::XWING_PUBLIC_KEY_LEN }>("pqc other pk_N")),
            "server_url": "https://api.klav.dev",
        }),
        json!({
            "name": "handoff-commitment-v2",
            "xwing_ek": hx(&det::<{ v2::XWING_PUBLIC_KEY_LEN }>("pqc hand-off key")),
            "other_xwing_ek": hx(&det::<{ v2::XWING_PUBLIC_KEY_LEN }>("pqc other hand-off key")),
        }),
        json!({
            "name": "unsupported-version",
            "blobs": unsupported_version_blobs()
                .into_iter()
                .map(|(name, reader, blob)| json!({"name": name, "reader": reader, "blob": hx(&blob)}))
                .collect::<Vec<_>>(),
        }),
    ]
}

fn pqc_v2_compute(case: &Value) -> Value {
    match text(case, "name") {
        "kem-seed" => {
            let account = pqc_account(case);
            let ikm = account.secrets_plaintext();
            json!({
                "x25519_sk": hx(&account.hpke_private_key_bytes()),
                "ikm": hx(ikm.as_ref()),
                "info": hx(encoding::Tuple::new(v2::LABEL_KEM_SEED).as_bytes()),
                "kem_seed": hx(v2::derive_kem_seed(&account).expose_secret()),
            })
        }
        "public-identity-v2" => {
            let account = pqc_account(case);
            let v2 = pqc_v2_identity(case, &account);
            json!({
                "public_identity_v1": hx(&account.public().encode()),
                "public_identity_v2": hx(&v2.encode()),
                "fingerprint_v2": hx(&v2.fingerprint()),
                "pairing_code_v2": v2.pairing_code(),
            })
        }
        "identity-cross-signature" => {
            let account = pqc_account(case);
            let v2 = pqc_v2_identity(case, &account);
            let subject = array::<16>(case, "subject_id");
            let signature = v2::sign_identity_v2(&account, &subject, &v2).expect("sign");
            let verify = |v1: &PublicIdentity, subject: &[u8; 16], v2: &v2::PublicIdentityV2| {
                outcome(v2::verify_identity_v2(v1, subject, v2, &signature))
            };
            // The server swaps the X25519 half of the pinned v1 identity.
            let swapped_v1 = {
                let mut bytes = account.public().encode();
                bytes[2..34].copy_from_slice(&det::<32>("pqc other x25519"));
                PublicIdentity::decode(&bytes).expect("still a valid identity")
            };
            let other = IdentityKeyPair::from_secret_bytes(
                &array(case, "other_x25519_seed"),
                &array(case, "other_ed25519_seed"),
            );
            let mut flipped = array::<{ v2::XWING_PUBLIC_KEY_LEN }>(case, "xwing_public_key");
            flipped[100] ^= 1;
            let flipped = v2::PublicIdentityV2::new(Box::new(flipped), *account.public().ed25519())
                .expect("v2");
            json!({
                "message": hx(&v2::identity_cross_sig_message(&subject, account.public(), &v2)),
                "signature": hx(&signature.to_bytes()),
                "verify": verify(account.public(), &subject, &v2),
                "verify_other_subject_id": verify(
                    account.public(),
                    &array(case, "other_subject_id"),
                    &v2,
                ),
                "verify_swapped_v1_x25519": verify(&swapped_v1, &subject, &v2),
                "verify_other_identity": verify(other.public(), &subject, &v2),
                "verify_xwing_byte_flipped": verify(account.public(), &subject, &flipped),
                "sign_foreign_v2": outcome(
                    v2::sign_identity_v2(&other, &subject, &v2).map(drop),
                ),
            })
        }
        "link-offer-a-v2" => {
            let link_id = device::link_id_from_fetch_key(&device::FetchKey::from_bytes(array(
                case,
                "fetch_key",
            )));
            let pk_n = array::<{ v2::XWING_PUBLIC_KEY_LEN }>(case, "pk_n");
            let offer =
                v2::DeviceLinkOfferAV2::for_server(link_id, &pk_n, text(case, "server_url"))
                    .expect("offer");
            let v1_text = device::DeviceLinkOffer::A(
                device::DeviceLinkOfferA::for_server(
                    link_id,
                    det::<32>("pqc v1 pk_N"),
                    text(case, "server_url"),
                )
                .expect("v1 offer"),
            )
            .to_text();
            json!({
                "link_id": hx(link_id.as_bytes()),
                "commitment": hx(&v2::link_pk_commitment_v2(&pk_n)),
                "server_hash": hx(&offer.server_hash),
                "offer": hx(&offer.encode()),
                "qr_text": offer.to_qr_text(),
                "text": offer.to_text(),
                "check_pk_n": outcome(offer.check_pk_n(&pk_n)),
                "check_other_pk_n": outcome(offer.check_pk_n(&array(case, "other_pk_n"))),
                "v1_reader_on_text": outcome(device::DeviceLinkOffer::parse(&offer.to_text()).map(drop)),
                "v2_reader_on_kd1_text": outcome(v2::DeviceLinkOfferAV2::parse(&v1_text).map(drop)),
            })
        }
        "handoff-commitment-v2" => {
            let ek = array::<{ v2::XWING_PUBLIC_KEY_LEN }>(case, "xwing_ek");
            let commitment = v2::handoff_key_commitment_v2(&ek);
            let other = array::<{ v2::XWING_PUBLIC_KEY_LEN }>(case, "other_xwing_ek");
            let check = |attested: &[u8], ek: &[u8; v2::XWING_PUBLIC_KEY_LEN]| {
                outcome(v2::check_handoff_key_commitment_v2(attested, ek))
            };
            json!({
                "commitment": hx(&commitment),
                "check": check(&commitment, &ek),
                "check_other_key": check(&commitment, &other),
                "check_first_32_bytes": check(&commitment[..32], &ek),
                "check_digest_alone": check(&commitment[2..], &ek),
            })
        }
        "unsupported-version" => json!({
            "results": case["blobs"]
                .as_array()
                .expect("blobs")
                .iter()
                .map(|b| json!({
                    "name": text(b, "name"),
                    "result": outcome(v1_reader(text(b, "reader"), &bytes(b, "blob"))),
                }))
                .collect::<Vec<_>>(),
        }),
        other => panic!("unknown pqc-v2-framing case {other}"),
    }
}

fn pqc_v2_check(case: &Value) {
    match text(case, "name") {
        "public-identity-v2" => {
            let decoded = v2::PublicIdentityV2::decode(&bytes(case, "public_identity_v2"))
                .expect("v2 decodes");
            assert_eq!(hx(&decoded.encode()), case["public_identity_v2"]);
            assert_eq!(
                PublicIdentity::decode(&bytes(case, "public_identity_v2")),
                Err(CryptoError::UnsupportedVersion(2))
            );
        }
        "identity-cross-signature" => {
            let account = pqc_account(case);
            let v2 = pqc_v2_identity(case, &account);
            let signature = sign::Signature::from_bytes(array(case, "signature"));
            assert_eq!(
                v2::verify_identity_v2(
                    account.public(),
                    &array(case, "subject_id"),
                    &v2,
                    &signature
                ),
                Ok(())
            );
        }
        "link-offer-a-v2" => {
            let parsed = v2::DeviceLinkOfferAV2::parse(text(case, "text")).expect("parses");
            assert_eq!(hx(&parsed.encode()), case["offer"]);
            assert_eq!(
                v2::DeviceLinkOfferAV2::parse(text(case, "qr_text")),
                Ok(parsed.clone())
            );
            assert_eq!(parsed.check_pk_n(&array(case, "pk_n")), Ok(()));
        }
        "handoff-commitment-v2" => {
            assert_eq!(
                v2::check_handoff_key_commitment_v2(
                    &bytes(case, "commitment"),
                    &array(case, "xwing_ek"),
                ),
                Ok(())
            );
        }
        _ => {}
    }
}

// --------------------------------------------------- owner vault-key wrap --

fn vault_key_wrap_inputs() -> Vec<Value> {
    let case = |name: &str, generation: u32, key: &str, nonce: &str| {
        json!({
            "name": name,
            "account_x25519_seed": hx(&det::<32>("owner wrap x25519")),
            "account_ed25519_seed": hx(&det::<32>("owner wrap ed25519")),
            "account_id": hx(&det::<16>("owner wrap account")),
            "other_account_id": hx(&det::<16>("owner wrap other account")),
            "vault_id": hx(&det::<16>("owner wrap vault")),
            "other_vault_id": hx(&det::<16>("owner wrap other vault")),
            "generation": generation,
            "vault_key": hx(&det::<32>(key)),
            "nonce": hx(&det::<24>(nonce)),
        })
    };
    vec![
        case("generation-0", 0, "owner vault key 0", "owner wrap nonce 0"),
        case("generation-1", 1, "owner vault key 1", "owner wrap nonce 1"),
    ]
}

/// The owner, its wrap key, the vault and the generation of a case.
fn vault_key_wrap_parts(case: &Value) -> (IdentityKeyPair, AccountWrapKey, VaultContext, u32) {
    let account = IdentityKeyPair::from_secret_bytes(
        &array(case, "account_x25519_seed"),
        &array(case, "account_ed25519_seed"),
    );
    let ctx = VaultContext {
        account: AccountId::from_bytes(array(case, "account_id")),
        vault: VaultId::from_bytes(array(case, "vault_id")),
    };
    let wrap_key = AccountWrapKey::derive(&account, ctx.account);
    let generation = u32::try_from(number(case, "generation")).expect("u32 generation");
    (account, wrap_key, ctx, generation)
}

fn vault_key_wrap_compute(case: &Value) -> Value {
    let (account, wrap_key, ctx, generation) = vault_key_wrap_parts(case);
    let blob = wrap::wrap_owner_vault_key_with_nonce(
        &wrap_key,
        &ctx,
        generation,
        &VaultKey::from_bytes(array(case, "vault_key")),
        &array(case, "nonce"),
    );
    let signature = wrap::sign_owner_vault_key(&account, &ctx, generation, &blob).expect("signs");
    let generation_be = generation.to_be_bytes();
    let message = sign::signed_message(
        wrap::LABEL_SIG_VAULT_KEY_V2,
        &[
            ctx.account.as_bytes(),
            ctx.vault.as_bytes(),
            &generation_be,
            &blob,
        ],
    )
    .expect("message");
    let mut info = encoding::Tuple::new(keys::LABEL_ACCOUNT_WRAP);
    info.push(ctx.account.as_bytes());
    let other_account = VaultContext {
        account: AccountId::from_bytes(array(case, "other_account_id")),
        ..ctx
    };
    let other_vault = VaultContext {
        vault: VaultId::from_bytes(array(case, "other_vault_id")),
        ..ctx
    };
    let other_generation = generation ^ 1;
    let open = |key: &AccountWrapKey, ctx: &VaultContext, generation: u32, blob: &[u8]| {
        outcome(wrap::open_owner_vault_key(key, ctx, generation, blob).map(drop))
    };
    let changed = |at: usize, to: u8| {
        let mut b = blob.clone();
        b[at] = to;
        b
    };
    let flipped = |at: usize| changed(at, blob[at] ^ 1);
    let verify = |ctx: &VaultContext, generation: u32, blob: &[u8]| {
        outcome(wrap::verify_owner_vault_key(
            account.public(),
            ctx,
            generation,
            blob,
            &signature,
        ))
    };
    json!({
        "wrap_key_info": hx(info.as_bytes()),
        "wrap_key": hx(wrap_key.secret_bytes()),
        "aad": hx(&aad(
            &Kind::VaultKeyWrap.header(),
            &wrap::vault_key_tuple(&ctx, generation),
        )),
        "wrapped": hx(&blob),
        "signed_message": hx(&message),
        "signature": hx(&signature.to_bytes()),
        "open_other_generation": open(&wrap_key, &ctx, other_generation, &blob),
        "open_other_account": open(
            &AccountWrapKey::derive(&account, other_account.account),
            &other_account,
            generation,
            &blob,
        ),
        "open_other_vault": open(&wrap_key, &other_vault, generation, &blob),
        "open_kind_changed": open(&wrap_key, &ctx, generation, &changed(1, Kind::ProjectKeyWrap as u8)),
        "open_version_2": open(&wrap_key, &ctx, generation, &changed(0, 0x02)),
        "open_nonce_flipped": open(&wrap_key, &ctx, generation, &flipped(2)),
        "open_ciphertext_flipped": open(&wrap_key, &ctx, generation, &flipped(30)),
        "open_tag_flipped": open(&wrap_key, &ctx, generation, &flipped(73)),
        "open_truncated": open(&wrap_key, &ctx, generation, &blob[..73]),
        "verify_other_generation": verify(&ctx, other_generation, &blob),
        "verify_other_account": verify(&other_account, generation, &blob),
        "verify_other_vault": verify(&other_vault, generation, &blob),
        "verify_version_2": verify(&ctx, generation, &changed(0, 0x02)),
        "verify_as_v1_signature": outcome(sign::verify(
            account.public(),
            share::LABEL_VAULT_KEY_SIGNATURE,
            &[ctx.account.as_bytes(), ctx.vault.as_bytes(), &blob],
            &signature,
        )),
    })
}

fn vault_key_wrap_check(case: &Value) {
    let (account, wrap_key, ctx, generation) = vault_key_wrap_parts(case);
    let blob = bytes(case, "wrapped");
    let key = wrap::open_owner_vault_key(&wrap_key, &ctx, generation, &blob).expect("opens");
    assert_eq!(key.secret_bytes(), &array::<32>(case, "vault_key"));
    assert_eq!(
        wrap::verify_owner_vault_key(
            account.public(),
            &ctx,
            generation,
            &blob,
            &sign::Signature::from_bytes(array(case, "signature")),
        ),
        Ok(())
    );
}

// ------------------------------------------------- v2 HPKE suite (X-Wing) --
//
// `hpke`'s own known answers pair X-Wing with TurboSHAKE128, not with
// Klav's HKDF-SHA256 (ADR 0057 §7). So every blob below is also rebuilt
// without `hpke`'s key schedule or AEAD: X-Wing's shared secret, RFC 9180
// §5.1's schedule written out with `hkdf`, and ChaCha20-Poly1305 from
// `chacha20poly1305`. `scripts/dev/xcheck-hpke-xwing.py` checks the same
// file with independent code (ML-KEM-768 from kyber-py, X25519 in Python,
// OpenSSL's ChaCha20-Poly1305).

/// The X-Wing that accepts a non-contributory X25519 share: only to build
/// the blob `XWingRejectNonContrib` must refuse.
type XWingAccepting = hpke::kem::XWing;

/// RFC 9180 §5.1's key schedule, mode `base`, for the v2 suite: `(key,
/// base_nonce)`.
fn rfc9180_base_schedule_v2(shared_secret: &[u8], info: &[u8]) -> ([u8; 32], [u8; 12]) {
    use hkdf::Hkdf;
    let suite_id = [
        b"HPKE".as_slice(),
        &v2::KEM_ID_V2.to_be_bytes(),
        &v2::KDF_ID_V2.to_be_bytes(),
        &v2::AEAD_ID_V2.to_be_bytes(),
    ]
    .concat();
    let labeled = |label: &str, rest: &[u8]| {
        [b"HPKE-v1".as_slice(), &suite_id, label.as_bytes(), rest].concat()
    };
    let extract = |salt: &[u8], label: &str, ikm: &[u8]| {
        Hkdf::<Sha256>::extract(Some(salt), &labeled(label, ikm)).0
    };
    let expand = |prk: &[u8], label: &str, context: &[u8], out: &mut [u8]| {
        let len = u16::try_from(out.len()).expect("short").to_be_bytes();
        Hkdf::<Sha256>::from_prk(prk)
            .expect("a SHA-256 PRK")
            .expand(&[len.as_slice(), &labeled(label, context)].concat(), out)
            .expect("a valid length");
    };
    let psk_id_hash = extract(b"", "psk_id_hash", b"");
    let info_hash = extract(b"", "info_hash", info);
    let context = [[0u8].as_slice(), &psk_id_hash, &info_hash].concat();
    let secret = extract(shared_secret, "secret", b"");
    let mut key = [0u8; 32];
    let mut base_nonce = [0u8; 12];
    expand(&secret, "key", &context, &mut key);
    expand(&secret, "base_nonce", &context, &mut base_nonce);
    (key, base_nonce)
}

fn chacha20poly1305_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    chacha20poly1305::ChaCha20Poly1305::new(&(*key).into())
        .encrypt(
            &(*nonce).into(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("seals")
}

/// X-Wing's shared secret for `enc` with the key of `seed`, rejecting a
/// non-contributory share.
fn xwing_shared_secret(seed: &[u8; 32], enc: &[u8]) -> Result<Vec<u8>, hpke::HpkeError> {
    use hpke::{Deserializable, Kem};
    let sk = <v2::XWingKem as Kem>::PrivateKey::from_bytes(seed)?;
    let enc = <v2::XWingKem as Kem>::EncappedKey::from_bytes(enc)?;
    v2::XWingKem::decap(&sk, None, &enc).map(|ss| ss.0.to_vec())
}

/// The same, accepting a non-contributory share.
fn xwing_shared_secret_accepting(seed: &[u8; 32], enc: &[u8]) -> Vec<u8> {
    use hpke::{Deserializable, Kem};
    let sk = <XWingAccepting as Kem>::PrivateKey::from_bytes(seed).expect("32 bytes");
    let enc = <XWingAccepting as Kem>::EncappedKey::from_bytes(enc).expect("1120 bytes");
    XWingAccepting::decap(&sk, None, &enc)
        .expect("accepts")
        .0
        .to_vec()
}

/// The cross-check of a v2 blob sealed to the key of `seed`: X-Wing's
/// shared secret, RFC 9180's schedule and ChaCha20-Poly1305 rebuild its
/// ciphertext byte for byte, with `aad = header`.
fn xwing_cross_check(seed: &[u8; 32], blob: &[u8], info: &[u8], plaintext: &[u8]) -> Value {
    let (header, rest) = blob.split_at(2);
    let (enc, ciphertext) = rest.split_at(v2::XWING_ENC_LEN);
    let shared_secret = xwing_shared_secret(seed, enc).expect("contributory");
    let (key, base_nonce) = rfc9180_base_schedule_v2(&shared_secret, info);
    assert_eq!(
        chacha20poly1305_seal(&key, &base_nonce, header, plaintext),
        ciphertext,
        "the v2 suite is X-Wing + RFC 9180 HKDF-SHA256 + ChaCha20-Poly1305"
    );
    json!({
        "shared_secret": hx(&shared_secret),
        "key": hx(&key),
        "base_nonce": hx(&base_nonce),
    })
}

/// The answers every v2 blob gives to tampering, through its own opener.
fn v2_tamper_outcomes(blob: &[u8], open: &dyn Fn(&[u8]) -> Result<(), CryptoError>) -> Value {
    let changed = |at: usize, to: u8| {
        let mut b = blob.to_vec();
        b[at] = to;
        b
    };
    let flipped = |at: usize| changed(at, blob[at] ^ 1);
    let last = blob.len() - 1;
    json!({
        "open_version_1": outcome(open(&changed(0, encoding::FORMAT_VERSION_V1))),
        "open_version_3": outcome(open(&changed(0, 0x03))),
        "open_kind_changed": outcome(open(&changed(1, 0x24))),
        "open_mlkem_ciphertext_flipped": outcome(open(&flipped(2 + 10))),
        "open_x25519_share_flipped": outcome(open(&flipped(2 + 1088 + 5))),
        "open_ciphertext_flipped": outcome(open(&flipped(2 + v2::XWING_ENC_LEN))),
        "open_tag_flipped": outcome(open(&flipped(last))),
        "open_truncated": outcome(open(&blob[..last])),
        "open_header_only": outcome(open(&blob[..2])),
    })
}

/// Whether the header is the AAD: the same blob, opened with the v1 header
/// as AAD, fails.
fn v2_aad_is_header(seed: &[u8; 32], blob: &[u8], info: &[u8]) -> String {
    let recipient = v2::XWingKeyPair::from_seed(seed);
    let (enc, ciphertext) = blob[2..].split_at(v2::XWING_ENC_LEN);
    outcome(v2::hpke_open_v2(&recipient, enc, info, &[0x01, blob[1]], ciphertext).map(drop))
}

/// The recipient identity of a case, under `prefix`.
fn xwing_identity(case: &Value, prefix: &str) -> IdentityKeyPair {
    IdentityKeyPair::from_secret_bytes(
        &array(case, &format!("{prefix}_x25519_seed")),
        &array(case, &format!("{prefix}_ed25519_seed")),
    )
}

fn identity_seed(keys: &IdentityKeyPair) -> [u8; 32] {
    *v2::derive_kem_seed(keys).expose_secret()
}

fn hpke_xwing_inputs() -> Vec<Value> {
    let recipient = |name: &str| {
        json!({
            "name": name,
            "recipient_x25519_seed": hx(&det::<32>(&format!("xwing {name} recipient x25519"))),
            "recipient_ed25519_seed": hx(&det::<32>(&format!("xwing {name} recipient ed25519"))),
            "other_x25519_seed": hx(&det::<32>(&format!("xwing {name} other x25519"))),
            "other_ed25519_seed": hx(&det::<32>(&format!("xwing {name} other ed25519"))),
            "encapsulation_randomness": hx(&det::<64>(&format!("xwing {name} randomness"))),
        })
    };
    let ids = |name: &str| {
        json!({
            "account_id": hx(&det::<16>(&format!("xwing {name} account"))),
            "vault_id": hx(&det::<16>(&format!("xwing {name} vault"))),
            "project_id": hx(&det::<16>(&format!("xwing {name} project"))),
            "item_id": hx(&det::<16>(&format!("xwing {name} item"))),
            "other_id": hx(&det::<16>(&format!("xwing {name} other id"))),
        })
    };
    let shared_key = |name: &str| {
        with_outputs(
            &with_outputs(&recipient(name), ids(name)),
            json!({"key": hx(&det::<32>(&format!("xwing {name} key")))}),
        )
    };
    let suite = |name: &str, info: &str, aad: &[u8], plaintext: &[u8]| {
        json!({
            "name": name,
            "recipient_seed": hx(&det::<32>(&format!("xwing {name} recipient seed"))),
            "encapsulation_randomness": hx(&det::<64>(&format!("xwing {name} randomness"))),
            "info": hx(info.as_bytes()),
            "aad": hx(aad),
            "plaintext": hx(plaintext),
        })
    };
    let low_order_points = [
        // u = 0, the point of order 2 (and every scalar's product with it).
        "0000000000000000000000000000000000000000000000000000000000000000",
        // u = 1, of order 4.
        "0100000000000000000000000000000000000000000000000000000000000000",
        // A point of order 8.
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        // u = p, a non-canonical spelling of u = 0.
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];
    vec![
        json!({
            "name": "identity",
            "account_x25519_seed": hx(&det::<32>("xwing identity x25519")),
            "account_ed25519_seed": hx(&det::<32>("xwing identity ed25519")),
            "subject_id": hx(&det::<16>("xwing identity account id")),
            "other_x25519_seed": hx(&det::<32>("xwing identity other x25519")),
            "other_ed25519_seed": hx(&det::<32>("xwing identity other ed25519")),
        }),
        suite(
            "suite-base-empty-aad",
            "Ode on a Grecian Urn",
            b"",
            b"Beauty is truth, truth beauty",
        ),
        suite(
            "suite-base",
            "klav/v2 cross-check",
            b"Count-0",
            &det::<100>("xwing suite plaintext"),
        ),
        with_outputs(
            &shared_key("non-contributory"),
            json!({"low_order_points": low_order_points}),
        ),
        shared_key("shared-project-key"),
        shared_key("shared-item-key"),
        json!({
            "name": "link-payload",
            "recipient_seed": hx(&det::<32>("xwing link pk_N seed")),
            "other_seed": hx(&det::<32>("xwing link other pk_N seed")),
            "encapsulation_randomness": hx(&det::<64>("xwing link randomness")),
            "fetch_key": hx(&det::<32>("xwing link fetch key")),
            "server": "https://api.klav.dev",
            "account_id": hx(&det::<16>("xwing link account")),
            "approved_by_device_id": hx(&det::<16>("xwing link approver")),
            "device_name": "Mac de Omar",
            "email": "person@example.com",
            "secret_key": hx(&det::<16>("xwing link secret key")),
            "signature": hx(&det::<64>("xwing link signature (not checked here)")),
            "issued_at_ms": 1_800_000_000_000u64,
            "expires_at_ms": 1_800_000_300_000u64,
            "now_ms": 1_800_000_001_000u64,
        }),
        with_outputs(
            &with_outputs(&recipient("secret-request"), ids("secret-request")),
            json!({
                "agent_id": hx(&det::<16>("xwing secret-request agent")),
                "request_id": hx(&det::<16>("xwing secret-request request")),
                "plaintext": r#"{"v":1,"title":"Stripe","fields":[{"name":"api_key"}]}"#,
            }),
        ),
        json!({
            "name": "enclave-handoff",
            "joiner_seed": hx(&det::<32>("xwing hand-off joiner seed")),
            "other_seed": hx(&det::<32>("xwing hand-off other seed")),
            "encapsulation_randomness": hx(&det::<64>("xwing hand-off randomness")),
            "hosted_seed": hx(&det::<32>("xwing hand-off master seed")),
            "state": r#"{"enrollments":[]}"#,
            "holder_pcr0": hx(&det::<48>("xwing hand-off holder pcr0")),
            "joiner_pcr0": hx(&det::<48>("xwing hand-off joiner pcr0")),
            "holder_document_nonce": hx(&det::<16>("xwing hand-off holder nonce")),
            "joiner_document_nonce": hx(&det::<16>("xwing hand-off joiner nonce")),
        }),
        with_outputs(
            &with_outputs(&recipient("pg-statement"), ids("pg-statement")),
            json!({
                "agent_id": hx(&det::<16>("xwing pg-statement agent")),
                "database": "app",
                "statement": "UPDATE accounts SET plan = $1 WHERE id = $2",
                "param_formats": [0],
                "params": ["pro", null],
            }),
        ),
    ]
}

fn xwing_project_ctx(case: &Value) -> ProjectContext {
    ProjectContext {
        account: AccountId::from_bytes(array(case, "account_id")),
        vault: VaultId::from_bytes(array(case, "vault_id")),
        project: ProjectId::from_bytes(array(case, "project_id")),
    }
}

fn xwing_link_parts(
    case: &Value,
) -> (
    v2::XWingKeyPair,
    v2::DeviceLinkOfferAV2,
    device::DeviceLinkPayload,
) {
    let recipient = v2::XWingKeyPair::from_seed(&array(case, "recipient_seed"));
    let link_id =
        device::link_id_from_fetch_key(&device::FetchKey::from_bytes(array(case, "fetch_key")));
    let offer =
        v2::DeviceLinkOfferAV2::for_server(link_id, recipient.public_key(), text(case, "server"))
            .expect("offer");
    let payload = device::DeviceLinkPayload::new(
        link_id,
        text(case, "server"),
        text(case, "email").to_owned(),
        AccountId::from_bytes(array(case, "account_id")),
        SecretKey::from_bytes(array(case, "secret_key")),
        device::ApprovedBy::new(
            DeviceId::from_bytes(array(case, "approved_by_device_id")),
            text(case, "device_name").to_owned(),
        )
        .expect("name"),
        number(case, "issued_at_ms"),
        number(case, "expires_at_ms"),
        sign::Signature::from_bytes(array(case, "signature")),
    )
    .expect("payload");
    (recipient, offer, payload)
}

/// The statement of the `pg-statement` case, as owned bytes.
fn xwing_pg_parts(case: &Value) -> (Vec<i16>, Vec<Option<Vec<u8>>>) {
    let formats = case["param_formats"]
        .as_array()
        .expect("formats")
        .iter()
        .map(|f| i16::try_from(f.as_i64().expect("format")).expect("i16"))
        .collect();
    let params = case["params"]
        .as_array()
        .expect("params")
        .iter()
        .map(|p| p.as_str().map(|s| s.as_bytes().to_vec()))
        .collect();
    (formats, params)
}

fn handoff_info_v2_of(case: &Value) -> Vec<u8> {
    let mut info = encoding::Tuple::new(v2::LABEL_ENCLAVE_HANDOFF_V2);
    info.push(&bytes(case, "holder_pcr0"))
        .push(&bytes(case, "joiner_pcr0"))
        .push(&bytes(case, "holder_document_nonce"))
        .push(&bytes(case, "joiner_document_nonce"));
    info.into_bytes()
}

fn hpke_xwing_compute(case: &Value) -> Value {
    let randomness = || FixedRng(bytes(case, "encapsulation_randomness"));
    match text(case, "name") {
        "identity" => {
            let account = xwing_identity(case, "account");
            let v2 = account.v2();
            let subject = array::<16>(case, "subject_id");
            let signature = v2::sign_identity_v2(&account, &subject, v2.public()).expect("sign");
            let other = xwing_identity(case, "other").v2();
            let swapped = v2::PublicIdentityV2::new(
                Box::new(*other.public().xwing_public_key()),
                *account.public().ed25519(),
            )
            .expect("v2");
            json!({
                "x25519_sk": hx(&account.hpke_private_key_bytes()),
                "kem_seed": hx(&identity_seed(&account)),
                "xwing_public_key": hx(v2.public().xwing_public_key()),
                "public_identity_v1": hx(&account.public().encode()),
                "public_identity_v2": hx(&v2.public().encode()),
                "fingerprint_v2": hx(&v2.public().fingerprint()),
                "pairing_code_v2": v2.public().pairing_code(),
                "cross_signature_message": hx(&v2::identity_cross_sig_message(
                    &subject,
                    account.public(),
                    v2.public(),
                )),
                "cross_signature": hx(&signature.to_bytes()),
                "verify_cross_signature": outcome(v2::verify_identity_v2(
                    account.public(),
                    &subject,
                    v2.public(),
                    &signature,
                )),
                "verify_other_xwing_key": outcome(v2::verify_identity_v2(
                    account.public(),
                    &subject,
                    &swapped,
                    &signature,
                )),
            })
        }
        "suite-base-empty-aad" | "suite-base" => {
            let seed = array::<32>(case, "recipient_seed");
            let recipient = v2::XWingKeyPair::from_seed(&seed);
            let (info, aad, plaintext) = (
                bytes(case, "info"),
                bytes(case, "aad"),
                bytes(case, "plaintext"),
            );
            let (enc, ciphertext) = v2::hpke_seal_v2(
                recipient.public_key(),
                &info,
                &aad,
                &plaintext,
                &mut randomness(),
            )
            .expect("seals");
            let shared_secret = xwing_shared_secret(&seed, &enc).expect("contributory");
            let (key, base_nonce) = rfc9180_base_schedule_v2(&shared_secret, &info);
            assert_eq!(
                chacha20poly1305_seal(&key, &base_nonce, &aad, &plaintext),
                ciphertext
            );
            json!({
                "kem_id": v2::KEM_ID_V2,
                "kdf_id": v2::KDF_ID_V2,
                "aead_id": v2::AEAD_ID_V2,
                "recipient_public_key": hx(recipient.public_key()),
                "enc": hx(&enc),
                "shared_secret": hx(&shared_secret),
                "key": hx(&key),
                "base_nonce": hx(&base_nonce),
                "ciphertext": hx(&ciphertext),
            })
        }
        "non-contributory" => {
            let recipient = xwing_identity(case, "recipient");
            let recipient_v2 = recipient.v2();
            let seed = identity_seed(&recipient);
            let ctx = xwing_project_ctx(case);
            let info = v2::project_info_v2(&ctx, recipient_v2.public());
            let header = Kind::SharedProjectKey.header_for(encoding::FORMAT_VERSION_V2);
            let honest = v2::seal_key_v2(
                recipient_v2.public(),
                Kind::SharedProjectKey,
                &info,
                &array(case, "key"),
                &mut randomness(),
            )
            .expect("seals");
            let points = case["low_order_points"].as_array().expect("points");
            let results: Vec<Value> = points
                .iter()
                .map(|point| {
                    let point = hex::decode(point.as_str().expect("hex")).expect("hex");
                    // The honest ML-KEM ciphertext, and a low-order X25519
                    // share in place of the sender's.
                    let mut enc = honest[2..2 + v2::XWING_ENC_LEN].to_vec();
                    enc[1088..].copy_from_slice(&point);
                    let shared_secret = xwing_shared_secret_accepting(&seed, &enc);
                    let (key, base_nonce) = rfc9180_base_schedule_v2(&shared_secret, info.as_bytes());
                    let mut blob = header.to_vec();
                    blob.extend_from_slice(&enc);
                    blob.extend_from_slice(&chacha20poly1305_seal(&key, &base_nonce, &header, &array::<32>(case, "key")));
                    json!({
                        "point": hx(&point),
                        "blob": hx(&blob),
                        "shared_secret_if_accepted": hx(&shared_secret),
                        "open_accepting_kem": outcome(open_accepting(&seed, &blob, info.as_bytes())),
                        "decap": match xwing_shared_secret(&seed, &enc) {
                            Ok(_) => "ok".to_owned(),
                            Err(hpke::HpkeError::DecapError) => "decap_error".to_owned(),
                            Err(e) => panic!("{e:?}"),
                        },
                        "open": outcome(v2::open_shared_project_key_v2(&recipient_v2, &ctx, &blob).map(drop)),
                    })
                })
                .collect();
            // Sealing to a recipient key whose X25519 half is low order.
            let seal_to_low_order: Vec<Value> = points
                .iter()
                .map(|point| {
                    let mut weak = *recipient_v2.public().xwing_public_key();
                    weak[1184..]
                        .copy_from_slice(&hex::decode(point.as_str().expect("hex")).expect("hex"));
                    let weak =
                        v2::PublicIdentityV2::new(Box::new(weak), *recipient.public().ed25519())
                            .expect("v2 identity decodes without checking X-Wing");
                    json!(outcome(
                        v2::share_project_key_v2(
                            &weak,
                            &ctx,
                            &ProjectKey::from_bytes(array(case, "key"))
                        )
                        .map(drop)
                    ))
                })
                .collect();
            json!({
                "honest_blob": hx(&honest),
                "info": hx(info.as_bytes()),
                "results": results,
                "seal_to_low_order_recipient": seal_to_low_order,
            })
        }
        "shared-project-key" | "shared-item-key" => {
            let recipient = xwing_identity(case, "recipient");
            let recipient_v2 = recipient.v2();
            let seed = identity_seed(&recipient);
            let other = xwing_identity(case, "other").v2();
            let key = array::<32>(case, "key");
            let item = text(case, "name") == "shared-item-key";
            let ctx = ItemContext {
                account: AccountId::from_bytes(array(case, "account_id")),
                vault: VaultId::from_bytes(array(case, "vault_id")),
                project: ProjectId::from_bytes(array(case, "project_id")),
                item: ItemId::from_bytes(array(case, "item_id")),
            };
            let project = ProjectContext {
                account: ctx.account,
                vault: ctx.vault,
                project: ctx.project,
            };
            let (kind, info) = if item {
                (
                    Kind::SharedItemKey,
                    v2::item_info_v2(&ctx, recipient_v2.public()),
                )
            } else {
                (
                    Kind::SharedProjectKey,
                    v2::project_info_v2(&project, recipient_v2.public()),
                )
            };
            let blob = v2::seal_key_v2(recipient_v2.public(), kind, &info, &key, &mut randomness())
                .expect("seals");
            let open = |who: &v2::IdentityKeyPairV2, ctx: &ItemContext, blob: &[u8]| {
                let project = ProjectContext {
                    account: ctx.account,
                    vault: ctx.vault,
                    project: ctx.project,
                };
                if item {
                    v2::open_shared_item_key_v2(who, ctx, blob).map(drop)
                } else {
                    v2::open_shared_project_key_v2(who, &project, blob).map(drop)
                }
            };
            let other_id = array::<16>(case, "other_id");
            let other_ctx = if item {
                ItemContext {
                    item: ItemId::from_bytes(other_id),
                    ..ctx
                }
            } else {
                ItemContext {
                    project: ProjectId::from_bytes(other_id),
                    ..ctx
                }
            };
            let mut outputs = with_outputs(
                &json!({
                    "info": hx(info.as_bytes()),
                    "blob": hx(&blob),
                    "blob_len": blob.len(),
                    "open": outcome(open(&recipient_v2, &ctx, &blob)),
                    "open_other_recipient": outcome(open(&other, &ctx, &blob)),
                    "open_other_context": outcome(open(&recipient_v2, &other_ctx, &blob)),
                    "open_other_account": outcome(open(
                        &recipient_v2,
                        &ItemContext { account: AccountId::from_bytes(other_id), ..ctx },
                        &blob,
                    )),
                    "open_as_other_kind": outcome(if item {
                        v2::open_shared_project_key_v2(&recipient_v2, &project, &blob).map(drop)
                    } else {
                        v2::open_shared_item_key_v2(&recipient_v2, &ctx, &blob).map(drop)
                    }),
                    "v1_reader": outcome(if item {
                        share::open_shared_item_key(&recipient, &ctx, &blob).map(drop)
                    } else {
                        share::open_shared_project_key(&recipient, &project, &blob).map(drop)
                    }),
                    "aad_is_header": v2_aad_is_header(&seed, &blob, info.as_bytes()),
                }),
                v2_tamper_outcomes(&blob, &|b| open(&recipient_v2, &ctx, b)),
            );
            outputs["cross_check"] = xwing_cross_check(&seed, &blob, info.as_bytes(), &key);
            outputs
        }
        "link-payload" => {
            let (recipient, offer, payload) = xwing_link_parts(case);
            let seed = array::<32>(case, "recipient_seed");
            let server = text(case, "server");
            let now = number(case, "now_ms");
            let offer_v2 = v2::DeviceLinkOfferV2::A(offer.clone());
            let info = v2::link_payload_info_v2(&offer_v2, recipient.public_key());
            let plaintext = payload.plaintext().expect("payload serializes");
            let blob = v2::seal_device_link_payload_v2_with_rng(
                &payload,
                recipient.public_key(),
                &offer_v2,
                &mut randomness(),
            )
            .expect("seals");
            let open =
                |who: &v2::XWingKeyPair, offer: &v2::DeviceLinkOfferAV2, blob: &[u8], now: u64| {
                    v2::open_device_link_payload_v2(
                        who,
                        &v2::DeviceLinkOfferV2::A(offer.clone()),
                        blob,
                        server,
                        now,
                    )
                    .map(drop)
                };
            let other = v2::XWingKeyPair::from_seed(&array(case, "other_seed"));
            let other_offer =
                v2::DeviceLinkOfferAV2::for_server(offer.link_id, other.public_key(), server)
                    .expect("offer");
            let mut outputs = with_outputs(
                &json!({
                    "pk_n": hx(recipient.public_key()),
                    "offer": hx(&offer.encode()),
                    "offer_text": offer.to_text(),
                    "offer_digest": hx(&offer.digest()),
                    "plaintext": hx(&plaintext),
                    "info": hx(info.as_bytes()),
                    "blob": hx(&blob),
                    "blob_len": blob.len(),
                    "max_blob_len": v2::MAX_LINK_PAYLOAD_V2_BLOB_LEN,
                    "open": outcome(open(&recipient, &offer, &blob, now)),
                    "open_expired": outcome(open(&recipient, &offer, &blob, number(case, "expires_at_ms"))),
                    "open_other_recipient": outcome(open(&other, &other_offer, &blob, now)),
                    "open_key_not_committed": outcome(open(&other, &offer, &blob, now)),
                    "seal_key_not_committed": outcome(
                        v2::seal_device_link_payload_v2(&payload, other.public_key(), &offer_v2).map(drop),
                    ),
                    "v1_reader": outcome(
                        device::open_device_link_payload(
                            &device::DeviceLinkKeyPair::generate(),
                            &device::DeviceLinkOffer::B(
                                device::DeviceLinkOfferB::new(offer.link_id, [0; 16], server).expect("offer"),
                            ),
                            &blob,
                            server,
                            now,
                        )
                        .map(drop),
                    ),
                    "aad_is_header": v2_aad_is_header(&seed, &blob, info.as_bytes()),
                }),
                v2_tamper_outcomes(&blob, &|b| open(&recipient, &offer, b, now)),
            );
            outputs["cross_check"] = xwing_cross_check(&seed, &blob, info.as_bytes(), &plaintext);
            outputs
        }
        "secret-request" => {
            let recipient = xwing_identity(case, "recipient");
            let recipient_v2 = recipient.v2();
            let seed = identity_seed(&recipient);
            let account_id = AccountId::from_bytes(array(case, "account_id"));
            let agent = AgentId::from_bytes(array(case, "agent_id"));
            let request = crate::ids::SecretRequestId::from_bytes(array(case, "request_id"));
            let plaintext = text(case, "plaintext").as_bytes();
            let info =
                v2::secret_request_info_v2(account_id, agent, request, recipient_v2.public());
            let blob = v2::seal_secret_request_v2_with_rng(
                recipient_v2.public(),
                account_id,
                agent,
                request,
                plaintext,
                &mut randomness(),
            )
            .expect("seals");
            let open = |who: &v2::IdentityKeyPairV2, request, blob: &[u8]| {
                v2::open_secret_request_v2(who, account_id, agent, request, blob).map(drop)
            };
            let budget = v2::MAX_SECRET_REQUEST_V2_BLOB_LEN - v2::HPKE_V2_OVERHEAD;
            let mut outputs = with_outputs(
                &json!({
                    "info": hx(info.as_bytes()),
                    "blob": hx(&blob),
                    "blob_len": blob.len(),
                    "max_blob_len": v2::MAX_SECRET_REQUEST_V2_BLOB_LEN,
                    "open": outcome(open(&recipient_v2, request, &blob)),
                    "open_other_recipient": outcome(open(&xwing_identity(case, "other").v2(), request, &blob)),
                    "open_other_request": outcome(open(
                        &recipient_v2,
                        crate::ids::SecretRequestId::from_bytes(array(case, "other_id")),
                        &blob,
                    )),
                    "seal_over_budget": outcome(
                        v2::seal_secret_request_v2(recipient_v2.public(), account_id, agent, request, &vec![b'x'; budget + 1])
                            .map(drop),
                    ),
                    "seal_empty": outcome(
                        v2::seal_secret_request_v2(recipient_v2.public(), account_id, agent, request, b"").map(drop),
                    ),
                    "v1_reader": outcome(
                        agent::open_secret_request(&recipient, account_id, agent, request, &blob).map(drop),
                    ),
                    "aad_is_header": v2_aad_is_header(&seed, &blob, info.as_bytes()),
                }),
                v2_tamper_outcomes(&blob, &|b| open(&recipient_v2, request, b)),
            );
            outputs["cross_check"] = xwing_cross_check(&seed, &blob, info.as_bytes(), plaintext);
            outputs
        }
        "enclave-handoff" => {
            let seed = array::<32>(case, "joiner_seed");
            let joiner = v2::XWingKeyPair::from_seed(&seed);
            let info = handoff_info_v2_of(case);
            let plaintext = [
                bytes(case, "hosted_seed"),
                text(case, "state").as_bytes().to_vec(),
            ]
            .concat();
            let blob = v2::seal_blob_v2(
                joiner.public_key(),
                Kind::EnclaveHandoff,
                &info,
                &plaintext,
                &mut randomness(),
            )
            .expect("seals");
            let open = |who: &v2::XWingKeyPair, info: &[u8], blob: &[u8]| {
                v2::open_blob_v2(
                    who,
                    Kind::EnclaveHandoff,
                    info,
                    blob,
                    v2::HANDOFF_V2_OVERHEAD,
                    usize::MAX,
                    "hand-off v2 length",
                )
                .map(drop)
            };
            let mut other_info = case.clone();
            other_info["joiner_pcr0"] = hx(&det::<48>("xwing hand-off other pcr0"));
            let mut outputs = with_outputs(
                &json!({
                    "xwing_ek": hx(joiner.public_key()),
                    "commitment": hx(&v2::handoff_key_commitment_v2(joiner.public_key())),
                    "plaintext": hx(&plaintext),
                    "info": hx(&info),
                    "blob": hx(&blob),
                    "blob_len": blob.len(),
                    "open": outcome(open(&joiner, &info, &blob)),
                    "open_other_recipient": outcome(open(
                        &v2::XWingKeyPair::from_seed(&array(case, "other_seed")),
                        &info,
                        &blob,
                    )),
                    "open_other_joiner_pcr0": outcome(open(&joiner, &handoff_info_v2_of(&other_info), &blob)),
                    "aad_is_header": v2_aad_is_header(&seed, &blob, &info),
                }),
                v2_tamper_outcomes(&blob, &|b| open(&joiner, &info, b)),
            );
            outputs["cross_check"] = xwing_cross_check(&seed, &blob, &info, &plaintext);
            outputs
        }
        "pg-statement" => {
            let recipient = xwing_identity(case, "recipient");
            let recipient_v2 = recipient.v2();
            let seed = identity_seed(&recipient);
            let account_id = AccountId::from_bytes(array(case, "account_id"));
            let agent = AgentId::from_bytes(array(case, "agent_id"));
            let item = ItemId::from_bytes(array(case, "item_id"));
            let (formats, params) = xwing_pg_parts(case);
            let params: Vec<Option<&[u8]>> = params.iter().map(|p| p.as_deref()).collect();
            let statement = super::pg::PgStatement {
                database: text(case, "database"),
                statement: text(case, "statement").as_bytes(),
                param_formats: &formats,
                params: &params,
            };
            let plaintext = statement.plaintext().expect("valid statement");
            let info = v2::pg_statement_info_v2(account_id, agent, item, recipient_v2.public());
            let blob = v2::seal_pg_statement_v2_with_rng(
                recipient_v2.public(),
                account_id,
                agent,
                item,
                &statement,
                &mut randomness(),
            )
            .expect("seals");
            let open = |who: &v2::IdentityKeyPairV2, item: ItemId, blob: &[u8]| {
                v2::open_pg_statement_v2(who, account_id, agent, item, blob).map(drop)
            };
            let opened = v2::open_pg_statement_v2(&recipient_v2, account_id, agent, item, &blob)
                .expect("opens");
            let mut outputs = with_outputs(
                &json!({
                    "plaintext": hx(&plaintext),
                    "info": hx(info.as_bytes()),
                    "blob": hx(&blob),
                    "blob_len": blob.len(),
                    "open": outcome(open(&recipient_v2, item, &blob)),
                    "opened_pg_sql": hx(&opened.digest(agent, item).expect("digest")),
                    "pg_sql": hx(&statement.digest(agent, item).expect("digest")),
                    "open_other_recipient": outcome(open(&xwing_identity(case, "other").v2(), item, &blob)),
                    "open_other_item": outcome(open(&recipient_v2, ItemId::from_bytes(array(case, "other_id")), &blob)),
                    "v1_reader": outcome(
                        super::pg::open_pg_statement(&recipient, account_id, agent, item, &blob).map(drop),
                    ),
                    "aad_is_header": v2_aad_is_header(&seed, &blob, info.as_bytes()),
                }),
                v2_tamper_outcomes(&blob, &|b| open(&recipient_v2, item, b)),
            );
            outputs["cross_check"] = xwing_cross_check(&seed, &blob, info.as_bytes(), &plaintext);
            outputs
        }
        other => panic!("unknown hpke-xwing case {other}"),
    }
}

/// Opens a v2 blob with the X-Wing that accepts non-contributory shares.
fn open_accepting(seed: &[u8; 32], blob: &[u8], info: &[u8]) -> Result<(), CryptoError> {
    use hpke::{Deserializable, Kem, OpModeR};
    let sk = <XWingAccepting as Kem>::PrivateKey::from_bytes(seed).expect("32 bytes");
    let (enc, ciphertext) = blob[2..].split_at(v2::XWING_ENC_LEN);
    let enc = <XWingAccepting as Kem>::EncappedKey::from_bytes(enc).expect("1120 bytes");
    hpke::single_shot_open::<hpke::aead::ChaCha20Poly1305, hpke::kdf::HkdfSha256, XWingAccepting>(
        &OpModeR::Base,
        &sk,
        &enc,
        info,
        ciphertext,
        &blob[..2],
    )
    .map(drop)
    .map_err(|_| CryptoError::Decryption)
}

fn hpke_xwing_check(case: &Value) {
    match text(case, "name") {
        "identity" => {
            let account = xwing_identity(case, "account");
            let decoded =
                v2::PublicIdentityV2::decode(&bytes(case, "public_identity_v2")).expect("decodes");
            assert_eq!(&decoded, account.v2().public());
            assert_eq!(
                v2::verify_identity_v2(
                    account.public(),
                    &array(case, "subject_id"),
                    &decoded,
                    &sign::Signature::from_bytes(array(case, "cross_signature")),
                ),
                Ok(())
            );
        }
        "suite-base-empty-aad" | "suite-base" => {
            let recipient = v2::XWingKeyPair::from_seed(&array(case, "recipient_seed"));
            let opened = v2::hpke_open_v2(
                &recipient,
                &bytes(case, "enc"),
                &bytes(case, "info"),
                &bytes(case, "aad"),
                &bytes(case, "ciphertext"),
            )
            .expect("opens");
            assert_eq!(*opened, bytes(case, "plaintext"));
        }
        "shared-project-key" | "shared-item-key" | "link-payload" | "secret-request"
        | "enclave-handoff" | "pg-statement" => {
            let seed: [u8; 32] = match text(case, "name") {
                "link-payload" => array(case, "recipient_seed"),
                "enclave-handoff" => array(case, "joiner_seed"),
                _ => identity_seed(&xwing_identity(case, "recipient")),
            };
            let plaintext = match text(case, "name") {
                "shared-project-key" | "shared-item-key" => bytes(case, "key"),
                "secret-request" => text(case, "plaintext").as_bytes().to_vec(),
                _ => bytes(case, "plaintext"),
            };
            assert_eq!(
                xwing_cross_check(
                    &seed,
                    &bytes(case, "blob"),
                    &bytes(case, "info"),
                    &plaintext
                ),
                case["cross_check"]
            );
            #[cfg(feature = "nitro-attestation")]
            if text(case, "name") == "enclave-handoff" {
                hpke_xwing_check_nitro(case);
            }
        }
        _ => {}
    }
}

/// With `nitro-attestation`, the hand-off of the vectors is exactly what
/// `nitro::seal_handoff_v2` seals and `nitro::open_handoff_v2` opens.
#[cfg(feature = "nitro-attestation")]
fn hpke_xwing_check_nitro(case: &Value) {
    use crate::nitro;
    let joiner = v2::XWingKeyPair::from_seed(&array(case, "joiner_seed"));
    let info = nitro::handoff_info_v2(
        &array(case, "holder_pcr0"),
        &array(case, "joiner_pcr0"),
        &bytes(case, "holder_document_nonce"),
        &bytes(case, "joiner_document_nonce"),
    );
    assert_eq!(hx(&info), case["info"]);
    let blob = nitro::seal_handoff_v2_with_rng(
        &nitro::HostedSeed::from_bytes(&array(case, "hosted_seed")),
        text(case, "state").as_bytes(),
        &bytes(case, "commitment"),
        joiner.public_key(),
        &info,
        &mut FixedRng(bytes(case, "encapsulation_randomness")),
    )
    .expect("seals");
    assert_eq!(hx(&blob), case["blob"]);
    let (seed, state) = nitro::open_handoff_v2(&joiner, &blob, &info).expect("opens");
    assert_eq!(hx(seed.expose()), case["hosted_seed"]);
    assert_eq!(state.as_slice(), text(case, "state").as_bytes());
}

// --------------------------------------------------------- device-link v2 --

/// The two v2 device links of ADR 0057 §4.1 (layer 09): mode A with its
/// `KD2-` commitment and mode B with the 1216-byte key posted to the
/// server, each with real X-Wing keys, the words, the `klav/v2/sig/
/// device-link` signature, the sealed `0x22` and the rejections.
fn device_link_v2_inputs() -> Vec<Value> {
    let common = |name: &str, mode: &str| {
        json!({
            "name": name,
            "mode": mode,
            "account_x25519_seed": hx(&det::<32>(&format!("link v2 {mode} account x25519"))),
            "account_ed25519_seed": hx(&det::<32>(&format!("link v2 {mode} account ed25519"))),
            "pk_n_seed": hx(&det::<32>(&format!("link v2 {mode} pk_N seed"))),
            "other_seed": hx(&det::<32>(&format!("link v2 {mode} other pk_N seed"))),
            "encapsulation_randomness": hx(&det::<64>(&format!("link v2 {mode} randomness"))),
            "account_id": hx(&det::<16>(&format!("link v2 {mode} account"))),
            "approved_by_device_id": hx(&det::<16>(&format!("link v2 {mode} approver"))),
            "device_name": "Mac de Omar",
            "email": "person@example.com",
            "secret_key": hx(&det::<16>(&format!("link v2 {mode} secret key"))),
            "issued_at_ms": 1_800_000_000_000u64,
            "expires_at_ms": 1_800_000_300_000u64,
            "now_ms": 1_800_000_001_000u64,
        })
    };
    vec![
        with_outputs(
            &common("link-a-v2", "a"),
            json!({
                "fetch_key": hx(&det::<32>("link v2 a fetch key")),
                "server": "https://api.klav.dev",
            }),
        ),
        with_outputs(
            &common("link-b-v2", "b"),
            json!({
                "link_id": hx(&det::<16>("link v2 b link id")),
                "qr_nonce": hx(&det::<16>("link v2 b qr nonce")),
                "server": "https://klav.example.com/base",
            }),
        ),
    ]
}

/// A case's v2 offer and the new device's key.
fn device_link_v2_offer(case: &Value) -> (v2::XWingKeyPair, v2::DeviceLinkOfferV2) {
    let recipient = v2::XWingKeyPair::from_seed(&array(case, "pk_n_seed"));
    let server = text(case, "server");
    let offer = if text(case, "mode") == "a" {
        let link_id =
            device::link_id_from_fetch_key(&device::FetchKey::from_bytes(array(case, "fetch_key")));
        v2::DeviceLinkOfferV2::A(
            v2::DeviceLinkOfferAV2::for_server(link_id, recipient.public_key(), server)
                .expect("offer"),
        )
    } else {
        v2::DeviceLinkOfferV2::B(
            device::DeviceLinkOfferB::new(
                device::LinkId::from_bytes(array(case, "link_id")),
                array(case, "qr_nonce"),
                server,
            )
            .expect("offer"),
        )
    };
    (recipient, offer)
}

/// The package of a case, signed with the account's identity for `link_id`
/// and `pk_n`.
fn device_link_v2_payload(
    case: &Value,
    account: &IdentityKeyPair,
    link_id: device::LinkId,
    pk_n: &[u8; v2::XWING_PUBLIC_KEY_LEN],
) -> (sign::Signature, device::DeviceLinkPayload) {
    let account_id = AccountId::from_bytes(array(case, "account_id"));
    let approver = DeviceId::from_bytes(array(case, "approved_by_device_id"));
    let signature = v2::sign_device_link_v2(
        account,
        account_id,
        link_id,
        pk_n,
        approver,
        text(case, "server"),
        number(case, "issued_at_ms"),
    )
    .expect("signs");
    let payload = device::DeviceLinkPayload::new(
        link_id,
        text(case, "server"),
        text(case, "email").to_owned(),
        account_id,
        SecretKey::from_bytes(array(case, "secret_key")),
        device::ApprovedBy::new(approver, text(case, "device_name").to_owned()).expect("name"),
        number(case, "issued_at_ms"),
        number(case, "expires_at_ms"),
        signature,
    )
    .expect("payload");
    (signature, payload)
}

fn device_link_v2_compute(case: &Value) -> Value {
    let account = pqc_account(case);
    let (recipient, offer) = device_link_v2_offer(case);
    let other = v2::XWingKeyPair::from_seed(&array(case, "other_seed"));
    let pk_n = recipient.public_key();
    let server = text(case, "server");
    let now = number(case, "now_ms");
    let link_id = offer.link_id();
    let account_id = AccountId::from_bytes(array(case, "account_id"));
    let approver = DeviceId::from_bytes(array(case, "approved_by_device_id"));
    let issued = number(case, "issued_at_ms");
    let (signature, payload) = device_link_v2_payload(case, &account, link_id, pk_n);
    let info = v2::link_payload_info_v2(&offer, pk_n);
    let plaintext = payload.plaintext().expect("payload serializes");
    let blob = v2::seal_device_link_payload_v2_with_rng(
        &payload,
        pk_n,
        &offer,
        &mut FixedRng(bytes(case, "encapsulation_randomness")),
    )
    .expect("seals");
    let open = |who: &v2::XWingKeyPair,
                offer: &v2::DeviceLinkOfferV2,
                blob: &[u8],
                server: &str,
                now: u64| {
        v2::open_device_link_payload_v2(who, offer, blob, server, now).map(drop)
    };
    let verify = |pk: &[u8; v2::XWING_PUBLIC_KEY_LEN], link: device::LinkId| {
        v2::verify_device_link_v2(
            account.public(),
            account_id,
            link,
            pk,
            approver,
            server,
            issued,
            &signature,
        )
    };
    let with_version = |version: u8| {
        let mut b = offer.encode();
        b[0] = version;
        outcome(v2::DeviceLinkOfferV2::decode(&b).map(drop))
    };
    // The same slot under another `link_id`: what a server that moved the
    // package to another slot would hand over.
    let other_link = device::LinkId::from_bytes(det("link v2 other link id"));
    let other_link_offer = match &offer {
        v2::DeviceLinkOfferV2::A(a) => v2::DeviceLinkOfferV2::A(v2::DeviceLinkOfferAV2 {
            link_id: other_link,
            ..a.clone()
        }),
        v2::DeviceLinkOfferV2::B(b) => v2::DeviceLinkOfferV2::B(device::DeviceLinkOfferB {
            link_id: other_link,
            ..b.clone()
        }),
    };
    let (_, other_link_payload) = device_link_v2_payload(case, &account, other_link, pk_n);
    let mut future_text = offer.to_qr_text();
    future_text.replace_range(..3, "KD3");
    let mut outputs = with_outputs(
        &json!({
            "link_id": hx(link_id.as_bytes()),
            "pk_n": hx(pk_n),
            "offer": hx(&offer.encode()),
            "offer_qr_text": offer.to_qr_text(),
            "offer_text": offer.to_text(),
            "offer_digest": hx(&offer.digest()),
            "words_digest": hx(&v2::link_words_digest_v2(&offer, pk_n)),
            "words": v2::link_verification_code_v2(&offer, pk_n),
            "words_other_pk_n": v2::link_verification_code_v2(&offer, other.public_key()),
            "signature_message": hx(&v2::device_link_signature_message_v2(
                account_id, link_id, pk_n, approver, server, issued,
            ).expect("message")),
            "signature": hx(&signature.to_bytes()),
            "plaintext": hx(&plaintext),
            "info": hx(info.as_bytes()),
            "blob": hx(&blob),
            "blob_len": blob.len(),
            "max_blob_len": v2::MAX_LINK_PAYLOAD_V2_BLOB_LEN,
            "open": outcome(open(&recipient, &offer, &blob, server, now)),
            "verify_signature": outcome(verify(pk_n, link_id)),
            "verify_signature_other_pk_n": outcome(verify(other.public_key(), link_id)),
            "verify_signature_other_link_id": outcome(verify(pk_n, other_link)),
            "check_pk_n": outcome(offer.check_pk_n(pk_n)),
            "check_other_pk_n": outcome(offer.check_pk_n(other.public_key())),
            "seal_other_pk_n": outcome(
                v2::seal_device_link_payload_v2(&payload, other.public_key(), &offer).map(drop),
            ),
            "open_other_pk_n": outcome(open(&other, &offer, &blob, server, now)),
            "seal_other_link_id": outcome(
                v2::seal_device_link_payload_v2(&other_link_payload, pk_n, &offer).map(drop),
            ),
            "open_other_link_id": outcome(open(&recipient, &other_link_offer, &blob, server, now)),
            "open_other_server": outcome(open(&recipient, &offer, &blob, "https://evil.example", now)),
            "open_expired": outcome(open(&recipient, &offer, &blob, server, number(case, "expires_at_ms"))),
            "offer_version_0": with_version(0x00),
            "offer_version_1": with_version(0x01),
            "offer_version_3": with_version(0x03),
            "v1_reader_on_offer_text": outcome(device::DeviceLinkOffer::parse(&offer.to_text()).map(drop)),
            "any_reader_on_offer_text": outcome(
                v2::AnyDeviceLinkOffer::parse(&offer.to_text()).map(|any| assert_eq!(any.version(), 2)),
            ),
            "any_reader_on_kd3_text": outcome(v2::AnyDeviceLinkOffer::parse(&future_text).map(drop)),
            "v1_reader_on_blob": outcome(
                device::open_device_link_payload(
                    &device::DeviceLinkKeyPair::generate(),
                    &device::DeviceLinkOffer::B(
                        device::DeviceLinkOfferB::new(link_id, [0; 16], server).expect("offer"),
                    ),
                    &blob,
                    server,
                    now,
                )
                .map(drop),
            ),
        }),
        v2_tamper_outcomes(&blob, &|b| open(&recipient, &offer, b, server, now)),
    );
    if let v2::DeviceLinkOfferV2::A(a) = &offer {
        outputs["commitment"] = hx(&a.commitment);
        outputs["server_hash"] = hx(&a.server_hash);
    }
    outputs["cross_check"] = xwing_cross_check(
        &array(case, "pk_n_seed"),
        &blob,
        info.as_bytes(),
        &plaintext,
    );
    outputs
}

fn device_link_v2_check(case: &Value) {
    let account = pqc_account(case);
    let recipient = v2::XWingKeyPair::from_seed(&array(case, "pk_n_seed"));
    let offer = v2::DeviceLinkOfferV2::parse(text(case, "offer_text")).expect("parses");
    assert_eq!(offer.encode(), bytes(case, "offer"));
    assert_eq!(
        v2::DeviceLinkOfferV2::parse(text(case, "offer_qr_text")).expect("parses"),
        offer
    );
    assert_ne!(case["words"], case["words_other_pk_n"]);
    assert!(v2::link_verification_code_matches_v2(
        &offer,
        recipient.public_key(),
        &text(case, "words").to_uppercase().replace(' ', "-"),
    ));
    let opened = v2::open_device_link_payload_v2(
        &recipient,
        &offer,
        &bytes(case, "blob"),
        text(case, "server"),
        number(case, "now_ms"),
    )
    .expect("opens");
    assert_eq!(opened.email(), text(case, "email"));
    assert_eq!(opened.link_id(), offer.link_id());
    v2::verify_device_link_payload_v2(&opened, account.public(), recipient.public_key())
        .expect("the package's signature verifies");
    let key = v2::DeviceLinkPublicKey::from_bytes(recipient.public_key()).expect("1216 bytes");
    assert_eq!(key.version(), 2);
    v2::verify_device_link_any(
        account.public(),
        opened.account_id(),
        opened.link_id(),
        &key,
        opened.approved_by().device_id(),
        opened.server(),
        opened.issued_at_ms(),
        &opened.signature(),
    )
    .expect("the dual verifier reads v2");
    assert_eq!(
        v2::device_link_signature_message_any(
            opened.account_id(),
            opened.link_id(),
            &key,
            opened.approved_by().device_id(),
            opened.server(),
            opened.issued_at_ms(),
        )
        .expect("message"),
        bytes(case, "signature_message")
    );
    assert_eq!(
        xwing_cross_check(
            &array(case, "pk_n_seed"),
            &bytes(case, "blob"),
            &bytes(case, "info"),
            &bytes(case, "plaintext"),
        ),
        case["cross_check"]
    );
}

// ------------------------------------------------------------------ driver --

fn files() -> Vec<VectorFile> {
    vec![
        VectorFile {
            name: "secret-key",
            description: "Secret Key: checksum y forma de texto",
            spec: "§4.2",
            inputs: secret_key_inputs,
            compute: secret_key_compute,
            check: secret_key_check,
        },
        VectorFile {
            name: "tunnel-grant",
            description: "WebSocket tunnels (ADR 0052): tunnel hosts and how they match, how a handshake is evaluated (upgrades), and a signed grant v: 5 with a tunnel profile",
            spec: "§13.4",
            inputs: tunnel_inputs,
            compute: tunnel_compute,
            check: tunnel_check,
        },
        VectorFile {
            name: "pg-proxy",
            description: "Postgres proxy (ADR 0052 Part 2): SCRAM-SHA-256 with RFC 7677's exchange, SCRAM-SHA-256-PLUS and Klav's iteration cap, the pg_sql digest, a sealed statement (0x29), and how SQL classes are evaluated",
            spec: "§13.17",
            inputs: pg_inputs,
            compute: pg_compute,
            check: pg_check,
        },
        VectorFile {
            name: "mcp-gateway",
            description: "MCP gateway (ADR 0049): local client tokens (klc1_) and their digest, the argument digest, tool patterns and how a tool call is evaluated",
            spec: "§13.16",
            inputs: mcp_inputs,
            compute: mcp_compute,
            check: mcp_check,
        },
        VectorFile {
            name: "entorno",
            description: "Environments (ADR 0032): overview and details of an environment item with a value and a reference, documents to reject, and the protected set from the person's and agents' versions",
            spec: "§7.1",
            inputs: environment_inputs,
            compute: environment_compute,
            check: environment_check,
        },
        VectorFile {
            name: "invite",
            description: "Invite codes: canonical spelling, other spellings, digest and codes to reject (ADR 0048)",
            spec: "§4.7",
            inputs: invite_inputs,
            compute: invite_compute,
            check: invite_check,
        },
        VectorFile {
            name: "kdf",
            description: "Contraseña maestra + Secret Key → KEK",
            spec: "§4.3",
            inputs: kdf_inputs,
            compute: kdf_compute,
            check: kdf_check,
        },
        VectorFile {
            name: "identidad",
            description: "Par de llaves de identidad y su sellado con la KEK",
            spec: "§6",
            inputs: identity_inputs,
            compute: identity_compute,
            check: identity_check,
        },
        VectorFile {
            name: "envoltura",
            description: "Envoltura simétrica de llaves de proyecto, elemento y adjunto",
            spec: "§5.2",
            inputs: wrap_inputs,
            compute: wrap_compute,
            check: wrap_check,
        },
        VectorFile {
            name: "elemento",
            description: "Cifrado de las secciones de un elemento",
            spec: "§7",
            inputs: item_inputs,
            compute: item_compute,
            check: item_check,
        },
        VectorFile {
            name: "dispositivo",
            description: "Añadir un dispositivo con QR (ADR 0029): ofertas A/B, palabras, firma device-link y paquetes HPKE aceptados y rechazados",
            spec: "§16",
            inputs: device_inputs,
            compute: device_compute,
            check: device_check,
        },
        VectorFile {
            name: "temporales",
            description: "Temporary items (ADR 0056): TTL parsing, expiry validation and boundaries, server/authenticated expiry consistency, and authenticated overview/details encryption with the field omitted on permanent items",
            spec: "§7.4",
            inputs: temporal_inputs,
            compute: temporal_compute,
            check: temporal_check,
        },
        VectorFile {
            name: "compartir",
            description: "Llaves de bóveda y proyecto compartidas con HPKE",
            spec: "§8",
            inputs: share_inputs,
            compute: share_compute,
            check: share_check,
        },
        VectorFile {
            name: "llave-de-boveda",
            description: "Firma de la cuenta dueña sobre su llave de bóveda compartida (ADR 0030 §1)",
            spec: "§8.3",
            inputs: vault_key_signature_inputs,
            compute: vault_key_signature_compute,
            check: vault_key_signature_check,
        },
        VectorFile {
            name: "hpke-rfc9180",
            description: "Vector oficial RFC 9180 A.2.1 para la suite de Klav",
            spec: "§8.1",
            inputs: rfc9180_inputs,
            compute: rfc9180_compute,
            check: rfc9180_check,
        },
        VectorFile {
            name: "adjunto",
            description: "Adjuntos cifrados con STREAM",
            spec: "§10",
            inputs: attachment_inputs,
            compute: attachment_compute,
            check: attachment_check,
        },
        VectorFile {
            name: "metadatos",
            description: "Metadatos de bóvedas y proyectos",
            spec: "§7.2",
            inputs: meta_inputs,
            compute: meta_compute,
            check: meta_check,
        },
        VectorFile {
            name: "registro",
            description: "Registro de contraseñas de un elemento, sellado con la llave de bóveda, e ID del proyecto de sistema",
            spec: "§7.3",
            inputs: record_inputs,
            compute: record_compute,
            check: record_check,
        },
        VectorFile {
            name: "passkey",
            description: "Passkeys: llave privada P-256 sellada con la llave de bóveda, firma ES256 (RFC 6979, DER), y el registro y la aserción WebAuthn de Klav",
            spec: "§14",
            inputs: passkey_inputs,
            compute: passkey_compute,
            check: passkey_check,
        },
        VectorFile {
            name: "local",
            description: "Llave local del dispositivo, identidad local, datos locales y cola de salida local",
            spec: "§12.2",
            inputs: local_inputs,
            compute: local_compute,
            check: local_check,
        },
        VectorFile {
            name: "llavero",
            description: "Llave local envuelta por el almacén de llaves de la plataforma (Secure Enclave)",
            spec: "§12.3",
            inputs: keystore_inputs,
            compute: keystore_compute,
            check: keystore_check,
        },
        VectorFile {
            name: "hosted-proxy-registration",
            description: "Hosted proxy (ADR 0051 §8): the mark the service key puts on an agent registration, as the server checks it with the key's Ed25519 public half",
            spec: "§15.8",
            inputs: hosted_registration_inputs,
            compute: hosted_registration_compute,
            check: hosted_registration_check,
        },
        VectorFile {
            name: "firma",
            description: "Firmas Ed25519 con separación de dominio",
            spec: "§9",
            inputs: signature_inputs,
            compute: signature_compute,
            check: signature_check,
        },
        VectorFile {
            name: "item-grant",
            description: "Per-item grant: an item key shared with HPKE (kind 0x23) and a signed version 2 grant payload that carries it",
            spec: "§8.2, §13.4",
            inputs: item_grant_inputs,
            compute: item_grant_compute,
            check: item_grant_check,
        },
        VectorFile {
            name: "sandbox-grant",
            description: "Version 3 grants: the credential proxy's, with a sandbox issuer, and the issuer's, with its sandbox proxy and no projects, each signed by the account; and the proxy's version 6 grant, whose issuer's sandboxes may request secrets (ADR 0053)",
            spec: "§13.4",
            inputs: sandbox_grant_inputs,
            compute: sandbox_grant_compute,
            check: sandbox_grant_check,
        },
        VectorFile {
            name: "sandbox-events",
            description: "The credential proxy's signed requests for a sandbox's life (sandbox.issued, sandbox.claimed, sandbox.revoked): bodies, their section 13.3 messages and signatures, and the digest of the channel key",
            spec: "§13.3, §13.7, §13.10",
            inputs: sandbox_event_inputs,
            compute: sandbox_event_compute,
            check: sandbox_event_check,
        },
        VectorFile {
            name: "sandbox-heartbeat",
            description: "The credential proxy's signed requests for a new store epoch (sandbox.store_reset) and its heartbeat: bodies, their section 13.3 messages and signatures",
            spec: "§13.3, §13.7, §13.12",
            inputs: sandbox_heartbeat_inputs,
            compute: sandbox_heartbeat_compute,
            check: sandbox_heartbeat_check,
        },
        VectorFile {
            name: "sandbox",
            description: "Sandbox package (ksb1_), the proxy pin (SHA-256 of its Ed25519 SPKI) and the digest of the one-time secret the proxy keeps",
            spec: "§13.10",
            inputs: sandbox_inputs,
            compute: sandbox_compute,
            check: sandbox_check,
        },
        VectorFile {
            name: "sandbox-revoke",
            description: "The person's revocation of sandboxes, signed by the account: one sandbox, and every sandbox of the proxy (all)",
            spec: "§13.11",
            inputs: sandbox_revoke_inputs,
            compute: sandbox_revoke_compute,
            check: sandbox_revoke_check,
        },
        VectorFile {
            name: "agent-egress",
            description: "The account-signed egress pin of an agent (ADR 0044): canonical IPv4 and IPv6 networks, mixed ordering, the empty pin removal, the 16-entry maximum, tampering and rejected non-canonical forms",
            spec: "§13.13",
            inputs: egress_inputs,
            compute: egress_compute,
            check: egress_check,
        },
        VectorFile {
            name: "secret-request",
            description: "Agent secret requests (ADR 0046): HPKE-sealed proposal blob (kind 0x25) and account-signed decisions (fulfilled in grant, fulfilled outside grant, denied), and a sandbox's request sealed by its credential proxy with a decision that attaches the new profile to that sandbox (ADR 0053), with and without the proposal naming its sandbox; and a permission request (ADR 0067), whose sealed JSON has mode \"permissions\"",
            spec: "§13.14",
            inputs: secret_request_inputs,
            compute: secret_request_compute,
            check: secret_request_check,
        },
        VectorFile {
            name: "vault-key-wrap",
            description: "The owner's vault key wrapped under the account wrap key (kind 0x09, ADR 0057 §2) at generations 0 and 1: the account wrap key derived from x25519_sk ‖ ed25519_seed and the account ID, the AAD, the 74-byte blob and the owner's klav/v2/sig/vault-key signature at its generation; and what must be refused: another generation, account or vault, a changed kind, version 2, a flipped nonce, ciphertext or tag byte, a truncated blob, and the signature read as a v1 one",
            spec: "§5.3",
            inputs: vault_key_wrap_inputs,
            compute: vault_key_wrap_compute,
            check: vault_key_wrap_check,
        },
        VectorFile {
            name: "pqc-v2-framing",
            description: "Version-2 framing of ADR 0057, without X-Wing: UnsupportedVersion on v1 readers (v2 blobs of every changed kind at their ADR sizes, a future version and blobs too short to carry one), the X-Wing seed derived from an identity, the 1250-byte v2 public identity with its fingerprint and six words, the klav/v2/sig/identity cross-signature with negative cases, the KD2- mode-A offer with its pk_N commitment, and the 34-byte Nitro hand-off key commitment. The X-Wing public keys are deterministic filler of the right length, not real keys",
            spec: "§17",
            inputs: pqc_v2_inputs,
            compute: pqc_v2_compute,
            check: pqc_v2_check,
        },
        VectorFile {
            name: "device-link-v2",
            description: "Device linking in version 2 (ADR 0057 §4.1, layer 09) with real X-Wing keys: the KD2- mode-A offer with its klav/v2/link/pk commitment and the KD2- mode-B offer, the six words over the 1216-byte pk_N (klav/v2/link/words), the klav/v2/sig/device-link account signature, and the sealed 0x22 with its info, size and cross-check outside hpke. The rejections: another pk_N (DeviceLinkMismatch in mode A, other words and a failed signature in both modes), another link_id, another server, an expired package, offer versions 0, 1 and 3, a v1 reader of the KD2- text and of the v2 blob, a KD3- text, and the tampered blob. Encapsulation randomness is fixed only here",
            spec: "§17.6",
            inputs: device_link_v2_inputs,
            compute: device_link_v2_compute,
            check: device_link_v2_check,
        },
        VectorFile {
            name: "hpke-xwing",
            description: "The version-2 HPKE suite of ADR 0057 (XWingRejectNonContrib + HKDF-SHA256 + ChaCha20-Poly1305, mode base) with real X-Wing keys: an identity's X-Wing key from its kem_seed through PrivateKey::from_bytes, its 1250-byte v2 public identity and klav/v2/sig/identity cross-signature; two suite vectors with the shared secret, key and base_nonce of RFC 9180's schedule; a non-contributory X25519 share that the accepting X-Wing opens and XWingRejectNonContrib refuses at decapsulation, and recipient keys with a low-order X25519 half that sealing refuses; and the v2 envelopes 0x21, 0x23, 0x22, 0x25, 0x28 and 0x29 with their info, sizes, AAD and the answers to tampering, another recipient, context, kind or version. Every blob is rebuilt from X-Wing's shared secret with RFC 9180's schedule and ChaCha20-Poly1305 outside hpke, and was cross-checked when generated with independent code (scripts/dev/xcheck-hpke-xwing.py). Encapsulation randomness is fixed only here",
            spec: "§17.9",
            inputs: hpke_xwing_inputs,
            compute: hpke_xwing_compute,
            check: hpke_xwing_check,
        },
        VectorFile {
            name: "agentes",
            description: "Agentes: palabras de emparejamiento, llave secreta del agente y firmas de peticiones, grants, aprobaciones, revocaciones, solicitudes de tarea y pausas",
            spec: "§13",
            inputs: agent_inputs,
            compute: agent_compute,
            check: agent_check,
        },
        VectorFile {
            name: "oauth-proxy",
            description: "OAuth2 profiles and orchestrator callers (ADR 0059): ItemKind::OAuth serialization as oauth (never o_auth) and empty urls, blob kind 0x17 token state with its exact AAD and single-field AAD rejection, the caller-attach signature tuple, accepted and refused OAuth token_bridge binding forms, and the RFC 7636 Appendix B PKCE S256 vector",
            spec: "§3.2, §13.21",
            inputs: oauth_inputs,
            compute: oauth_compute,
            check: oauth_check,
        },
        VectorFile {
            name: "bridge",
            description: "Private bridges (ADR 0058): target names and the targets digest, bridge target references, BridgeTls, the signed bridge-attach with tampered fields, the kbr1_ descriptor, the release-checksums signature, the targets.json.mac of a bridge's local targets, strict bidirectional bridge_targets isolation in the policy, a signed grant v: 7 with payloads that must be refused, each with the error it is refused with (credentialed profile with tls none, auth_none with an item, mixing items and bridge_targets, ask on bridge_targets), and Postgres through a bridge (verify-full, pinned-spki and none accepted; pinned-spki before v: 7 or off a bridge, a bad pin, cleartext, and a bridge transport next to an HTTP bridge refused), and a private bridge's own keyless grant (accepted with or without a proxy; v: 6, an item, a policy rule, or itself as its proxy refused)",
            spec: "§13.19, §13.20",
            inputs: bridge_inputs,
            compute: bridge_compute,
            check: bridge_check,
        },
    ]
}

// ------------------------------------------------------------- OAuth proxy --

/// The deterministic `v: 8` proxy grant of the OAuth vectors (ADR 0059
/// §7): the item grant plus an OAuth, caller-only profile and one
/// orchestrator caller.
fn oauth_grant_payload() -> Value {
    let base = item_grant_inputs().remove(0);
    let mut payload: Value =
        serde_json::from_str(text(&base, "grant_payload")).expect("item grant payload");
    payload["v"] = json!(8);
    payload["version"] = json!(2);
    payload["issued_at"] = json!(1_800_000_060_000_u64);
    let caller_keys = IdentityKeyPair::from_secret_bytes(
        &det::<32>("caller x25519"),
        &det::<32>("caller ed25519"),
    );
    let caller = AgentId::from_bytes(det::<16>("caller agent"));
    let profile = &mut payload["profiles"][0];
    profile.as_object_mut().expect("profile").remove("field");
    profile["oauth"] = json!({
        "grant_type": "refresh_token",
        "token_url": "https://backboard.railway.app/oauth/token",
        "token_auth_method": "client_secret_post",
        "rotating_refresh": true,
        "extra_params": {"audience": "boat"},
        "min_ttl_secs": 60,
        "max_ttl_secs": 3600
    });
    profile["caller_only"] = json!(true);
    payload["callers"] = json!([{
        "agent_id": caller.to_string(),
        "public_identity": data_encoding::BASE64URL_NOPAD.encode(&caller_keys.public().encode()),
        "label": "t3-boat-sentinel",
        "profiles": ["railway"],
        "rate_per_minute": 120
    }]);
    payload
}

/// A payload `klav-proto` refuses, one change away from `good`.
fn oauth_refusal(good: &Value, why: &str, error: &str, f: &dyn Fn(&mut Value)) -> Value {
    let mut payload = good.clone();
    f(&mut payload);
    json!({
        "why": why,
        "error": error,
        "grant_payload": serde_json::to_string(&payload).expect("json"),
    })
}

/// The private bridge of the OAuth token-endpoint vectors: deterministic,
/// valid, and serving the `internal-api` target.
fn oauth_token_bridge() -> (AgentId, Value) {
    let keys = IdentityKeyPair::from_secret_bytes(
        &det::<32>("oauth token bridge x25519"),
        &det::<32>("oauth token bridge ed25519"),
    );
    let agent = AgentId::from_bytes(det::<16>("oauth token bridge agent"));
    (
        agent,
        json!({
            "agent_id": agent.to_string(),
            "public_identity": data_encoding::BASE64URL_NOPAD.encode(&keys.public().encode()),
            "label": "home-lan",
            "targets": ["internal-api", "qwen4"],
        }),
    )
}

/// The OAuth grant with a private-IdP token endpoint bound to a signed
/// bridge target. `tls` is the JSON form of `BridgeTls`.
fn oauth_bridge_token_payload(tls: Value) -> Value {
    let mut payload = oauth_grant_payload();
    let (bridge, bridge_json) = oauth_token_bridge();
    payload["bridges"] = json!([bridge_json]);
    let oauth = &mut payload["profiles"][0]["oauth"];
    oauth["token_url"] = json!("bridge://lan/internal-api/token");
    oauth["token_bridge"] = json!({
        "bridge_agent_id": bridge.to_string(),
        "target": "internal-api",
        "tls": tls,
    });
    payload
}

fn oauth_verify_full_tls() -> Value {
    serde_json::to_value(crate::bridge::BridgeTls::VerifyFull {
        sni: "idp.internal.lan".into(),
    })
    .expect("serializes")
}

fn oauth_pinned_tls() -> Value {
    serde_json::to_value(crate::bridge::BridgeTls::PinnedSpki {
        sni: "idp.internal.lan".into(),
        spki_sha256: [7; 32],
    })
    .expect("serializes")
}

/// Accepted private-IdP forms of the OAuth grant (`verify-full` and
/// `pinned-spki`), for `klav-proto`'s format tests.
fn oauth_payload_accepted() -> Value {
    Value::Array(
        [oauth_verify_full_tls(), oauth_pinned_tls()]
            .into_iter()
            .map(|tls| {
                json!({
                    "grant_payload": serde_json::to_string(&oauth_bridge_token_payload(tls))
                        .expect("serializes"),
                })
            })
            .collect(),
    )
}

/// Payloads `klav-proto` refuses (`check_format`), each one change away
/// from [`oauth_grant_payload`].
fn oauth_payload_refusals() -> Value {
    let good = oauth_grant_payload();
    let edit = |why: &str, error: &str, f: &dyn Fn(&mut Value)| oauth_refusal(&good, why, error, f);
    let mut refusals = vec![
        edit("v8 fields at v7", "must be version 8", &|p| {
            p["v"] = json!(7);
        }),
        edit(
            "v8 without a v8 feature",
            "carries OAuth profiles or orchestrator callers",
            &|p| {
                p["profiles"][0]
                    .as_object_mut()
                    .expect("profile")
                    .remove("oauth");
                p["profiles"][0]
                    .as_object_mut()
                    .expect("profile")
                    .remove("caller_only");
                p.as_object_mut().expect("payload").remove("callers");
            },
        ),
        edit(
            "an OAuth profile with a named field",
            "never a named item field",
            &|p| {
                p["profiles"][0]["field"] = json!("refresh_token");
            },
        ),
        edit(
            "an OAuth profile as auth_none",
            "a profile without an item is auth_none",
            &|p| {
                p["profiles"][0]["auth_none"] = json!(true);
            },
        ),
        edit(
            "client_credentials without a client secret method",
            "client_credentials requires a client secret method",
            &|p| {
                p["profiles"][0]["oauth"]["grant_type"] = json!("client_credentials");
                p["profiles"][0]["oauth"]["token_auth_method"] = json!("none");
            },
        ),
        edit(
            "a userinfo token endpoint",
            "strict https:// or bridge:// endpoint",
            &|p| {
                p["profiles"][0]["oauth"]["token_url"] =
                    json!("https://user:pw@backboard.railway.app/oauth/token");
            },
        ),
        edit(
            "a reserved extra_params key",
            "invalid OAuth extra_params entry",
            &|p| {
                p["profiles"][0]["oauth"]["extra_params"]["client_secret"] = json!("x");
            },
        ),
        edit(
            "a malformed extra_params key",
            "invalid OAuth extra_params entry",
            &|p| {
                p["profiles"][0]["oauth"]["extra_params"]["bad "] = json!("x");
            },
        ),
        edit(
            "an empty extra_params value",
            "invalid OAuth extra_params entry",
            &|p| {
                p["profiles"][0]["oauth"]["extra_params"]["audience"] = json!("");
            },
        ),
        edit(
            "a caller profile not in the grant",
            "is not in this grant or appears twice",
            &|p| {
                p["callers"][0]["profiles"] = json!(["missing"]);
            },
        ),
        edit(
            "the proxy as its own caller",
            "appears twice or is the proxy itself",
            &|p| {
                p["callers"][0]["agent_id"] = p["agent_id"].clone();
            },
        ),
        edit(
            "caller_only in issuer profiles",
            "caller_only and never appears in issuers",
            &|p| {
                p["issuers"] = json!([{
                    "agent_id": AgentId::from_bytes(det::<16>("issuer agent")).to_string(),
                    "public_identity": data_encoding::BASE64URL_NOPAD.encode(
                        &IdentityKeyPair::from_secret_bytes(
                            &det::<32>("issuer x25519"),
                            &det::<32>("issuer ed25519"),
                        )
                        .public()
                        .encode()
                    ),
                    "profiles": ["railway"],
                    "max_ttl_secs": 3600,
                    "max_live": 2,
                    "secret_requests": false
                }]);
            },
        ),
    ];
    let good = oauth_bridge_token_payload(oauth_verify_full_tls());
    let edit_bridge =
        |why: &str, error: &str, f: &dyn Fn(&mut Value)| oauth_refusal(&good, why, error, f);
    refusals.extend(vec![
        edit_bridge(
            "bridge token endpoint without token_bridge",
            "requires token_bridge",
            &|p| {
                p["profiles"][0]["oauth"]
                    .as_object_mut()
                    .expect("oauth")
                    .remove("token_bridge");
            },
        ),
        edit_bridge(
            "bridge token endpoint with token_bridge TLS none",
            "never none",
            &|p| {
                p["profiles"][0]["oauth"]["token_bridge"]["tls"] = json!("none");
            },
        ),
        edit_bridge(
            "bridge token endpoint with an unknown token_bridge bridge",
            "not a target of the grant's bridges",
            &|p| {
                p["profiles"][0]["oauth"]["token_bridge"]["bridge_agent_id"] =
                    json!(AgentId::from_bytes(det::<16>("unknown oauth token bridge")).to_string());
            },
        ),
        edit_bridge(
            "https token endpoint with token_bridge",
            "never carries token_bridge",
            &|p| {
                p["profiles"][0]["oauth"]["token_url"] =
                    json!("https://backboard.railway.app/oauth/token");
            },
        ),
    ]);
    Value::Array(refusals)
}

fn oauth_inputs() -> Vec<Value> {
    vec![
        json!({"name": "item-kind"}),
        json!({
            "name": "token-state",
            "item_key": hx(&det::<32>("oauth item key")),
            "account_id": hx(&det::<16>("oauth account")),
            "vault_id": hx(&det::<16>("oauth vault")),
            "project_id": hx(&det::<16>("oauth project")),
            "item_id": hx(&det::<16>("oauth item")),
            "oauth_epoch": hx(&det::<16>("oauth epoch")),
            "seq": 41,
            "nonce": hx(&det::<24>("oauth token nonce")),
            "refresh_token": "deterministic-refresh-token",
            "rotated_at_ms": 1_796_603_600_000_u64,
            "scopes": "sandboxes:write",
        }),
        json!({
            "name": "caller-attach",
            "caller_x25519_seed": hx(&det::<32>("caller x25519")),
            "caller_ed25519_seed": hx(&det::<32>("caller ed25519")),
            "account_id": hx(&det::<16>("caller account")),
            "proxy_agent_id": hx(&det::<16>("caller proxy")),
            "caller_agent_id": hx(&det::<16>("caller agent")),
            "channel_key_digest": hx(&det::<32>("caller channel key digest")),
            "channel_name": "a1259.proxy.klav.dev",
            "at_ms": 1_800_000_123_456_u64,
            "nonce": hx(&det::<16>("caller attach nonce")),
        }),
        {
            let base = item_grant_inputs().remove(0);
            json!({
                "name": "oauth-grant",
                "account_id": base["account_id"].clone(),
                "agent_id": base["agent_id"].clone(),
                "agent_x25519_seed": base["recipient_x25519_seed"].clone(),
                "agent_ed25519_seed": base["recipient_ed25519_seed"].clone(),
                "account_x25519_seed": base["account_x25519_seed"].clone(),
                "account_ed25519_seed": base["account_ed25519_seed"].clone(),
                "grant_payload": serde_json::to_string(&oauth_grant_payload()).expect("serializes"),
                "accepted_payloads": oauth_payload_accepted(),
                "refused_payloads": oauth_payload_refusals(),
            })
        },
        json!({
            "name": "pkce-s256-rfc7636",
            "verifier": "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
        }),
    ]
}

fn oauth_token_parts(case: &Value) -> (ItemKey, ItemContext, [u8; 16], oauth::OAuthTokenState) {
    (
        ItemKey::from_bytes(array(case, "item_key")),
        item_ctx(case),
        array(case, "oauth_epoch"),
        oauth::OAuthTokenState::new(
            text(case, "refresh_token"),
            number(case, "rotated_at_ms"),
            case.get("scopes")
                .and_then(Value::as_str)
                .map(str::to_owned),
        )
        .expect("token state"),
    )
}

fn caller_attach_parts(case: &Value) -> (IdentityKeyPair, caller::CallerAttachToSign<'_>) {
    (
        IdentityKeyPair::from_secret_bytes(
            &array(case, "caller_x25519_seed"),
            &array(case, "caller_ed25519_seed"),
        ),
        caller::CallerAttachToSign {
            account: AccountId::from_bytes(array(case, "account_id")),
            proxy: AgentId::from_bytes(array(case, "proxy_agent_id")),
            caller: AgentId::from_bytes(array(case, "caller_agent_id")),
            channel_key_digest: array(case, "channel_key_digest"),
            channel_name: text(case, "channel_name"),
            at_ms: number(case, "at_ms"),
            nonce: array(case, "nonce"),
        },
    )
}

fn oauth_compute(case: &Value) -> Value {
    match text(case, "name") {
        "item-kind" => {
            let serialized =
                serde_json::to_string(&crate::model::item::ItemKind::OAuth).expect("serializes");
            let overview_rejected = serde_json::from_str::<crate::model::item::Overview>(
                r#"{"v":1,"kind":"o_auth","title":"Boat"}"#,
            )
            .is_err();
            json!({
                "serialized": serialized,
                "o_auth_rejected": overview_rejected,
                "empty_urls": true,
            })
        }
        "token-state" => {
            let (key, ctx, epoch, state) = oauth_token_parts(case);
            let nonce = array::<24>(case, "nonce");
            let blob = oauth::seal_token_state_with_nonce(
                &key,
                &ctx,
                &epoch,
                number(case, "seq"),
                &nonce,
                &state,
            )
            .expect("seals");
            // The exact plaintext bytes, in the Rust struct's field order
            // (`serde_json::Value` would sort the keys alphabetically).
            let plaintext = format!(
                r#"{{"v":1,"refresh_token":{},"rotated_at_ms":{},"scopes":{}}}"#,
                serde_json::to_string(text(case, "refresh_token")).expect("json"),
                number(case, "rotated_at_ms"),
                serde_json::to_string(text(case, "scopes")).expect("json"),
            );
            json!({
                "plaintext": plaintext,
                "aad": hx(&oauth::token_state_aad(&ctx, &epoch, number(case, "seq"))),
                "nonce": hx(&nonce),
                "ciphertext": hx(&blob),
                "aad_mismatch_fields": ["account_id", "vault_id", "project_id", "item_id", "oauth_epoch", "seq"],
            })
        }
        "oauth-grant" => sandbox_grant_compute(case),
        "caller-attach" => {
            let (keys, attach) = caller_attach_parts(case);
            let signature = caller::sign_caller_attach(&keys, &attach);
            json!({
                "caller_public_identity": hx(&keys.public().encode()),
                "message": hx(&attach.message()),
                "signature": hx(&signature.to_bytes()),
            })
        }
        "pkce-s256-rfc7636" => json!({
            "challenge": oauth::s256_challenge(
                &oauth::PkceVerifier::new(text(case, "verifier")).expect("test vector verifier")
            ),
        }),
        other => panic!("unknown OAuth case {other}"),
    }
}

fn oauth_check(case: &Value) {
    match text(case, "name") {
        "item-kind" => {
            assert_eq!(text(case, "serialized"), "\"oauth\"");
            assert!(serde_json::from_str::<crate::model::item::ItemKind>("\"oauth\"").is_ok());
            assert!(serde_json::from_str::<crate::model::item::ItemKind>("\"o_auth\"").is_err());
            let mut item = crate::model::item::Item::from_template(
                crate::model::item::ItemKind::OAuth,
                "Boat",
            )
            .expect("template");
            assert!(item.add_url("https://boat.dev").is_err());
        }
        "token-state" => {
            let (key, ctx, epoch, state) = oauth_token_parts(case);
            let blob = bytes(case, "ciphertext");
            assert_eq!(bytes(case, "nonce"), blob[2..26]);
            let opened = oauth::open_token_state(&key, &ctx, &epoch, number(case, "seq"), &blob)
                .expect("opens");
            assert_eq!(opened.refresh_token(), state.refresh_token());
            assert_eq!(
                bytes(case, "aad"),
                oauth::token_state_aad(&ctx, &epoch, number(case, "seq"))
            );
            let mut wrong = ctx;
            wrong.account = AccountId::from_bytes(det::<16>("wrong account"));
            assert!(
                oauth::open_token_state(&key, &wrong, &epoch, number(case, "seq"), &blob).is_err()
            );
            let mut wrong = ctx;
            wrong.vault = VaultId::from_bytes(det::<16>("wrong vault"));
            assert!(
                oauth::open_token_state(&key, &wrong, &epoch, number(case, "seq"), &blob).is_err()
            );
            let mut wrong = ctx;
            wrong.project = ProjectId::from_bytes(det::<16>("wrong project"));
            assert!(
                oauth::open_token_state(&key, &wrong, &epoch, number(case, "seq"), &blob).is_err()
            );
            let mut wrong = ctx;
            wrong.item = ItemId::from_bytes(det::<16>("wrong item"));
            assert!(
                oauth::open_token_state(&key, &wrong, &epoch, number(case, "seq"), &blob).is_err()
            );
            assert!(
                oauth::open_token_state(
                    &key,
                    &ctx,
                    &det::<16>("wrong epoch"),
                    number(case, "seq"),
                    &blob
                )
                .is_err()
            );
            assert!(
                oauth::open_token_state(&key, &ctx, &epoch, number(case, "seq") + 1, &blob)
                    .is_err()
            );
        }
        "oauth-grant" => {
            let (agent_keys, account_keys, account, agent) = sandbox_grant_parts(case);
            let payload: Value =
                serde_json::from_str(text(case, "grant_payload")).expect("payload");
            assert_eq!(payload["v"], 8);
            assert!(payload["profiles"][0]["oauth"].is_object());
            assert_eq!(payload["profiles"][0]["caller_only"], true);
            assert_eq!(payload["callers"].as_array().expect("callers").len(), 1);
            let grant = agent::GrantToSign {
                account,
                agent,
                agent_public: agent_keys.public(),
                payload: text(case, "grant_payload").as_bytes(),
            };
            agent::verify_grant(
                account_keys.public(),
                &grant,
                &sign::Signature::from_bytes(array(case, "grant_signature")),
            )
            .expect("grant");
            assert_eq!(
                case["accepted_payloads"]
                    .as_array()
                    .expect("accepted payloads")
                    .len(),
                2
            );
            assert!(
                !case["refused_payloads"]
                    .as_array()
                    .expect("refused payloads")
                    .is_empty()
            );
        }
        "caller-attach" => {
            let (keys, attach) = caller_attach_parts(case);
            let signature = sign::Signature::from_bytes(array(case, "signature"));
            caller::verify_caller_attach(keys.public(), &attach, &signature).expect("verifies");
            assert_eq!(bytes(case, "message"), attach.message());
            let mut wrong = attach;
            wrong.channel_name = "other.proxy.klav.dev";
            assert!(caller::verify_caller_attach(keys.public(), &wrong, &signature).is_err());
        }
        "pkce-s256-rfc7636" => {
            assert_eq!(
                text(case, "challenge"),
                "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
            );
        }
        other => panic!("unknown OAuth case {other}"),
    }
}

// ------------------------------------------------------------------ agents --

fn agent_inputs() -> Vec<Value> {
    vec![json!({
        "name": "agent",
        "agent_x25519_seed": hx(&det::<32>("agent x25519")),
        "agent_ed25519_seed": hx(&det::<32>("agent ed25519")),
        "account_x25519_seed": hx(&det::<32>("identity x25519")),
        "account_ed25519_seed": hx(&det::<32>("identity ed25519")),
        "account_id": hx(&det::<16>("account")),
        "agent_id": hx(&det::<16>("agent id")),
        "approval_id": hx(&det::<16>("approval id")),
        "method": "POST",
        "path": "/v1/agent/access",
        "timestamp_ms": 1_800_000_000_000u64,
        "nonce": hx(&det::<16>("request nonce")),
        "body": "{\"action\":\"fill\",\"reason\":\"log in to GitHub\"}",
        "grant_payload": "{\"v\":1,\"version\":1}",
        "grant_change": "{\"projects\":[\"web\"],\"policy\":{\"permissions\":[]},\"rotate_removed\":true}",
        "approval_request": "{\"permission\":\"reveal\"}",
        "lease_until_ms": 1_800_000_900_000u64,
        "decided_at_ms": 1_800_000_000_500u64,
        "revoked_at_ms": 1_800_000_001_000u64,
        "vault_id": hx(&det::<16>("vault")),
        "project_id": hx(&det::<16>("project")),
        "project_key": hx(&det::<32>("project key")),
        "labels_nonce": hx(&det::<24>("grant labels nonce")),
        "labels": "{\"vault\":\"Personal\",\"project\":\"web\"}",
        "audit_events": ["{\"v\":1,\"action\":\"agent.registered\"}", "{\"v\":1,\"action\":\"agent.access\"}"],
        "task_id": hx(&det::<16>("task id")),
        "task_request": task_request_json(),
        "task_decision": task_decision_json(),
        "task_denial": serde_json::to_string(&task::denial(
            TaskId::from_bytes(det::<16>("task id")),
            AgentId::from_bytes(det::<16>("agent id")),
        ))
        .expect("serializes"),
        "task_decided_at_ms": 1_800_000_060_000u64,
        "task_ended_at_ms": 1_800_003_600_000u64,
        "task_offer": task_offer_json(),
        "task_offer_decided_at_ms": 1_800_000_120_000u64,
        "pause_at_ms": 1_800_000_002_000u64,
        "pause_until_ms": 1_800_003_602_000u64,
        "resume_at_ms": 1_800_000_003_000u64,
    })]
}

/// The three pause decisions of the vectors (spec §13.9): every agent for
/// an hour, one agent with no end, and the resume of every agent.
fn agent_pauses(case: &Value) -> [(&'static str, agent::PauseToSign); 3] {
    let account = AccountId::from_bytes(array(case, "account_id"));
    let agent_id = AgentId::from_bytes(array(case, "agent_id"));
    [
        (
            "pause_all",
            agent::PauseToSign {
                account,
                scope: agent::PauseScope::All,
                pause: true,
                at_ms: number(case, "pause_at_ms"),
                until_ms: number(case, "pause_until_ms"),
            },
        ),
        (
            "pause_agent",
            agent::PauseToSign {
                account,
                scope: agent::PauseScope::Agent(agent_id),
                pause: true,
                at_ms: number(case, "pause_at_ms"),
                until_ms: 0,
            },
        ),
        (
            "resume",
            agent::PauseToSign {
                account,
                scope: agent::PauseScope::All,
                pause: false,
                at_ms: number(case, "resume_at_ms"),
                until_ms: 0,
            },
        ),
    ]
}

/// The task request of the vectors (ADR 0021 §1): AWS with `fill` and
/// Telmex with `fill` on a given host, for two hours.
fn task_request_value() -> task::TaskRequest {
    let vault = VaultId::from_bytes(det::<16>("vault"));
    let project = ProjectId::from_bytes(det::<16>("project"));
    task::TaskRequest {
        v: task::TASK_FORMAT_VERSION,
        task: "Descargar las facturas de octubre".into(),
        reason: "Conciliar los gastos del mes".into(),
        duration_secs: 7200,
        access: vec![
            task::TaskAccessRequest {
                vault_id: vault,
                project_id: project,
                item_id: ItemId::from_bytes(det::<16>("task item aws")),
                permissions: vec![Permission::Fill],
                domain: None,
            },
            task::TaskAccessRequest {
                vault_id: vault,
                project_id: project,
                item_id: ItemId::from_bytes(det::<16>("task item telmex")),
                permissions: vec![Permission::Fill],
                domain: Some("telmex.com".into()),
            },
        ],
    }
}

fn task_request_json() -> String {
    serde_json::to_string(&task_request_value()).expect("serializes")
}

/// The approval: both items, with `totp` added by Klav to AWS, until two
/// hours after the decision.
fn task_decision_json() -> String {
    let request = task_request_value();
    let mut access: Vec<task::TaskAccessDecision> = request
        .access
        .iter()
        .map(|a| task::TaskAccessDecision {
            vault_id: a.vault_id,
            project_id: a.project_id,
            item_id: a.item_id,
            permissions: a.permissions.clone(),
            domains: vec![
                a.domain
                    .clone()
                    .unwrap_or_else(|| "signin.aws.amazon.com".into()),
            ],
            added_by_klav: Vec::new(),
        })
        .collect();
    access[0].permissions.push(Permission::Totp);
    access[0].added_by_klav.push(Permission::Totp);
    serde_json::to_string(&task::TaskDecision {
        v: task::TASK_FORMAT_VERSION,
        task_id: TaskId::from_bytes(det::<16>("task id")),
        agent_id: AgentId::from_bytes(det::<16>("agent id")),
        revision: 1,
        expires_at_ms: 1_800_000_060_000 + 7_200_000,
        access,
        offer: None,
    })
    .expect("serializes")
}

/// A task the person offers (ADR 0022 §6): `rotate` on Telmex's login, on
/// its site, for an hour, with their title and reason.
fn task_offer_json() -> String {
    serde_json::to_string(&task::TaskDecision {
        v: task::TASK_FORMAT_VERSION,
        task_id: TaskId::from_bytes(det::<16>("offered task id")),
        agent_id: AgentId::from_bytes(det::<16>("agent id")),
        revision: 1,
        expires_at_ms: 1_800_000_120_000 + 3_600_000,
        access: vec![task::TaskAccessDecision {
            vault_id: VaultId::from_bytes(det::<16>("vault")),
            project_id: ProjectId::from_bytes(det::<16>("project")),
            item_id: ItemId::from_bytes(det::<16>("task item telmex")),
            permissions: vec![Permission::Rotate],
            domains: vec!["telmex.com".into()],
            added_by_klav: Vec::new(),
        }],
        offer: Some(task::TaskOffer {
            task: "Cambiar mis contraseñas repetidas".into(),
            reason: "Que cada sitio tenga la suya".into(),
        }),
    })
    .expect("serializes")
}

/// The offer as signed: no request (empty bytes).
fn task_offer_to_sign(case: &Value) -> agent::TaskDecisionToSign<'_> {
    let offer = text(case, "task_offer");
    let decision: task::TaskDecision = serde_json::from_str(offer).expect("task offer");
    agent::TaskDecisionToSign {
        task: decision.task_id,
        agent: AgentId::from_bytes(array(case, "agent_id")),
        request: &[],
        decision: offer.as_bytes(),
        approve: true,
        decided_at_ms: number(case, "task_offer_decided_at_ms"),
    }
}

fn task_decision_to_sign(case: &Value, approve: bool) -> agent::TaskDecisionToSign<'_> {
    agent::TaskDecisionToSign {
        task: TaskId::from_bytes(array(case, "task_id")),
        agent: AgentId::from_bytes(array(case, "agent_id")),
        request: text(case, "task_request").as_bytes(),
        decision: text(
            case,
            if approve {
                "task_decision"
            } else {
                "task_denial"
            },
        )
        .as_bytes(),
        approve,
        decided_at_ms: number(case, "task_decided_at_ms"),
    }
}

fn agent_keys(case: &Value, who: &str) -> IdentityKeyPair {
    IdentityKeyPair::from_secret_bytes(
        &array(case, &format!("{who}_x25519_seed")),
        &array(case, &format!("{who}_ed25519_seed")),
    )
}

fn agent_request<'a>(
    case: &'a Value,
    agent: AgentId,
    nonce: &'a [u8; 16],
    digest: &'a [u8; 32],
) -> agent::SignedRequest<'a> {
    agent::SignedRequest {
        agent,
        method: text(case, "method"),
        path: text(case, "path"),
        timestamp_ms: number(case, "timestamp_ms"),
        nonce,
        body_digest: digest,
    }
}

fn agent_approval(case: &Value) -> agent::ApprovalToSign<'_> {
    agent::ApprovalToSign {
        approval: ApprovalId::from_bytes(array(case, "approval_id")),
        agent: AgentId::from_bytes(array(case, "agent_id")),
        request: text(case, "approval_request").as_bytes(),
        approve: true,
        lease_until_ms: number(case, "lease_until_ms"),
        decided_at_ms: number(case, "decided_at_ms"),
    }
}

fn agent_labels_ctx(case: &Value) -> ProjectContext {
    ProjectContext {
        account: AccountId::from_bytes(array(case, "account_id")),
        vault: VaultId::from_bytes(array(case, "vault_id")),
        project: ProjectId::from_bytes(array(case, "project_id")),
    }
}

fn audit_chain(case: &Value) -> Vec<[u8; 32]> {
    let mut previous = super::audit::GENESIS;
    let mut out = Vec::new();
    for (i, event) in case["audit_events"]
        .as_array()
        .expect("events")
        .iter()
        .enumerate()
    {
        let seq = u64::try_from(i + 1).expect("seq");
        previous =
            super::audit::chain_hash(seq, &previous, event.as_str().expect("event").as_bytes());
        out.push(previous);
    }
    out
}

fn audit_hashes(case: &Value) -> Value {
    Value::Array(audit_chain(case).iter().map(|h| hx(h)).collect())
}

fn audit_last(case: &Value) -> [u8; 32] {
    *audit_chain(case).last().expect("events")
}

fn agent_compute(case: &Value) -> Value {
    let agent_keys_ = agent_keys(case, "agent");
    let account_keys = agent_keys(case, "account");
    let account = AccountId::from_bytes(array(case, "account_id"));
    let agent_id = AgentId::from_bytes(array(case, "agent_id"));
    let nonce: [u8; 16] = array(case, "nonce");
    let digest = agent::body_digest(text(case, "body").as_bytes());
    let request = agent_request(case, agent_id, &nonce, &digest);
    let grant = agent::GrantToSign {
        account,
        agent: agent_id,
        agent_public: agent_keys_.public(),
        payload: text(case, "grant_payload").as_bytes(),
    };
    json!({
        "agent_public_identity": hx(&agent_keys_.public().encode()),
        "agent_fingerprint": hx(&agent_keys_.public().fingerprint()),
        "pairing_words": agent::pairing_code(agent_keys_.public()),
        "agent_secret": agent::encode_agent_secret(&agent_keys_).as_str(),
        "account_public_identity": hx(&account_keys.public().encode()),
        "body_digest": hx(&digest),
        "grant_change_digest": agent::grant_change_digest(
            text(case, "grant_payload").as_bytes(),
            text(case, "grant_change").as_bytes(),
        ),
        "request_signature": hx(&agent::sign_request(&agent_keys_, &request).to_bytes()),
        "grant_signature": hx(&agent::sign_grant(&account_keys, &grant).to_bytes()),
        "approval_signature": hx(&agent::sign_approval(&account_keys, &agent_approval(case)).to_bytes()),
        "revocation_signature": hx(&agent::sign_revocation(
            &account_keys,
            account,
            agent_id,
            number(case, "revoked_at_ms"),
        )
        .to_bytes()),
        "audit_hashes": audit_hashes(case),
        "audit_head_signature": hx(&super::audit::sign_head(
            &account_keys,
            account,
            2,
            &audit_last(case),
        )
        .to_bytes()),
        "task_decision_signature": hx(&agent::sign_task_decision(
            &account_keys,
            &task_decision_to_sign(case, true),
        )
        .to_bytes()),
        "task_denial_signature": hx(&agent::sign_task_decision(
            &account_keys,
            &task_decision_to_sign(case, false),
        )
        .to_bytes()),
        "task_offer_signature": hx(&agent::sign_task_decision(
            &account_keys,
            &task_offer_to_sign(case),
        )
        .to_bytes()),
        "task_end_signature": hx(&agent::sign_task_end(
            &account_keys,
            account,
            TaskId::from_bytes(array(case, "task_id")),
            agent_id,
            number(case, "task_ended_at_ms"),
        )
        .to_bytes()),
        "pause_all_signature": hx(&agent::sign_pause(&account_keys, &agent_pauses(case)[0].1).to_bytes()),
        "pause_agent_signature": hx(&agent::sign_pause(&account_keys, &agent_pauses(case)[1].1).to_bytes()),
        "resume_signature": hx(&agent::sign_pause(&account_keys, &agent_pauses(case)[2].1).to_bytes()),
        "labels_blob": hx(&agent::seal_grant_labels_with_nonce(
            &ProjectKey::from_bytes(array(case, "project_key")),
            &agent_labels_ctx(case),
            agent_id,
            &array(case, "labels_nonce"),
            text(case, "labels").as_bytes(),
        )),
        "messages": agent_messages(case),
        "labels_aad": hx(&aad(
            &Kind::GrantLabels.header(),
            &agent::labels_tuple(&agent_labels_ctx(case), agent_id),
        )),
        "negative": agent_negative(case),
    })
}

/// The exact bytes each signature covers (`tuple(label, fields…)`, spec
/// §9), so that another implementation can check its encoding before the
/// signature.
fn agent_messages(case: &Value) -> Value {
    let account = AccountId::from_bytes(array(case, "account_id"));
    let agent_id = AgentId::from_bytes(array(case, "agent_id"));
    let agent_public = agent_keys(case, "agent").public().clone();
    let nonce: [u8; 16] = array(case, "nonce");
    let digest = agent::body_digest(text(case, "body").as_bytes());
    let request = agent_request(case, agent_id, &nonce, &digest);
    let grant = agent::GrantToSign {
        account,
        agent: agent_id,
        agent_public: &agent_public,
        payload: text(case, "grant_payload").as_bytes(),
    };
    let message = |label: &str, fields: &[&[u8]]| {
        hx(&sign::signed_message(label, fields).expect("valid label"))
    };
    let task = TaskId::from_bytes(array(case, "task_id"));
    json!({
        "request": message(agent::LABEL_REQUEST, &agent::refs(&request.fields())),
        "grant": message(agent::LABEL_GRANT, &agent::refs(&grant.fields())),
        "approval": message(agent::LABEL_APPROVAL, &agent::refs(&agent_approval(case).fields())),
        "revocation": message(
            agent::LABEL_REVOCATION,
            &[account.as_bytes(), agent_id.as_bytes(), &number(case, "revoked_at_ms").to_be_bytes()],
        ),
        "task_decision": message(
            agent::LABEL_TASK_DECISION,
            &agent::refs(&task_decision_to_sign(case, true).fields()),
        ),
        "task_denial": message(
            agent::LABEL_TASK_DECISION,
            &agent::refs(&task_decision_to_sign(case, false).fields()),
        ),
        "task_end": message(
            agent::LABEL_TASK_END,
            &[
                account.as_bytes(),
                task.as_bytes(),
                agent_id.as_bytes(),
                &number(case, "task_ended_at_ms").to_be_bytes(),
            ],
        ),
        "audit_head": message(
            super::audit::LABEL_HEAD,
            &[account.as_bytes(), &2u64.to_be_bytes(), &audit_last(case)],
        ),
        "pause_all": message(agent::LABEL_AGENT_PAUSE, &agent::refs(&agent_pauses(case)[0].1.fields())),
        "pause_agent": message(agent::LABEL_AGENT_PAUSE, &agent::refs(&agent_pauses(case)[1].1.fields())),
        "resume": message(agent::LABEL_AGENT_PAUSE, &agent::refs(&agent_pauses(case)[2].1.fields())),
    })
}

/// Inputs that must be refused: a labels blob of another format version,
/// of another kind or with its tag altered, and a grant signed under the
/// approval label.
fn agent_negative(case: &Value) -> Value {
    let blob = agent::seal_grant_labels_with_nonce(
        &ProjectKey::from_bytes(array(case, "project_key")),
        &agent_labels_ctx(case),
        AgentId::from_bytes(array(case, "agent_id")),
        &array(case, "labels_nonce"),
        text(case, "labels").as_bytes(),
    );
    let with = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut b = blob.clone();
        f(&mut b);
        hx(&b)
    };
    let agent_public = agent_keys(case, "agent").public().clone();
    let grant = agent::GrantToSign {
        account: AccountId::from_bytes(array(case, "account_id")),
        agent: AgentId::from_bytes(array(case, "agent_id")),
        agent_public: &agent_public,
        payload: text(case, "grant_payload").as_bytes(),
    };
    let wrong_label = sign::sign(
        &agent_keys(case, "account"),
        agent::LABEL_APPROVAL,
        &agent::refs(&grant.fields()),
    )
    .expect("valid label");
    let resume = agent_pauses(case)[2].1;
    let resume_as_pause = agent::sign_pause(&agent_keys(case, "account"), &resume);
    json!([
        { "name": "labels_blob, versión 0x02", "labels_blob": with(&|b| b[0] = 0x02) },
        { "name": "labels_blob, kind 0x15", "labels_blob": with(&|b| b[1] = 0x15) },
        { "name": "labels_blob, tag alterado", "labels_blob": with(&|b| {
            let last = b.len() - 1;
            b[last] ^= 0x01;
        }) },
        { "name": "grant firmado con la etiqueta de aprobación", "grant_signature": hx(&wrong_label.to_bytes()) },
        { "name": "reanudación presentada como pausa (mismo alcance y hora)", "pause_signature": hx(&resume_as_pause.to_bytes()) },
    ])
}

fn agent_check(case: &Value) {
    let agent_public =
        PublicIdentity::decode(&bytes(case, "agent_public_identity")).expect("agent");
    let account_public =
        PublicIdentity::decode(&bytes(case, "account_public_identity")).expect("account");
    let decoded = agent::decode_agent_secret(text(case, "agent_secret")).expect("agent secret");
    assert_eq!(decoded.public(), &agent_public);
    assert!(agent::pairing_code_matches(
        &agent_public,
        text(case, "pairing_words")
    ));
    let agent_id = AgentId::from_bytes(array(case, "agent_id"));
    let nonce: [u8; 16] = array(case, "nonce");
    let digest: [u8; 32] = array(case, "body_digest");
    let request = agent_request(case, agent_id, &nonce, &digest);
    let sig = |key: &str| sign::Signature::from_bytes(array(case, key));
    agent::verify_request(&agent_public, &request, &sig("request_signature")).expect("request");
    let grant = agent::GrantToSign {
        account: AccountId::from_bytes(array(case, "account_id")),
        agent: agent_id,
        agent_public: &agent_public,
        payload: text(case, "grant_payload").as_bytes(),
    };
    agent::verify_grant(&account_public, &grant, &sig("grant_signature")).expect("grant");
    let payload = text(case, "grant_payload").as_bytes();
    let change = text(case, "grant_change").as_bytes();
    let shown = text(case, "grant_change_digest");
    assert!(agent::grant_change_matches(payload, change, shown));
    assert!(agent::grant_change_matches(
        payload,
        change,
        &shown.to_uppercase()
    ));
    assert!(!agent::grant_change_matches(change, payload, shown));
    agent::verify_approval(
        &account_public,
        &agent_approval(case),
        &sig("approval_signature"),
    )
    .expect("approval");
    agent::verify_revocation(
        &account_public,
        grant.account,
        agent_id,
        number(case, "revoked_at_ms"),
        &sig("revocation_signature"),
    )
    .expect("revocation");
    let labels = agent::open_grant_labels(
        &ProjectKey::from_bytes(array(case, "project_key")),
        &agent_labels_ctx(case),
        agent_id,
        &bytes(case, "labels_blob"),
    )
    .expect("labels open");
    assert_eq!(&*labels, text(case, "labels").as_bytes());
    // Task request and decision (spec §13.8): the stored bytes parse,
    // follow the rules of ADR 0021 and the signatures verify.
    let request: task::TaskRequest =
        serde_json::from_str(text(case, "task_request")).expect("task request");
    request.validate().expect("valid task request");
    let decision: task::TaskDecision =
        serde_json::from_str(text(case, "task_decision")).expect("task decision");
    decision.validate(true).expect("valid task decision");
    decision
        .check_first(&request, number(case, "task_decided_at_ms"))
        .expect("decision answers the request");
    let denial: task::TaskDecision =
        serde_json::from_str(text(case, "task_denial")).expect("task denial");
    denial.validate(false).expect("valid denial");
    agent::verify_task_decision(
        &account_public,
        &task_decision_to_sign(case, true),
        &sig("task_decision_signature"),
    )
    .expect("task decision");
    agent::verify_task_decision(
        &account_public,
        &task_decision_to_sign(case, false),
        &sig("task_denial_signature"),
    )
    .expect("task denial");
    assert!(
        agent::verify_task_decision(
            &account_public,
            &agent::TaskDecisionToSign {
                approve: false,
                ..task_decision_to_sign(case, true)
            },
            &sig("task_decision_signature"),
        )
        .is_err()
    );
    // An offered task (ADR 0022 §6): signed over an empty request.
    let offer: task::TaskDecision =
        serde_json::from_str(text(case, "task_offer")).expect("task offer");
    offer.validate(true).expect("valid offer");
    offer
        .check_offered(number(case, "task_offer_decided_at_ms"))
        .expect("an offered task");
    agent::verify_task_decision(
        &account_public,
        &task_offer_to_sign(case),
        &sig("task_offer_signature"),
    )
    .expect("task offer");
    assert!(
        agent::verify_task_decision(
            &account_public,
            &agent::TaskDecisionToSign {
                request: text(case, "task_request").as_bytes(),
                ..task_offer_to_sign(case)
            },
            &sig("task_offer_signature"),
        )
        .is_err()
    );
    agent::verify_task_end(
        &account_public,
        grant.account,
        decision.task_id,
        agent_id,
        number(case, "task_ended_at_ms"),
        &sig("task_end_signature"),
    )
    .expect("task end");
    // Pauses and resume (spec §13.9).
    for (name, decision) in agent_pauses(case) {
        agent::verify_pause(
            &account_public,
            &decision,
            &sig(&format!("{name}_signature")),
        )
        .unwrap_or_else(|_| panic!("{name}"));
    }
    assert_eq!(audit_hashes(case), case["audit_hashes"]);
    // Each stored message is what its signature covers.
    let messages = &case["messages"];
    for (name, signer, signature) in [
        ("request", &agent_public, "request_signature"),
        ("grant", &account_public, "grant_signature"),
        ("approval", &account_public, "approval_signature"),
        ("revocation", &account_public, "revocation_signature"),
        ("task_decision", &account_public, "task_decision_signature"),
        ("task_denial", &account_public, "task_denial_signature"),
        ("task_end", &account_public, "task_end_signature"),
        ("audit_head", &account_public, "audit_head_signature"),
        ("pause_all", &account_public, "pause_all_signature"),
        ("pause_agent", &account_public, "pause_agent_signature"),
        ("resume", &account_public, "resume_signature"),
    ] {
        let message = hex::decode(messages[name].as_str().expect("message")).expect("hex");
        signer
            .verifying_key()
            .expect("key")
            .verify_strict(
                &message,
                &ed25519_dalek::Signature::from_bytes(&sig(signature).to_bytes()),
            )
            .unwrap_or_else(|_| panic!("{name}: the signature does not cover the message"));
    }
    let aad = bytes(case, "labels_aad");
    assert_eq!(&aad[..2], &Kind::GrantLabels.header());
    // The negative cases are refused.
    for negative in case["negative"].as_array().expect("negative") {
        if negative.get("labels_blob").is_some() {
            assert!(
                agent::open_grant_labels(
                    &ProjectKey::from_bytes(array(case, "project_key")),
                    &agent_labels_ctx(case),
                    agent_id,
                    &bytes(negative, "labels_blob"),
                )
                .is_err(),
                "{}",
                text(negative, "name")
            );
        }
        if negative.get("pause_signature").is_some() {
            // The resume's bytes say «resume»: read as a pause, they fail.
            let resume = agent_pauses(case)[2].1;
            assert!(
                agent::verify_pause(
                    &account_public,
                    &agent::PauseToSign {
                        pause: true,
                        ..resume
                    },
                    &sign::Signature::from_bytes(array(negative, "pause_signature")),
                )
                .is_err()
            );
        }
        if negative.get("grant_signature").is_some() {
            assert!(
                agent::verify_grant(
                    &account_public,
                    &grant,
                    &sign::Signature::from_bytes(array(negative, "grant_signature")),
                )
                .is_err()
            );
        }
    }
    super::audit::verify_head(
        &account_public,
        grant.account,
        2,
        &audit_last(case),
        &sig("audit_head_signature"),
    )
    .expect("audit head");
}

// ---------------------------------------------------------- tunnel grant --

/// The `v: 2` payload of `item-grant.json` made a `v: 5` one (ADR 0052
/// §2–§3, §10): the `railway` profile gains a tunnel, and one rule lets a
/// WebSocket handshake through to the tunnel host under its prefix.
fn tunnel_payload() -> Value {
    let base = item_grant_inputs().remove(0);
    let mut payload: Value =
        serde_json::from_str(text(&base, "grant_payload")).expect("item grant payload");
    let item = payload["items"][0]["item_id"].clone();
    payload["v"] = json!(5);
    payload["profiles"][0]["tunnel"] = json!({
        "hosts": ["tunnel.railway.app", "*.tunnels.railway.app"],
        "path_prefix": "/tunnel",
        "idle_secs": 900,
        "max_secs": 28_800
    });
    let rules = payload["policy"]["rules"].as_array_mut().expect("rules");
    rules.insert(
        1,
        json!({
            "permission": "proxy",
            "effect": "allow",
            "scope": {
                "domains": ["tunnel.railway.app", "*.tunnels.railway.app"],
                "items": [item],
                "methods": ["GET"],
                "path_prefixes": ["/tunnel"],
                "upgrades": ["websocket"]
            }
        }),
    );
    payload
}

fn tunnel_inputs() -> Vec<Value> {
    let item = det::<16>("item");
    let agent_id = det::<16>("proxy agent id");
    let payload = tunnel_payload();
    vec![
        json!({
            "name": "tunnel-hosts",
            "hosts": ["tunnel.railway.app", "*.tunnels.railway.app"],
            "candidates": [
                "tunnel.railway.app",
                "TUNNEL.railway.app.",
                "a.tunnel.railway.app",
                "railway.app",
                "eu-1.tunnels.railway.app",
                "tunnels.railway.app",
                "a.eu-1.tunnels.railway.app",
                "eu_1.tunnels.railway.app",
                "tunnel.railway.app.evil.dev",
                ""
            ],
            "invalid": [
                "", "*", "*.", "*.com", "com", "*.*.railway.app", "a.*.railway.app",
                "a*.railway.app", "Tunnel.railway.app", "tunnel.railway.app.",
                "tunnel_1.railway.app", "tunnel.railway.app:443", "https://tunnel.railway.app",
                "tunnel.railway.app/tunnel", " tunnel.railway.app", "túnel.railway.app",
                "10.0.0.1", "*.10.0.0.1", "127.1", "[::1]"
            ],
        }),
        json!({
            "name": "evaluation",
            "policy": payload["policy"].clone(),
            "item_id": hx(&item),
            "requests": [
                {"domain": "backboard.railway.app", "method": "POST", "path": "/graphql", "upgrade": null},
                {"domain": "backboard.railway.app", "method": "POST", "path": "/graphql", "upgrade": "websocket"},
                {"domain": "tunnel.railway.app", "method": "GET", "path": "/tunnel/projects/p/addons/a", "upgrade": "websocket"},
                {"domain": "tunnel.railway.app", "method": "GET", "path": "/tunnel/projects/p/addons/a", "upgrade": null},
                {"domain": "tunnel.railway.app", "method": "GET", "path": "/v1/projects", "upgrade": "websocket"},
                {"domain": "tunnel.railway.app", "method": "POST", "path": "/tunnel/x", "upgrade": "websocket"},
                {"domain": "eu-1.tunnels.railway.app", "method": "GET", "path": "/tunnel/x", "upgrade": "websocket"},
                {"domain": "elsewhere.example.com", "method": "GET", "path": "/tunnel/x", "upgrade": "websocket"}
            ],
        }),
        json!({
            "name": "tunnel-grant",
            "account_id": hx(&det::<16>("account")),
            "agent_id": hx(&agent_id),
            "agent_x25519_seed": hx(&det::<32>("proxy x25519")),
            "agent_ed25519_seed": hx(&det::<32>("proxy ed25519")),
            "account_x25519_seed": hx(&det::<32>("identity x25519")),
            "account_ed25519_seed": hx(&det::<32>("identity ed25519")),
            "grant_payload": serde_json::to_string(&payload).expect("serializes"),
        }),
    ]
}

fn tunnel_compute(case: &Value) -> Value {
    use crate::policy::{TunnelHost, Upgrade};
    if case.get("hosts").is_some() {
        let matches: serde_json::Map<String, Value> = case["hosts"]
            .as_array()
            .expect("hosts")
            .iter()
            .map(|h| {
                let h = h.as_str().expect("host");
                let host: TunnelHost = h.parse().expect("valid tunnel host");
                let hit: Vec<&str> = case["candidates"]
                    .as_array()
                    .expect("candidates")
                    .iter()
                    .map(|c| c.as_str().expect("candidate"))
                    .filter(|c| host.matches(c))
                    .collect();
                (h.to_owned(), json!({"base": host.base(), "matches": hit}))
            })
            .collect();
        return json!({"matches": matches});
    }
    if case.get("requests").is_some() {
        let policy: crate::policy::Policy =
            serde_json::from_value(case["policy"].clone()).expect("policy");
        let item = ItemId::from_bytes(array::<16>(case, "item_id"));
        let effects: Vec<Value> = case["requests"]
            .as_array()
            .expect("requests")
            .iter()
            .map(|r| {
                let upgrade: Option<Upgrade> =
                    serde_json::from_value(r["upgrade"].clone()).expect("upgrade");
                let request = crate::policy::Request {
                    permission: Permission::Proxy,
                    vault: crate::policy::Target {
                        id: VaultId::from_bytes([1; 16]),
                        name: String::new(),
                    },
                    project: crate::policy::Target {
                        id: ProjectId::from_bytes([2; 16]),
                        name: String::new(),
                    },
                    tags: Vec::new(),
                    domain: r["domain"].as_str().map(str::to_owned),
                    item: Some(item),
                    method: r["method"].as_str().map(str::to_owned),
                    path: r["path"].as_str().map(str::to_owned),
                    mcp_tool: None,
                    upgrade,
                    sql_class: None,
                    bridge_target: None,
                    now: 0,
                };
                serde_json::to_value(crate::policy::evaluate(&policy, &request).effect)
                    .expect("effect")
            })
            .collect();
        return json!({"effects": effects});
    }
    sandbox_grant_compute(case)
}

fn tunnel_check(case: &Value) {
    if let Some(invalid) = case.get("invalid") {
        for h in invalid.as_array().expect("invalid") {
            let h = h.as_str().expect("string");
            assert!(
                h.parse::<crate::policy::TunnelHost>().is_err(),
                "accepted {h:?}"
            );
        }
        return;
    }
    if case.get("grant_payload").is_none() {
        return;
    }
    let (agent_keys, account_keys, account, agent) = sandbox_grant_parts(case);
    let payload: Value = serde_json::from_str(text(case, "grant_payload")).expect("payload");
    assert_eq!(payload["v"], 5);
    assert!(payload["profiles"][0].get("tunnel").is_some());
    let grant = agent::GrantToSign {
        account,
        agent,
        agent_public: agent_keys.public(),
        payload: text(case, "grant_payload").as_bytes(),
    };
    agent::verify_grant(
        account_keys.public(),
        &grant,
        &sign::Signature::from_bytes(array(case, "grant_signature")),
    )
    .expect("grant");
    // The policy reads, with its tunnel rule naming `websocket`.
    let policy: crate::policy::Policy =
        serde_json::from_value(payload["policy"].clone()).expect("policy");
    assert!(policy.needs_v5());
}

// ------------------------------------------------------------- mcp gateway --

/// The policy of ADR 0049 §5.3's example: the session rule (methods, no
/// tools), `allow`, `ask` and `deny` tool rules on one item and endpoint.
fn mcp_policy() -> crate::policy::Policy {
    use crate::policy::{Effect, Policy, Rule, Scope};
    let item = ItemId::from_bytes(det::<16>("mcp item"));
    let base = Scope {
        items: vec![item],
        domains: vec!["api.maple.dev".parse().expect("host")],
        path_prefixes: vec!["/mcp".parse().expect("prefix")],
        ..Scope::default()
    };
    let rule = |effect, methods: &[&str], tools: &[&str]| Rule {
        permission: Permission::Proxy,
        effect,
        scope: Scope {
            methods: methods.iter().map(|m| m.parse().expect("method")).collect(),
            mcp_tools: tools.iter().map(|t| t.parse().expect("pattern")).collect(),
            ..base.clone()
        },
        expires_at: None,
        once: false,
        origin: None,
    };
    Policy {
        rules: vec![
            rule(Effect::Allow, &["POST", "GET", "DELETE"], &[]),
            rule(Effect::Allow, &[], &["get_*", "list_*", "query_*"]),
            rule(Effect::Ask, &[], &["create_*", "update_*", "delete_*"]),
            rule(Effect::Deny, &[], &["create_api_key", "get_api_key"]),
        ],
        expires_at: None,
    }
}

fn mcp_inputs() -> Vec<Value> {
    let agent = hx(&det::<16>("mcp proxy"));
    let item = hx(&det::<16>("mcp item"));
    vec![
        json!({"name": "token-zeros", "agent_id": agent, "token_bytes": hx(&[0u8; 32])}),
        json!({"name": "token-pseudo-random", "agent_id": agent, "token_bytes": hx(&det::<32>("mcp token"))}),
        json!({
            "name": "tokens-rejected",
            "invalid": [
                "",
                "klc1_",
                "klc2_AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "KLC1_AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "klc1_AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "klc1_AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "klc1_AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "klc1_AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "klc1_AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA+A",
                " klc1_AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            ],
        }),
        json!({
            "name": "args",
            "agent_id": agent, "item_id": item, "tool": "query_logs",
            "raw_arguments": "{\"query\":\"error\", \"limit\":10}",
        }),
        json!({
            "name": "args-reordered",
            "agent_id": agent, "item_id": item, "tool": "query_logs",
            "raw_arguments": "{\"limit\":10,\"query\":\"error\"}",
        }),
        json!({
            "name": "args-absent",
            "agent_id": agent, "item_id": item, "tool": "query_logs",
            "raw_arguments": "",
        }),
        json!({
            "name": "patterns",
            "patterns": ["get_*", "query_logs", "*", "G*"],
            "tools": ["get_logs", "get_", "Get_logs", "forget_logs", "query_logs", "query_logs2", "bad name", ""],
            "invalid_patterns": ["", "**", "*get", "get_**", "*_api_key", "ge*t", " get_*", "get *", "quéry"],
        }),
        json!({
            "name": "evaluation",
            "policy": serde_json::to_value(mcp_policy()).expect("policy"),
            "item_id": item,
            "tools": [null, "query_logs", "get_dashboard", "delete_dashboard", "get_api_key", "create_api_key", "run_query", "Get_logs", "DeleteService", "get logs"],
        }),
    ]
}

fn mcp_compute(case: &Value) -> Value {
    use super::mcp::{LocalClientToken, digest_text, local_client_digest, mcp_args_digest};
    if case.get("invalid").is_some() {
        return json!({});
    }
    if case.get("token_bytes").is_some() {
        let agent = AgentId::from_bytes(array::<16>(case, "agent_id"));
        let bytes = array::<32>(case, "token_bytes");
        return json!({
            "token": LocalClientToken::from_bytes(&bytes).expose(),
            "token_digest": hx(&local_client_digest(agent, &bytes)),
        });
    }
    if case.get("raw_arguments").is_some() {
        let agent = AgentId::from_bytes(array::<16>(case, "agent_id"));
        let item = ItemId::from_bytes(array::<16>(case, "item_id"));
        let digest = mcp_args_digest(
            agent,
            item,
            text(case, "tool"),
            text(case, "raw_arguments").as_bytes(),
        );
        return json!({"mcp_args_hex": hx(&digest), "mcp_args": digest_text(&digest)});
    }
    if case.get("patterns").is_some() {
        let tools: Vec<&str> = case["tools"]
            .as_array()
            .expect("tools")
            .iter()
            .map(|t| t.as_str().expect("tool"))
            .collect();
        let matches: serde_json::Map<String, Value> = case["patterns"]
            .as_array()
            .expect("patterns")
            .iter()
            .map(|p| {
                let p = p.as_str().expect("pattern");
                let pattern: crate::policy::ToolPattern = p.parse().expect("valid pattern");
                let hit: Vec<&str> = tools
                    .iter()
                    .copied()
                    .filter(|t| pattern.matches(t))
                    .collect();
                (p.to_owned(), json!(hit))
            })
            .collect();
        return json!({"matches": matches});
    }
    // Evaluation.
    let policy: crate::policy::Policy =
        serde_json::from_value(case["policy"].clone()).expect("policy");
    let item = ItemId::from_bytes(array::<16>(case, "item_id"));
    let effects: Vec<Value> = case["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .map(|t| {
            let request = crate::policy::Request {
                permission: Permission::Proxy,
                vault: crate::policy::Target {
                    id: VaultId::from_bytes([1; 16]),
                    name: String::new(),
                },
                project: crate::policy::Target {
                    id: ProjectId::from_bytes([2; 16]),
                    name: String::new(),
                },
                tags: Vec::new(),
                domain: Some("api.maple.dev".into()),
                item: Some(item),
                method: Some("POST".into()),
                path: Some("/mcp".into()),
                mcp_tool: t.as_str().map(str::to_owned),
                upgrade: None,
                sql_class: None,
                bridge_target: None,
                now: 0,
            };
            serde_json::to_value(crate::policy::evaluate(&policy, &request).effect).expect("effect")
        })
        .collect();
    json!({"effects": effects})
}

fn mcp_check(case: &Value) {
    use super::mcp::LocalClientToken;
    if let Some(invalid) = case.get("invalid") {
        for t in invalid.as_array().expect("invalid") {
            let t = t.as_str().expect("string");
            assert!(LocalClientToken::new(t).bytes().is_err(), "accepted {t:?}");
        }
        return;
    }
    if case.get("token_bytes").is_some() {
        let agent = AgentId::from_bytes(array::<16>(case, "agent_id"));
        let token = LocalClientToken::new(text(case, "token"));
        assert_eq!(
            *token.bytes().expect("parses"),
            array::<32>(case, "token_bytes")
        );
        assert!(token.matches(agent, &bytes(case, "token_digest")));
        return;
    }
    if case.get("raw_arguments").is_some() {
        assert!(super::mcp::digest_text_ok(text(case, "mcp_args")));
        return;
    }
    if let Some(invalid) = case.get("invalid_patterns") {
        for p in invalid.as_array().expect("invalid patterns") {
            let p = p.as_str().expect("string");
            assert!(
                p.parse::<crate::policy::ToolPattern>().is_err(),
                "accepted {p:?}"
            );
        }
    }
}

// ------------------------------------------------------------------ invite --

fn invite_inputs() -> Vec<Value> {
    vec![
        json!({"name": "zeros", "bytes": hx(&[0u8; 16])}),
        json!({"name": "ones", "bytes": hx(&[0xFFu8; 16])}),
        json!({
            "name": "pseudo-random",
            "bytes": hx(&det::<16>("invite")),
        }),
        json!({
            "name": "ones-and-zeros",
            "bytes": hx(&*super::invite::InviteCode::new("1010101010101010101010101O")
                .canonical()
                .expect("a valid code")),
        }),
        json!({
            "name": "rejected",
            "invalid": [
                "KLAV-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZX",
                "KLAV-00000-00000-00000-00000-000001",
                "KLAV-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZW",
                "KLAV-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZWW",
                "KLAV-UZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZW",
                "KLAV-ZZZZZ_ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZW",
                "XLAVZZZZZZZZZZZZZZZZZZZZZZZZZW",
                "",
            ],
        }),
    ]
}

/// Other spellings of a code that must canonicalize to the same bytes:
/// lowercase, without the prefix or the dashes, with spaces, and with the
/// `I`/`L`/`O` aliases where the code has `1` or `0`.
fn invite_spellings(code: &str) -> Vec<String> {
    let bare = code[super::invite::PREFIX.len()..].replace('-', "");
    let aliased: String = code[super::invite::PREFIX.len()..]
        .chars()
        .map(|c| match c {
            '1' => 'l',
            '0' => 'O',
            c => c,
        })
        .collect();
    vec![
        code.to_lowercase(),
        bare.clone(),
        format!(
            "klav {}",
            code[super::invite::PREFIX.len()..].replace('-', " ")
        ),
        format!("KLAV-{aliased}"),
    ]
}

fn invite_compute(case: &Value) -> Value {
    if case.get("invalid").is_some() {
        return json!({});
    }
    let bytes = array::<16>(case, "bytes");
    let code = super::invite::InviteCode::from_bytes(&bytes);
    json!({
        "code": code.expose(),
        "spellings": invite_spellings(code.expose()),
        "digest": hx(&super::invite::digest_bytes(&bytes)),
    })
}

fn invite_check(case: &Value) {
    if let Some(invalid) = case.get("invalid") {
        for text in invalid.as_array().expect("invalid") {
            let text = text.as_str().expect("string");
            assert!(
                super::invite::InviteCode::new(text).canonical().is_err(),
                "accepted {text:?}"
            );
        }
        return;
    }
    let digest = bytes(case, "digest");
    let mut spellings = vec![text(case, "code").to_owned()];
    for s in case["spellings"].as_array().expect("spellings") {
        spellings.push(s.as_str().expect("string").to_owned());
    }
    for spelling in spellings {
        let code = super::invite::InviteCode::new(spelling.clone());
        assert_eq!(
            code.canonical().ok().map(|b| *b),
            Some(array::<16>(case, "bytes")),
            "{spelling}"
        );
        assert_eq!(code.digest().ok().map(|d| d.to_vec()), Some(digest.clone()));
    }
}

// ---------------------------------------------------- environments --

const ENV_VAULT: &str = "0e6f5a3c-1b2d-4c8e-9f70-112233445566";
const ENV_PROJECT: &str = "1f7a6b4d-2c3e-4d9f-8a81-223344556677";
const ENV_STRIPE: &str = "2a8b7c5e-3d4f-4ea0-9b92-334455667788";
const ENV_STRIPE_FIELD: &str = "3b9c8d6f-4e50-4fb1-8ca3-445566778899";
const ENV_SENTRY: &str = "4cad9e70-5f61-40c2-9db4-5566778899aa";
const ENV_SENTRY_FIELD: &str = "5dbeaf81-6072-41d3-8ec5-66778899aabb";
const ENV_PRODUCTION: &str = "6ecfb092-7183-42e4-9fd6-778899aabbcc";
const ENV_STAGING: &str = "7fd0c1a3-8294-43f5-a0e7-8899aabbccdd";
const ENV_AGENT_ONLY: &str = "80e1d2b4-93a5-4406-b1f8-99aabbccddee";
const ENV_DATABASE: &str = "91f2e3c5-a4b6-4517-82a9-aabbccddeeff";

fn env_ref(item: &str, field: &str) -> String {
    format!("klav://{ENV_VAULT}/{ENV_PROJECT}/{item}/{field}")
}

fn environment_inputs() -> Vec<Value> {
    let stripe = env_ref(ENV_STRIPE, ENV_STRIPE_FIELD);
    let sentry = env_ref(ENV_SENTRY, ENV_SENTRY_FIELD);
    let staging = env_ref(ENV_STAGING, ENV_STRIPE_FIELD);
    let overview = |vars: &[&str]| {
        json!({"v": 1, "kind": "environment", "title": "production",
               "environment": {"protected": true, "variables": vars}})
        .to_string()
    };
    let version =
        |item: &str, version: u64, author: &str, title: &str, protected: bool, refs: &[&str]| {
            json!({"item": item, "version": version, "author": author, "title": title,
               "protected": protected, "refs": refs})
        };
    vec![
        json!({
            "name": "production-value-and-reference",
            "title": "production",
            "protected": true,
            "tags": ["acme-api"],
            "variables": [
                {"name": "DATABASE_URL", "value": "postgres://app:s3cret@db.internal/acme"},
                {"name": "STRIPE_KEY", "ref": stripe},
            ],
            "notes": "rotated 2026-11",
        }),
        json!({
            "name": "development-reference-only",
            "title": "development",
            "protected": false,
            "variables": [{"name": "SENTRY_DSN", "ref": sentry}],
        }),
        json!({
            "name": "reject-duplicate-variable",
            "overview": overview(&["API_KEY", "API_KEY"]),
            "details": json!({"v": 1, "kind": "environment", "variables": [
                {"name": "API_KEY", "value": "a"}, {"name": "API_KEY", "value": "b"}]}).to_string(),
            "error": "duplicate variable",
        }),
        json!({
            "name": "reject-value-and-reference",
            "overview": overview(&["STRIPE_KEY"]),
            "details": json!({"v": 1, "kind": "environment", "variables": [
                {"name": "STRIPE_KEY", "value": "sk_live_x", "ref": stripe}]}).to_string(),
            "error": "invalid variable",
        }),
        json!({
            "name": "reject-reference-to-environment",
            "overview": overview(&["STRIPE_KEY"]),
            "details": json!({"v": 1, "kind": "environment", "variables": [
                {"name": "STRIPE_KEY", "ref": staging}]}).to_string(),
            "kinds": {ENV_STAGING: "environment"},
            "error": "points to an environment",
        }),
        json!({
            "name": "reject-mismatched-variable-lists",
            "overview": overview(&["STRIPE_KEY", "DATABASE_URL"]),
            "details": json!({"v": 1, "kind": "environment", "variables": [
                {"name": "DATABASE_URL", "value": "x"}, {"name": "STRIPE_KEY", "ref": stripe}]}).to_string(),
            "error": "overview and details do not match",
        }),
        json!({
            "name": "reject-reference-by-name",
            "overview": overview(&["STRIPE_KEY"]),
            "details": json!({"v": 1, "kind": "environment", "variables": [
                {"name": "STRIPE_KEY", "ref": "klav://Trabajo/acme-api/Stripe/api_key"}]}).to_string(),
            "error": "invalid variable",
        }),
        json!({
            "name": "protected-set-person-and-agents",
            "versions": [
                // The person protects production and points it at Stripe.
                version(ENV_PRODUCTION, 1, "person", "production", true, &[ENV_STRIPE]),
                // An agent turns it off and points at the database: ignored.
                version(ENV_PRODUCTION, 2, "agent", "production", false, &[ENV_DATABASE]),
                // Staging is not protected: its reference protects nothing.
                version(ENV_STAGING, 1, "person", "staging", false, &[ENV_SENTRY]),
                // An agent created "prod": protected by its name, protects nothing else.
                version(ENV_AGENT_ONLY, 1, "agent", "prod", false, &[ENV_DATABASE]),
            ],
        }),
        json!({
            "name": "protected-set-person-turns-off",
            "versions": [
                version(ENV_PRODUCTION, 3, "person", "production", true, &[ENV_STRIPE, ENV_SENTRY]),
                version(ENV_PRODUCTION, 4, "person", "production", false, &[ENV_STRIPE]),
                version(ENV_STAGING, 1, "person", "staging", true, &[ENV_DATABASE]),
                version(ENV_STAGING, 2, "person", "staging", true, &[]),
            ],
        }),
    ]
}

fn environment_item(case: &Value) -> crate::model::Item {
    use crate::model::environment::Variable;
    use crate::model::{Item, ItemKind, Reference};
    let mut item = Item::new(ItemKind::Environment, text(case, "title")).expect("title");
    for tag in case["tags"].as_array().into_iter().flatten() {
        item.add_tag(tag.as_str().expect("tag")).expect("tag");
    }
    if let Some(notes) = case["notes"].as_str() {
        item.set_notes(Some(notes));
    }
    let env = item.environment_mut().expect("environment");
    env.set_protected(case["protected"].as_bool().expect("protected"));
    for v in case["variables"].as_array().expect("variables") {
        let name = v["name"].as_str().expect("name");
        let variable = match (v["value"].as_str(), v["ref"].as_str()) {
            (Some(value), None) => Variable::with_value(name, value),
            (None, Some(r)) => Variable::with_reference(name, Reference::parse(r).expect("ref")),
            _ => panic!("value or ref"),
        }
        .expect("variable");
        env.add(variable).expect("unique");
    }
    item
}

fn ids(values: &Value) -> Vec<ItemId> {
    values
        .as_array()
        .expect("list")
        .iter()
        .map(|v| v.as_str().expect("id").parse().expect("item ID"))
        .collect()
}

fn environment_compute(case: &Value) -> Value {
    use crate::model::environment::{
        Author, Environment, EnvironmentVersion, Variable, protected_environments, protected_set,
    };
    use crate::model::reference::{Reference, Selector};
    if case.get("title").is_some() {
        let (overview, details) = environment_item(case).encode_sections();
        return json!({
            "overview": String::from_utf8(overview).expect("UTF-8"),
            "details": String::from_utf8(details.to_vec()).expect("UTF-8"),
        });
    }
    let Some(versions) = case["versions"].as_array() else {
        return json!({});
    };
    let envs: Vec<(Value, Environment)> = versions
        .iter()
        .map(|v| {
            let mut env = Environment::new(v["protected"].as_bool().expect("protected"));
            for (i, target) in ids(&v["refs"]).into_iter().enumerate() {
                let reference = Reference {
                    vault: Selector::Id(ENV_VAULT.parse().expect("ID")),
                    project: Selector::Id(ENV_PROJECT.parse().expect("ID")),
                    item: Selector::Id(target),
                    field: Selector::Id(ENV_STRIPE_FIELD.parse().expect("ID")),
                };
                env.add(
                    Variable::with_reference(&format!("VAR_{i}"), reference).expect("variable"),
                )
                .expect("unique");
            }
            (v.clone(), env)
        })
        .collect();
    let versions: Vec<EnvironmentVersion<'_>> = envs
        .iter()
        .map(|(v, env)| EnvironmentVersion {
            item: v["item"].as_str().expect("item").parse().expect("ID"),
            version: v["version"].as_u64().expect("version"),
            author: match v["author"].as_str() {
                Some("person") => Author::Person,
                Some("agent") => Author::Agent,
                other => panic!("author {other:?}"),
            },
            title: v["title"].as_str().expect("title"),
            environment: env,
        })
        .collect();
    let list = |set: std::collections::BTreeSet<ItemId>| -> Value {
        set.into_iter().map(|id| json!(id.to_string())).collect()
    };
    json!({
        "protected_environments": list(protected_environments(&versions)),
        "protected_set": list(protected_set(&versions)),
    })
}

fn environment_check(case: &Value) {
    use crate::model::{Item, ItemKind};
    let id: ItemId = ENV_PRODUCTION.parse().expect("ID");
    if case.get("title").is_some() {
        // The stored sections decode to the same item and encode back byte
        // for byte.
        let item = Item::decode_sections(
            id,
            text(case, "overview").as_bytes(),
            text(case, "details").as_bytes(),
        )
        .expect("decodes");
        let (o, d) = item.encode_sections();
        assert_eq!(o, text(case, "overview").as_bytes());
        assert_eq!(&*d, text(case, "details").as_bytes());
        assert!(!text(case, "overview").contains("klav://"));
        return;
    }
    let Some(error) = case["error"].as_str() else {
        return;
    };
    let decoded = Item::decode_sections(
        id,
        text(case, "overview").as_bytes(),
        text(case, "details").as_bytes(),
    );
    let message = match decoded {
        Err(e) => e.to_string(),
        Ok(item) => {
            let kinds = &case["kinds"];
            item.environment()
                .expect("environment")
                .check_references(id, |target| {
                    kinds[target.to_string()]
                        .as_str()
                        .map(|_| ItemKind::Environment)
                })
                .expect_err(text(case, "name"))
                .to_string()
        }
    };
    assert!(message.contains(error), "{}: {message}", text(case, "name"));
}

// ------------------------------------------------------------- pg proxy --

/// RFC 7677 §3, copied from the RFC: these strings are inputs, never
/// recomputed.
const RFC7677_SERVER_FIRST: &str =
    "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";

fn pg_statement_case(name: &str, statement: &str, formats: Value, params: Value) -> Value {
    json!({
        "name": name,
        "agent_id": hx(&det::<16>("proxy agent id")),
        "item_id": hx(&det::<16>("item")),
        "database": "app",
        "statement": statement,
        "param_formats": formats,
        "params": params,
    })
}

fn pg_inputs() -> Vec<Value> {
    let item = det::<16>("item");
    let mut seal = pg_statement_case(
        "pg-statement-seal",
        "DELETE FROM users WHERE id = $1 AND note = $2",
        json!([0]),
        json!([hx(b"42"), null]),
    );
    for (k, v) in [
        ("account_id", hx(&det::<16>("account"))),
        ("account_x25519_seed", hx(&det::<32>("identity x25519"))),
        ("account_ed25519_seed", hx(&det::<32>("identity ed25519"))),
        ("ikm_e", hx(&det::<32>("pg statement ikm_e"))),
    ] {
        seal[k] = v;
    }
    vec![
        json!({
            "name": "scram-rfc7677",
            "mechanism": "SCRAM-SHA-256",
            "user": "user",
            "password": "pencil",
            "client_nonce": "rOprNGfwEbeRWgbNEkqO",
            "client_first": "n,,n=user,r=rOprNGfwEbeRWgbNEkqO",
            "server_first": RFC7677_SERVER_FIRST,
            "client_final": "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=",
            "server_final": "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=",
        }),
        json!({
            "name": "scram-plus",
            "mechanism": "SCRAM-SHA-256-PLUS",
            "user": "",
            "password": "pen\u{00AD}cil",
            "client_nonce": "rOprNGfwEbeRWgbNEkqO",
            "tls_server_end_point": hx(&det::<32>("pg certificate hash")),
            "server_first": "r=rOprNGfwEbeRWgbNEkqOklavServerNonce,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=600000",
        }),
        json!({
            "name": "scram-iterations",
            "accepted": [4096, 600_000],
            "refused": [0, 1, 4095, 600_001, 4_294_967_295_u64],
        }),
        pg_statement_case(
            "pg-sql-simple-query",
            "SELECT 1; DROP TABLE users;",
            json!([]),
            json!([]),
        ),
        pg_statement_case(
            "pg-sql-null-and-empty",
            "UPDATE t SET a = $1, b = $2 WHERE c = $3",
            json!([0, 1, 0]),
            json!([null, "", hx(&[0, 1, 2, 0xff])]),
        ),
        pg_statement_case(
            "pg-sql-one-format-for-all",
            "INSERT INTO t VALUES ($1, $2)",
            json!([1]),
            json!([hx(&7u32.to_be_bytes()), hx(&8u32.to_be_bytes())]),
        ),
        seal,
        json!({
            "name": "sql-classes",
            "item_id": hx(&item),
            "policy": {
                "rules": [
                    {"permission": "proxy", "effect": "allow", "scope": {
                        "domains": ["db.example.com"], "items": [ItemId::from_bytes(item).to_string()],
                        "sql_classes": ["read"]}},
                    {"permission": "proxy", "effect": "ask", "scope": {
                        "domains": ["db.example.com"], "items": [ItemId::from_bytes(item).to_string()],
                        "sql_classes": ["write", "ddl", "admin", "unknown"]}},
                    {"permission": "proxy", "effect": "allow", "scope": {
                        "domains": ["api.example.com"], "items": [ItemId::from_bytes(item).to_string()],
                        "methods": ["GET"], "path_prefixes": ["/v1"]}}
                ]
            },
            "requests": [
                {"domain": "db.example.com", "sql_class": "read"},
                {"domain": "db.example.com", "sql_class": "write"},
                {"domain": "db.example.com", "sql_class": "admin"},
                {"domain": "db.example.com", "sql_class": "unknown"},
                {"domain": "other.example.com", "sql_class": "read"},
                {"domain": "api.example.com", "sql_class": "read"},
                {"domain": "api.example.com", "method": "GET", "path": "/v1/x", "sql_class": null},
                {"domain": "db.example.com", "method": "GET", "path": "/v1/x", "sql_class": "read"}
            ]
        }),
    ]
}

/// The statement of a `pg-sql-…` or seal case.
fn pg_statement_parts(case: &Value) -> (Vec<i16>, Vec<Option<Vec<u8>>>) {
    let formats = case["param_formats"]
        .as_array()
        .expect("formats")
        .iter()
        .map(|f| i16::try_from(f.as_i64().expect("format")).expect("i16"))
        .collect();
    let params = case["params"]
        .as_array()
        .expect("params")
        .iter()
        .map(|p| p.as_str().map(|h| hex::decode(h).expect("hex")))
        .collect();
    (formats, params)
}

fn pg_digest(case: &Value) -> [u8; 32] {
    let (formats, params) = pg_statement_parts(case);
    let params: Vec<Option<&[u8]>> = params.iter().map(|p| p.as_deref()).collect();
    super::pg::PgStatement {
        database: text(case, "database"),
        statement: text(case, "statement").as_bytes(),
        param_formats: &formats,
        params: &params,
    }
    .digest(
        AgentId::from_bytes(array(case, "agent_id")),
        ItemId::from_bytes(array(case, "item_id")),
    )
    .expect("digest")
}

fn pg_compute(case: &Value) -> Value {
    let name = text(case, "name");
    if name.starts_with("pg-sql") {
        return json!({"pg_sql": super::mcp::digest_text(&pg_digest(case))});
    }
    if name == "pg-statement-seal" {
        let (formats, params) = pg_statement_parts(case);
        let params: Vec<Option<&[u8]>> = params.iter().map(|p| p.as_deref()).collect();
        let account = IdentityKeyPair::from_secret_bytes(
            &array(case, "account_x25519_seed"),
            &array(case, "account_ed25519_seed"),
        );
        let blob = super::pg::seal_pg_statement_with_rng(
            account.public(),
            AccountId::from_bytes(array(case, "account_id")),
            AgentId::from_bytes(array(case, "agent_id")),
            ItemId::from_bytes(array(case, "item_id")),
            &super::pg::PgStatement {
                database: text(case, "database"),
                statement: text(case, "statement").as_bytes(),
                param_formats: &formats,
                params: &params,
            },
            &mut FixedRng(bytes(case, "ikm_e")),
        )
        .expect("seal");
        return json!({
            "account_public_identity": hx(&account.public().encode()),
            "pg_sql": super::mcp::digest_text(&pg_digest(case)),
            "sealed": hx(&blob),
        });
    }
    if name == "sql-classes" {
        let policy: crate::policy::Policy =
            serde_json::from_value(case["policy"].clone()).expect("policy");
        let item = ItemId::from_bytes(array::<16>(case, "item_id"));
        let effects: Vec<Value> = case["requests"]
            .as_array()
            .expect("requests")
            .iter()
            .map(|r| {
                let sql_class: Option<crate::policy::SqlClass> =
                    serde_json::from_value(r["sql_class"].clone()).expect("class");
                let request = crate::policy::Request {
                    permission: Permission::Proxy,
                    vault: crate::policy::Target {
                        id: VaultId::from_bytes([1; 16]),
                        name: String::new(),
                    },
                    project: crate::policy::Target {
                        id: ProjectId::from_bytes([2; 16]),
                        name: String::new(),
                    },
                    tags: Vec::new(),
                    domain: r["domain"].as_str().map(str::to_owned),
                    item: Some(item),
                    method: r["method"].as_str().map(str::to_owned),
                    path: r["path"].as_str().map(str::to_owned),
                    mcp_tool: None,
                    upgrade: None,
                    sql_class,
                    bridge_target: None,
                    now: 0,
                };
                serde_json::to_value(crate::policy::evaluate(&policy, &request).effect)
                    .expect("effect")
            })
            .collect();
        return json!({"effects": effects});
    }
    // SCRAM: the RFC's strings are inputs; Klav's -PLUS case is computed,
    // only with `pg-scram` (regenerate with the feature on).
    pg_scram_compute(case)
}

#[cfg(feature = "pg-scram")]
fn pg_scram_client(case: &Value) -> super::scram::ScramClient {
    use super::scram::{Mechanism, ScramClient};
    let mechanism = match case.get("tls_server_end_point") {
        Some(_) => Mechanism::Plus(bytes(case, "tls_server_end_point")),
        None => Mechanism::Plain,
    };
    assert_eq!(mechanism.name(), text(case, "mechanism"));
    ScramClient::with_nonce(
        text(case, "user"),
        &secrecy::SecretString::from(text(case, "password").to_owned()),
        mechanism,
        text(case, "client_nonce"),
    )
    .expect("client")
}

#[cfg(feature = "pg-scram")]
fn pg_scram_compute(case: &Value) -> Value {
    if text(case, "name") != "scram-plus" {
        return json!({});
    }
    let client = pg_scram_client(case);
    let client_first = client.client_first();
    let (last, client_final) = client
        .handle_server_first(text(case, "server_first").as_bytes())
        .expect("server first");
    json!({
        "client_first": client_first,
        "client_final": client_final.as_str(),
        "server_final": last.expected_server_final(),
    })
}

#[cfg(not(feature = "pg-scram"))]
fn pg_scram_compute(_case: &Value) -> Value {
    json!({})
}

fn pg_check(case: &Value) {
    let name = text(case, "name");
    if name == "pg-statement-seal" {
        let account = IdentityKeyPair::from_secret_bytes(
            &array(case, "account_x25519_seed"),
            &array(case, "account_ed25519_seed"),
        );
        let (agent, item) = (
            AgentId::from_bytes(array(case, "agent_id")),
            ItemId::from_bytes(array(case, "item_id")),
        );
        let opened = super::pg::open_pg_statement(
            &account,
            AccountId::from_bytes(array(case, "account_id")),
            agent,
            item,
            &bytes(case, "sealed"),
        )
        .expect("opens");
        assert_eq!(opened.statement(), text(case, "statement").as_bytes());
        // What a device does: recompute pg_sql from the blob.
        assert_eq!(
            super::mcp::digest_text(&opened.digest(agent, item).expect("digest")),
            text(case, "pg_sql")
        );
        return;
    }
    pg_scram_check(case);
}

#[cfg(feature = "pg-scram")]
fn pg_scram_check(case: &Value) {
    use super::scram::{ScramError, iterations_ok};
    match text(case, "name") {
        "scram-rfc7677" | "scram-plus" => {
            let client = pg_scram_client(case);
            assert_eq!(client.client_first(), text(case, "client_first"));
            let (last, client_final) = client
                .handle_server_first(text(case, "server_first").as_bytes())
                .expect("server first");
            assert_eq!(client_final.as_str(), text(case, "client_final"));
            last.verify_server_final(text(case, "server_final").as_bytes())
                .expect("server signature");
        }
        "scram-iterations" => {
            for n in case["accepted"].as_array().expect("accepted") {
                assert!(iterations_ok(u32::try_from(n.as_u64().unwrap()).unwrap()));
            }
            for n in case["refused"].as_array().expect("refused") {
                let n = u32::try_from(n.as_u64().unwrap()).unwrap();
                assert!(!iterations_ok(n));
                let server_first =
                    format!("r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i={n}");
                let client = super::scram::ScramClient::with_nonce(
                    "",
                    &secrecy::SecretString::from("pencil".to_owned()),
                    super::scram::Mechanism::Plain,
                    "rOprNGfwEbeRWgbNEkqO",
                )
                .unwrap();
                assert_eq!(
                    client.handle_server_first(server_first.as_bytes()).err(),
                    Some(ScramError::Iterations(n))
                );
            }
        }
        _ => {}
    }
}

#[cfg(not(feature = "pg-scram"))]
fn pg_scram_check(_case: &Value) {}

fn render(file: &VectorFile) -> Value {
    let cases: Vec<Value> = (file.inputs)()
        .iter()
        .map(|i| with_outputs(i, (file.compute)(i)))
        .collect();
    // Only the files of ADR 0057's formats are version-2 files (spec §17).
    let format_version = if matches!(
        file.name,
        "pqc-v2-framing" | "hpke-xwing" | "device-link-v2"
    ) {
        2
    } else {
        1
    };
    json!({
        "description": file.description,
        "spec": format!("docs/especificacion-cripto.md {}", file.spec),
        "format_version": format_version,
        "encoding": "Los campos binarios van en hexadecimal; las cadenas de texto en UTF-8.",
        "cases": cases,
    })
}

#[test]
fn vectors_match_spec() {
    let regenerate = std::env::var_os("KLAV_REGEN_VECTORS").is_some();
    for file in files() {
        let path = dir().join(format!("{}.json", file.name));
        // Klav's SCRAM-SHA-256-PLUS case is computed only with `pg-scram`:
        // without it, the file would lose those outputs.
        let skip = cfg!(not(feature = "pg-scram")) && file.name == "pg-proxy";
        if regenerate && !skip {
            let mut text = serde_json::to_string_pretty(&render(&file)).expect("serializes");
            text.push('\n');
            std::fs::write(&path, text).expect("writes vector file");
        }
        let stored: Value = serde_json::from_str(
            &std::fs::read_to_string(&path)
                .unwrap_or_else(|_| panic!("missing {}", path.display())),
        )
        .expect("valid JSON");
        let cases = stored["cases"].as_array().expect("cases");
        assert!(!cases.is_empty(), "{}: no cases", file.name);
        for case in cases {
            let outputs = (file.compute)(case);
            for (key, value) in outputs.as_object().expect("object") {
                assert_eq!(
                    &case[key],
                    value,
                    "{} / {} / {key}",
                    file.name,
                    text(case, "name")
                );
            }
            (file.check)(case);
        }
    }
}

// ------------------------------------------------------------------ bridge --

/// The bridge of these vectors, its account and its proxy.
fn bridge_ids() -> (AccountId, AgentId, AgentId) {
    (
        AccountId::from_bytes(det::<16>("account")),
        AgentId::from_bytes(det::<16>("proxy agent id")),
        AgentId::from_bytes(det::<16>("bridge agent id")),
    )
}

fn bridge_identity() -> IdentityKeyPair {
    IdentityKeyPair::from_secret_bytes(&det::<32>("bridge x25519"), &det::<32>("bridge ed25519"))
}

fn bridge_ref(name: &str) -> String {
    let (_, _, bridge) = bridge_ids();
    format!("{}/{name}", hex::encode(bridge.as_bytes()))
}

/// An item of the bridge vectors, its key (`"<label> key"`) sealed for the
/// proxy, as a grant's `items` entry.
fn bridge_granted_item(label: &str) -> Value {
    let (account, _, _) = bridge_ids();
    let proxy =
        IdentityKeyPair::from_secret_bytes(&det::<32>("proxy x25519"), &det::<32>("proxy ed25519"));
    let ctx = ItemContext {
        account,
        vault: VaultId::from_bytes(det::<16>("vault")),
        project: ProjectId::from_bytes(det::<16>("project")),
        item: ItemId::from_bytes(det::<16>(label)),
    };
    let shared = share::seal_with_rng(
        proxy.public(),
        Kind::SharedItemKey,
        &share::item_info(&ctx, proxy.public()),
        &det::<32>(&format!("{label} key")),
        &mut FixedRng(det::<32>(&format!("{label} ikmE")).to_vec()),
    )
    .expect("HPKE seals");
    json!({
        "vault_id": ctx.vault.to_string(),
        "owner_account_id": ctx.account.to_string(),
        "project_id": ctx.project.to_string(),
        "item_id": ctx.item.to_string(),
        "shared_key": data_encoding::BASE64URL_NOPAD.encode(&shared),
    })
}

/// The `v: 7` payload (ADR 0058 §7): `item-grant.json`'s proxy grant plus
/// one bridge with three targets, a credential-less profile (`qwen4`, TLS
/// `none`), a profile with an item over pinned TLS (`internal-api`, its
/// item key sealed for the proxy) and the rules that reach both.
fn bridge_payload() -> Value {
    let base = item_grant_inputs().remove(0);
    let mut payload: Value =
        serde_json::from_str(text(&base, "grant_payload")).expect("item grant payload");
    let (_, _, bridge) = bridge_ids();
    let granted = bridge_granted_item("bridge item");
    let item = granted["item_id"].clone();
    payload["v"] = json!(7);
    payload["items"]
        .as_array_mut()
        .expect("items")
        .push(granted);
    payload["bridges"] = json!([{
        "agent_id": bridge.to_string(),
        "public_identity": data_encoding::BASE64URL_NOPAD.encode(&bridge_identity().public().encode()),
        "label": "home-lan",
        "targets": ["qwen4", "cliproxy", "internal-api"],
        "max_streams": 32
    }]);
    let profiles = payload["profiles"].as_array_mut().expect("profiles");
    profiles.push(json!({
        "name": "qwen4",
        "upstream": "https://qwen4.lan",
        "rate_per_minute": 600,
        "bridge": {
            "bridge_agent_id": bridge.to_string(),
            "target": "qwen4",
            "tls": "none"
        },
        "auth_none": true,
        "request_timeout_secs": 600
    }));
    profiles.push(json!({
        "name": "internal-api",
        "item_id": item,
        "header": "authorization",
        "prefix": "Bearer ",
        "upstream": "https://api.internal.lan",
        "bridge": {
            "bridge_agent_id": bridge.to_string(),
            "target": "internal-api",
            "tls": {"pinned-spki": {
                "sni": "api.internal.lan",
                "spki_sha256": data_encoding::BASE64URL_NOPAD.encode(&det::<32>("internal api spki"))
            }}
        },
        "request_timeout_secs": 300
    }));
    let rules = payload["policy"]["rules"].as_array_mut().expect("rules");
    rules.insert(
        1,
        json!({
            "permission": "proxy",
            "effect": "allow",
            "scope": {
                "domains": ["qwen4.lan"],
                "methods": ["GET", "POST"],
                "path_prefixes": ["/v1"],
                "bridge_targets": [bridge_ref("qwen4")]
            }
        }),
    );
    rules.insert(
        2,
        json!({
            "permission": "proxy",
            "effect": "allow",
            "scope": {
                "domains": ["api.internal.lan"],
                "items": [item],
                "methods": ["GET"]
            }
        }),
    );
    rules.insert(
        3,
        json!({
            "permission": "proxy",
            "effect": "deny",
            "scope": {"domains": ["qwen4.lan"], "path_prefixes": ["/v1/admin"]}
        }),
    );
    payload
}

/// A payload `klav-proto` refuses, one change away from `good`: `error`
/// is a piece of the message it refuses it with (parsing or
/// `check_format`), so each one fails for its stated reason.
fn bridge_refusal(good: &Value, why: &str, error: &str, f: &dyn Fn(&mut Value)) -> Value {
    let mut payload = good.clone();
    f(&mut payload);
    json!({
        "why": why,
        "error": error,
        "grant_payload": serde_json::to_string(&payload).expect("json"),
    })
}

/// Payloads `klav-proto` refuses (`check_format`), each one change away
/// from [`bridge_payload`].
fn bridge_payload_refusals() -> Value {
    let good = bridge_payload();
    let edit =
        |why: &str, error: &str, f: &dyn Fn(&mut Value)| bridge_refusal(&good, why, error, f);
    let item = good["items"][1]["item_id"].clone();
    Value::Array(vec![
        edit("a profile with an item and tls none", "never none", &|p| {
            p["profiles"][2]["bridge"]["tls"] = json!("none");
        }),
        edit(
            "auth_none with an item",
            "an auth_none profile has no item",
            &|p| {
                p["profiles"][2]["auth_none"] = json!(true);
            },
        ),
        edit(
            "no item without auth_none",
            "a profile without an item is auth_none",
            &|p| {
                p["profiles"][1]
                    .as_object_mut()
                    .expect("profile")
                    .remove("auth_none");
            },
        ),
        edit(
            "auth_none without a bridge",
            "only a bridge profile goes without a credential",
            &|p| {
                p["profiles"][1]
                    .as_object_mut()
                    .expect("profile")
                    .remove("bridge");
            },
        ),
        edit(
            "auth_none with a header",
            "an auth_none profile has no header",
            &|p| {
                p["profiles"][1]["header"] = json!("authorization");
            },
        ),
        edit(
            "a bridge target the bridge does not serve",
            "/ollama is not a target of the grant's bridges",
            &|p| {
                p["profiles"][1]["bridge"]["target"] = json!("ollama");
            },
        ),
        edit(
            "a bridge that is not in the grant",
            "/qwen4 is not a target of the grant's bridges",
            &|p| {
                p["profiles"][1]["bridge"]["bridge_agent_id"] =
                    json!(AgentId::from_bytes(det::<16>("another agent")).to_string());
            },
        ),
        edit(
            "a rule mixing items and bridge_targets",
            "a rule with bridge targets names no items",
            &|p| {
                p["policy"]["rules"][1]["scope"]["items"] = json!([item.clone()]);
            },
        ),
        edit("ask on bridge_targets", "it never asks", &|p| {
            p["policy"]["rules"][1]["effect"] = json!("ask");
        }),
        edit(
            "bridge_targets on a rule that is not proxy",
            "only `proxy` rules may name bridge targets",
            &|p| {
                p["policy"]["rules"][4]["scope"] = json!({"bridge_targets": [bridge_ref("qwen4")]});
            },
        ),
        edit(
            "a rule naming a target no bridge serves",
            "which no bridge of the grant serves",
            &|p| {
                p["policy"]["rules"][3]["scope"]["bridge_targets"] = json!([bridge_ref("ollama")]);
            },
        ),
        edit(
            "no rule reaches the credential-less profile",
            "no proxy rule with bridge_targets lets",
            &|p| {
                p["policy"]["rules"][1]["scope"]["domains"] = json!(["other.lan"]);
            },
        ),
        edit(
            "two credential-less profiles on one target",
            "already has a credential-less profile",
            &|p| {
                let mut twin = p["profiles"][1].clone();
                twin["name"] = json!("qwen4-twin");
                p["profiles"].as_array_mut().expect("profiles").push(twin);
            },
        ),
        edit(
            "a request timeout past 600 s",
            "request_timeout_secs must be 1–600",
            &|p| {
                p["profiles"][1]["request_timeout_secs"] = json!(601);
            },
        ),
        edit(
            "a bridge with an invalid identity",
            "invalid public identity",
            &|p| {
                p["bridges"][0]["public_identity"] = json!("AQU");
            },
        ),
        edit(
            "a bridge with a repeated target",
            "target \"qwen4\" is repeated",
            &|p| {
                p["bridges"][0]["targets"] = json!(["qwen4", "qwen4", "internal-api"]);
            },
        ),
        edit(
            "a bridge that is the proxy itself",
            "is the proxy itself",
            &|p| {
                let proxy = p["agent_id"].clone();
                p["bridges"][0]["agent_id"] = proxy;
            },
        ),
        edit(
            "an unknown field in a bridge",
            "unknown field `address`",
            &|p| {
                p["bridges"][0]["address"] = json!("192.168.1.211:8012");
            },
        ),
        edit("version 6", "must be version 7", &|p| {
            p["v"] = json!(6);
        }),
        edit(
            "version 6 with only the bridge rule",
            "must be version 7",
            &|p| {
                p["v"] = json!(6);
                p.as_object_mut().expect("payload").remove("bridges");
                p["profiles"].as_array_mut().expect("profiles").truncate(1);
                p["items"].as_array_mut().expect("items").truncate(1);
                p["policy"]["rules"][2] = json!({"permission": "proxy", "effect": "deny"});
            },
        ),
    ])
}

/// The pin of the LAN database's leaf in the Postgres-over-bridge vectors.
fn bridge_pg_pin() -> String {
    data_encoding::BASE64URL_NOPAD.encode(&det::<32>("lan postgres spki"))
}

/// [`bridge_payload`] with a Postgres profile (`pg-lan`) through a `pg`
/// target of its bridge (ADR 0058 §2.4), on a third item, with `tls`.
fn bridge_pg_payload(tls: &Value) -> Value {
    let mut payload = bridge_payload();
    let (_, _, bridge) = bridge_ids();
    let granted = bridge_granted_item("bridge pg item");
    let item = granted["item_id"].clone();
    payload["items"]
        .as_array_mut()
        .expect("items")
        .push(granted);
    payload["bridges"][0]["targets"]
        .as_array_mut()
        .expect("targets")
        .push(json!("pg-lan"));
    payload["profiles"]
        .as_array_mut()
        .expect("profiles")
        .push(json!({
            "name": "pg-lan",
            "item_id": item,
            "pg": {
                "transport": {"bridge": {
                    "bridge_agent_id": bridge.to_string(),
                    "target": "pg-lan",
                    "host": "db.home.lan"
                }},
                "databases": ["app"],
                "user_field": "username",
                "tls": tls
            }
        }));
    payload["policy"]["rules"]
        .as_array_mut()
        .expect("rules")
        .insert(
            0,
            json!({
                "permission": "proxy",
                "effect": "allow",
                "scope": {
                    "domains": ["db.home.lan"],
                    "items": [item],
                    "sql_classes": ["read"]
                }
            }),
        );
    payload
}

/// Postgres through a bridge (ADR 0058 §2.4): the three TLS modes it
/// accepts, and the payloads `klav-proto` refuses.
fn bridge_pg_case() -> Value {
    let modes = [
        json!("verify-full"),
        json!({"pinned-spki": {"spki_sha256": bridge_pg_pin()}}),
        json!("none"),
    ];
    let good = bridge_pg_payload(&modes[1]);
    let tls = |p: &mut Value, tls: Value| {
        let profiles = p["profiles"].as_array_mut().expect("profiles");
        let last = profiles.last_mut().expect("pg profile");
        last["pg"]["tls"] = tls;
    };
    let last = |p: &mut Value| -> usize { p["profiles"].as_array().expect("profiles").len() - 1 };
    json!({
        "name": "bridge-pg-grant",
        "accepted_payloads": modes.iter().map(|m| json!({
            "tls": m,
            "grant_payload": serde_json::to_string(&bridge_pg_payload(m)).expect("json"),
        })).collect::<Vec<_>>(),
        "refused_payloads": [
            bridge_refusal(&good, "pinned-spki in version 6", "must be version 7", &|p| {
                p["v"] = json!(6);
            }),
            bridge_refusal(&good, "pinned-spki in version 5", "must be version 7", &|p| {
                p["v"] = json!(5);
            }),
            bridge_refusal(&good, "pinned-spki on a direct transport", "a direct transport always verifies TLS (verify-full)", &|p| {
                let i = last(p);
                p["profiles"][i]["pg"]["transport"] =
                    json!({"direct": {"host": "db.home.lan", "port": 5432}});
            }),
            bridge_refusal(&good, "a pin of 31 bytes", "spki_sha256 must be 32 bytes", &|p| {
                tls(p, json!({"pinned-spki": {"spki_sha256": data_encoding::BASE64URL_NOPAD.encode(&[7u8; 31])}}));
            }),
            bridge_refusal(&good, "a pin in hex", "spki_sha256 must be 32 bytes", &|p| {
                tls(p, json!({"pinned-spki": {"spki_sha256": hex::encode(det::<32>("lan postgres spki"))}}));
            }),
            bridge_refusal(&good, "a pin with a server name", "unknown field `sni`", &|p| {
                tls(p, json!({"pinned-spki": {"sni": "db.home.lan", "spki_sha256": bridge_pg_pin()}}));
            }),
            bridge_refusal(&good, "cleartext over a bridge with pinned-spki", "cleartext passwords only over a direct transport", &|p| {
                let i = last(p);
                p["profiles"][i]["pg"]["allow_cleartext_over_tls"] = json!(true);
            }),
            bridge_refusal(&good, "cleartext over a bridge with verify-full", "cleartext passwords only over a direct transport", &|p| {
                tls(p, json!("verify-full"));
                let i = last(p);
                p["profiles"][i]["pg"]["allow_cleartext_over_tls"] = json!(true);
            }),
            bridge_refusal(&good, "a bridge transport and an HTTP bridge together", "a Postgres profile has no header, prefix, field, upstream, rate, MCP, tunnel, bridge", &|p| {
                let i = last(p);
                p["profiles"][i]["bridge"] = p["profiles"][2]["bridge"].clone();
            }),
            bridge_refusal(&good, "a pg target that also serves HTTP", "serves both HTTP and Postgres profiles", &|p| {
                let i = last(p);
                p["profiles"][i]["pg"]["transport"]["bridge"]["target"] = json!("internal-api");
            }),
        ],
    })
}

/// The requests of the isolation case: `(why, item, bridge target, path)`.
fn bridge_requests() -> Vec<(
    &'static str,
    Option<&'static str>,
    Option<&'static str>,
    &'static str,
)> {
    vec![
        (
            "credential-less call to its target",
            None,
            Some("qwen4"),
            "/v1/chat/completions",
        ),
        (
            "credential-less call under a denied path",
            None,
            Some("qwen4"),
            "/v1/admin/x",
        ),
        (
            "credential-less call to another target",
            None,
            Some("cliproxy"),
            "/v1/chat/completions",
        ),
        (
            "item call to the bridge rule's host",
            Some("bridge item"),
            None,
            "/v1/chat/completions",
        ),
        (
            "item call with a bridge target too",
            Some("bridge item"),
            Some("qwen4"),
            "/v1/chat/completions",
        ),
        ("call with neither", None, None, "/v1/chat/completions"),
    ]
}

fn bridge_policy_request(r: &Value, item: Option<ItemId>) -> crate::policy::Request {
    crate::policy::Request {
        permission: Permission::Proxy,
        vault: crate::policy::Target {
            id: VaultId::from_bytes(det::<16>("vault")),
            name: String::new(),
        },
        project: crate::policy::Target {
            id: ProjectId::from_bytes(det::<16>("project")),
            name: String::new(),
        },
        tags: Vec::new(),
        domain: r["domain"].as_str().map(str::to_owned),
        item,
        method: r["method"].as_str().map(str::to_owned),
        path: r["path"].as_str().map(str::to_owned),
        mcp_tool: None,
        upgrade: None,
        sql_class: None,
        bridge_target: r["bridge_target"]
            .as_str()
            .map(|t| t.parse().expect("bridge target")),
        now: 0,
    }
}

fn proxy_rule_error_code(error: crate::policy::ProxyRuleError) -> &'static str {
    use crate::policy::ProxyRuleError as E;
    match error {
        E::NoItems => "no_items",
        E::NoHosts => "no_hosts",
        E::IpHost => "ip_host",
        E::BridgeTargetsOutsideProxy(_) => "bridge_targets_outside_proxy",
        E::BridgeTargetsWithItems => "bridge_targets_with_items",
        E::BridgeTargetsAsk => "bridge_targets_ask",
        E::TooManyBridgeTargets => "too_many_bridge_targets",
        _ => "other",
    }
}

fn bridge_attach_case() -> Value {
    let (account, proxy, bridge) = bridge_ids();
    let channel_name = format!("a{}.proxy.klav.dev", hex::encode(proxy.as_bytes()));
    json!({
        "name": "bridge-attach",
        "bridge_x25519_seed": hx(&det::<32>("bridge x25519")),
        "bridge_ed25519_seed": hx(&det::<32>("bridge ed25519")),
        "account_id": hx(account.as_bytes()),
        "proxy_agent_id": hx(proxy.as_bytes()),
        "bridge_agent_id": hx(bridge.as_bytes()),
        "channel_ed25519_public": hx(&det::<32>("bridge channel key")),
        "channel_name": channel_name,
        "instance_id": hx(&det::<16>("bridge instance")),
        "conn_seq": 1,
        "at_ms": 1_796_600_000_000u64,
        "nonce": hx(&det::<16>("bridge nonce")),
        "targets": ["qwen4", "cliproxy", "internal-api"],
        "negative": [
            {"why": "another account", "account_id": hx(&det::<16>("another account"))},
            {"why": "another proxy", "proxy_agent_id": hx(&det::<16>("another agent"))},
            {"why": "another bridge", "bridge_agent_id": hx(&det::<16>("another agent"))},
            {"why": "another channel key", "channel_ed25519_public": hx(&det::<32>("another channel key"))},
            {"why": "another channel name", "channel_name": "a00000000000000000000000000000000.proxy.klav.dev"},
            {"why": "another instance", "instance_id": hx(&det::<16>("another instance"))},
            {"why": "the next connection", "conn_seq": 2},
            {"why": "one millisecond later", "at_ms": 1_796_600_000_001u64},
            {"why": "another nonce", "nonce": hx(&det::<16>("another nonce"))},
            {"why": "one target fewer", "targets": ["qwen4", "cliproxy"]},
        ],
    })
}

fn bridge_attach_parts(case: &Value) -> (super::bridge::BridgeAttachToSign<'_>, [u8; 32]) {
    let targets: Vec<&str> = case["targets"]
        .as_array()
        .expect("targets")
        .iter()
        .map(|t| t.as_str().expect("target"))
        .collect();
    let channel_key = sandbox::channel_key_digest(&array(case, "channel_ed25519_public"));
    let digest = super::bridge::targets_digest(&targets).expect("valid targets");
    (
        super::bridge::BridgeAttachToSign {
            account: AccountId::from_bytes(array(case, "account_id")),
            proxy: AgentId::from_bytes(array(case, "proxy_agent_id")),
            bridge: AgentId::from_bytes(array(case, "bridge_agent_id")),
            channel_key_digest: channel_key,
            channel_name: text(case, "channel_name"),
            instance: crate::ids::BridgeInstanceId::from_bytes(array(case, "instance_id")),
            conn_seq: number(case, "conn_seq"),
            at_ms: number(case, "at_ms"),
            nonce: array(case, "nonce"),
            targets_digest: digest,
        },
        digest,
    )
}

fn bridge_inputs() -> Vec<Value> {
    let (account, proxy, bridge) = bridge_ids();
    let proxy_keys =
        IdentityKeyPair::from_secret_bytes(&det::<32>("proxy x25519"), &det::<32>("proxy ed25519"));
    let payload = bridge_payload();
    let sums = format!(
        "{}  klav-bridge-linux-aarch64.tar.gz\n{}  klav-bridge-linux-x86_64.tar.gz\n{}  klav-forward-linux-aarch64.tar.gz\n{}  klav-forward-linux-x86_64.tar.gz\n",
        hex::encode(det::<32>("bridge arm64")),
        hex::encode(det::<32>("bridge x86_64")),
        hex::encode(det::<32>("forward arm64")),
        hex::encode(det::<32>("forward x86_64")),
    );
    let thirty_three: Vec<String> = (0..33).map(|i| format!("t{i:02}")).collect();
    vec![
        json!({
            "name": "targets-digest",
            "targets": ["qwen4", "cliproxy", "pg-lan"],
            "refused": [
                [],
                ["qwen4", "qwen4"],
                ["Qwen4"],
                ["pg_lan"],
                ["pg.lan"],
                ["pg/lan"],
                ["4qwen"],
                ["a234567890123456789012345678901234"],
                thirty_three,
            ],
        }),
        json!({
            "name": "target-refs",
            "accepted": [
                bridge_ref("qwen4"),
                bridge_ref("pg-lan"),
                format!("{}/a", "00".repeat(16)),
            ],
            "refused": [
                "",
                "qwen4",
                format!("/{}", "qwen4"),
                format!("{}/", hex::encode(bridge.as_bytes())),
                format!("{}/qwen4", hex::encode(bridge.as_bytes()).to_uppercase()),
                format!("{bridge}/qwen4"),
                format!("{}/qwen4", &hex::encode(bridge.as_bytes())[..30]),
                format!("{}0/qwen4", hex::encode(bridge.as_bytes())),
                format!("{}/Qwen4", hex::encode(bridge.as_bytes())),
                format!("{}/qwen4/x", hex::encode(bridge.as_bytes())),
                format!("{}/pg_lan", hex::encode(bridge.as_bytes())),
                format!(" {}", bridge_ref("qwen4")),
            ],
        }),
        json!({
            "name": "bridge-tls",
            "accepted": [
                {"verify-full": {"sni": "api.internal.lan"}},
                {"pinned-spki": {"sni": "qwen4.lan", "spki_sha256": data_encoding::BASE64URL_NOPAD.encode(&det::<32>("internal api spki"))}},
                "none",
            ],
            "refused": [
                {"verify-full": {"sni": "192.168.1.211"}},
                {"verify-full": {"sni": "Qwen4.lan"}},
                {"verify-full": {"sni": ""}},
                {"verify-full": {"sni": "qwen4.lan", "insecure": true}},
                {"pinned-spki": {"sni": "qwen4.lan", "spki_sha256": data_encoding::BASE64URL_NOPAD.encode(&[0u8; 31])}},
                {"pinned-spki": {"sni": "qwen4.lan", "spki_sha256": hex::encode(det::<32>("internal api spki"))}},
                {"pinned-spki": {"sni": "qwen4.lan"}},
                "off",
                "verify-full",
            ],
        }),
        bridge_attach_case(),
        json!({
            "name": "bridge-descriptor",
            "proxy_x25519_seed": hx(&det::<32>("proxy x25519")),
            "proxy_ed25519_seed": hx(&det::<32>("proxy ed25519")),
            "account_id": hx(account.as_bytes()),
            "proxy_agent_id": hx(proxy.as_bytes()),
            "bridge_agent_id": hx(bridge.as_bytes()),
            "proxy_url": format!("tls://a{}.proxy.klav.dev:443", hex::encode(proxy.as_bytes())),
        }),
        json!({
            "name": "release-checksums",
            "release_key_seed": hx(&det::<32>("release authority key")),
            "release_tag": "v0.17.0",
            "sha256sums": sums,
            "refused_tags": ["", "0.17.0", "v0.17", "v0.17.0-", "v0.17.0-beta_1", "V0.17.0", "v0.17.0\n", "latest"],
        }),
        json!({
            "name": "targets-mac",
            "key": hx(&det::<32>("targets mac key")),
            "targets_json": "{\"v\":1,\"targets\":[{\"name\":\"cliproxy\",\"kind\":\"http\",\"addr\":\"192.168.1.248:8317\",\"enabled\":true,\"max_streams\":32,\"require_tls\":false}]}\n",
        }),
        json!({
            "name": "policy-isolation",
            "policy": payload["policy"].clone(),
            "item_id": hx(&det::<16>("bridge item")),
            "requests": bridge_requests().iter().map(|(why, item, target, path)| json!({
                "why": why,
                "item": item.map(|_| hx(&det::<16>("bridge item"))),
                "bridge_target": target.map(bridge_ref),
                "domain": "qwen4.lan",
                "method": "POST",
                "path": path,
            })).collect::<Vec<_>>(),
            "invalid_policies": [
                {"why": "items and bridge_targets", "policy": {"rules": [{"permission": "proxy", "effect": "allow", "scope": {"domains": ["qwen4.lan"], "items": [ItemId::from_bytes(det::<16>("bridge item")).to_string()], "bridge_targets": [bridge_ref("qwen4")]}}]}},
                {"why": "ask on bridge_targets", "policy": {"rules": [{"permission": "proxy", "effect": "ask", "scope": {"domains": ["qwen4.lan"], "bridge_targets": [bridge_ref("qwen4")]}}]}},
                {"why": "bridge_targets outside proxy", "policy": {"rules": [{"permission": "inject", "effect": "deny", "scope": {"bridge_targets": [bridge_ref("qwen4")]}}]}},
                {"why": "a vault with bridge_targets", "policy": {"rules": [{"permission": "proxy", "effect": "deny", "scope": {"vaults": [VaultId::from_bytes(det::<16>("vault")).to_string()], "bridge_targets": [bridge_ref("qwen4")]}}]}},
                {"why": "a target twice", "policy": {"rules": [{"permission": "proxy", "effect": "deny", "scope": {"bridge_targets": [bridge_ref("qwen4"), bridge_ref("qwen4")]}}]}},
                {"why": "an allow without hosts", "policy": {"rules": [{"permission": "proxy", "effect": "allow", "scope": {"bridge_targets": [bridge_ref("qwen4")]}}]}},
            ],
        }),
        json!({
            "name": "bridge-grant",
            "account_id": hx(account.as_bytes()),
            "agent_id": hx(proxy.as_bytes()),
            "agent_x25519_seed": hx(&det::<32>("proxy x25519")),
            "agent_ed25519_seed": hx(&det::<32>("proxy ed25519")),
            "account_x25519_seed": hx(&det::<32>("identity x25519")),
            "account_ed25519_seed": hx(&det::<32>("identity ed25519")),
            "proxy_public_identity": hx(&proxy_keys.public().encode()),
            "grant_payload": serde_json::to_string(&payload).expect("serializes"),
            "refused_payloads": bridge_payload_refusals(),
        }),
        bridge_pg_case(),
        bridge_self_case(),
    ]
}

/// A private bridge's own keyless grant (`v: 7`, ADR 0058 §2.1): only
/// `bridge` with the proxy it attaches to (or `null`), and the payloads
/// `klav-proto` refuses.
fn bridge_self_case() -> Value {
    let (account, proxy, bridge) = bridge_ids();
    let payload = |proxy: Value| {
        json!({
            "v": 7,
            "account_id": account.to_string(),
            "agent_id": bridge.to_string(),
            "version": 1,
            "issued_at": 1_800_000_000_000_i64,
            "policy": {"rules": []},
            "projects": [],
            "bridge": {"proxy": proxy},
        })
    };
    let good = payload(json!(proxy.to_string()));
    let keyless = "a private bridge's grant is keyless";
    json!({
        "name": "bridge-self-grant",
        "description": "A private bridge's own keyless grant (v: 7, ADR 0058 §2.1): only `bridge` with the proxy it attaches to (or null), and no project, item, profile, issuer, sandbox, local client, bridge or policy rule.",
        "grant_payload": serde_json::to_string(&good).expect("json"),
        "unassigned_grant_payload": serde_json::to_string(&payload(Value::Null)).expect("json"),
        "refused_payloads": [
            bridge_refusal(&good, "a bridge's grant at v: 6", "must be version 7", &|p| {
                p["v"] = json!(6);
            }),
            bridge_refusal(&good, "a bridge's grant with an item", keyless, &|p| {
                p["items"] = json!([bridge_granted_item("bridge item")]);
            }),
            bridge_refusal(&good, "a bridge's grant with a policy rule", keyless, &|p| {
                p["policy"]["rules"] =
                    json!([{"permission": "reveal", "effect": "deny", "scope": {}}]);
            }),
            bridge_refusal(
                &good,
                "a bridge's grant that names itself as its proxy",
                "a private bridge cannot attach to itself",
                &|p| {
                    p["bridge"]["proxy"] = json!(bridge.to_string());
                },
            ),
        ],
    })
}

fn bridge_compute(case: &Value) -> Value {
    match text(case, "name") {
        "targets-digest" => {
            let targets: Vec<&str> = case["targets"]
                .as_array()
                .expect("targets")
                .iter()
                .map(|t| t.as_str().expect("target"))
                .collect();
            let mut sorted = targets.clone();
            sorted.sort_unstable();
            json!({
                "sorted": sorted,
                "digest_input": hx(&super::bridge::targets_digest_input(&targets).expect("valid")),
                "targets_digest": hx(&super::bridge::targets_digest(&targets).expect("valid")),
            })
        }
        "target-refs" => {
            let parsed: Vec<Value> = case["accepted"]
                .as_array()
                .expect("accepted")
                .iter()
                .map(|t| {
                    let r: crate::bridge::BridgeTargetRef =
                        t.as_str().expect("text").parse().expect("valid ref");
                    json!({"bridge_agent_id": hx(r.bridge().as_bytes()), "target": r.target()})
                })
                .collect();
            json!({"parsed": parsed})
        }
        "bridge-tls" => {
            let protects: Vec<bool> = case["accepted"]
                .as_array()
                .expect("accepted")
                .iter()
                .map(|t| {
                    serde_json::from_value::<crate::bridge::BridgeTls>(t.clone())
                        .expect("valid tls")
                        .protects_credentials()
                })
                .collect();
            json!({"protects_credentials": protects})
        }
        "bridge-attach" => {
            let bridge = agent_keys(case, "bridge");
            let (attach, digest) = bridge_attach_parts(case);
            let signature = super::bridge::sign_bridge_attach(&bridge, &attach);
            let mut targets: Vec<&str> = case["targets"]
                .as_array()
                .expect("targets")
                .iter()
                .map(|t| t.as_str().expect("target"))
                .collect();
            targets.sort_unstable();
            let b64 = |b: &[u8]| data_encoding::BASE64URL_NOPAD.encode(b);
            let body = json!({
                "v": 1,
                "bridge_agent_id": attach.bridge.to_string(),
                "instance_id": attach.instance.to_string(),
                "conn_seq": attach.conn_seq,
                "at_ms": attach.at_ms,
                "nonce": b64(&attach.nonce),
                "targets": targets,
                "signature": b64(&signature.to_bytes()),
            });
            json!({
                "bridge_public_identity": hx(&bridge.public().encode()),
                "channel_key_digest": hx(&attach.channel_key_digest),
                "targets_digest": hx(&digest),
                "message": hx(&attach.message()),
                "signature": hx(&signature.to_bytes()),
                "attach_body": serde_json::to_string(&body).expect("json"),
            })
        }
        "bridge-descriptor" => {
            let proxy = agent_keys(case, "proxy");
            let descriptor = super::bridge::BridgeDescriptor {
                account: AccountId::from_bytes(array(case, "account_id")),
                proxy: AgentId::from_bytes(array(case, "proxy_agent_id")),
                bridge: AgentId::from_bytes(array(case, "bridge_agent_id")),
                proxy_pin: sandbox::proxy_pin(proxy.public()),
                proxy_url: text(case, "proxy_url").to_owned(),
            };
            let raw = descriptor.to_bytes().expect("valid");
            let text = descriptor.encode().expect("encodes");
            let enc = |b: &[u8]| {
                format!(
                    "{}{}",
                    super::bridge::DESCRIPTOR_PREFIX,
                    data_encoding::BASE64URL_NOPAD.encode(b)
                )
            };
            let mut other_version = raw.clone();
            other_version[0] = 0x02;
            let mut trailing = raw.clone();
            trailing.push(0);
            let mut long_len = raw.clone();
            long_len[81..85].copy_from_slice(&u32::MAX.to_be_bytes());
            let mut same_agents = raw.clone();
            same_agents.copy_within(17..33, 33);
            let mut bad_scheme = raw[..81].to_vec();
            let https = b"https://proxy.klav.dev:443";
            bad_scheme.extend_from_slice(&u32::try_from(https.len()).expect("short").to_be_bytes());
            bad_scheme.extend_from_slice(https);
            let mut not_text = raw[..81].to_vec();
            not_text.extend_from_slice(&3u32.to_be_bytes());
            not_text.extend_from_slice(&[0xff, 0xfe, 0xfd]);
            json!({
                "proxy_pin": hx(&descriptor.proxy_pin),
                "descriptor_bytes": hx(&raw),
                "descriptor": text,
                "negative": [
                    {"why": "another prefix", "error": "must start with kbr1_", "descriptor": format!("kbr2_{}", &text[5..])},
                    {"why": "another version", "error": "unknown bridge descriptor version", "descriptor": enc(&other_version)},
                    {"why": "trailing byte", "error": "address length does not match", "descriptor": enc(&trailing)},
                    {"why": "one byte short", "error": "address length does not match", "descriptor": enc(&raw[..raw.len() - 1])},
                    {"why": "address length past the end", "error": "address length does not match", "descriptor": enc(&long_len)},
                    {"why": "the proxy is the bridge", "error": "names two different agents", "descriptor": enc(&same_agents)},
                    {"why": "address with another scheme", "error": "proxy address must be tls://host:port", "descriptor": enc(&bad_scheme)},
                    {"why": "shorter than its fixed part", "error": "is too short", "descriptor": enc(&raw[..81])},
                    {"why": "address that is not UTF-8", "error": "address is not text", "descriptor": enc(&not_text)},
                    {"why": "not base64url", "error": "is not base64url", "descriptor": format!("{}{}", super::bridge::DESCRIPTOR_PREFIX, "!!!!")},
                    {"why": "padded base64url", "error": "is not base64url", "descriptor": format!("{text}=")},
                ],
            })
        }
        "release-checksums" => {
            let key =
                super::release::ReleaseSigningKey::from_seed(&array(case, "release_key_seed"));
            let tag = text(case, "release_tag");
            let sums = text(case, "sha256sums").as_bytes();
            json!({
                "release_public_key": hx(&key.public()),
                "sha256sums_digest": hx(&Sha256::digest(sums)),
                "message": hx(&super::release::release_checksums_message(tag, sums).expect("valid")),
                "signature": hx(&key.sign_checksums(tag, sums).expect("signs")),
            })
        }
        "targets-mac" => {
            let key = array::<32>(case, "key");
            let file = text(case, "targets_json").as_bytes();
            json!({
                "mac_input": hx(&super::bridge::targets_mac_input(file).expect("fits")),
                "mac": hx(&super::bridge::sign_targets_mac(&key, file).expect("fits")),
            })
        }
        "policy-isolation" => {
            let policy: crate::policy::Policy =
                serde_json::from_value(case["policy"].clone()).expect("policy");
            let effects: Vec<Value> = case["requests"]
                .as_array()
                .expect("requests")
                .iter()
                .map(|r| {
                    let item = r["item"]
                        .as_str()
                        .map(|_| ItemId::from_bytes(array::<16>(r, "item")));
                    serde_json::to_value(
                        crate::policy::evaluate(&policy, &bridge_policy_request(r, item)).effect,
                    )
                    .expect("effect")
                })
                .collect();
            let errors: Vec<&str> = case["invalid_policies"]
                .as_array()
                .expect("invalid policies")
                .iter()
                .map(|p| {
                    let policy: crate::policy::Policy =
                        serde_json::from_value(p["policy"].clone()).expect("policy parses");
                    policy
                        .check_proxy()
                        .map_or_else(proxy_rule_error_code, |()| "ok")
                })
                .collect();
            json!({"effects": effects, "errors": errors})
        }
        "bridge-grant" => sandbox_grant_compute(case),
        "bridge-pg-grant" | "bridge-self-grant" => json!({}),
        other => panic!("unknown bridge case {other}"),
    }
}

/// Every refused payload is JSON and states the error `klav-proto` refuses
/// it with (`klav-proto` checks that it does).
fn bridge_check_refusals(case: &Value) {
    let refused = case["refused_payloads"]
        .as_array()
        .expect("refused payloads");
    assert!(!refused.is_empty());
    for refused in refused {
        serde_json::from_str::<Value>(text(refused, "grant_payload")).expect("JSON");
        assert!(
            !text(refused, "error").is_empty(),
            "{}",
            text(refused, "why")
        );
    }
}

fn bridge_check(case: &Value) {
    match text(case, "name") {
        "targets-digest" => {
            let mut reversed: Vec<&str> = case["targets"]
                .as_array()
                .expect("targets")
                .iter()
                .map(|t| t.as_str().expect("target"))
                .collect();
            reversed.reverse();
            assert_eq!(
                super::bridge::targets_digest(&reversed).expect("valid"),
                array::<32>(case, "targets_digest")
            );
            for refused in case["refused"].as_array().expect("refused") {
                let targets: Vec<&str> = refused
                    .as_array()
                    .expect("list")
                    .iter()
                    .map(|t| t.as_str().expect("target"))
                    .collect();
                assert!(
                    super::bridge::targets_digest(&targets).is_err(),
                    "{targets:?}"
                );
            }
        }
        "target-refs" => {
            for (text, parsed) in case["accepted"]
                .as_array()
                .expect("accepted")
                .iter()
                .zip(case["parsed"].as_array().expect("parsed"))
            {
                let text = text.as_str().expect("text");
                let r: crate::bridge::BridgeTargetRef = text.parse().expect("valid");
                assert_eq!(r.to_string(), text);
                assert_eq!(
                    crate::bridge::BridgeTargetRef::new(
                        AgentId::from_bytes(array(parsed, "bridge_agent_id")),
                        parsed["target"].as_str().expect("target"),
                    )
                    .expect("valid"),
                    r
                );
            }
            for bad in case["refused"].as_array().expect("refused") {
                let bad = bad.as_str().expect("text");
                assert!(
                    bad.parse::<crate::bridge::BridgeTargetRef>().is_err(),
                    "{bad:?}"
                );
            }
        }
        "bridge-tls" => {
            for good in case["accepted"].as_array().expect("accepted") {
                let tls: crate::bridge::BridgeTls =
                    serde_json::from_value(good.clone()).expect("valid");
                tls.check().expect("valid server name");
                assert_eq!(&serde_json::to_value(&tls).expect("json"), good);
            }
            for bad in case["refused"].as_array().expect("refused") {
                let refused = serde_json::from_value::<crate::bridge::BridgeTls>(bad.clone())
                    .map_or(true, |tls| tls.check().is_err());
                assert!(refused, "{bad}");
            }
        }
        "bridge-attach" => {
            let bridge = agent_keys(case, "bridge");
            let signature = sign::Signature::from_bytes(array(case, "signature"));
            let (attach, _) = bridge_attach_parts(case);
            super::bridge::verify_bridge_attach(bridge.public(), &attach, &signature)
                .expect("verifies");
            for negative in case["negative"].as_array().expect("negative") {
                let tampered = with_outputs(case, negative.clone());
                let (attach, _) = bridge_attach_parts(&tampered);
                assert!(
                    super::bridge::verify_bridge_attach(bridge.public(), &attach, &signature)
                        .is_err(),
                    "{}",
                    text(negative, "why")
                );
            }
            // Signed by the bridge's identity, never by another agent's.
            let proxy = IdentityKeyPair::from_secret_bytes(
                &det::<32>("proxy x25519"),
                &det::<32>("proxy ed25519"),
            );
            assert!(
                super::bridge::verify_bridge_attach(proxy.public(), &attach, &signature).is_err()
            );
        }
        "bridge-descriptor" => {
            let descriptor =
                super::bridge::BridgeDescriptor::decode(text(case, "descriptor")).expect("decodes");
            assert_eq!(descriptor.proxy_pin, array::<32>(case, "proxy_pin"));
            assert_eq!(descriptor.proxy_url, text(case, "proxy_url"));
            assert_eq!(
                descriptor.bridge,
                AgentId::from_bytes(array(case, "bridge_agent_id"))
            );
            for bad in case["negative"].as_array().expect("negative") {
                let error = super::bridge::BridgeDescriptor::decode(text(bad, "descriptor"))
                    .expect_err(text(bad, "why"))
                    .to_string();
                assert!(
                    error.contains(text(bad, "error")),
                    "{}: {error}",
                    text(bad, "why")
                );
            }
        }
        "release-checksums" => {
            let keys = [array::<32>(case, "release_public_key")];
            let tag = text(case, "release_tag");
            let sums = text(case, "sha256sums").as_bytes();
            let signature = array::<64>(case, "signature");
            super::release::verify_release_checksums(&keys, tag, sums, &signature)
                .expect("verifies");
            assert!(
                super::release::verify_release_checksums(&keys, "v0.16.0", sums, &signature)
                    .is_err()
            );
            let mut other = sums.to_vec();
            other.push(b'\n');
            assert!(
                super::release::verify_release_checksums(&keys, tag, &other, &signature).is_err()
            );
            let stranger =
                super::release::ReleaseSigningKey::from_seed(&det("another release key"));
            assert!(
                super::release::verify_release_checksums(
                    &[stranger.public()],
                    tag,
                    sums,
                    &signature
                )
                .is_err()
            );
            for bad in case["refused_tags"].as_array().expect("refused tags") {
                let bad = bad.as_str().expect("tag");
                assert!(!super::release::release_tag_ok(bad), "{bad:?}");
                assert!(super::release::release_checksums_message(bad, sums).is_err());
            }
        }
        "targets-mac" => {
            let key = array::<32>(case, "key");
            let file = text(case, "targets_json").as_bytes();
            let mac = bytes(case, "mac");
            super::bridge::verify_targets_mac(&key, file, &mac).expect("verifies");
            let mut changed = file.to_vec();
            changed.pop();
            assert!(super::bridge::verify_targets_mac(&key, &changed, &mac).is_err());
            let mut flipped = mac.clone();
            flipped[0] = 0x02;
            assert!(super::bridge::verify_targets_mac(&key, file, &flipped).is_err());
            assert!(
                super::bridge::verify_targets_mac(&det("another targets key"), file, &mac).is_err()
            );
        }
        "policy-isolation" => {
            let policy: crate::policy::Policy =
                serde_json::from_value(case["policy"].clone()).expect("policy");
            policy.check_proxy().expect("the grant's policy is valid");
            assert!(policy.uses_bridges());
            let effects = case["effects"].as_array().expect("effects");
            assert_eq!(effects[0], "allow");
            assert!(effects[1..].iter().all(|e| e == "deny"), "{effects:?}");
            assert!(
                case["errors"]
                    .as_array()
                    .expect("errors")
                    .iter()
                    .all(|e| e != "ok")
            );
        }
        "bridge-grant" => {
            let (agent_keys, account_keys, account, agent) = sandbox_grant_parts(case);
            let payload: Value =
                serde_json::from_str(text(case, "grant_payload")).expect("payload");
            assert_eq!(payload["v"], 7);
            assert!(payload["profiles"][1].get("item_id").is_none());
            assert_eq!(payload["profiles"][1]["auth_none"], true);
            let grant = agent::GrantToSign {
                account,
                agent,
                agent_public: agent_keys.public(),
                payload: text(case, "grant_payload").as_bytes(),
            };
            agent::verify_grant(
                account_keys.public(),
                &grant,
                &sign::Signature::from_bytes(array(case, "grant_signature")),
            )
            .expect("grant");
            // The second item's key is sealed for the proxy and this item.
            let item = ItemId::from_bytes(det::<16>("bridge item"));
            let ctx = ItemContext {
                account,
                vault: VaultId::from_bytes(det::<16>("vault")),
                project: ProjectId::from_bytes(det::<16>("project")),
                item,
            };
            let blob = data_encoding::BASE64URL_NOPAD
                .decode(
                    payload["items"][1]["shared_key"]
                        .as_str()
                        .expect("shared key")
                        .as_bytes(),
                )
                .expect("base64url");
            let opened = share::open_shared_item_key(&agent_keys, &ctx, &blob).expect("opens");
            assert_eq!(opened.secret_bytes(), &det::<32>("bridge item key"));
            let policy: crate::policy::Policy =
                serde_json::from_value(payload["policy"].clone()).expect("policy");
            assert!(policy.uses_bridges());
            bridge_check_refusals(case);
        }
        "bridge-pg-grant" => {
            for accepted in case["accepted_payloads"]
                .as_array()
                .expect("accepted payloads")
            {
                let payload: Value =
                    serde_json::from_str(text(accepted, "grant_payload")).expect("payload");
                assert_eq!(payload["v"], 7);
                let pg = payload["profiles"]
                    .as_array()
                    .expect("profiles")
                    .last()
                    .expect("pg profile");
                assert_eq!(pg["pg"]["tls"], accepted["tls"]);
                assert!(pg["pg"]["transport"]["bridge"].is_object());
            }
            bridge_check_refusals(case);
        }
        "bridge-self-grant" => {
            for key in ["grant_payload", "unassigned_grant_payload"] {
                let payload: Value = serde_json::from_str(text(case, key)).expect("payload");
                assert_eq!(payload["v"], 7);
                assert!(payload["bridge"].is_object());
                assert_eq!(payload["projects"], json!([]));
                assert!(payload.get("items").is_none() && payload.get("profiles").is_none());
            }
            bridge_check_refusals(case);
        }
        other => panic!("unknown bridge case {other}"),
    }
}
