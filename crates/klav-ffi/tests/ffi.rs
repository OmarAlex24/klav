//! `KlavCore` against the real server: a phone signs in to an account
//! made on a laptop, unlocks with a fake keystore (Face ID), reads and
//! edits items, fills only on the item's site, and approves an agent.

mod common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use common::ServerProcess;
use klav_client::{Home, SignupRequest};
use klav_core::crypto::identity::IdentityKeyPair;
use klav_core::crypto::kdf::MasterPassword;
use klav_core::ids::{AgentId, ItemId};
use klav_core::model::item::{Item, ItemKind};
use klav_ffi::{
    AcceptedLoss, FieldEdit, ItemEdit, ItemInfo, ItemQuery, KeystoreError, KeystoreKey,
    KeystoreWrap, Kind, KlavCore, KlavError, NewItemInput, PlatformKeystore, SiteRelation,
    site_relation,
};
use klav_proto::Blob;
use klav_proto::agent::RegisterAgent;
use klav_proto::auth::DeviceKind;
use secrecy::ExposeSecret;

const PASSWORD: &str = "correct horse battery staple";
const SECRET: &str = "MARKER-ffi-github-password-77";
const TOTP: &str = "JBSWY3DPEHPK3PXP";

const OK: u8 = 0;
const CANCEL: u8 = 1;
const INVALIDATED: u8 = 2;
const OTHER: u8 = 3;

/// A keystore that behaves like the Secure Enclave without one: the
/// "shared secret" of a wrap is remembered by its ephemeral point, and a
/// key only opens on the device that made it.
struct FakeKeystore {
    device: Mutex<String>,
    mode: AtomicU8,
    boot: AtomicU64,
    secrets: Mutex<HashMap<Vec<u8>, Vec<u8>>>,
    created: AtomicU64,
}

impl FakeKeystore {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            device: Mutex::new("this iPhone".into()),
            mode: AtomicU8::new(OK),
            boot: AtomicU64::new(1_700_000_000),
            secrets: Mutex::new(HashMap::new()),
            created: AtomicU64::new(0),
        })
    }

    /// From now on it is the keystore of `device`, which started at `boot`.
    fn on(&self, device: &str, boot: u64) {
        *self.device.lock().expect("test setup") = device.into();
        self.boot.store(boot, Ordering::SeqCst);
    }

    fn handle(&self) -> Vec<u8> {
        format!("a key of {}", self.device.lock().expect("test setup")).into_bytes()
    }
}

fn random_point() -> Vec<u8> {
    let mut p = vec![0x04];
    p.extend(klav_core::ids::ItemId::generate().as_bytes());
    p.extend(klav_core::ids::ItemId::generate().as_bytes());
    p.extend(klav_core::ids::ItemId::generate().as_bytes());
    p.extend(klav_core::ids::ItemId::generate().as_bytes());
    p.truncate(65);
    p
}

impl PlatformKeystore for FakeKeystore {
    fn available(&self) -> bool {
        true
    }

    fn create_key(&self) -> Result<KeystoreKey, KeystoreError> {
        self.created.fetch_add(1, Ordering::SeqCst);
        Ok(KeystoreKey {
            handle: self.handle(),
            public_key: random_point(),
        })
    }

    fn wrap(&self, public_key: Vec<u8>) -> Result<KeystoreWrap, KeystoreError> {
        assert_eq!(public_key.len(), 65);
        let ephemeral = random_point();
        let mut secret = ItemId::generate().as_bytes().to_vec();
        secret.extend(ItemId::generate().as_bytes());
        self.secrets
            .lock()
            .expect("test setup")
            .insert(ephemeral.clone(), secret.clone());
        Ok(KeystoreWrap {
            ephemeral_public: ephemeral,
            secret,
        })
    }

    fn unwrap(
        &self,
        handle: Vec<u8>,
        ephemeral_public: Vec<u8>,
        reason: String,
    ) -> Result<Vec<u8>, KeystoreError> {
        assert!(!reason.is_empty());
        match self.mode.load(Ordering::SeqCst) {
            _ if handle != self.handle() => Err(KeystoreError::Invalidated),
            CANCEL => Err(KeystoreError::Cancelled),
            INVALIDATED => Err(KeystoreError::Invalidated),
            OTHER => Err(KeystoreError::Other),
            _ => self
                .secrets
                .lock()
                .expect("test setup")
                .get(&ephemeral_public)
                .cloned()
                .ok_or(KeystoreError::Other),
        }
    }

    fn boot_time(&self) -> u64 {
        self.boot.load(Ordering::SeqCst)
    }

    fn device_id(&self) -> Option<String> {
        Some(self.device.lock().expect("test setup").clone())
    }

    fn confirm_owner(&self, _reason: String) -> Result<(), KeystoreError> {
        Ok(())
    }
}

fn github() -> Item {
    let mut item = Item::from_template(ItemKind::Login, "GitHub").expect("test setup");
    item.field_mut("username")
        .expect("test setup")
        .set_value("ana")
        .expect("test setup");
    item.field_mut("password")
        .expect("test setup")
        .set_value(SECRET)
        .expect("test setup");
    item.field_mut("totp")
        .expect("test setup")
        .set_value(TOTP)
        .expect("test setup");
    item.add_url("https://github.com/login")
        .expect("test setup");
    item
}

/// Signs up on "the laptop" and adds a login; returns the Secret Key.
fn laptop(server: &str, dir: &std::path::Path) -> String {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test setup");
    rt.block_on(async {
        let home = Home::at(dir.join("laptop"));
        let (mut laptop, kit) = klav_client::signup(
            &home,
            SignupRequest {
                server: server.to_owned(),
                email: "ana@example.com".into(),
                password: MasterPassword::new(PASSWORD),
                device_name: "laptop".into(),
                device_kind: DeviceKind::Cli,
                invite: None,
            },
        )
        .await
        .expect("test setup");
        let vault = laptop.find_vault("Personal").expect("test setup");
        let project = laptop.find_project(vault, "General").expect("test setup");
        laptop
            .add_item(vault, project, &github())
            .await
            .expect("test setup");
        kit.secret_key().to_text().expose_secret().to_owned()
    })
}

/// Registers an agent with its own key, as `klav agent register` does.
fn register_agent(server: &str, name: &str) -> (AgentId, String) {
    let keys = IdentityKeyPair::generate();
    let id = AgentId::generate();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test setup");
    let status = rt.block_on(async {
        reqwest::Client::new()
            .post(format!("{server}/v1/agents/register"))
            .json(&RegisterAgent {
                id,
                email: "ana@example.com".into(),
                name: name.into(),
                public_identity: Blob::new(keys.public().encode().to_vec()),
                note: Some("deploys".into()),
            })
            .send()
            .await
            .expect("test setup")
            .status()
    });
    assert_eq!(status.as_u16(), 202);
    (id, klav_core::crypto::agent::pairing_code(keys.public()))
}

#[test]
fn a_phone_signs_in_unlocks_with_face_id_and_fills_only_on_the_right_site() {
    let server = ServerProcess::start(900);
    let dir = tempfile::tempdir().unwrap();
    let secret_key = laptop(&server.url, dir.path());
    let home = dir.path().join("phone");
    let core = KlavCore::new(home.display().to_string()).unwrap();
    let keystore = FakeKeystore::new();
    let ks: Arc<dyn PlatformKeystore> = keystore.clone();

    // Not signed in yet; everything else says "locked".
    let status = core.status();
    assert!(!status.has_account && !status.unlocked);
    assert!(matches!(
        core.items(ItemQuery::default()),
        Err(KlavError::Locked)
    ));

    // A wrong password is told apart; the right one signs in and enrols
    // Face ID.
    assert!(matches!(
        core.sign_in(
            server.url.clone(),
            "ana@example.com".into(),
            "wrong".into(),
            secret_key.clone(),
            "iPhone".into(),
            Some(ks.clone()),
        ),
        Err(KlavError::WrongCredentials)
    ));
    let enrolled = core
        .sign_in(
            server.url.clone(),
            "Ana@Example.com".into(),
            PASSWORD.into(),
            secret_key,
            "iPhone".into(),
            Some(ks.clone()),
        )
        .unwrap();
    assert!(enrolled);
    let status = core.status();
    assert!(status.has_account && status.unlocked);
    assert_eq!(status.email.as_deref(), Some("ana@example.com"));
    assert_eq!(status.account_words.unwrap().split_whitespace().count(), 6);

    // Browse: the login arrived with the sync, without secret values.
    assert_eq!(core.vaults().unwrap()[0].name, "Personal");
    let items = core.items(ItemQuery::default()).unwrap();
    assert_eq!(items.len(), 1);
    let id = items[0].id.clone();
    let detail = core.item(id.clone()).unwrap();
    assert!(detail.has_totp);
    assert!(
        detail
            .fields
            .iter()
            .filter(|f| f.secret)
            .all(|f| f.value.is_none())
    );
    assert_eq!(
        detail
            .fields
            .iter()
            .find(|f| f.name == "username")
            .and_then(|f| f.value.clone())
            .as_deref(),
        Some("ana")
    );
    assert!(!format!("{detail:?}").contains(SECRET));
    assert_eq!(
        core.field_value(id.clone(), "password".into()).unwrap(),
        SECRET
    );
    let code = core.totp(id.clone()).unwrap();
    assert_eq!(code.code.len(), 6);
    assert_eq!(code.period, 30);
    assert!(code.remaining >= 1 && code.remaining <= 30);
    let found = core
        .items(ItemQuery {
            text: Some("git".into()),
            ..ItemQuery::default()
        })
        .unwrap();
    assert_eq!(found.len(), 1);
    // Filters by type, and «Codes»: the items with a one-time code.
    let count = |q: ItemQuery| core.items(q).unwrap().len();
    assert_eq!(
        count(ItemQuery {
            codes: true,
            ..ItemQuery::default()
        }),
        1
    );
    assert_eq!(
        count(ItemQuery {
            kinds: vec![Kind::Card, Kind::Note],
            ..ItemQuery::default()
        }),
        0
    );
    assert_eq!(
        count(ItemQuery {
            kinds: vec![Kind::Note, Kind::Login],
            codes: true,
            ..ItemQuery::default()
        }),
        1
    );

    // AutoFill: only GitHub and its subdomains, never look-alikes.
    assert_eq!(core.suggestions("github.com".into()).unwrap().len(), 1);
    assert_eq!(
        core.suggestions("https://gist.github.com/x".into())
            .unwrap()
            .len(),
        1
    );
    assert!(
        core.suggestions("https://github.com.evil.io/login".into())
            .unwrap()
            .is_empty()
    );
    assert!(core.suggestions("http://github.com".into()).is_err());
    let credential = core
        .password_credential(id.clone(), "github.com".into(), false)
        .unwrap();
    assert_eq!(credential.username, "ana");
    assert_eq!(credential.password, SECRET);
    assert!(!format!("{credential:?}").contains(SECRET));
    assert!(matches!(
        core.password_credential(id.clone(), "evil.com".into(), true),
        Err(KlavError::SiteMismatch { .. })
    ));
    assert!(matches!(
        core.one_time_code(id.clone(), "githubb.com".into(), true),
        Err(KlavError::SiteMismatch { .. })
    ));
    assert_eq!(
        core.one_time_code(id.clone(), "github.com".into(), false)
            .unwrap()
            .code
            .len(),
        6
    );
    let identities = core.credential_identities().unwrap();
    assert_eq!(identities.len(), 1);
    assert_eq!(identities[0].hosts, vec!["github.com".to_owned()]);
    assert!(identities[0].has_password && identities[0].has_totp);

    // ADR 0025: exact host, then subdomain, whatever the titles; a login
    // saved for a subdomain only apart on its parent, and only `chosen`.
    let mut created = Vec::new();
    for (title, url) in [
        ("Zeta", "https://my.1password.com/signin"),
        ("Alpha", "https://1password.com"),
        ("Google", "https://accounts.google.com"),
    ] {
        let info = core
            .create_item(NewItemInput {
                kind: Kind::Login,
                title: title.into(),
                vault_id: None,
                project_id: None,
                fields: vec![FieldEdit {
                    name: "password".into(),
                    value: "parent-pass".into(),
                    kind: None,
                }],
                urls: vec![url.into()],
                tags: vec![],
                notes: None,
                expires_at_ms: None,
            })
            .unwrap();
        created.push(info.id);
    }
    let titles = |v: Vec<ItemInfo>| v.into_iter().map(|i| i.title).collect::<Vec<_>>();
    assert_eq!(
        titles(core.suggestions("my.1password.com".into()).unwrap()),
        ["Zeta", "Alpha"]
    );
    assert_eq!(
        titles(core.suggestions("https://1password.com/".into()).unwrap()),
        ["Alpha"]
    );
    let parent = core.parent_suggestions("1password.com".into()).unwrap();
    assert_eq!(parent.len(), 1);
    assert_eq!(parent[0].item.title, "Zeta");
    assert_eq!(parent[0].saved_host, "my.1password.com");
    assert!(
        core.parent_suggestions("my.1password.com".into())
            .unwrap()
            .is_empty()
    );
    let zeta = parent[0].item.id.clone();
    assert!(matches!(
        core.password_credential(zeta.clone(), "1password.com".into(), false),
        Err(KlavError::SiteMismatch { .. })
    ));
    assert_eq!(
        core.password_credential(zeta.clone(), "1password.com".into(), true)
            .unwrap()
            .password,
        "parent-pass"
    );
    // `chosen` never opens a sibling.
    assert!(matches!(
        core.password_credential(zeta, "start.1password.com".into(), true),
        Err(KlavError::SiteMismatch { .. })
    ));
    assert_eq!(
        site_relation("1password.com".into(), vec!["my.1password.com".into()]),
        Some(SiteRelation::Parent)
    );
    assert_eq!(
        site_relation("com".into(), vec!["my.1password.com".into()]),
        None
    );
    // A related site (ADR 0025 §5) is not offered on the iPhone yet, and
    // never fills there, not even when chosen.
    assert_eq!(
        site_relation("mail.google.com".into(), vec!["accounts.google.com".into()]),
        None
    );
    assert!(
        core.suggestions("mail.google.com".into())
            .unwrap()
            .is_empty()
    );
    assert!(
        core.parent_suggestions("mail.google.com".into())
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        core.password_credential(created[2].clone(), "mail.google.com".into(), true),
        Err(KlavError::SiteMismatch { .. })
    ));
    for id in created {
        core.trash_item(id).unwrap();
    }

    // Create, refuse a duplicate title, edit, trash.
    let mail = core
        .create_item(NewItemInput {
            kind: Kind::Login,
            title: "Mail".into(),
            vault_id: None,
            project_id: None,
            fields: vec![FieldEdit {
                name: "password".into(),
                value: "mail-pass".into(),
                kind: None,
            }],
            urls: vec!["https://mail.example.com".into()],
            tags: vec![],
            notes: Some("recovery codes in the safe".into()),
            expires_at_ms: None,
        })
        .unwrap();
    assert!(
        core.create_item(NewItemInput {
            kind: Kind::Note,
            title: "mail".into(),
            vault_id: None,
            project_id: None,
            fields: vec![],
            urls: vec![],
            tags: vec![],
            notes: None,
            expires_at_ms: None,
        })
        .is_err()
    );
    let edited = core
        .edit_item(
            mail.id.clone(),
            ItemEdit {
                title: Some("Mail (work)".into()),
                set: vec![FieldEdit {
                    name: "username".into(),
                    value: "ana@work".into(),
                    kind: None,
                }],
                ..ItemEdit::default()
            },
        )
        .unwrap();
    assert_eq!(edited.title, "Mail (work)");
    assert_eq!(edited.username.as_deref(), Some("ana@work"));
    assert_eq!(
        core.notes(mail.id.clone()).unwrap().as_deref(),
        Some("recovery codes in the safe")
    );
    core.trash_item(mail.id.clone()).unwrap();
    assert_eq!(core.items(ItemQuery::default()).unwrap().len(), 1);
    assert_eq!(core.sync().unwrap().vaults_updated, 0);

    // Lock, then Face ID: cancel keeps the enrolment, success unlocks.
    core.lock();
    assert!(matches!(core.item(id.clone()), Err(KlavError::Locked)));
    let state = core.biometric_state(ks.clone());
    assert!(state.enrolled && state.password_required.is_none());
    keystore.mode.store(CANCEL, Ordering::SeqCst);
    assert!(matches!(
        core.unlock_with_biometrics(ks.clone(), "Unlock Klav".into()),
        Err(KlavError::BiometryFailed { .. })
    ));
    assert!(core.biometric_state(ks.clone()).enrolled);
    keystore.mode.store(OK, Ordering::SeqCst);
    core.unlock_with_biometrics(ks.clone(), "Unlock Klav".into())
        .unwrap();
    assert_eq!(
        core.field_value(id.clone(), "password".into()).unwrap(),
        SECRET
    );

    // After a restart the password is required (and editing the file to
    // claim otherwise does not open: the AAD binds it, spec §12.3).
    core.lock();
    keystore.boot.store(1_700_000_999, Ordering::SeqCst);
    assert!(core.biometric_state(ks.clone()).password_required.is_some());
    assert!(matches!(
        core.unlock_with_biometrics(ks.clone(), "Unlock Klav".into()),
        Err(KlavError::PasswordRequired { .. })
    ));
    let file = home.join("faceid.json");
    let text = std::fs::read_to_string(&file).unwrap();
    std::fs::write(
        &file,
        text.replace("\"boot_time_s\": 1700000000", "\"boot_time_s\": 1700000999"),
    )
    .unwrap();
    assert!(matches!(
        core.unlock_with_biometrics(ks.clone(), "Unlock Klav".into()),
        Err(KlavError::BiometryUnavailable { .. })
    ));
    assert!(!file.exists(), "a tampered enrolment is removed");

    // The password unlocks and enrols again (with a new keystore key).
    assert!(matches!(
        core.unlock_with_password("nope".into(), Some(ks.clone())),
        Err(KlavError::WrongCredentials)
    ));
    assert!(
        core.unlock_with_password(PASSWORD.into(), Some(ks.clone()))
            .unwrap()
    );
    // A passing keystore failure keeps the enrolment.
    core.lock();
    keystore.mode.store(OTHER, Ordering::SeqCst);
    assert!(matches!(
        core.unlock_with_biometrics(ks.clone(), "Unlock Klav".into()),
        Err(KlavError::BiometryFailed { .. })
    ));
    assert!(core.biometric_state(ks.clone()).enrolled);
    // A password time in the future would never expire: the password is
    // asked for.
    let file = home.join("faceid.json");
    let text = std::fs::read_to_string(&file).unwrap();
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    let at = json["password_at_ms"].as_u64().unwrap();
    std::fs::write(
        &file,
        text.replace(&at.to_string(), &(at + 365 * 86_400_000).to_string()),
    )
    .unwrap();
    assert!(core.biometric_state(ks.clone()).password_required.is_some());
    std::fs::write(&file, &text).unwrap();
    keystore.mode.store(INVALIDATED, Ordering::SeqCst);
    assert!(matches!(
        core.unlock_with_biometrics(ks.clone(), "Unlock Klav".into()),
        Err(KlavError::BiometryUnavailable { .. })
    ));
    assert!(!core.biometric_state(ks.clone()).enrolled);
    keystore.mode.store(OK, Ordering::SeqCst);
    core.unlock_with_password(PASSWORD.into(), Some(ks.clone()))
        .unwrap();
    // One key at sign-in, a new one after each removed enrolment.
    assert_eq!(keystore.created.load(Ordering::SeqCst), 3);

    // Agents: the phone sees the pending registration with its words,
    // refuses wrong words and approves with the right ones.
    let (agent, words) = register_agent(&server.url, "deploy-bot");
    let (other, _) = register_agent(&server.url, "spammy");
    let agents = core.agents().unwrap();
    let pending = agents.iter().find(|a| a.id == agent.to_string()).unwrap();
    assert_eq!(pending.status, "pending");
    assert_eq!(pending.pairing_words, words);
    assert_eq!(pending.note.as_deref(), Some("deploys"));
    let general = core.projects(None).unwrap()[0].id.clone();
    assert!(matches!(
        core.approve_agent(
            agent.to_string(),
            "able baker charlie delta echo foxtrot".into(),
            vec![general.clone()],
            None,
        ),
        Err(KlavError::Security { .. })
    ));
    let approved = core
        .approve_agent(agent.to_string(), words, vec![general], Some(7))
        .unwrap();
    assert_eq!(approved.status, "active");
    assert_eq!(approved.projects, vec!["Personal/General".to_owned()]);
    core.deny_agent(other.to_string()).unwrap();
    assert!(core.approvals().unwrap().is_empty());

    // Push registration (the server has no APNs here: it just stores it).
    core.register_push_token("ab".repeat(32), true).unwrap();
    assert!(core.register_push_token("nope".into(), true).is_err());
    core.unregister_push_token().unwrap();

    // Signing out leaves nothing behind (the generator outbox, the pinned
    // audit head and the note of a server move, ADR 0028 §4, included).
    std::fs::write(home.join("generator-outbox.bin"), b"x").unwrap();
    std::fs::write(home.join("audit-head.json"), b"{}").unwrap();
    std::fs::write(home.join("server-moved"), b"https://old.example\n").unwrap();
    // A generator outbox that doesn't open can't be counted: «nothing» is
    // refused (fails closed), and the check fails, so the dialog says Klav
    // couldn't tell and the person accepts whatever is there.
    assert!(core.sign_out(AcceptedLoss::Nothing).is_err());
    assert!(core.sign_out_check().is_err());
    assert!(core.status().has_account);
    core.sign_out(AcceptedLoss::Unknown).expect("sign out");
    assert!(!core.status().has_account);
    assert!(!home.join("cache.bin").exists());
    assert!(!home.join("faceid.json").exists());
    assert!(!home.join("generator-outbox.bin").exists());
    assert!(!home.join("audit-head.json").exists());
    assert!(!home.join("server-moved").exists());
}

/// A new iPhone set up from the old one starts with a copy of Klav's files,
/// `faceid.json` with them, but the key stays in the old one's Secure
/// Enclave. The master password makes a key of its own, so the first Face
/// ID after it opens (reported on 2026-12-22 with an iPhone Duo).
#[test]
fn a_new_iphone_with_the_old_ones_files_makes_its_own_face_id_key() {
    let server = ServerProcess::start(900);
    let dir = tempfile::tempdir().unwrap();
    let secret_key = laptop(&server.url, dir.path());
    let keystore = FakeKeystore::new();
    let ks: Arc<dyn PlatformKeystore> = keystore.clone();
    let created = || keystore.created.load(Ordering::SeqCst);
    let face_id = |core: &KlavCore| core.unlock_with_biometrics(ks.clone(), "Unlock Klav".into());

    let (old_home, new_home) = (dir.path().join("old"), dir.path().join("new"));
    let old = KlavCore::new(old_home.display().to_string()).unwrap();
    keystore.on("the old iPhone", 1_700_000_000);
    old.sign_in(
        server.url.clone(),
        "ana@example.com".into(),
        PASSWORD.into(),
        secret_key,
        "iPhone".into(),
        Some(ks.clone()),
    )
    .unwrap();
    old.lock();
    std::fs::create_dir(&new_home).unwrap();
    for entry in std::fs::read_dir(&old_home).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            std::fs::copy(entry.path(), new_home.join(entry.file_name())).unwrap();
        }
    }

    keystore.on("the new iPhone", 1_700_005_000);
    let new = KlavCore::new(new_home.display().to_string()).unwrap();
    assert!(new.biometric_state(ks.clone()).password_required.is_some());
    assert!(
        new.unlock_with_password(PASSWORD.into(), Some(ks.clone()))
            .unwrap()
    );
    assert_eq!(created(), 2, "a key of its own");
    new.lock();
    face_id(&new).expect("Face ID opens on the new iPhone");
    // The next password keeps that key.
    new.lock();
    new.unlock_with_password(PASSWORD.into(), Some(ks.clone()))
        .unwrap();
    assert_eq!(created(), 2);

    // The old iPhone keeps its own.
    keystore.on("the old iPhone", 1_700_000_000);
    face_id(&old).expect("Face ID still opens on the old iPhone");

    // An enrolment from before Klav wrote the device down may be a copy:
    // the next password makes a new key, once.
    old.lock();
    let file = old_home.join("faceid.json");
    let mut json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert!(json.as_object_mut().unwrap().remove("device").is_some());
    std::fs::write(&file, json.to_string()).unwrap();
    for _ in 0..2 {
        old.unlock_with_password(PASSWORD.into(), Some(ks.clone()))
            .unwrap();
        assert_eq!(created(), 3);
        old.lock();
        face_id(&old).unwrap();
        old.lock();
    }
}

#[test]
fn service_hosts_follow_the_extension_rule() {
    assert_eq!(
        klav_ffi::service_host("GitHub.com".into()).unwrap(),
        "github.com"
    );
    assert_eq!(
        klav_ffi::service_host("https://accounts.google.com/signin".into()).unwrap(),
        "accounts.google.com"
    );
    assert_eq!(
        klav_ffi::service_host("http://127.0.0.1:8080".into()).unwrap(),
        "127.0.0.1"
    );
    assert!(klav_ffi::service_host("http://example.com".into()).is_err());
    assert!(klav_ffi::service_host("".into()).is_err());
    let password = klav_ffi::generate_password(24, true).unwrap();
    assert_eq!(password.chars().count(), 24);
}

/// ADR 0028 on the iPhone: the server field's aliases, the kit after the
/// master password with today's server, and moving the account by hand.
#[test]
fn the_phone_prints_its_kit_and_moves_to_another_url() {
    assert_eq!(
        klav_ffi::server_from_input("klav.dev".into()).unwrap(),
        klav_client::DEFAULT_SERVER
    );
    assert_eq!(
        klav_ffi::server_from_input("klav-server-production.up.railway.app".into()).unwrap(),
        klav_client::DEFAULT_SERVER
    );
    assert_eq!(
        klav_ffi::server_from_input("vault.example.com/".into()).unwrap(),
        "https://vault.example.com"
    );
    assert_eq!(
        klav_ffi::server_name(klav_client::DEFAULT_SERVER.into()),
        "klav.dev"
    );

    let server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let secret_key = laptop(&server.url, dir.path());
    let core = KlavCore::new(dir.path().join("phone").display().to_string()).unwrap();
    core.sign_in(
        server.url.clone(),
        "ana@example.com".into(),
        PASSWORD.into(),
        secret_key,
        "iPhone".into(),
        None,
    )
    .unwrap();

    assert!(matches!(
        core.emergency_kit("wrong".into()),
        Err(KlavError::WrongCredentials)
    ));
    let kit = core.emergency_kit(PASSWORD.into()).unwrap();
    assert!(kit.contains(&format!("Server:     {}\n", server.url)));
    assert!(kit.contains("Secret Key: K1-"));

    // The same server under another name: moved, and still unlocked.
    let new = server.url.replace("127.0.0.1", "localhost");
    assert_eq!(core.set_server(PASSWORD.into(), new.clone()).unwrap(), new);
    let status = core.status();
    assert_eq!(status.server.as_deref(), Some(new.as_str()));
    assert!(status.unlocked);
    core.sync().unwrap();
    assert!(core.emergency_kit(PASSWORD.into()).unwrap().contains(&new));

    // A server without this account: refused, nothing changes.
    let other = ServerProcess::start(900);
    assert!(core.set_server(PASSWORD.into(), other.url.clone()).is_err());
    assert_eq!(core.status().server.as_deref(), Some(new.as_str()));
}

/// `status()` and `lock()` do not wait for a sync stuck on the network,
/// and the stuck call does not hand out its result after the lock.
#[test]
fn status_and_lock_do_not_wait_for_a_server_that_hangs() {
    let server = ServerProcess::start(900);
    let proxy = Proxy::start(&server.url);
    let dir = tempfile::tempdir().unwrap();
    let secret_key = laptop(&server.url, dir.path());
    let core = KlavCore::new(dir.path().join("phone").display().to_string()).unwrap();
    core.sign_in(
        proxy.url.clone(),
        "ana@example.com".into(),
        PASSWORD.into(),
        secret_key,
        "iPhone".into(),
        None,
    )
    .unwrap();
    proxy.set(HANG);
    // The first request may still go down a pooled connection and fail at
    // once; it clears the pool.
    let _ = core.sync();
    let stuck = {
        let core = Arc::clone(&core);
        std::thread::spawn(move || core.sync())
    };
    std::thread::sleep(std::time::Duration::from_millis(500));
    let started = std::time::Instant::now();
    assert!(core.status().unlocked);
    core.lock();
    assert!(!core.status().unlocked);
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    // Only now does the server drop the stuck sync's connection (nothing
    // ends it before, short of the client's HTTP timeout): it fails, and
    // gives nothing back.
    proxy.set(REFUSE);
    assert!(matches!(stuck.join().unwrap(), Err(KlavError::Locked)));
    assert!(matches!(
        core.items(ItemQuery::default()),
        Err(KlavError::Locked)
    ));
}

/// A TCP proxy in front of a server that can start holding every
/// connection without an answer (a host that hangs) or refusing them (a
/// host that is gone). Switching closes the connections it was forwarding
/// or holding, so a call stuck on a host that hangs fails when the test
/// says, not after the client's HTTP timeout.
struct Proxy {
    url: String,
    mode: Arc<AtomicU8>,
    open: Arc<Mutex<Vec<std::net::TcpStream>>>,
    /// The paths asked of the host while it hangs, in order.
    held: Arc<Mutex<Vec<String>>>,
}

const FORWARD: u8 = 0;
const HANG: u8 = 1;
const REFUSE: u8 = 2;

impl Proxy {
    fn start(target: &str) -> Self {
        let target = target.trim_start_matches("http://").to_owned();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the proxy");
        let url = format!("http://{}", listener.local_addr().expect("proxy address"));
        let mode = Arc::new(AtomicU8::new(FORWARD));
        let open: Arc<Mutex<Vec<std::net::TcpStream>>> = Arc::default();
        let held: Arc<Mutex<Vec<String>>> = Arc::default();
        let (m, o, h) = (Arc::clone(&mode), Arc::clone(&open), Arc::clone(&held));
        std::thread::spawn(move || {
            for client in listener.incoming().flatten() {
                // Under the lock `set` takes: a connection accepted in the
                // old mode is never kept after the switch.
                let mut open = o.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                match m.load(Ordering::SeqCst) {
                    FORWARD => {
                        let Ok(server) = std::net::TcpStream::connect(&target) else {
                            continue;
                        };
                        let Ok(kept) = client.try_clone() else {
                            continue;
                        };
                        open.push(kept);
                        let pump = |mut from: std::net::TcpStream, mut to: std::net::TcpStream| {
                            std::thread::spawn(move || {
                                let _ = std::io::copy(&mut from, &mut to);
                                let _ = to.shutdown(std::net::Shutdown::Both);
                            });
                        };
                        let (Ok(c), Ok(s)) = (client.try_clone(), server.try_clone()) else {
                            continue;
                        };
                        pump(c, s);
                        pump(server, client);
                    }
                    HANG => {
                        // Read the request line (never answered) to tell
                        // which call reached the network.
                        if let Ok(reading) = client.try_clone() {
                            let h = Arc::clone(&h);
                            std::thread::spawn(move || {
                                let mut line = String::new();
                                let _ = std::io::BufRead::read_line(
                                    &mut std::io::BufReader::new(reading),
                                    &mut line,
                                );
                                if let Some(path) = line.split_whitespace().nth(1) {
                                    h.lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                                        .push(path.to_owned());
                                }
                            });
                        }
                        open.push(client);
                    }
                    _ => drop(client),
                }
            }
        });
        Self {
            url,
            mode,
            open,
            held,
        }
    }

    /// Whether a request for a path starting with `path` reaches the
    /// hanging host within a few seconds (and is held there).
    fn reaches(&self, path: &str) -> bool {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if self
                .held
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .any(|p| p.starts_with(path))
            {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        false
    }

    fn set(&self, mode: u8) {
        let mut open = self
            .open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.mode.store(mode, Ordering::SeqCst);
        for stream in open.drain(..) {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
        self.held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}

/// `f` on its own thread, failing the test if it does not answer within
/// two seconds: it waited for a call stuck on the network.
fn within<T: Send + 'static>(what: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(std::time::Duration::from_secs(2))
        .unwrap_or_else(|_| panic!("{what} waited for a call stuck on the network"))
}

/// Starts `call` on its own thread until one is held by the hanging host
/// at `path`: the first may go down a pooled connection and fail at once.
fn stuck_at<T: Send + 'static>(
    proxy: &Proxy,
    path: &str,
    call: impl Fn() -> T + Send + Sync + 'static,
) -> std::thread::JoinHandle<T> {
    let call = Arc::new(call);
    for _ in 0..3 {
        let c = Arc::clone(&call);
        let stuck = std::thread::spawn(move || c());
        if proxy.reaches(path) && !stuck.is_finished() {
            return stuck;
        }
        let _ = stuck.join();
    }
    panic!("no call stayed on the network at {path}");
}

/// Opening an item (`WhoUsedIt`, `item_activity`), the Activity tab
/// (`audit_log`) or a sync on a server that hangs: search (`items`), copy
/// and show (`field_value`) answer from this iPhone's copy at once, and
/// the Requests poll (`approvals`) still reaches the server (the
/// slow-network regression of 2026-12-18).
#[test]
fn reads_and_polls_do_not_wait_for_a_call_stuck_on_the_network() {
    let server = ServerProcess::start(900);
    let proxy = Proxy::start(&server.url);
    let dir = tempfile::tempdir().unwrap();
    let secret_key = laptop(&server.url, dir.path());
    let core = KlavCore::new(dir.path().join("phone").display().to_string()).unwrap();
    core.sign_in(
        proxy.url.clone(),
        "ana@example.com".into(),
        PASSWORD.into(),
        secret_key,
        "iPhone".into(),
        None,
    )
    .unwrap();
    let id = core.items(ItemQuery::default()).unwrap()[0].id.clone();

    type Call = Box<dyn Fn(&KlavCore) + Send + Sync>;
    let calls: [(&str, &str, Call); 10] = [
        // The lists of Requests, read every 8 s: one of them stuck must not
        // hold up the person's decision.
        (
            "approvals",
            "/v1/approvals",
            Box::new(|core| drop(core.approvals())),
        ),
        ("tasks", "/v1/tasks", Box::new(|core| drop(core.tasks()))),
        (
            "dev_agents",
            "/v1/agents",
            Box::new(|core| drop(core.dev_agents())),
        ),
        ("agents", "/v1/agents", Box::new(|core| drop(core.agents()))),
        (
            "secret_requests",
            "/v1/secret-requests",
            Box::new(|core| drop(core.secret_requests())),
        ),
        (
            "sandbox_list_checked",
            "/v1/sync",
            Box::new(|core| drop(core.sandbox_list_checked(false))),
        ),
        (
            "verify_audit",
            "/v1/audit",
            Box::new(|core| drop(core.verify_audit())),
        ),
        (
            "item_activity",
            "/v1/audit",
            Box::new(|core: &KlavCore| drop(core.item_activity("GitHub".into()))),
        ),
        (
            "audit_log",
            "/v1/audit",
            Box::new(|core: &KlavCore| drop(core.audit_log(Default::default()))),
        ),
        (
            "sync",
            "/v1/sync",
            Box::new(|core: &KlavCore| drop(core.sync())),
        ),
    ];
    for (name, path, call) in calls {
        proxy.set(HANG);
        let call = Arc::new(call);
        let stuck = {
            let (core, call) = (Arc::clone(&core), Arc::clone(&call));
            stuck_at(&proxy, path, move || call(&core))
        };

        for _ in 0..3 {
            let found = {
                let core = Arc::clone(&core);
                within(&format!("items() during {name}"), move || {
                    core.items(ItemQuery {
                        text: Some("git".into()),
                        ..ItemQuery::default()
                    })
                })
            }
            .unwrap();
            assert_eq!(found.len(), 1, "search during {name}");
            let value = {
                let (core, id) = (Arc::clone(&core), id.clone());
                within(&format!("field_value() during {name}"), move || {
                    core.field_value(id, "password".into())
                })
            }
            .unwrap();
            assert_eq!(value, SECRET, "copy during {name}");
            assert!(!stuck.is_finished(), "{name} is still on the network");
        }

        // This takes the exclusive hold. Both outboxes are empty.
        let writer = Arc::clone(&core);
        within(&format!("sign_out_check() during {name}"), move || {
            writer.sign_out_check()
        })
        .expect("the writer completed");
        assert!(!stuck.is_finished(), "{name} is still on the network");

        // The Requests poll reaches the server without waiting for it.
        let poll = {
            let core = Arc::clone(&core);
            std::thread::spawn(move || core.approvals())
        };
        assert!(
            proxy.reaches("/v1/approvals"),
            "approvals() reached the server during {name}"
        );

        // The host goes away: both fail now, and the next round starts
        // from a working server.
        proxy.set(REFUSE);
        let _ = stuck.join();
        let _ = poll.join();
        proxy.set(FORWARD);
        core.items(ItemQuery::default())
            .expect("still unlocked after the stuck call");
    }

    proxy.set(HANG);
    let stalled = {
        let core = Arc::clone(&core);
        stuck_at(&proxy, "/v1/audit", move || core.verify_audit())
    };
    // Forward only new connections. The sync has to apply its changes
    // under the quiet writer's hold while verification is still stuck.
    proxy.mode.store(FORWARD, Ordering::SeqCst);
    let syncing = Arc::clone(&core);
    within("sync during verification", move || syncing.sync()).unwrap();
    assert!(!stalled.is_finished());
    core.lock();
    assert!(matches!(
        within("cancel verification", move || stalled.join().unwrap()),
        Err(KlavError::Locked)
    ));
    proxy.set(REFUSE);
}

/// A TCP proxy that keeps the requests whose first line starts with one of
/// the closed gates until the test opens it, and forwards everything else.
/// It decides the order in which the server's answers arrive.
struct Gates {
    url: String,
    state: Arc<(Mutex<GateState>, std::sync::Condvar)>,
}

#[derive(Default)]
struct GateState {
    closed: Vec<&'static str>,
    waiting: Vec<String>,
}

impl Gates {
    fn start(target: &str) -> Self {
        let target = target.trim_start_matches("http://").to_owned();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the proxy");
        let url = format!("http://{}", listener.local_addr().expect("proxy address"));
        let state: Arc<(Mutex<GateState>, std::sync::Condvar)> = Arc::default();
        let shared = Arc::clone(&state);
        std::thread::spawn(move || {
            for mut client in listener.incoming().flatten() {
                let Ok(mut server) = std::net::TcpStream::connect(&target) else {
                    continue;
                };
                let (Ok(mut answers), Ok(mut back)) = (server.try_clone(), client.try_clone())
                else {
                    continue;
                };
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut answers, &mut back);
                    let _ = back.shutdown(std::net::Shutdown::Both);
                });
                let shared = Arc::clone(&shared);
                std::thread::spawn(move || {
                    let mut buffer = [0; 16 * 1024];
                    while let Ok(n @ 1..) = std::io::Read::read(&mut client, &mut buffer) {
                        let sent = String::from_utf8_lossy(&buffer[..n]).into_owned();
                        let (state, opened) = &*shared;
                        let mut state = state.lock().expect("the gates");
                        if state.closed.iter().any(|gate| sent.starts_with(gate)) {
                            state.waiting.push(sent.clone());
                        }
                        while state.closed.iter().any(|gate| sent.starts_with(gate)) {
                            state = opened.wait(state).expect("the gates");
                        }
                        drop(state);
                        if std::io::Write::write_all(&mut server, &buffer[..n]).is_err() {
                            break;
                        }
                    }
                    let _ = server.shutdown(std::net::Shutdown::Both);
                });
            }
        });
        Self { url, state }
    }

    fn locked(&self) -> std::sync::MutexGuard<'_, GateState> {
        self.state.0.lock().expect("the gates")
    }

    fn close(&self, gate: &'static str) {
        self.locked().closed.push(gate);
    }

    fn open(&self, gate: &'static str) {
        self.locked().closed.retain(|g| *g != gate);
        self.state.1.notify_all();
    }

    /// Waits for a request to stop at the closed `gate`.
    fn reached(&self, gate: &'static str) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !self
            .locked()
            .waiting
            .iter()
            .any(|sent| sent.starts_with(gate))
        {
            assert!(
                std::time::Instant::now() < deadline,
                "no request reached {gate}"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}

/// The person saves an item while a list of Requests is being read. The
/// list's answer arrives first, and its next step waits for the vault, which
/// the save holds until its own answer arrives. That wait must not keep the
/// save's answer from arriving: both would wait forever, and with them every
/// read of the vault (Klav 0.17.5 on Omar's iPhone, 2026-12-23).
#[test]
fn a_list_waiting_for_the_vault_does_not_stop_the_save_that_holds_it() {
    let server = ServerProcess::start(900);
    let gates = Gates::start(&server.url);
    let dir = tempfile::tempdir().unwrap();
    let secret_key = laptop(&server.url, dir.path());
    let core = KlavCore::new(dir.path().join("phone").display().to_string()).unwrap();
    core.sign_in(
        gates.url.clone(),
        "ana@example.com".into(),
        PASSWORD.into(),
        secret_key,
        "iPhone".into(),
        None,
    )
    .unwrap();
    let id = core.items(ItemQuery::default()).unwrap()[0].id.clone();

    type List = fn(&KlavCore) -> bool;
    let lists: [(&str, &'static str, List); 4] = [
        ("approvals", "GET /v1/approvals", |c| c.approvals().is_ok()),
        ("tasks", "GET /v1/tasks", |c| c.tasks().is_ok()),
        ("dev_agents", "GET /v1/agents", |c| c.dev_agents().is_ok()),
        ("secret_requests", "GET /v1/secret-requests", |c| {
            c.secret_requests().is_ok()
        }),
    ];
    for (name, path, list) in lists {
        // The list asks first and waits for its answer.
        gates.close(path);
        let reading = {
            let core = Arc::clone(&core);
            std::thread::spawn(move || list(&core))
        };
        gates.reached(path);
        // The save has the vault to itself and waits for its own.
        gates.close("PUT /v1/vaults/");
        let (saved, saving) = std::sync::mpsc::channel();
        {
            let (core, id) = (Arc::clone(&core), id.clone());
            std::thread::spawn(move || {
                let edit = ItemEdit {
                    title: Some(format!("Saved during {name}")),
                    ..ItemEdit::default()
                };
                let _ = saved.send(core.edit_item(id, edit).map(|item| item.title));
            });
        }
        gates.reached("PUT /v1/vaults/");
        // The list's answer, and time for it to ask for the vault.
        gates.open(path);
        std::thread::sleep(std::time::Duration::from_millis(300));
        gates.open("PUT /v1/vaults/");

        let title = saving
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap_or_else(|_| panic!("the save never ended during {name}"))
            .unwrap();
        assert_eq!(title, format!("Saved during {name}"));
        assert!(
            within(name, move || reading.join().unwrap()),
            "{name} after the save"
        );
        gates.locked().waiting.clear();
    }
}

/// Moving the account (ADR 0028 §4) while another call holds it on the
/// network: that call must not put back the account with the old URL when
/// it ends, so what comes after talks to the new one. A write holds the
/// account to itself and the move waits for it; a sync holds it only to
/// apply, so the move does not wait for one stuck on the network, and what
/// it fetched from the old URL is never applied.
#[test]
fn a_move_is_not_undone_by_a_call_in_flight() {
    let server = ServerProcess::start(900);
    let proxy = Proxy::start(&server.url);
    let dir = tempfile::tempdir().unwrap();
    let secret_key = laptop(&server.url, dir.path());
    let core = KlavCore::new(dir.path().join("phone").display().to_string()).unwrap();
    // The phone knows the server by the proxy's URL: the old one.
    let signing_in = std::time::Instant::now();
    core.sign_in(
        proxy.url.clone(),
        "ana@example.com".into(),
        PASSWORD.into(),
        secret_key,
        "iPhone".into(),
        None,
    )
    .unwrap();
    let sign_in_took = signing_in.elapsed();
    // A move that did not wait would be over by then: it signs in and
    // unlocks, under twice the sign-in above. Capped far below the client's
    // HTTP timeout, the only thing that could end a stuck call meanwhile.
    let a_move = (3 * sign_in_took).min(std::time::Duration::from_secs(10));
    let new = server.url.replace("127.0.0.1", "localhost");
    let moving_to = |url: &str| {
        let (core, url) = (Arc::clone(&core), url.to_owned());
        std::thread::spawn(move || core.set_server(PASSWORD.into(), url))
    };

    // The old URL hangs; a write is stuck on it.
    proxy.set(HANG);
    let stuck = {
        let core = Arc::clone(&core);
        stuck_at(&proxy, "/v1/agents", move || {
            core.deny_agent(AgentId::generate().to_string())
        })
    };
    // Meanwhile, the account moves to the same server under another name:
    // the move waits for the write in flight.
    let moving = moving_to(&new);
    std::thread::sleep(a_move);
    assert!(!moving.is_finished());
    assert!(!stuck.is_finished());
    // The old URL is gone for good: the stuck write fails now, then the
    // move goes ahead and the account works on the new URL.
    proxy.set(REFUSE);
    assert!(stuck.join().unwrap().is_err());
    assert_eq!(moving.join().unwrap().unwrap(), new);
    assert_eq!(core.status().server.as_deref(), Some(new.as_str()));
    assert!(core.status().unlocked);
    core.sync().expect("sync on the new URL");

    // Back on the old URL, which hangs again: a sync is stuck on it, and a
    // move does not wait for it.
    proxy.set(FORWARD);
    assert_eq!(
        core.set_server(PASSWORD.into(), proxy.url.clone()).unwrap(),
        proxy.url
    );
    proxy.set(HANG);
    let stuck = {
        let core = Arc::clone(&core);
        stuck_at(&proxy, "/v1/sync", move || core.sync())
    };
    let moving = moving_to(&new);
    let deadline = std::time::Instant::now() + a_move;
    while !moving.is_finished() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(moving.is_finished(), "the move waited for a sync");
    assert_eq!(moving.join().unwrap().unwrap(), new);
    assert!(!stuck.is_finished(), "the sync is still on the old URL");
    // The stuck sync ends with nothing, and the account stays moved.
    proxy.set(REFUSE);
    assert!(stuck.join().unwrap().is_err());
    assert_eq!(core.status().server.as_deref(), Some(new.as_str()));
    assert!(core.status().unlocked);
    core.sync().expect("sync on the new URL");
}

#[test]
fn sign_up_against_closed_server_explains_self_hosting() {
    let closed = ServerProcess::start_closed();
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("mac");
    let core = KlavCore::new(home.display().to_string()).unwrap();
    let err = core
        .sign_up(
            closed.url.clone(),
            "ana@example.com".into(),
            PASSWORD.into(),
            "Mac".into(),
            None,
        )
        .unwrap_err();
    match err {
        KlavError::Invalid { message } => {
            assert!(
                message.contains("is not open yet")
                    && message.contains(klav_client::server::SELF_HOSTING_URL),
                "{message}"
            );
        }
        other => panic!("expected Invalid with self-hosting message, got {other:?}"),
    }
    assert!(!home.join("account.json").exists());
}
