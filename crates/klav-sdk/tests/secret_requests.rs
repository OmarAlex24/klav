//! Database secret requests end to end (ADR 0054 §2–§3): URL auto-parse,
//! environment links, protected inheritance and T316 decision privacy.

#[path = "../../klav-client/tests/common/mod.rs"]
mod common;

use std::time::Duration;

use common::ServerProcess;
use klav_client::agents::GrantRequest;
use klav_client::fill::FillPart;
use klav_client::ops::SecretText;
use klav_client::secret_requests::FulfillSecretRequest;
use klav_client::{Home, ItemLocation, SignupRequest, Unlocked, signup};
use klav_core::crypto::kdf::MasterPassword;
use klav_core::model::item::{FieldValue, Item, ItemKind};
use klav_core::policy::Policy;
use klav_core::secret_request::{EnvLinkDecision, EnvLinkProposal, SecretRequestMode};
use klav_sdk::secret_requests::{SecretRequestOutcome, SecretRequestSpec};
use klav_sdk::{Agent, KeyStore, Registration, Session};

const PASSWORD: &str = "correct horse battery staple";
const EMAIL: &str = "ana@example.com";

async fn account(server: &ServerProcess, dir: &tempfile::TempDir) -> Unlocked {
    let (unlocked, _kit) = signup(
        &Home::at(dir.path().join("laptop")),
        SignupRequest {
            server: server.url.clone(),
            email: EMAIL.into(),
            password: MasterPassword::new(PASSWORD),
            device_name: "laptop".into(),
            device_kind: klav_proto::auth::DeviceKind::Cli,
            invite: None,
        },
    )
    .await
    .expect("sign-up");
    unlocked
}

async fn register(server: &ServerProcess, dir: &tempfile::TempDir, name: &str) -> Agent {
    let home = Home::at(dir.path().join(format!("agent-{name}")));
    let (agent, _) = Agent::register(
        &home,
        Registration {
            name: name.into(),
            server: server.url.clone(),
            email: EMAIL.into(),
            note: None,
            key_store: KeyStore::File {
                path: dir.path().join(format!("{name}.key")),
            },
        },
    )
    .await
    .expect("register");
    agent
}

fn database_spec(
    project: Option<&str>,
    title: &str,
    env_link: EnvLinkProposal,
) -> SecretRequestSpec {
    SecretRequestSpec {
        mode: SecretRequestMode::Create,
        reason: "run the production migration".into(),
        kind: Some(ItemKind::Database),
        title: Some(title.into()),
        project: project.map(str::to_owned),
        reference: None,
        field: "url".into(),
        placeholder: None,
        setup_url: None,
        base_url: None,
        urls: Vec::new(),
        notes: None,
        proxy_proposal: None,
        env_link: Some(env_link),
        wait: Duration::ZERO,
    }
}

fn fulfill_input(digest: &str, secret: &str, env_link: EnvLinkProposal) -> FulfillSecretRequest {
    FulfillSecretRequest {
        digest: digest.into(),
        secret: SecretText::new(secret),
        vault: None,
        project: None,
        title: None,
        field: None,
        urls: None,
        notes: None,
        allow_duplicate: false,
        grant_proxy: false,
        proxy_base_version: None,
        every_device_updated: false,
        shown_words: None,
        proxy_credential: None,
        env_link: Some(env_link),
        proxy_profile: None,
        attach_sandbox: false,
        ..FulfillSecretRequest::default()
    }
}

fn field(item: &Item, name: &str) -> String {
    match item.field(name).expect("field").value() {
        FieldValue::Plain(value) => value.clone(),
        FieldValue::Secret(value) => value.expose().to_owned(),
        FieldValue::File(_) => String::new(),
    }
}

async fn open_current(ana: &mut Unlocked, loc: ItemLocation, version: u64) -> Item {
    ana.item_version(loc, version).await.expect("current item")
}

async fn approve(ana: &mut Unlocked, agent: &Agent, project: &str) {
    ana.approve_agent(
        agent.id(),
        GrantRequest {
            projects: vec![project.into()],
            vaults: Vec::new(),
            policy: Policy::default(),
        },
        &agent.pairing_code(),
    )
    .await
    .expect("approve agent");
}

#[tokio::test(flavor = "multi_thread")]
async fn database_requests_parse_urls_link_environments_and_follow_t316() {
    let server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut ana = account(&server, &dir).await;
    let vault = ana.find_vault("Personal").expect("vault");
    ana.create_project(vault, "other")
        .await
        .expect("other project");

    let inside_agent = register(&server, &dir, "inside").await;
    approve(&mut ana, &inside_agent, "Personal/General").await;
    let outside_agent = register(&server, &dir, "outside").await;
    approve(&mut ana, &outside_agent, "Personal/other").await;
    let mut inside = Session::open(inside_agent).await.expect("inside session");
    let mut outside = Session::open(outside_agent).await.expect("outside session");

    // In grant: the card describes the protected production link before
    // fulfillment; fulfilling it parses the pasted URL without rewriting it,
    // creates the environment reference and inherits protection.
    let production = EnvLinkProposal {
        environment: "production".into(),
        variable: "DATABASE_URL".into(),
    };
    let pending = inside
        .request_secret(
            &database_spec(
                Some("Personal/General"),
                "Production Postgres",
                production.clone(),
            ),
            None,
        )
        .await
        .expect("request inside");
    let SecretRequestOutcome::Pending {
        request_id: inside_id,
        ..
    } = pending
    else {
        panic!("the first request starts pending: {pending:?}");
    };
    let cards = ana.secret_requests(false).await.expect("cards");
    let card = cards
        .iter()
        .find(|card| card.id == inside_id)
        .expect("inside card");
    let shown = card.env_link.as_ref().expect("env_link on the card");
    assert_eq!(shown.environment, "production");
    assert_eq!(shown.variable, "DATABASE_URL");
    assert!(!shown.exists);
    assert!(shown.protected);

    let pasted = "postgres://db_user:p%40ss@db.example.com:5433/app?sslmode=require";
    let result = ana
        .fulfill_secret_request(
            inside_id,
            &fulfill_input(&card.proposal_digest, pasted, production.clone()),
        )
        .await
        .expect("fulfill inside");
    assert!(result.in_grant);
    let loc = ItemLocation {
        vault: result.item.vault_id,
        project: result.item.project_id,
        item: result.item.id,
    };
    let item = open_current(&mut ana, loc, result.item.version).await;
    assert_eq!(item.kind(), ItemKind::Database);
    assert_eq!(field(&item, "url"), pasted);
    assert_eq!(field(&item, "engine"), "postgres");
    assert_eq!(field(&item, "host"), "db.example.com");
    assert_eq!(field(&item, "port"), "5433");
    assert_eq!(field(&item, "database"), "app");
    assert_eq!(field(&item, "username"), "db_user");
    assert_eq!(field(&item, "password"), "p@ss");
    assert_eq!(field(&item, "ssl_mode"), "require");
    assert!(item.urls().is_empty());

    // T313: even on the database host itself, browser suggestions and the
    // autofill path never offer or fill a database item.
    let suggestions = ana
        .suggest("https://db.example.com/login")
        .expect("suggestions");
    assert!(
        !suggestions
            .logins
            .iter()
            .chain(&suggestions.parent)
            .chain(&suggestions.cards)
            .chain(&suggestions.identities)
            .chain(&suggestions.codes)
            .any(|suggestion| suggestion.kind == ItemKind::Database)
    );
    let err = ana
        .autofill(
            &result.item.id.to_string(),
            "https://db.example.com/login",
            FillPart::All,
            true,
        )
        .expect_err("database autofill is refused");
    assert!(
        err.to_string().contains("cannot be filled into a page"),
        "{err}"
    );

    let project = result.item.project_id.to_string();
    let detail = ana
        .environment_detail(Some(&project), "production")
        .await
        .expect("environment detail")
        .expect("production environment");
    assert!(detail.listing.protected);
    let variable = detail
        .variables
        .iter()
        .find(|variable| variable.name == "DATABASE_URL")
        .expect("DATABASE_URL");
    let klav_client::environments::VariableOrigin::Reference {
        reference,
        protected,
        ..
    } = &variable.origin
    else {
        panic!("DATABASE_URL is a reference: {variable:?}");
    };
    assert!(protected);
    assert!(reference.contains(&result.item.id.to_string()));
    assert!(
        ana.item_summary(loc)
            .expect("item summary")
            .protected_by
            .contains(&"production".to_owned())
    );

    let inside_outcome = inside
        .wait_secret_request(inside_id, Duration::ZERO)
        .await
        .expect("inside outcome");
    let SecretRequestOutcome::Fulfilled {
        in_grant,
        env_linked,
        reference: Some(reference),
        ..
    } = inside_outcome
    else {
        panic!("inside request is fulfilled in grant: {inside_outcome:?}");
    };
    assert!(in_grant);
    assert!(reference.ends_with("/url"));
    assert_eq!(
        env_linked,
        Some(EnvLinkDecision {
            environment: "production".into(),
            variable: "DATABASE_URL".into()
        })
    );

    // Outside the grant the person can apply the same link, but T316 keeps
    // both the item IDs and `env_linked` out of the signed outcome.
    let staging = EnvLinkProposal {
        environment: "staging".into(),
        variable: "DATABASE_URL".into(),
    };
    let pending = outside
        .request_secret(
            &database_spec(None, "Outside Postgres", staging.clone()),
            None,
        )
        .await
        .expect("request outside");
    let SecretRequestOutcome::Pending {
        request_id: outside_id,
        ..
    } = pending
    else {
        panic!("the second request starts pending: {pending:?}");
    };
    let cards = ana.secret_requests(false).await.expect("cards");
    let card = cards
        .iter()
        .find(|card| card.id == outside_id)
        .expect("outside card");
    let result = ana
        .fulfill_secret_request(
            outside_id,
            &fulfill_input(
                &card.proposal_digest,
                "postgresql://outside:secret@other.example.com/app2",
                staging,
            ),
        )
        .await
        .expect("fulfill outside");
    assert!(!result.in_grant);
    let project = result.item.project_id.to_string();
    assert!(
        ana.environment_detail(Some(&project), "staging")
            .await
            .expect("staging detail")
            .is_some()
    );
    let outside_outcome = outside
        .wait_secret_request(outside_id, Duration::ZERO)
        .await
        .expect("outside outcome");
    let SecretRequestOutcome::Fulfilled {
        in_grant,
        reference: None,
        vault_id: None,
        project_id: None,
        item_id: None,
        env_linked: None,
        ..
    } = outside_outcome
    else {
        panic!("outside request is fulfilled without grant data: {outside_outcome:?}");
    };
    assert!(!in_grant);
}
