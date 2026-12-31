//! Permission requests end to end (ADR 0067), against a real server: an
//! agent asks for a project the person doesn't have by that name, the
//! person chooses, and nothing the agent had is lost. And what must be
//! refused: a stale card, a choice past the request, another agent's
//! request, a decision nobody signed.

#[path = "../../klav-client/tests/common/mod.rs"]
mod common;

use std::time::Duration;

use common::ServerProcess;
use klav_client::agents::GrantRequest;
use klav_client::permission_requests::{ApprovePermissions, AskState};
use klav_client::secret_requests::SecretRequestCard;
use klav_client::{ClientError, Home, SignupRequest, Unlocked, signup};
use klav_core::crypto::kdf::MasterPassword;
use klav_core::ids::SecretRequestId;
use klav_core::permission_request::{PermissionRequestProposal, WantedPermission, WantedProject};
use klav_core::policy::{Effect, Permission, Policy, Rule};
use klav_sdk::{
    Agent, KeyStore, PermissionRequestOutcome, PermissionRequestSpec, Registration, Session,
};

const PASSWORD: &str = "correct horse battery staple";
const EMAIL: &str = "ana@example.com";

async fn account(server: &ServerProcess, dir: &tempfile::TempDir) -> Unlocked {
    signup(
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
    .expect("sign-up")
    .0
}

/// Registers `name` and approves it with `projects` and `policy`.
async fn agent(
    server: &ServerProcess,
    dir: &tempfile::TempDir,
    ana: &mut Unlocked,
    name: &str,
    projects: &[&str],
    policy: Policy,
) -> Session {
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
    let words = agent.pairing_code();
    ana.approve_agent(
        agent.id(),
        GrantRequest {
            projects: projects.iter().map(|p| (*p).to_owned()).collect(),
            policy,
            ..GrantRequest::default()
        },
        &words,
    )
    .await
    .expect("approve");
    Session::open(Agent::load(&home, name).expect("load"))
        .await
        .expect("session")
}

fn wanted(projects: &[&str], permissions: &[(Permission, Effect)]) -> PermissionRequestSpec {
    PermissionRequestSpec {
        reason: "Check why the Atlas deploy fails".into(),
        wanted: PermissionRequestProposal {
            projects: projects.iter().map(|p| WantedProject::parse(p)).collect(),
            permissions: permissions
                .iter()
                .map(|(permission, effect)| WantedPermission {
                    permission: *permission,
                    effect: *effect,
                })
                .collect(),
            ..PermissionRequestProposal::default()
        },
        wait: Duration::ZERO,
    }
}

async fn ask(session: &mut Session, spec: &PermissionRequestSpec) -> SecretRequestId {
    match session.request_permissions(spec).await.expect("request") {
        PermissionRequestOutcome::Pending { request_id, .. } => request_id,
        other => panic!("not pending: {other:?}"),
    }
}

async fn card(ana: &mut Unlocked, id: SecretRequestId) -> SecretRequestCard {
    ana.secret_request(&id.to_string()).await.expect("card")
}

async fn approve(
    ana: &mut Unlocked,
    id: SecretRequestId,
    input: &ApprovePermissions,
) -> Result<(), ClientError> {
    let prepared = ana.prepare_permission_approval(id, input).await?;
    ana.commit_permission_approval(prepared).await.map(|_| ())
}

fn security(result: Result<(), ClientError>) -> bool {
    matches!(result, Err(ClientError::Security(_)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_asks_and_the_person_decides_without_a_computer() {
    let server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut ana = account(&server, &dir).await;
    let vault = ana.vaults().first().expect("vault").id;
    for name in ["Release", "Clients"] {
        ana.create_project(vault, name).await.expect("project");
    }
    let place = |name: &str| {
        let vault = ana.vaults().first().expect("vault").name.clone();
        format!("{vault}/{name}")
    };
    let (general, release, clients) = (place("General"), place("Release"), place("Clients"));
    let missing = place("Atlas");

    // `reveal` denied on purpose, `totp` left at its default.
    let policy = Policy {
        rules: vec![Rule::new(Permission::Reveal, Effect::Deny)],
        expires_at: None,
    };
    let mut claude = agent(
        &server,
        &dir,
        &mut ana,
        "claude-code",
        &[&general, &release],
        policy,
    )
    .await;

    // What it has already bothers nobody.
    let have = claude
        .request_permissions(&wanted(&[&general], &[(Permission::Inject, Effect::Allow)]))
        .await
        .expect("already");
    let PermissionRequestOutcome::AlreadyGranted { access } = have else {
        panic!("{have:?}");
    };
    assert_eq!(access.projects, [general.clone(), release.clone()]);
    assert!(ana.secret_requests(true).await.expect("list").is_empty());

    // The real case: a project the person has under another name. What it
    // has already is left out of the card.
    let id = ask(
        &mut claude,
        &wanted(
            &[&missing, &general],
            &[
                (Permission::Totp, Effect::Allow),
                (Permission::Reveal, Effect::Allow),
                (Permission::Inject, Effect::Allow),
            ],
        ),
    )
    .await;
    let shown = card(&mut ana, id).await;
    assert_eq!(shown.agent, "claude-code");
    assert_eq!(shown.reason, "Check why the Atlas deploy fails");
    assert!(shown.proposal.is_none());
    assert!(
        shown
            .proposal_error
            .as_deref()
            .is_some_and(|e| e.contains("update Klav"))
    );
    let ask_card = shown.permissions.clone().expect("permissions");
    assert_eq!(
        ask_card.current_projects,
        [general.clone(), release.clone()]
    );
    assert_eq!(ask_card.projects.len(), 1);
    assert_eq!(ask_card.projects[0].state, AskState::Missing);
    assert_eq!(ask_card.projects[0].wanted, missing);
    assert_eq!(ask_card.projects[0].vault_id, Some(vault));
    assert_eq!(
        ask_card.choices.iter().map(|c| &c.name).collect::<Vec<_>>(),
        [&clients]
    );
    let lines: Vec<_> = ask_card
        .policy
        .permissions
        .iter()
        .map(|p| (p.permission, p.before, p.sensitive))
        .collect();
    assert_eq!(
        lines,
        [
            (Permission::Totp, Effect::Ask, false),
            (Permission::Reveal, Effect::Deny, true),
        ]
    );
    assert!(ask_card.can_approve());
    // A permission request is never fulfilled as a secret.
    let as_secret = klav_client::secret_requests::FulfillSecretRequest {
        digest: shown.proposal_digest.clone(),
        ..serde_json::from_value(serde_json::json!({ "digest": "", "secret": "x" })).unwrap()
    };
    assert!(ana.fulfill_secret_request(id, &as_secret).await.is_err());

    // By default the sensitive one stays off, and the missing project needs
    // the person: they choose one they have.
    let mut input = ApprovePermissions::all_of(&shown.proposal_digest, &ask_card, false);
    assert!(input.projects.is_empty());
    assert_eq!(input.permissions.len(), 1);
    input.projects = vec![ask_card.choices[0].id];

    // Refused, and nothing signed: past the request, another digest.
    let mut past = input.clone();
    past.permissions.push(WantedPermission {
        permission: Permission::Delete,
        effect: Effect::Allow,
    });
    assert!(matches!(
        approve(&mut ana, id, &past).await,
        Err(ClientError::Invalid(_))
    ));
    let mut swapped = input.clone();
    swapped.digest = "00".repeat(32);
    assert!(security(approve(&mut ana, id, &swapped).await));
    let mut stale = input.clone();
    stale.grant_version += 1;
    assert!(security(approve(&mut ana, id, &stale).await));
    assert_eq!(claude.access_now().grant_version, 1);

    approve(&mut ana, id, &input).await.expect("approve");
    let done = claude
        .wait_permission_request(id, Duration::ZERO)
        .await
        .expect("outcome");
    let PermissionRequestOutcome::Approved { access, .. } = done else {
        panic!("{done:?}");
    };
    // Everything it had stays: this is what `klav agent approve` from the
    // agent's advice would have thrown away.
    assert_eq!(
        access.projects,
        [clients.clone(), general.clone(), release.clone()]
    );
    assert_eq!(access.permissions[&Permission::Totp], Effect::Allow);
    assert_eq!(access.permissions[&Permission::Reveal], Effect::Deny);
    assert_eq!(access.grant_version, 2);
    let after = card(&mut ana, id).await;
    let decision = after.decision.expect("decision");
    assert_eq!(decision.field.as_deref(), Some("permissions"));
    assert!(!decision.in_grant && decision.project_id.is_none());
    // Decided once: the same approval again signs nothing.
    assert!(matches!(
        approve(&mut ana, id, &input).await,
        Err(ClientError::Invalid(_))
    ));

    // A card from before another change is stale, unless what was chosen is
    // there already: then only the decision was missing.
    let id = ask(
        &mut claude,
        &wanted(&[], &[(Permission::Reveal, Effect::Ask)]),
    )
    .await;
    let shown = card(&mut ana, id).await;
    let input = ApprovePermissions::all_of(
        &shown.proposal_digest,
        shown.permissions.as_ref().expect("permissions"),
        true,
    );
    let prepared = ana
        .prepare_permission_approval(id, &input)
        .await
        .expect("prepare");
    assert_eq!(prepared.lines().len(), 1);
    let other = klav_client::grant_change::GrantChange {
        projects: vec![general.clone(), release.clone(), clients.clone()],
        vaults: Vec::new(),
        policy: klav_client::grant_change::ChangePolicy::Rules(Policy {
            rules: vec![
                Rule::new(Permission::Reveal, Effect::Ask),
                Rule::new(Permission::Totp, Effect::Allow),
            ],
            expires_at: None,
        }),
        rotate_removed: false,
    };
    let change = ana
        .prepare_grant_change(shown.agent_id, &other)
        .await
        .expect("prepare change");
    ana.commit_grant_change(change).await.expect("change");
    // The one prepared before that change can't be signed any more.
    assert!(ana.commit_permission_approval(prepared).await.is_err());
    let again = ana
        .prepare_permission_approval(id, &input)
        .await
        .expect("nothing left to grant");
    assert!(again.lines().is_empty());
    ana.commit_permission_approval(again).await.expect("decide");
    assert!(matches!(
        claude.wait_permission_request(id, Duration::ZERO).await,
        Ok(PermissionRequestOutcome::Approved { access, .. })
            if access.permissions[&Permission::Reveal] == Effect::Ask
                && access.grant_version == 3
    ));

    // Denied: nothing changes, and the agent hears it.
    let id = ask(
        &mut claude,
        &wanted(&[], &[(Permission::Delete, Effect::Ask)]),
    )
    .await;
    let shown = card(&mut ana, id).await;
    ana.deny_secret_request(id, &shown.proposal_digest)
        .await
        .expect("deny");
    assert!(matches!(
        claude.wait_permission_request(id, Duration::ZERO).await,
        Ok(PermissionRequestOutcome::Denied { .. })
    ));
    assert_eq!(claude.access_now().grant_version, 3);

    // Another agent can't read it, and its own card names it.
    let mut other = agent(
        &server,
        &dir,
        &mut ana,
        "codex",
        &[&general],
        Policy::default(),
    )
    .await;
    assert!(
        other
            .wait_permission_request(id, Duration::ZERO)
            .await
            .is_err()
    );
    let theirs = ask(&mut other, &wanted(&[&release], &[])).await;
    let shown = card(&mut ana, theirs).await;
    assert_eq!(shown.agent, "codex");
    let ask_card = shown.permissions.expect("permissions");
    assert_eq!(ask_card.projects[0].state, AskState::Changes);
    assert!(ask_card.choices.is_empty());

    // A paused or revoked agent gets nothing.
    ana.revoke_agent(shown.agent_id, false)
        .await
        .expect("revoke");
    let input = ApprovePermissions {
        digest: shown.proposal_digest.clone(),
        grant_version: ask_card.grant_version,
        projects: vec![ask_card.projects[0].project.as_ref().unwrap().id],
        ..ApprovePermissions::default()
    };
    assert!(approve(&mut ana, theirs, &input).await.is_err());
}
