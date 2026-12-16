//! Klav Cloud Sentinel's daily traffic on the server (ADR 0063): the
//! operator's per-account limit, sent only to that account's hosted agent
//! in `GET /v1/agent/me`; the enclave's usage report
//! (`PUT /v1/agent/hosted-proxy/traffic`), bound to the agent and account
//! that signed it; and what the person's devices read back in
//! `GET /v1/account/hosted-proxy`.

mod common;

use common::TestServer;
use common::agent::{TestAgent, now_ms};
use common::client::Session;
use common::vault::{TestProject, TestVault};
use klav_core::crypto::agent::{PauseScope, PauseToSign, sign_pause, sign_revocation};
use klav_core::crypto::hosted::{HostedRegistration, sign_registration};
use klav_core::crypto::identity::IdentityKeyPair;
use klav_core::ids::{AccountId, AgentId};
use klav_core::policy::Policy;
use klav_proto::Blob;
use klav_proto::agent::{
    AgentMe, HostedProxyStatus, HostedRegistrationProof, PauseAgents, PauseState,
    RegisterHostedAgent, RevokeAgent,
};
use klav_proto::hosted_traffic::{
    HostedTrafficLimit, HostedTrafficReport, PATH_HOSTED_TRAFFIC, TRAFFIC_WINDOW_MS,
};
use klav_server::Config;
use klav_server::hosted_proxy::{self, Command};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

/// One person with an entitled (or not) account and its hosted agent,
/// approved with a grant.
struct Person {
    email: String,
    session: Session,
    vault: TestVault,
    project: TestProject,
    hosted: TestAgent,
}

async fn person(
    server: &TestServer,
    service: &IdentityKeyPair,
    email: &str,
    entitled: bool,
) -> Person {
    let session = server
        .login(&server.signup(email, "pw").await, "laptop")
        .await;
    let vault = server.create_vault(&session).await;
    let project = server.create_project(&session, &vault).await;
    let p = Person {
        email: email.into(),
        session,
        vault,
        project,
        hosted: TestAgent::new(),
    };
    // Registered while entitled, then maybe turned off: an account nobody
    // entitled can't register a hosted agent at all.
    admin(
        server,
        Command::Enable {
            email: email.into(),
        },
    )
    .await
    .expect("enable");
    let res = server
        .post_json(
            "/v1/agents/register",
            &hosted_body(service, &p.hosted, p.session.account_id, email),
        )
        .await;
    assert_eq!(res.status(), StatusCode::ACCEPTED);
    p.approve(server, &p.hosted).await;
    if !entitled {
        admin(
            server,
            Command::Disable {
                email: email.into(),
            },
        )
        .await
        .expect("disable");
    }
    p
}

impl Person {
    async fn approve(&self, server: &TestServer, agent: &TestAgent) {
        let grant = TestServer::build_grant(
            &self.session,
            agent,
            1,
            Policy::default(),
            &[(&self.vault, &self.project)],
        );
        assert_eq!(
            server
                .post_grant(&self.session, agent, &grant)
                .await
                .status(),
            StatusCode::OK
        );
    }

    fn report(&self, used: u64, limit: HostedTrafficLimit) -> HostedTrafficReport {
        HostedTrafficReport::new(
            self.session.account_id,
            self.hosted.id,
            used,
            limit,
            3_600_000,
        )
    }
}

fn hosted_body(
    service: &IdentityKeyPair,
    agent: &TestAgent,
    account: AccountId,
    email: &str,
) -> RegisterHostedAgent {
    let signature = sign_registration(
        service,
        &HostedRegistration {
            account,
            agent: agent.id,
            agent_keys: agent.keys.public(),
            generation: 0,
        },
    );
    RegisterHostedAgent {
        id: agent.id,
        email: email.into(),
        name: "Klav Cloud proxy".into(),
        public_identity: Blob::new(agent.keys.public().encode().to_vec()),
        note: None,
        hosted: Some(HostedRegistrationProof {
            account_id: account,
            generation: 0,
            signature: Blob::new(signature.to_bytes().to_vec()),
        }),
    }
}

/// `klav-server hosted-proxy …` against the server's database, without
/// overrides.
async fn admin(server: &TestServer, command: Command) -> Result<String, String> {
    admin_with(server, klav_server::DailyTraffic::default(), command).await
}

async fn admin_with(
    server: &TestServer,
    daily_traffic: klav_server::DailyTraffic,
    command: Command,
) -> Result<String, String> {
    let mut config = Config {
        database_url: server.database_url.clone(),
        ..Config::default()
    };
    config.hosted_proxy.daily_traffic = daily_traffic;
    hosted_proxy::run(&config, command).await
}

async fn me(server: &TestServer, agent: &TestAgent) -> (AgentMe, String) {
    let res = server
        .agent_call(agent, Method::GET, "/v1/agent/me", None)
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let text = res.text().await.expect("body");
    (serde_json::from_str(&text).expect("me"), text)
}

async fn status(server: &TestServer, session: &Session) -> HostedProxyStatus {
    let res = server
        .get_auth(session, "/v1/account/hosted-proxy")
        .send()
        .await
        .expect("request");
    assert_eq!(res.status(), StatusCode::OK);
    res.json().await.expect("status")
}

async fn put_report(server: &TestServer, agent: &TestAgent, body: &Value) -> (StatusCode, Value) {
    let res = server
        .agent_call(agent, Method::PUT, PATH_HOSTED_TRAFFIC, Some(body))
        .await;
    let code = res.status();
    (code, res.json().await.unwrap_or(Value::Null))
}

async fn report_rows(server: &TestServer) -> i64 {
    let db = server.raw_db().await;
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM hosted_traffic_reports")
        .fetch_one(&db)
        .await
        .expect("count");
    db.close().await;
    n
}

/// A server with the hosted proxy's service key and `overrides` (account
/// IDs are only known after sign-up, so the map is set after the people
/// exist, by restarting on the same database).
struct World {
    server: TestServer,
    service: IdentityKeyPair,
}

async fn world() -> World {
    let service = IdentityKeyPair::generate();
    let key = data_encoding::HEXLOWER.encode(service.public().ed25519());
    let server = TestServer::start_with(|c| c.hosted_proxy.service_key = Some(key)).await;
    World { server, service }
}

impl World {
    /// The same database, served again with `overrides` as
    /// `KLAV_HOSTED_PROXY_DAILY_TRAFFIC`.
    async fn with_overrides(mut self, overrides: &str) -> (TestServer, klav_server::DailyTraffic) {
        let key = data_encoding::HEXLOWER.encode(self.service.public().ed25519());
        let parsed = klav_server::DailyTraffic::parse_list(overrides).expect("overrides");
        let daily = parsed.clone();
        self.server
            .restart_with(move |c| {
                c.hosted_proxy.service_key = Some(key);
                c.hosted_proxy.daily_traffic = parsed;
            })
            .await;
        (self.server, daily)
    }
}

/// ADR 0063 §2, T374: the limit reaches only the hosted agent of the
/// account it names, while that account is entitled. Every other answer
/// stays byte for byte.
#[tokio::test]
async fn a_daily_limit_reaches_only_its_accounts_hosted_agent() {
    let w = world().await;
    let ana = person(&w.server, &w.service, "ana@example.com", true).await;
    let bo = person(&w.server, &w.service, "bo@example.com", true).await;
    let cy = person(&w.server, &w.service, "cy@example.com", true).await;
    let dee = person(&w.server, &w.service, "dee@example.com", false).await;
    // Ana's own self-hosted proxy, in the same entitled account.
    let own = TestAgent::new();
    w.server
        .register_agent_ok(&own, "ana@example.com", "my own proxy")
        .await;
    ana.approve(&w.server, &own).await;
    let (_, bo_before) = me(&w.server, &bo.hosted).await;
    let (_, own_before) = me(&w.server, &own).await;
    let overrides = format!(
        "{}=unlimited,{}=21474836480,{}=unlimited",
        ana.session.account_id, cy.session.account_id, dee.session.account_id
    );
    let (server, daily) = w.with_overrides(&overrides).await;

    let (ana_me, ana_text) = me(&server, &ana.hosted).await;
    assert_eq!(
        ana_me.hosted_proxy.expect("hosted").daily_traffic,
        Some(HostedTrafficLimit::Unlimited)
    );
    assert!(
        ana_text.contains(r#""hosted_proxy":{"entitled":true,"daily_traffic":{"unlimited":true}}"#),
        "{ana_text}"
    );
    let (cy_me, cy_text) = me(&server, &cy.hosted).await;
    assert_eq!(
        cy_me.hosted_proxy.expect("hosted").daily_traffic,
        Some(HostedTrafficLimit::Bytes(21_474_836_480))
    );
    assert!(
        cy_text.contains(r#""daily_traffic":{"limit_bytes":21474836480}"#),
        "{cy_text}"
    );
    // Bo has no override: his answer is the one he had before.
    let (bo_me, bo_text) = me(&server, &bo.hosted).await;
    assert_eq!(bo_me.hosted_proxy, Some(HostedProxyStatus::entitled(true)));
    assert_eq!(bo_text, bo_before);
    // Dee has an override but isn't entitled: nothing is said.
    let (dee_me, dee_text) = me(&server, &dee.hosted).await;
    assert_eq!(
        dee_me.hosted_proxy,
        Some(HostedProxyStatus::entitled(false))
    );
    assert!(!dee_text.contains("daily_traffic"), "{dee_text}");
    // Ana's own proxy, in the account with the override, gets nothing.
    let (own_me, own_text) = me(&server, &own).await;
    assert_eq!(own_me.hosted_proxy, None);
    assert_eq!(own_text, own_before);
    // The person's devices never read the policy.
    let ana_status = status(&server, &ana.session).await;
    assert_eq!(ana_status.daily_traffic, None);
    // The operator sees what each entitled account gets, and an override
    // no entitled account uses.
    let listed = admin_with(&server, daily, Command::Ls).await.expect("ls");
    let line = |email: &str| {
        listed
            .lines()
            .find(|l| l.contains(email))
            .unwrap_or_else(|| panic!("{email} in {listed}"))
            .to_owned()
    };
    assert!(
        line("ana@example.com").contains("daily traffic unlimited"),
        "{listed}"
    );
    assert!(
        line("bo@example.com").contains("daily traffic 10 GiB (default)"),
        "{listed}"
    );
    assert!(
        line("cy@example.com").contains("daily traffic 20 GiB"),
        "{listed}"
    );
    assert!(!listed.contains("dee@example.com"), "{listed}");
    assert!(
        listed.contains(&format!(
            "warning: the daily traffic override for {} names no entitled account",
            dee.session.account_id
        )),
        "{listed}"
    );
}

/// ADR 0063 §4, T377: a report is kept only for the agent and account that
/// signed it, only from an active hosted agent of an entitled account, and
/// read back only by that account's sessions.
#[tokio::test]
async fn a_usage_report_is_bound_to_its_agent_and_account() {
    let w = world().await;
    let ana = person(&w.server, &w.service, "ana@example.com", true).await;
    let bo = person(&w.server, &w.service, "bo@example.com", true).await;
    let server = w.server;
    let limit = HostedTrafficLimit::Bytes(10 << 30);

    // An older answer stays as it was until something is reported.
    assert_eq!(
        status(&server, &ana.session).await,
        HostedProxyStatus::entitled(true)
    );

    let good = ana.report(7 << 30, limit);
    let before = now_ms();
    let (code, _) = put_report(&server, &ana.hosted, &json!(good)).await;
    assert_eq!(code, StatusCode::NO_CONTENT);
    let after = now_ms();
    let read = status(&server, &ana.session).await;
    assert!(read.entitled);
    assert_eq!(read.traffic.len(), 1);
    let usage = &read.traffic[0];
    assert_eq!(usage.account_id, ana.session.account_id);
    assert_eq!(usage.proxy_id, ana.hosted.id);
    assert_eq!(usage.used_bytes, 7 << 30);
    assert_eq!(usage.limit(), Some(limit));
    assert!((before..=after).contains(&usage.reported_at_ms));
    assert_eq!(usage.resets_at_ms - usage.reported_at_ms, 3_600_000);
    // Bo sees nothing of Ana's.
    assert!(status(&server, &bo.session).await.traffic.is_empty());

    // Another account's ID, another agent's ID, or Bo's agent reporting for
    // Ana: refused, nothing kept.
    let mut other_account = good.clone();
    other_account.account_id = bo.session.account_id;
    let mut other_agent = good.clone();
    other_agent.proxy_id = bo.hosted.id;
    let mut unknown_agent = good.clone();
    unknown_agent.proxy_id = AgentId::generate();
    for (what, agent, body) in [
        ("another account", &ana.hosted, json!(other_account)),
        ("another agent", &ana.hosted, json!(other_agent)),
        ("an unknown agent", &ana.hosted, json!(unknown_agent)),
        ("bo for ana", &bo.hosted, json!(good)),
    ] {
        assert_eq!(
            put_report(&server, agent, &body).await.0,
            StatusCode::FORBIDDEN,
            "{what}"
        );
    }
    assert_eq!(report_rows(&server).await, 1);
    assert!(status(&server, &bo.session).await.traffic.is_empty());

    // Malformed: refused before anything is read.
    let mut wire = json!(good);
    let mut both = wire.clone();
    both["unlimited"] = json!(true);
    let mut neither = wire.clone();
    neither
        .as_object_mut()
        .expect("object")
        .remove("limit_bytes");
    let mut zero = wire.clone();
    zero["limit_bytes"] = json!(0);
    let mut long = wire.clone();
    long["resets_in_ms"] = json!(TRAFFIC_WINDOW_MS + 1);
    let mut version = wire.clone();
    version["v"] = json!(2);
    let mut extra = wire.clone();
    extra["path"] = json!("/northflank/v1");
    for (what, body) in [
        ("both", both),
        ("neither", neither),
        ("zero", zero),
        ("a window over a day", long),
        ("another version", version),
        ("an unknown field", extra),
        ("an array", json!([good.v, good.account_id])),
    ] {
        assert_eq!(
            put_report(&server, &ana.hosted, &body).await.0,
            StatusCode::BAD_REQUEST,
            "{what}"
        );
    }
    // Signed for the path with a query.
    let query = format!("{PATH_HOSTED_TRAFFIC}?x=1");
    let res = server
        .agent_call(&ana.hosted, Method::PUT, &query, Some(&wire))
        .await;
    assert!(res.status().is_client_error(), "{}", res.status());

    // A newer report replaces the old one; unlimited has no limit_bytes.
    wire = json!(ana.report(9 << 30, HostedTrafficLimit::Unlimited));
    assert_eq!(
        put_report(&server, &ana.hosted, &wire).await.0,
        StatusCode::NO_CONTENT
    );
    let read = status(&server, &ana.session).await;
    assert_eq!(read.traffic.len(), 1);
    assert_eq!(read.traffic[0].used_bytes, 9 << 30);
    assert_eq!(read.traffic[0].limit(), Some(HostedTrafficLimit::Unlimited));
    assert_eq!(read.traffic[0].limit_bytes, None);
    assert_eq!(report_rows(&server).await, 1);
}

/// Only an active hosted agent of an entitled account reports; a paused,
/// revoked or self-hosted one doesn't, and a revoked agent's last report
/// isn't handed out again.
#[tokio::test]
async fn only_an_active_hosted_agent_of_an_entitled_account_reports() {
    let w = world().await;
    let ana = person(&w.server, &w.service, "ana@example.com", true).await;
    let server = w.server;
    let own = TestAgent::new();
    server
        .register_agent_ok(&own, "ana@example.com", "my own proxy")
        .await;
    ana.approve(&server, &own).await;
    let mut from_own = ana.report(1, HostedTrafficLimit::Bytes(10));
    from_own.proxy_id = own.id;
    assert_eq!(
        put_report(&server, &own, &json!(from_own)).await.0,
        StatusCode::FORBIDDEN
    );

    // A pending hosted agent: the extractor refuses it.
    let pending = TestAgent::new();
    let res = server
        .post_json(
            "/v1/agents/register",
            &hosted_body(&w.service, &pending, ana.session.account_id, &ana.email),
        )
        .await;
    assert_eq!(res.status(), StatusCode::ACCEPTED);
    let mut from_pending = ana.report(1, HostedTrafficLimit::Bytes(10));
    from_pending.proxy_id = pending.id;
    assert_eq!(
        put_report(&server, &pending, &json!(from_pending)).await.0,
        StatusCode::FORBIDDEN
    );

    // Paused: `403 agents_paused`, nothing kept; resumed, it reports again.
    let pause = |state: PauseState, at: i64| {
        let signature = sign_pause(
            &ana.session.identity,
            &PauseToSign {
                account: ana.session.account_id,
                scope: PauseScope::Agent(ana.hosted.id),
                pause: state == PauseState::Pause,
                at_ms: u64::try_from(at).expect("time"),
                until_ms: 0,
            },
        );
        PauseAgents {
            state,
            at,
            until: 0,
            signature: Blob::new(signature.to_bytes().to_vec()),
        }
    };
    let path = format!("/v1/agents/{}/pause", ana.hosted.id);
    let t = now_ms();
    let res = server
        .post_auth(&ana.session, &path)
        .json(&pause(PauseState::Pause, t))
        .send()
        .await
        .expect("pause");
    assert_eq!(res.status(), StatusCode::OK);
    let (code, body) = put_report(
        &server,
        &ana.hosted,
        &json!(ana.report(1, HostedTrafficLimit::Bytes(10))),
    )
    .await;
    assert_eq!(code, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "agents_paused");
    assert_eq!(report_rows(&server).await, 0);
    let res = server
        .post_auth(&ana.session, &path)
        .json(&pause(PauseState::Resume, t + 1))
        .send()
        .await
        .expect("resume");
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        put_report(
            &server,
            &ana.hosted,
            &json!(ana.report(2, HostedTrafficLimit::Bytes(10)))
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(status(&server, &ana.session).await.traffic.len(), 1);

    // Not entitled any more: refused, and the device reads no usage.
    admin(
        &server,
        Command::Disable {
            email: ana.email.clone(),
        },
    )
    .await
    .expect("disable");
    assert_eq!(
        put_report(
            &server,
            &ana.hosted,
            &json!(ana.report(3, HostedTrafficLimit::Bytes(10)))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status(&server, &ana.session).await,
        HostedProxyStatus::entitled(false)
    );
    admin(
        &server,
        Command::Enable {
            email: ana.email.clone(),
        },
    )
    .await
    .expect("enable");
    assert_eq!(status(&server, &ana.session).await.traffic[0].used_bytes, 2);

    // Revoked: refused, and its last report is no longer handed out.
    let revoked_at = now_ms();
    let signature = sign_revocation(
        &ana.session.identity,
        ana.session.account_id,
        ana.hosted.id,
        u64::try_from(revoked_at).expect("time"),
    );
    let res = server
        .post_auth(
            &ana.session,
            &format!("/v1/agents/{}/revoke", ana.hosted.id),
        )
        .json(&RevokeAgent {
            revoked_at,
            signature: Blob::new(signature.to_bytes().to_vec()),
        })
        .send()
        .await
        .expect("revoke");
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        put_report(
            &server,
            &ana.hosted,
            &json!(ana.report(4, HostedTrafficLimit::Bytes(10)))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert!(status(&server, &ana.session).await.traffic.is_empty());
}
