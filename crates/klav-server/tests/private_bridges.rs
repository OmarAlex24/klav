//! Private bridges on the server (ADR 0058 §2.3, §3.3, §7, layer 3): the
//! account's `private_bridges` switch, grants `v: 7`, the proxy's reports
//! of a bridge's attach (`bridge.connected`, dual-signed) and of a clone
//! (`bridge.conflict`, with a push), and calls through a bridge, with an
//! item or credential-less (`auth_none`, no item). Runs on SQLite, and on
//! Postgres when `KLAV_TEST_DATABASE_URL` says so.
//!
//! "Safe with older clients": while the switch is off, every answer an
//! older client or agent can get is what it was. A grant `v: 7`, an access
//! without an item, the `bridge_*` claims and the bridge reports, which only
//! a new client or proxy sends, get `400 private_bridges_off` before
//! anything is stored, evaluated or logged.
//!
//! Every chain these tests leave is checked with `klav log verify`'s own
//! code (`klav_client::audit::verify`), and so is each forgery of it.

mod common;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::routing::post;
use common::TestServer;
use common::agent::{TestAgent, now_ms};
use common::client::{Credentials, Session};
use common::vault::{TestProject, TestVault, login_item};
use klav_core::bridge::{BridgeTargetRef, BridgeTls};
use klav_core::crypto::agent::{PauseScope, PauseToSign, sign_pause, sign_revocation};
use klav_core::crypto::audit::{GENESIS, chain_hash};
use klav_core::crypto::bridge::sign_bridge_attach;
use klav_core::crypto::identity::PublicIdentity;
use klav_core::crypto::keys::ItemKey;
use klav_core::crypto::random;
use klav_core::crypto::sign::SIGNATURE_LEN;
use klav_core::ids::{AgentId, BridgeInstanceId, ItemId};
use klav_core::policy::{
    DomainPattern, Effect, HttpMethod, PathPrefix, Permission, Policy, Rule, Scope, SqlClass,
};
use klav_proto::agent::{
    AgentList, AgentMe, BridgeGrant, BridgeProfileTarget, BridgeSelfGrant,
    GRANT_PAYLOAD_VERSION_BRIDGES, GrantPayload, PauseAgents, PauseState, PgProfile, PgTls,
    PgTransport, PrivateBridgesSwitch, ProxyProfile, RevokeAgent, SignedGrant,
};
use klav_proto::audit::{AuditEvent, AuditPage};
use klav_proto::bridge::{
    ATTACH_VERSION, BridgeAttachRequest, BridgeAttachedRequest, PATH_ATTACHED, PATH_CONFLICT,
};
use klav_proto::{Blob, ErrorBody, ErrorCode};
use klav_server::ApnsConfig;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use tokio::sync::mpsc;

const API: &str = "api.example.com";
const LAN_API: &str = "api.internal.lan";
const QWEN: &str = "qwen4.lan";
const CHANNEL: &str = "a0202020202020202020202020202020202.proxy.klav.dev";
const CHANNEL_KEY: [u8; 32] = [4; 32];

struct World {
    server: TestServer,
    creds: Credentials,
    ana: Session,
    vault: TestVault,
    project: TestProject,
    proxy: TestAgent,
    bridge: TestAgent,
    /// A direct API's token.
    api: (ItemId, ItemKey),
    /// A LAN API's token, reached through the bridge with pinned TLS.
    lan: (ItemId, ItemKey),
}

async fn world() -> World {
    world_with(TestServer::start().await).await
}

async fn world_with(server: TestServer) -> World {
    let creds = server.signup("ana@example.com", "pw").await;
    let ana = server.login(&creds, "laptop").await;
    let vault = server.create_vault(&ana).await;
    let project = server.create_project(&ana, &vault).await;
    let api = login_item("API", "ana", "api-token");
    let (api_key, _) = server.create_item(&ana, &vault, &project, &api).await;
    let lan = login_item("LAN API", "ana", "lan-token");
    let (lan_key, _) = server.create_item(&ana, &vault, &project, &lan).await;
    let proxy = TestAgent::new();
    server
        .register_agent_ok(&proxy, "ana@example.com", "proxy")
        .await;
    let bridge = TestAgent::new();
    server
        .register_agent_ok(&bridge, "ana@example.com", "home-lan")
        .await;
    World {
        server,
        creds,
        ana,
        vault,
        project,
        proxy,
        bridge,
        api: (api.id(), api_key),
        lan: (lan.id(), lan_key),
    }
}

fn host(name: &str) -> DomainPattern {
    DomainPattern::parse(name).expect("host")
}

fn methods(names: &[&str]) -> Vec<HttpMethod> {
    names
        .iter()
        .map(|m| HttpMethod::parse(m).expect("method"))
        .collect()
}

fn prefix(p: &str) -> PathPrefix {
    PathPrefix::parse(p).expect("prefix")
}

fn profile(name: &str, item: Option<ItemId>, upstream: &str) -> ProxyProfile {
    ProxyProfile {
        name: name.into(),
        item_id: item,
        field: None,
        header: if item.is_some() {
            "authorization".into()
        } else {
            String::new()
        },
        prefix: if item.is_some() {
            "Bearer ".into()
        } else {
            String::new()
        },
        upstream: format!("https://{upstream}"),
        rate_per_minute: None,
        mcp: None,
        tunnel: None,
        pg: None,
        bridge: None,
        oauth: None,
        caller_only: false,
        auth_none: false,
        request_timeout_secs: None,
    }
}

async fn code(res: reqwest::Response) -> (StatusCode, ErrorCode) {
    let status = res.status();
    let body: ErrorBody = res.json().await.expect("an error body");
    (status, body.error)
}

impl World {
    fn target(&self, name: &str) -> BridgeTargetRef {
        BridgeTargetRef::new(self.bridge.id, name).expect("target")
    }

    /// The proxy's grant with the direct API only (`v: 2`).
    fn plain(&self, version: u64) -> GrantPayload {
        let mut rules = vec![Rule {
            scope: Scope {
                items: vec![self.api.0],
                domains: vec![host(API)],
                methods: methods(&["GET"]),
                path_prefixes: vec![prefix("/v1")],
                ..Scope::default()
            },
            ..Rule::new(Permission::Proxy, Effect::Allow)
        }];
        rules.extend(
            [Permission::Reveal, Permission::Inject, Permission::Fill]
                .into_iter()
                .map(|p| Rule::new(p, Effect::Deny)),
        );
        let signed = TestServer::build_item_grant(
            &self.ana,
            &self.proxy,
            version,
            Policy {
                rules,
                expires_at: None,
            },
            &[(&self.vault, &self.project, self.api.0, &self.api.1)],
            vec![profile("api", Some(self.api.0), API)],
        );
        serde_json::from_slice(signed.payload.as_bytes()).expect("payload")
    }

    /// The proxy's grant `v: 7`: the direct API; the LAN API through the
    /// bridge's `internal-api` target with pinned TLS; and `qwen4`, a
    /// credential-less profile through the bridge, reached by a rule with
    /// `bridge_targets` (`POST` and `GET` under `/v1`, but never
    /// `/v1/admin`).
    fn bridged(&self, version: u64) -> GrantPayload {
        self.bridged_with(version, &[], Vec::new(), Vec::new(), &[])
    }

    /// [`World::bridged`], with more items shared, profiles and rules (each
    /// before the `reveal`, `inject` and `fill` denials), and more targets
    /// for the bridge.
    fn bridged_with(
        &self,
        version: u64,
        extra_items: &[(ItemId, &ItemKey)],
        extra_profiles: Vec<ProxyProfile>,
        extra_rules: Vec<Rule>,
        extra_targets: &[&str],
    ) -> GrantPayload {
        let mut rules = vec![
            Rule {
                scope: Scope {
                    items: vec![self.api.0],
                    domains: vec![host(API)],
                    methods: methods(&["GET"]),
                    path_prefixes: vec![prefix("/v1")],
                    ..Scope::default()
                },
                ..Rule::new(Permission::Proxy, Effect::Allow)
            },
            Rule {
                scope: Scope {
                    items: vec![self.lan.0],
                    domains: vec![host(LAN_API)],
                    methods: methods(&["GET"]),
                    ..Scope::default()
                },
                ..Rule::new(Permission::Proxy, Effect::Allow)
            },
            Rule {
                scope: Scope {
                    bridge_targets: vec![self.target("qwen4")],
                    domains: vec![host(QWEN)],
                    methods: methods(&["GET", "POST"]),
                    path_prefixes: vec![prefix("/v1")],
                    ..Scope::default()
                },
                ..Rule::new(Permission::Proxy, Effect::Allow)
            },
            Rule {
                scope: Scope {
                    domains: vec![host(QWEN)],
                    path_prefixes: vec![prefix("/v1/admin")],
                    ..Scope::default()
                },
                ..Rule::new(Permission::Proxy, Effect::Deny)
            },
        ];
        rules.extend(extra_rules);
        rules.extend([
            Rule::new(Permission::Reveal, Effect::Deny),
            Rule::new(Permission::Inject, Effect::Deny),
            Rule::new(Permission::Fill, Effect::Deny),
        ]);
        let lan = ProxyProfile {
            bridge: Some(BridgeProfileTarget {
                bridge_agent_id: self.bridge.id,
                target: "internal-api".into(),
                tls: BridgeTls::PinnedSpki {
                    sni: LAN_API.into(),
                    spki_sha256: [7; 32],
                },
            }),
            ..profile("internal-api", Some(self.lan.0), LAN_API)
        };
        let qwen = ProxyProfile {
            bridge: Some(BridgeProfileTarget {
                bridge_agent_id: self.bridge.id,
                target: "qwen4".into(),
                tls: BridgeTls::Off,
            }),
            auth_none: true,
            request_timeout_secs: Some(600),
            ..profile("qwen4", None, QWEN)
        };
        let mut items = vec![
            (&self.vault, &self.project, self.api.0, &self.api.1),
            (&self.vault, &self.project, self.lan.0, &self.lan.1),
        ];
        items.extend(
            extra_items
                .iter()
                .map(|(id, key)| (&self.vault, &self.project, *id, *key)),
        );
        let mut profiles = vec![profile("api", Some(self.api.0), API), lan, qwen];
        profiles.extend(extra_profiles);
        let signed = TestServer::build_item_grant(
            &self.ana,
            &self.proxy,
            version,
            Policy {
                rules,
                expires_at: None,
            },
            &items,
            profiles,
        );
        let mut payload: GrantPayload =
            serde_json::from_slice(signed.payload.as_bytes()).expect("payload");
        let mut targets = vec!["qwen4".to_owned(), "internal-api".to_owned()];
        targets.extend(extra_targets.iter().map(|t| (*t).to_owned()));
        payload.bridges = vec![BridgeGrant {
            agent_id: self.bridge.id,
            public_identity: Blob::new(self.bridge.keys.public().encode().to_vec()),
            label: "home-lan".into(),
            targets,
            max_streams: None,
        }];
        payload.v = payload.needed_version();
        assert_eq!(payload.v, GRANT_PAYLOAD_VERSION_BRIDGES);
        payload.check_format().expect("a valid v: 7 grant");
        payload
    }

    async fn post(&self, payload: &GrantPayload) -> reqwest::Response {
        let grant = TestServer::sign_payload(&self.ana, &self.proxy, payload);
        self.server.post_grant(&self.ana, &self.proxy, &grant).await
    }

    async fn switch(&self, method: Method) -> PrivateBridgesSwitch {
        let res = match method {
            Method::POST => self
                .server
                .post_auth(&self.ana, "/v1/account/private-bridges"),
            _ => self
                .server
                .get_auth(&self.ana, "/v1/account/private-bridges"),
        }
        .send()
        .await
        .expect("request");
        assert_eq!(res.status(), StatusCode::OK);
        res.json().await.expect("switch")
    }

    /// The bridge's own keyless grant (`v: 7`, ADR 0058 §2.1): no project,
    /// item, profile or rule, only `bridge` with the proxy it attaches to.
    fn bridge_self(&self, version: u64) -> GrantPayload {
        let payload = GrantPayload {
            v: GRANT_PAYLOAD_VERSION_BRIDGES,
            account_id: self.ana.account_id,
            agent_id: self.bridge.id,
            version,
            issued_at: now_ms(),
            policy: Policy::default(),
            projects: Vec::new(),
            items: Vec::new(),
            profiles: Vec::new(),
            issuers: Vec::new(),
            sandbox: None,
            local_clients: Vec::new(),
            bridges: Vec::new(),
            callers: Vec::new(),
            bridge: Some(BridgeSelfGrant {
                proxy: Some(self.proxy.id),
            }),
            released: Vec::new(),
        };
        assert_eq!(payload.needed_version(), GRANT_PAYLOAD_VERSION_BRIDGES);
        payload
            .check_format()
            .expect("a valid keyless bridge grant");
        payload
    }

    async fn post_bridge(&self, payload: &GrantPayload) -> reqwest::Response {
        let grant = TestServer::sign_payload(&self.ana, &self.bridge, payload);
        self.server
            .post_grant(&self.ana, &self.bridge, &grant)
            .await
    }

    /// The bridge approved by the person with its keyless grant: it holds
    /// no vault, project or item key (ADR 0058 §2.1).
    async fn approve_bridge(&self) {
        let res = self.post_bridge(&self.bridge_self(1)).await;
        assert_eq!(
            res.status(),
            StatusCode::OK,
            "{}",
            res.text().await.expect("body")
        );
    }

    /// Switch on, the bridge approved and the proxy's `v: 7` grant in force.
    async fn ready(&self) {
        self.switch(Method::POST).await;
        self.approve_bridge().await;
        let res = self.post(&self.bridged(1)).await;
        assert_eq!(
            res.status(),
            StatusCode::OK,
            "{}",
            res.text().await.expect("body")
        );
    }

    /// An attach the bridge signed at `at_ms` for `targets` (ascending).
    fn attach_at(&self, at_ms: i64, targets: &[&str]) -> BridgeAttachRequest {
        let mut attach = BridgeAttachRequest {
            v: ATTACH_VERSION,
            bridge_agent_id: self.bridge.id,
            instance_id: BridgeInstanceId::generate(),
            conn_seq: 1,
            at_ms: u64::try_from(at_ms).expect("time"),
            nonce: Blob::new(random::array::<16>().to_vec()),
            targets: targets.iter().map(|t| (*t).to_owned()).collect(),
            signature: Blob::new(vec![0; SIGNATURE_LEN]),
        };
        let to_sign = attach
            .to_sign(self.ana.account_id, self.proxy.id, CHANNEL_KEY, CHANNEL)
            .expect("format");
        attach.signature = Blob::new(
            sign_bridge_attach(&self.bridge.keys, &to_sign)
                .to_bytes()
                .to_vec(),
        );
        attach
    }

    fn attach(&self) -> BridgeAttachRequest {
        self.attach_at(now_ms(), &["internal-api", "qwen4"])
    }

    fn report(attach: &BridgeAttachRequest) -> Value {
        serde_json::to_value(BridgeAttachedRequest {
            attach: attach.clone(),
            channel_name: CHANNEL.into(),
            channel_key_sha256: Blob::new(CHANNEL_KEY.to_vec()),
        })
        .expect("json")
    }

    async fn attached(&self, body: &Value) -> reqwest::Response {
        self.server
            .agent_call(&self.proxy, Method::POST, PATH_ATTACHED, Some(body))
            .await
    }

    fn clone_report(&self) -> Value {
        json!({
            "bridge_agent_id": self.bridge.id,
            "live_instance_id": BridgeInstanceId::generate(),
            "new_instance_id": BridgeInstanceId::generate(),
        })
    }

    async fn conflict(&self, body: &Value) -> reqwest::Response {
        self.server
            .agent_call(&self.proxy, Method::POST, PATH_CONFLICT, Some(body))
            .await
    }

    async fn access(&self, body: &Value) -> reqwest::Response {
        self.server
            .agent_call(&self.proxy, Method::POST, "/v1/agent/access", Some(body))
            .await
    }

    /// A credential-less call to `target` (`POST`, the given path).
    fn bridge_call(&self, target: &str, path: &str) -> Value {
        json!({
            "permission": "proxy", "reason": "chat",
            "claims": {"domain": QWEN, "method": "POST", "path": path,
                       "bridge_id": self.bridge.id, "bridge_target": target},
        })
    }

    /// A call with the LAN API's item (through the bridge).
    fn lan_call(&self, domain: &str, method: &str, path: &str) -> Value {
        json!({
            "item_id": self.lan.0, "permission": "proxy", "reason": "list",
            "claims": {"domain": domain, "method": method, "path": path},
        })
    }

    fn api_call(&self) -> Value {
        json!({
            "item_id": self.api.0, "permission": "proxy", "reason": "list",
            "claims": {"domain": API, "method": "GET", "path": "/v1/x"},
        })
    }

    async fn me(&self) -> Value {
        let res = self
            .server
            .agent_call(&self.proxy, Method::GET, "/v1/agent/me", None)
            .await;
        assert_eq!(res.status(), StatusCode::OK);
        res.json().await.expect("me")
    }

    /// Pauses (or resumes) `agent`, signed by the account.
    async fn pause(&self, agent: AgentId, pause: bool) {
        // Each decision later than the last one on the same scope.
        tokio::time::sleep(Duration::from_millis(2)).await;
        let at = now_ms();
        let signature = sign_pause(
            &self.ana.identity,
            &PauseToSign {
                account: self.ana.account_id,
                scope: PauseScope::Agent(agent),
                pause,
                at_ms: u64::try_from(at).expect("time"),
                until_ms: 0,
            },
        );
        let res = self
            .server
            .post_auth(&self.ana, &format!("/v1/agents/{agent}/pause"))
            .json(&PauseAgents {
                state: if pause {
                    PauseState::Pause
                } else {
                    PauseState::Resume
                },
                at,
                until: 0,
                signature: Blob::new(signature.to_bytes().to_vec()),
            })
            .send()
            .await
            .expect("pause");
        assert!(res.status().is_success(), "{}", res.status());
    }

    async fn revoke(&self, agent: AgentId) {
        let at = now_ms();
        let res = self
            .server
            .post_auth(&self.ana, &format!("/v1/agents/{agent}/revoke"))
            .json(&RevokeAgent {
                revoked_at: at,
                signature: Blob::new(
                    sign_revocation(
                        &self.ana.identity,
                        self.ana.account_id,
                        agent,
                        u64::try_from(at).expect("time"),
                    )
                    .to_bytes()
                    .to_vec(),
                ),
            })
            .send()
            .await
            .expect("revoke");
        assert!(res.status().is_success(), "{}", res.status());
    }

    /// The account's chain as `klav log verify` reads it, and the agent
    /// identities the server lists.
    async fn log(
        &self,
    ) -> (
        Vec<klav_client::audit::Entry>,
        HashMap<AgentId, PublicIdentity>,
    ) {
        let page: AuditPage = self
            .server
            .get_auth(&self.ana, "/v1/audit?after=0")
            .send()
            .await
            .expect("audit")
            .json()
            .await
            .expect("page");
        let entries = page
            .entries
            .into_iter()
            .map(|e| klav_client::audit::Entry {
                seq: e.seq,
                hash: e.hash.as_bytes().try_into().expect("hash"),
                event: serde_json::from_slice(e.event.as_bytes()).expect("event"),
                bytes: e.event.into_bytes(),
            })
            .collect();
        let agents: AgentList = self
            .server
            .get_auth(&self.ana, "/v1/agents")
            .send()
            .await
            .expect("agents")
            .json()
            .await
            .expect("list");
        let agents = agents
            .agents
            .iter()
            .map(|a| {
                (
                    a.id,
                    PublicIdentity::decode(a.public_identity.as_bytes()).expect("identity"),
                )
            })
            .collect();
        (entries, agents)
    }

    fn verify(
        &self,
        entries: &[klav_client::audit::Entry],
        agents: &HashMap<AgentId, PublicIdentity>,
    ) -> klav_client::ClientResult<klav_client::audit::VerifyReport> {
        klav_client::audit::verify(
            self.ana.account_id,
            self.ana.identity.public(),
            agents,
            entries,
            &[],
            None,
        )
    }

    /// The whole chain verifies with `klav log verify`'s code, warnings
    /// none.
    async fn log_verifies(&self) -> klav_client::audit::VerifyReport {
        let (entries, agents) = self.log().await;
        let report = self.verify(&entries, &agents).expect("klav log verify");
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        report
    }
}

/// `entries` with the event at `seq` rewritten by `edit`, every hash after
/// it recomputed: a server that edits what an event says and keeps its
/// chain consistent.
fn forged(
    entries: &[klav_client::audit::Entry],
    seq: u64,
    edit: impl FnOnce(&mut AuditEvent),
) -> Vec<klav_client::audit::Entry> {
    let mut out = entries.to_vec();
    let at = usize::try_from(seq - 1).expect("seq");
    edit(&mut out[at].event);
    out[at].bytes = serde_json::to_vec(&out[at].event).expect("json");
    let mut previous = if at == 0 { GENESIS } else { out[at - 1].hash };
    for e in out.iter_mut().skip(at) {
        e.hash = chain_hash(e.seq, &previous, &e.bytes);
        previous = e.hash;
    }
    out
}

fn tampered(result: klav_client::ClientResult<klav_client::audit::VerifyReport>, why: &str) {
    match result {
        Err(klav_client::ClientError::Security(message)) => {
            assert!(message.contains(why), "expected {why:?}, got {message:?}")
        }
        other => panic!("expected {why:?}, got {other:?}"),
    }
}

#[tokio::test]
async fn before_the_switch_bridges_are_refused_and_nothing_else_changes() {
    let w = world().await;
    // A grant `v: 7` (a signed request timeout is enough): `400
    // private_bridges_off`, nothing stored, so the plain grant after it is
    // still version 1.
    let mut bridged = w.plain(1);
    bridged.profiles[0].request_timeout_secs = Some(300);
    bridged.v = bridged.needed_version();
    assert_eq!(bridged.v, GRANT_PAYLOAD_VERSION_BRIDGES);
    bridged.check_format().expect("a well-formed v: 7 grant");
    assert_eq!(
        code(w.post(&bridged).await).await,
        (StatusCode::BAD_REQUEST, ErrorCode::PrivateBridgesOff)
    );
    assert_eq!(w.post(&w.plain(1)).await.status(), StatusCode::OK);
    // A plain call passes as before, and the agent's view has no switch.
    assert_eq!(w.access(&w.api_call()).await.status(), StatusCode::OK);
    let me = w.me().await;
    assert!(me.get("private_bridges").is_none(), "{me}");
    let off = w.switch(Method::GET).await;
    assert_eq!(
        off,
        PrivateBridgesSwitch {
            private_bridges: false,
            since: None
        }
    );
    // No item, bridge claims or a bridge report: `400 private_bridges_off`,
    // never evaluated or logged, whatever their shape.
    let bridge = w.bridge.id;
    let mut wrong = Vec::new();
    for (what, path, body) in [
        (
            "a credential-less call",
            "/v1/agent/access",
            w.bridge_call("qwen4", "/v1/chat"),
        ),
        (
            "no item and no claims",
            "/v1/agent/access",
            json!({"permission": "proxy", "reason": "chat",
                   "claims": {"domain": API, "method": "GET", "path": "/v1/x"}}),
        ),
        (
            "bridge claims with an item",
            "/v1/agent/access",
            json!({
                "item_id": w.api.0, "permission": "proxy", "reason": "list",
                "claims": {"domain": API, "method": "GET", "path": "/v1/x",
                           "bridge_id": bridge, "bridge_target": "qwen4"},
            }),
        ),
        (
            "bridge claims on fill",
            "/v1/agent/access",
            json!({
                "item_id": w.api.0, "permission": "fill", "reason": "login",
                "claims": {"domain": API, "bridge_id": bridge, "bridge_target": "qwen4"},
            }),
        ),
        (
            "half the bridge claims",
            "/v1/agent/access",
            json!({"permission": "proxy", "reason": "chat",
                   "claims": {"domain": QWEN, "method": "POST", "path": "/v1/x",
                              "bridge_id": bridge}}),
        ),
        ("an attach", PATH_ATTACHED, World::report(&w.attach())),
        ("a conflict", PATH_CONFLICT, w.clone_report()),
        ("a body that is not an attach", PATH_ATTACHED, json!([1])),
    ] {
        let res = async {
            w.server
                .agent_call(&w.proxy, Method::POST, path, Some(&body))
                .await
        };
        let before = w.server.chain_of(&w.ana).await.len();
        let (status, error) = code(res.await).await;
        let logged = w.server.chain_of(&w.ana).await.len() - before;
        if (status, error, logged) != (StatusCode::BAD_REQUEST, ErrorCode::PrivateBridgesOff, 0) {
            wrong.push(format!("{what}: {status} {error:?}, {logged} logged"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    // Every event keeps its bytes: none names a bridge.
    let chain = w.server.chain_of(&w.ana).await;
    assert!(
        chain
            .iter()
            .all(|e| e.bridge_id.is_none() && e.bridge_target.is_none())
    );
    w.log_verifies().await;
}

#[tokio::test]
async fn the_switch_is_the_persons_and_turns_on_once() {
    let w = world().await;
    // Not an agent's: its signed request has no session.
    let res = w
        .server
        .agent_call(&w.proxy, Method::POST, "/v1/account/private-bridges", None)
        .await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let before = w.server.chain_of(&w.ana).await.len();
    let on = w.switch(Method::POST).await;
    assert!(on.private_bridges);
    let since = on.since.expect("since");
    // Again: the first time stays. Nothing turns it off.
    tokio::time::sleep(Duration::from_millis(5)).await;
    assert_eq!(w.switch(Method::POST).await.since, Some(since));
    assert_eq!(w.switch(Method::GET).await, on);
    let off = w
        .server
        .delete_auth(&w.ana, "/v1/account/private-bridges")
        .send()
        .await
        .expect("request");
    assert_eq!(off.status(), StatusCode::METHOD_NOT_ALLOWED);
    // It writes no event; the agent's view says it now.
    assert_eq!(w.server.chain_of(&w.ana).await.len(), before);
    assert_eq!(w.post(&w.plain(1)).await.status(), StatusCode::OK);
    let me: AgentMe = serde_json::from_value(w.me().await).expect("me");
    assert_eq!(me.private_bridges, Some(true));
}

#[tokio::test]
async fn a_version_7_grant_names_only_active_bridges_with_their_identity() {
    let w = world().await;
    w.switch(Method::POST).await;
    let mut wrong = Vec::new();
    // A bridge still pending: not yet an active agent.
    let pending = w.post(&w.bridged(1)).await;
    TestServer::expect_status(
        &mut wrong,
        "a pending bridge",
        pending.status(),
        StatusCode::BAD_REQUEST,
    );
    w.approve_bridge().await;
    // Another identity than the one it registered.
    let mut forged_key = w.bridged(1);
    forged_key.bridges[0].public_identity = Blob::new(
        klav_core::crypto::identity::IdentityKeyPair::generate()
            .public()
            .encode()
            .to_vec(),
    );
    // An agent of no account here.
    let stranger = AgentId::generate();
    let mut unknown = w.bridged(1);
    unknown.bridges[0].agent_id = stranger;
    for p in &mut unknown.profiles {
        if let Some(b) = p.bridge.as_mut() {
            b.bridge_agent_id = stranger;
        }
    }
    let target = BridgeTargetRef::new(stranger, "qwen4").expect("target");
    unknown.policy.rules[2].scope.bridge_targets = vec![target];
    unknown.check_format().expect("well formed");
    for (what, payload) in [("another key", &forged_key), ("an unknown agent", &unknown)] {
        let res = w.post(payload).await;
        TestServer::expect_status(&mut wrong, what, res.status(), StatusCode::BAD_REQUEST);
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    // The real one, active and with its key: taken.
    assert_eq!(w.post(&w.bridged(1)).await.status(), StatusCode::OK);
    // Revoked, it can't be named again.
    w.revoke(w.bridge.id).await;
    assert_eq!(
        w.post(&w.bridged(2)).await.status(),
        StatusCode::BAD_REQUEST
    );
    w.log_verifies().await;
}

#[tokio::test]
async fn an_attach_is_dual_signed_fresh_listed_and_reported_once() {
    let w = world().await;
    w.ready().await;
    let attach = w.attach();
    let res = w.attached(&World::report(&attach)).await;
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    let chain = w.server.chain_of(&w.ana).await;
    let connected = chain.last().expect("an event");
    assert_eq!(connected.action, "bridge.connected");
    assert_eq!(connected.agent_id, Some(w.proxy.id));
    assert_eq!(connected.bridge_id, Some(w.bridge.id));
    assert!(connected.bridge_target.is_none() && connected.item_id.is_none());

    let mut wrong = Vec::new();
    // The same attach again (a new request of the proxy): its nonce is
    // spent, so not even the proxy logs it twice.
    w.server
        .refused_unlogged(
            &w.ana,
            "a replayed attach",
            StatusCode::CONFLICT,
            w.attached(&World::report(&attach)),
            &mut wrong,
        )
        .await;
    // The bridge's signature broken, or made for another channel key.
    let mut bad = w.attach();
    let mut sig = bad.signature.as_bytes().to_vec();
    sig[0] ^= 1;
    bad.signature = Blob::new(sig);
    let mut other_key = World::report(&w.attach());
    other_key["channel_key_sha256"] = json!(Blob::new(vec![5; 32]));
    // Signed by another key than the grant's.
    let mut impostor = w.attach();
    let to_sign = impostor
        .to_sign(w.ana.account_id, w.proxy.id, CHANNEL_KEY, CHANNEL)
        .expect("format");
    impostor.signature = Blob::new(
        sign_bridge_attach(
            &klav_core::crypto::identity::IdentityKeyPair::generate(),
            &to_sign,
        )
        .to_bytes()
        .to_vec(),
    );
    // Only targets the grant does not list for the bridge (one it lists
    // beside them is accepted below: the proxy serves only that one).
    let unlisted = w.attach_at(now_ms(), &["ollama", "router"]);
    for (what, body) in [
        ("a broken bridge signature", World::report(&bad)),
        ("another channel key", other_key),
        ("another key", World::report(&impostor)),
        ("an unlisted target", World::report(&unlisted)),
    ] {
        w.server
            .refused_unlogged(
                &w.ana,
                what,
                StatusCode::FORBIDDEN,
                w.attached(&body),
                &mut wrong,
            )
            .await;
    }
    // More than 5 minutes off the server's clock, either way.
    for (what, at) in [
        ("an old attach", now_ms() - 6 * 60 * 1000),
        ("an attach from the future", now_ms() + 6 * 60 * 1000),
    ] {
        w.server
            .refused_unlogged(
                &w.ana,
                what,
                StatusCode::BAD_REQUEST,
                w.attached(&World::report(&w.attach_at(at, &["qwen4"]))),
                &mut wrong,
            )
            .await;
    }
    // Out of shape: an array, an extra field, a bad digest.
    let mut extra = World::report(&w.attach());
    extra["extra"] = json!(1);
    let mut short = World::report(&w.attach());
    short["channel_key_sha256"] = json!(Blob::new(vec![4; 31]));
    for (what, body) in [
        ("an array", json!([World::report(&w.attach())])),
        ("an extra field", extra),
        ("a short digest", short),
    ] {
        w.server
            .refused_unlogged(
                &w.ana,
                what,
                StatusCode::BAD_REQUEST,
                w.attached(&body),
                &mut wrong,
            )
            .await;
    }
    // Another agent of the account, active, that the grant doesn't list.
    let other = TestAgent::new();
    w.server
        .register_agent_ok(&other, "ana@example.com", "other")
        .await;
    let mut stray = w.attach();
    stray.bridge_agent_id = other.id;
    let to_sign = stray
        .to_sign(w.ana.account_id, w.proxy.id, CHANNEL_KEY, CHANNEL)
        .expect("format");
    stray.signature = Blob::new(
        sign_bridge_attach(&other.keys, &to_sign)
            .to_bytes()
            .to_vec(),
    );
    w.server
        .refused_unlogged(
            &w.ana,
            "a bridge the grant doesn't list",
            StatusCode::FORBIDDEN,
            w.attached(&World::report(&stray)),
            &mut wrong,
        )
        .await;
    assert!(wrong.is_empty(), "{wrong:#?}");
    // A target the grant lists beside one it does not: logged, and the
    // log verifies (ADR 0058 §2.3 step 3).
    assert_eq!(
        w.attached(&World::report(&w.attach_at(now_ms(), &["ollama", "qwen4"])))
            .await
            .status(),
        StatusCode::NO_CONTENT
    );

    // Paused: `403 agents_paused`, then it attaches again once resumed.
    w.pause(w.bridge.id, true).await;
    let res = w.attached(&World::report(&w.attach())).await;
    assert_eq!(
        code(res).await,
        (StatusCode::FORBIDDEN, ErrorCode::AgentsPaused)
    );
    w.pause(w.bridge.id, false).await;
    assert_eq!(
        w.attached(&World::report(&w.attach())).await.status(),
        StatusCode::NO_CONTENT
    );
    assert!(w.server.proofs_the_log_refuses(&w.ana).await.is_empty());
    let report = w.log_verifies().await;
    // Each attach: the proxy's signature and the bridge's.
    assert!(report.agent_signatures >= 4, "{report:?}");
    // Revoked: `403 bridge_revoked`, and the proxy stops the bridge.
    w.revoke(w.bridge.id).await;
    let res = w.attached(&World::report(&w.attach())).await;
    assert_eq!(
        code(res).await,
        (StatusCode::FORBIDDEN, ErrorCode::BridgeRevoked)
    );
    w.log_verifies().await;
}

#[tokio::test]
async fn a_conflict_is_logged_whatever_the_bridge_and_never_twice_the_same_instance() {
    let w = world().await;
    w.ready().await;
    let report = w.clone_report();
    assert_eq!(w.conflict(&report).await.status(), StatusCode::NO_CONTENT);
    let chain = w.server.chain_of(&w.ana).await;
    let conflict = chain.last().expect("event");
    assert_eq!(conflict.action, "bridge.conflict");
    assert_eq!(conflict.bridge_id, Some(w.bridge.id));
    let mut wrong = Vec::new();
    let same = json!({
        "bridge_agent_id": w.bridge.id,
        "live_instance_id": report["live_instance_id"],
        "new_instance_id": report["live_instance_id"],
    });
    let mut stranger = w.clone_report();
    stranger["bridge_agent_id"] = json!(AgentId::generate());
    let mut extra = w.clone_report();
    extra["extra"] = json!(1);
    for (what, body, status) in [
        ("one instance twice", same, StatusCode::BAD_REQUEST),
        ("an extra field", extra, StatusCode::BAD_REQUEST),
        (
            "a bridge the grant doesn't list",
            stranger,
            StatusCode::FORBIDDEN,
        ),
    ] {
        w.server
            .refused_unlogged(&w.ana, what, status, w.conflict(&body), &mut wrong)
            .await;
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    // A paused bridge's clone is still reported: it is a warning.
    w.pause(w.bridge.id, true).await;
    assert_eq!(
        w.conflict(&w.clone_report()).await.status(),
        StatusCode::NO_CONTENT
    );
    w.log_verifies().await;
}

#[tokio::test]
async fn calls_through_a_bridge_with_and_without_an_item() {
    let w = world().await;
    w.ready().await;
    // Credential-less: `200` with no item, logged with no item, vault or
    // project, and the bridge and target the proxy signed.
    let res = w
        .access(&w.bridge_call("qwen4", "/v1/chat/completions"))
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value = res.json().await.expect("json");
    assert_eq!(body, json!({}), "no item, and nothing else");
    let e = w.server.chain_of(&w.ana).await.pop().expect("event");
    assert_eq!(
        (e.action.as_str(), e.outcome.as_deref()),
        ("agent.access", Some("allow"))
    );
    assert!(e.item_id.is_none() && e.vault_id.is_none() && e.project_id.is_none());
    assert_eq!(e.bridge_id, Some(w.bridge.id));
    assert_eq!(e.bridge_target.as_deref(), Some("qwen4"));
    assert_eq!(e.permission, Some(Permission::Proxy));
    // Outside its rule (`/v1/admin` is denied), or a method it doesn't
    // allow: `403`, logged as a deny.
    for call in [
        w.bridge_call("qwen4", "/v1/admin/users"),
        w.bridge_call("qwen4", "/v2/chat"),
    ] {
        let res = w.access(&call).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        let e = w.server.chain_of(&w.ana).await.pop().expect("event");
        assert_eq!(e.outcome.as_deref(), Some("deny"));
        assert_eq!(e.bridge_target.as_deref(), Some("qwen4"));
    }
    // Through the bridge with the LAN API's item: `200` with the item, an
    // event with no bridge fields (the call names none).
    let res = w.access(&w.lan_call(LAN_API, "GET", "/v1/x")).await;
    assert_eq!(res.status(), StatusCode::OK);
    let granted: Value = res.json().await.expect("json");
    assert_eq!(granted["item"]["id"], json!(w.lan.0));
    let e = w.server.chain_of(&w.ana).await.pop().expect("event");
    assert_eq!(e.item_id, Some(w.lan.0));
    assert!(e.bridge_id.is_none() && e.bridge_target.is_none());
    // The `bridge_targets` rule never lets an item through, even on its own
    // host and path.
    let res = w.access(&w.lan_call(QWEN, "POST", "/v1/chat")).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        w.server
            .chain_of(&w.ana)
            .await
            .pop()
            .expect("event")
            .outcome
            .as_deref(),
        Some("deny")
    );

    let mut wrong = Vec::new();
    let bridge = w.bridge.id;
    for (what, body, status) in [
        // Served by the bridge, but only with an item: no credential-less
        // profile; and a target it doesn't serve.
        (
            "a target without a credential-less profile",
            w.bridge_call("internal-api", "/v1/x"),
            StatusCode::NOT_FOUND,
        ),
        (
            "a target the bridge doesn't serve",
            w.bridge_call("ollama", "/v1/x"),
            StatusCode::NOT_FOUND,
        ),
        (
            "another bridge",
            json!({"permission": "proxy", "reason": "chat",
                   "claims": {"domain": QWEN, "method": "POST", "path": "/v1/x",
                              "bridge_id": AgentId::generate(), "bridge_target": "qwen4"}}),
            StatusCode::NOT_FOUND,
        ),
        (
            "half the bridge claims",
            json!({"permission": "proxy", "reason": "chat",
                   "claims": {"domain": QWEN, "method": "POST", "path": "/v1/x",
                              "bridge_target": "qwen4"}}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "no item and no bridge claims",
            json!({"permission": "proxy", "reason": "chat",
                   "claims": {"domain": QWEN, "method": "POST", "path": "/v1/x"}}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "no item on fill",
            json!({"permission": "fill", "reason": "login",
                   "claims": {"domain": QWEN, "bridge_id": bridge, "bridge_target": "qwen4"}}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "an item with bridge claims",
            json!({"item_id": w.lan.0, "permission": "proxy", "reason": "list",
                   "claims": {"domain": LAN_API, "method": "GET", "path": "/v1/x",
                              "bridge_id": bridge, "bridge_target": "internal-api"}}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "no item with an approval",
            {
                let mut call = w.bridge_call("qwen4", "/v1/x");
                call["approval_id"] = json!(klav_core::ids::ApprovalId::generate());
                call
            },
            StatusCode::BAD_REQUEST,
        ),
        (
            "no item with tags",
            {
                let mut call = w.bridge_call("qwen4", "/v1/x");
                call["claims"]["tags"] = json!(["llm"]);
                call
            },
            StatusCode::BAD_REQUEST,
        ),
        (
            "no item with a handshake",
            {
                let mut call = w.bridge_call("qwen4", "/v1/x");
                call["claims"]["method"] = json!("GET");
                call["claims"]["upgrade"] = json!("websocket");
                call
            },
            StatusCode::BAD_REQUEST,
        ),
        (
            "an uppercase target",
            w.bridge_call("Qwen4", "/v1/x"),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        w.server
            .refused_unlogged(&w.ana, what, status, w.access(&body), &mut wrong)
            .await;
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert!(w.server.proofs_the_log_refuses(&w.ana).await.is_empty());
    w.log_verifies().await;

    // A paused bridge: both kinds of call refused before anything is
    // logged; a direct call still passes.
    w.pause(w.bridge.id, true).await;
    for call in [
        w.bridge_call("qwen4", "/v1/chat"),
        w.lan_call(LAN_API, "GET", "/v1/x"),
    ] {
        let before = w.server.chain_of(&w.ana).await.len();
        assert_eq!(
            code(w.access(&call).await).await,
            (StatusCode::FORBIDDEN, ErrorCode::AgentsPaused)
        );
        assert_eq!(w.server.chain_of(&w.ana).await.len(), before);
    }
    assert_eq!(w.access(&w.api_call()).await.status(), StatusCode::OK);
    w.pause(w.bridge.id, false).await;
    assert_eq!(
        w.access(&w.bridge_call("qwen4", "/v1/chat")).await.status(),
        StatusCode::OK
    );
    // Revoked: `403 bridge_revoked` for both; the direct API still works.
    w.revoke(w.bridge.id).await;
    for call in [
        w.bridge_call("qwen4", "/v1/chat"),
        w.lan_call(LAN_API, "GET", "/v1/x"),
    ] {
        let before = w.server.chain_of(&w.ana).await.len();
        assert_eq!(
            code(w.access(&call).await).await,
            (StatusCode::FORBIDDEN, ErrorCode::BridgeRevoked)
        );
        assert_eq!(w.server.chain_of(&w.ana).await.len(), before);
    }
    assert_eq!(w.access(&w.api_call()).await.status(), StatusCode::OK);
    w.log_verifies().await;
}

/// `klav log verify` holds a bridge's events to what the proxy (and the
/// bridge) signed: a server that rewrites one, keeping its chain
/// consistent, is caught.
#[tokio::test]
async fn the_log_catches_a_rewritten_bridge_event() {
    let w = world().await;
    w.ready().await;
    assert_eq!(
        w.attached(&World::report(&w.attach())).await.status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        w.conflict(&w.clone_report()).await.status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        w.access(&w.bridge_call("qwen4", "/v1/chat")).await.status(),
        StatusCode::OK
    );
    assert_eq!(
        w.access(&w.lan_call(LAN_API, "GET", "/v1/x"))
            .await
            .status(),
        StatusCode::OK
    );
    let (entries, agents) = w.log().await;
    w.verify(&entries, &agents).expect("honest");
    let seq_of = |action: &str, bridge: bool| {
        entries
            .iter()
            .find(|e| e.event.action == action && e.event.bridge_id.is_some() == bridge)
            .map(|e| e.seq)
            .expect("event")
    };
    let connected = seq_of("bridge.connected", true);
    let conflict = seq_of("bridge.conflict", true);
    let bridged = seq_of("agent.access", true);
    let with_item = seq_of("agent.access", false);
    let other = AgentId::generate();
    tampered(
        w.verify(
            &forged(&entries, connected, |e| e.bridge_id = Some(other)),
            &agents,
        ),
        "the bridge differs",
    );
    tampered(
        w.verify(
            &forged(&entries, connected, |e| {
                e.bridge_target = Some("qwen4".into())
            }),
            &agents,
        ),
        "the target differs",
    );
    tampered(
        w.verify(&forged(&entries, conflict, |e| e.bridge_id = None), &agents),
        "the bridge differs",
    );
    tampered(
        w.verify(
            &forged(&entries, bridged, |e| {
                e.bridge_target = Some("internal-api".into())
            }),
            &agents,
        ),
        "the bridge differs",
    );
    tampered(
        w.verify(
            &forged(&entries, bridged, |e| e.item_id = Some(w.lan.0)),
            &agents,
        ),
        "the item differs",
    );
    tampered(
        w.verify(
            &forged(&entries, with_item, |e| e.bridge_id = Some(w.bridge.id)),
            &agents,
        ),
        "the bridge differs",
    );
    // A bridge on an event that never takes one.
    tampered(
        w.verify(
            &forged(&entries, 1, |e| e.bridge_id = Some(w.bridge.id)),
            &agents,
        ),
        "names a bridge nobody signed",
    );
    // An attach logged twice (the same signed request): one request, one
    // event.
    let mut twice = entries.clone();
    let mut copy = twice[usize::try_from(connected - 1).expect("seq")].clone();
    copy.seq = u64::try_from(twice.len() + 1).expect("seq");
    copy.event.seq = copy.seq;
    copy.bytes = serde_json::to_vec(&copy.event).expect("json");
    copy.hash = chain_hash(copy.seq, &twice.last().expect("last").hash, &copy.bytes);
    twice.push(copy);
    assert!(w.verify(&twice, &agents).is_err());
}

#[derive(Debug)]
struct Delivered {
    body: Value,
}

async fn apns(State(tx): State<mpsc::UnboundedSender<Delivered>>, body: String) -> StatusCode {
    let _ = tx.send(Delivered {
        body: serde_json::from_str(&body).expect("json payload"),
    });
    StatusCode::OK
}

/// A mock APNs on loopback and a team key on disk.
async fn mock_apns(dir: &std::path::Path) -> (ApnsConfig, mpsc::UnboundedReceiver<Delivered>) {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
    use data_encoding::BASE64;
    let (tx, rx) = mpsc::unbounded_channel();
    let app = Router::new()
        .route("/3/device/{token}", post(apns))
        .with_state(tx);
    let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await.expect("mock apns") });
    let pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
            .expect("key");
    let path = dir.join("AuthKey_TEST.p8");
    std::fs::write(
        &path,
        format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            BASE64.encode(pkcs8.as_ref())
        ),
    )
    .expect("write key");
    let config = ApnsConfig {
        key_path: Some(path),
        key: None,
        key_id: "KEY1234567".into(),
        team_id: "TEAM123456".into(),
        topic: "dev.klav.ios".into(),
        endpoint_override: Some(format!("http://{addr}")),
    };
    (config, rx)
}

/// A conflict reaches the person's phone with the bridge's ID only: no
/// label, target or address.
#[tokio::test]
async fn a_conflict_pushes_the_bridge_id_only() {
    let keys = tempfile::tempdir().expect("tempdir");
    let (config, mut rx) = mock_apns(keys.path()).await;
    let w = world_with(TestServer::start_with(|c| c.push.apns = Some(config)).await).await;
    w.ready().await;
    let phone = w.server.login(&w.creds, "iPhone").await;
    let res = w
        .server
        .put_auth(&phone, "/v1/devices/current/push")
        .json(&json!({"token": "ab".repeat(32), "environment": "sandbox"}))
        .send()
        .await
        .expect("request");
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        w.conflict(&w.clone_report()).await.status(),
        StatusCode::NO_CONTENT
    );
    let push = loop {
        let got = tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("a push in time")
            .expect("channel open");
        if got.body["klav"]["type"] == "bridge" {
            break got;
        }
    };
    assert_eq!(push.body["klav"]["id"], json!(w.bridge.id.to_string()));
    assert_eq!(
        push.body["aps"]["alert"]["loc-key"],
        "PUSH_BRIDGE_CONFLICT_BODY"
    );
    let text = push.body.to_string();
    for secret in ["home-lan", "qwen4", "internal-api", LAN_API, QWEN] {
        assert!(!text.contains(secret), "{secret} in {text}");
    }
}

impl World {
    /// Pauses (or resumes) every agent of the account, signed by it.
    async fn pause_all(&self, pause: bool) {
        tokio::time::sleep(Duration::from_millis(2)).await;
        let at = now_ms();
        let signature = sign_pause(
            &self.ana.identity,
            &PauseToSign {
                account: self.ana.account_id,
                scope: PauseScope::All,
                pause,
                at_ms: u64::try_from(at).expect("time"),
                until_ms: 0,
            },
        );
        let res = self
            .server
            .post_auth(&self.ana, "/v1/agents/pause")
            .json(&PauseAgents {
                state: if pause {
                    PauseState::Pause
                } else {
                    PauseState::Resume
                },
                at,
                until: 0,
                signature: Blob::new(signature.to_bytes().to_vec()),
            })
            .send()
            .await
            .expect("pause");
        assert!(res.status().is_success(), "{}", res.status());
    }

    /// `gone_bridges` and `paused_bridges` of the proxy's `/v1/agent/me`,
    /// `None` when the answer omits the field.
    async fn bridge_status(&self) -> (Option<Value>, Option<Value>) {
        let me = self.me().await;
        (
            me.get("gone_bridges").cloned(),
            me.get("paused_bridges").cloned(),
        )
    }

    /// `send` answers `want` with `code` and logs nothing.
    async fn refused_with(
        &self,
        what: &str,
        want: (StatusCode, ErrorCode),
        send: impl std::future::Future<Output = reqwest::Response>,
    ) {
        let before = self.server.chain_of(&self.ana).await.len();
        let got = code(send.await).await;
        assert_eq!(got, want, "{what}");
        assert_eq!(
            self.server.chain_of(&self.ana).await.len(),
            before,
            "{what}: nothing logged"
        );
    }
}

#[tokio::test]
async fn me_tells_the_proxy_which_bridges_are_gone_or_paused() {
    let w = world().await;
    w.ready().await;
    let ids = json!([w.bridge.id]);
    // Live: both fields omitted, so the answer stays what it was.
    let me = w.me().await;
    assert_eq!(me["private_bridges"], json!(true));
    assert_eq!(w.bridge_status().await, (None, None));
    // Paused alone: paused, not gone; resumed: neither.
    w.pause(w.bridge.id, true).await;
    assert_eq!(w.bridge_status().await, (None, Some(ids.clone())));
    w.pause(w.bridge.id, false).await;
    assert_eq!(w.bridge_status().await, (None, None));
    // Every agent paused (the proxy too, which may still read `me`).
    w.pause_all(true).await;
    assert_eq!(w.bridge_status().await, (None, Some(ids.clone())));
    w.pause_all(false).await;
    assert_eq!(w.bridge_status().await, (None, None));
    // Revoked, even while paused: gone, not paused.
    w.pause(w.bridge.id, true).await;
    w.revoke(w.bridge.id).await;
    assert_eq!(w.bridge_status().await, (Some(ids), None));
    let me: AgentMe = serde_json::from_value(w.me().await).expect("me");
    assert_eq!(me.gone_bridges, vec![w.bridge.id]);
    assert!(me.paused_bridges.is_empty());
    w.log_verifies().await;
}

#[tokio::test]
async fn a_bridge_grant_is_keyless_and_version_7() {
    let w = world().await;
    // While the switch is off: `400 private_bridges_off`.
    w.refused_with(
        "a bridge grant before the switch",
        (StatusCode::BAD_REQUEST, ErrorCode::PrivateBridgesOff),
        w.post_bridge(&w.bridge_self(1)),
    )
    .await;
    w.switch(Method::POST).await;
    // Anything but `bridge` (and the proxy it names) is refused, in the
    // format and by the server.
    let proxy_grant = w.bridged(1);
    let projects: GrantPayload = serde_json::from_slice(
        TestServer::build_grant(
            &w.ana,
            &w.bridge,
            1,
            Policy::default(),
            &[(&w.vault, &w.project)],
        )
        .payload
        .as_bytes(),
    )
    .expect("payload");
    let base = w.bridge_self(1);
    let cases: Vec<(&str, GrantPayload)> = vec![
        (
            "projects",
            GrantPayload {
                projects: projects.projects,
                ..base.clone()
            },
        ),
        (
            "items",
            GrantPayload {
                items: proxy_grant.items.clone(),
                ..base.clone()
            },
        ),
        (
            "profiles",
            GrantPayload {
                profiles: proxy_grant.profiles.clone(),
                ..base.clone()
            },
        ),
        (
            "policy rules",
            GrantPayload {
                policy: Policy {
                    rules: vec![Rule::new(Permission::Reveal, Effect::Deny)],
                    expires_at: None,
                },
                ..base.clone()
            },
        ),
        (
            "a sandbox proxy",
            GrantPayload {
                sandbox: Some(klav_proto::agent::IssuerGrant { proxy: None }),
                ..base.clone()
            },
        ),
        (
            "bridges",
            GrantPayload {
                bridges: proxy_grant.bridges.clone(),
                ..base.clone()
            },
        ),
        (
            "version 6",
            GrantPayload {
                v: 6,
                ..base.clone()
            },
        ),
        (
            "itself as its proxy",
            GrantPayload {
                bridge: Some(BridgeSelfGrant {
                    proxy: Some(w.bridge.id),
                }),
                ..base.clone()
            },
        ),
    ];
    let mut wrong = Vec::new();
    for (what, payload) in &cases {
        if payload.check_format().is_ok() {
            wrong.push(format!("{what}: the format took it"));
        }
        w.server
            .refused_unlogged(
                &w.ana,
                what,
                StatusCode::BAD_REQUEST,
                w.post_bridge(payload),
                &mut wrong,
            )
            .await;
    }
    // A proxy that is no agent of this account.
    let stranger = GrantPayload {
        bridge: Some(BridgeSelfGrant {
            proxy: Some(AgentId::generate()),
        }),
        ..base.clone()
    };
    stranger.check_format().expect("well formed");
    w.server
        .refused_unlogged(
            &w.ana,
            "an unknown proxy",
            StatusCode::BAD_REQUEST,
            w.post_bridge(&stranger),
            &mut wrong,
        )
        .await;
    assert!(wrong.is_empty(), "{wrong:#?}");
    // The keyless grant: taken, and the bridge is active with no key.
    w.approve_bridge().await;
    let info: Value = w
        .server
        .get_auth(&w.ana, &format!("/v1/agents/{}", w.bridge.id))
        .send()
        .await
        .expect("agent")
        .json()
        .await
        .expect("json");
    assert_eq!(info["status"], json!("active"));
    let signed: SignedGrant = serde_json::from_value(info["grant"].clone()).expect("grant");
    let taken: GrantPayload = serde_json::from_slice(signed.payload.as_bytes()).expect("payload");
    assert!(taken.projects.is_empty() && taken.items.is_empty() && taken.bridge.is_some());
    // A proxy whose bridge serves only a credential-less profile needs no
    // item or project either.
    let mut keyless_proxy = w.bridged(1);
    keyless_proxy.items.clear();
    keyless_proxy.profiles.retain(|p| p.auth_none);
    keyless_proxy
        .policy
        .rules
        .retain(|r| r.scope.items.is_empty());
    keyless_proxy.check_format().expect("a proxy with no item");
    let res = w.post(&keyless_proxy).await;
    assert_eq!(
        res.status(),
        StatusCode::OK,
        "{}",
        res.text().await.expect("body")
    );
    let res = w
        .access(&w.bridge_call("qwen4", "/v1/chat/completions"))
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    w.log_verifies().await;
}

#[tokio::test]
async fn a_postgres_write_item_through_a_bridge_stops_with_the_bridge() {
    const DB: &str = "db.internal.lan";
    let w = world().await;
    w.switch(Method::POST).await;
    let res = w
        .server
        .post_auth(&w.ana, "/v1/account/pg-guard")
        .send()
        .await
        .expect("pg-guard");
    assert_eq!(res.status(), StatusCode::OK);
    let read = login_item("App DB", "app_ro", "ro-password");
    let (read_key, _) = w
        .server
        .create_item(&w.ana, &w.vault, &w.project, &read)
        .await;
    let write = login_item("App DB (write)", "app_rw", "rw-password");
    let (write_key, _) = w
        .server
        .create_item(&w.ana, &w.vault, &w.project, &write)
        .await;
    let pg = ProxyProfile {
        name: "app-db".into(),
        item_id: Some(read.id()),
        field: None,
        header: String::new(),
        prefix: String::new(),
        upstream: String::new(),
        rate_per_minute: None,
        mcp: None,
        tunnel: None,
        pg: Some(PgProfile {
            transport: PgTransport::Bridge {
                bridge_agent_id: w.bridge.id,
                target: "app-db".into(),
                host: DB.into(),
            },
            databases: vec!["app".into()],
            user_field: "username".into(),
            tls: PgTls::Off,
            write_item_id: Some(write.id()),
            allow_cleartext_over_tls: false,
        }),
        bridge: None,
        oauth: None,
        caller_only: false,
        auth_none: false,
        request_timeout_secs: None,
    };
    let sql = |classes: Vec<SqlClass>, effect: Effect| Rule {
        scope: Scope {
            items: vec![read.id()],
            domains: vec![host(DB)],
            sql_classes: classes,
            ..Scope::default()
        },
        ..Rule::new(Permission::Proxy, effect)
    };
    let payload = w.bridged_with(
        1,
        &[(read.id(), &read_key), (write.id(), &write_key)],
        vec![pg],
        vec![
            sql(vec![SqlClass::Read], Effect::Allow),
            sql(vec![SqlClass::Write], Effect::Ask),
        ],
        &["app-db"],
    );
    w.approve_bridge().await;
    let res = w.post(&payload).await;
    assert_eq!(
        res.status(),
        StatusCode::OK,
        "{}",
        res.text().await.expect("body")
    );
    // An approved write's statement access names the write item, whose
    // profile goes through the bridge.
    let statement = json!({
        "item_id": write.id(), "permission": "proxy", "reason": "cleanup",
        "claims": {"domain": DB, "pg_database": "app", "pg_class": "write",
                   "pg_verbs": ["DELETE"], "pg_sql": "A".repeat(43)},
    });
    // Live: the bridge gate lets it through to the policy.
    let res = w.access(&statement).await;
    let status = res.status();
    let body: Value = res.json().await.unwrap_or_default();
    assert!(
        body["error"] != json!("agents_paused") && body["error"] != json!("bridge_revoked"),
        "{status} {body}"
    );
    // Paused, alone or with every agent but the proxy's own pause: `403
    // agents_paused`, nothing logged.
    w.pause(w.bridge.id, true).await;
    w.refused_with(
        "the write item through a paused bridge",
        (StatusCode::FORBIDDEN, ErrorCode::AgentsPaused),
        w.access(&statement),
    )
    .await;
    w.pause(w.bridge.id, false).await;
    // Revoked: `403 bridge_revoked`, nothing logged.
    w.revoke(w.bridge.id).await;
    w.refused_with(
        "the write item through a revoked bridge",
        (StatusCode::FORBIDDEN, ErrorCode::BridgeRevoked),
        w.access(&statement),
    )
    .await;
    w.log_verifies().await;
}

#[tokio::test]
async fn a_refused_log_append_leaves_the_attach_nonce_unspent() {
    let w = world().await;
    w.ready().await;
    let attach = w.attach();
    w.server.refuse_audit_action("bridge.connected").await;
    let res = w.attached(&World::report(&attach)).await;
    assert!(res.status().is_server_error(), "{}", res.status());
    w.server.allow_audit_action("bridge.connected").await;
    // Rolled back with its event: the same attach is reported once, now.
    assert_eq!(
        w.attached(&World::report(&attach)).await.status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        w.attached(&World::report(&attach)).await.status(),
        StatusCode::CONFLICT
    );
    let connected = w
        .server
        .chain_of(&w.ana)
        .await
        .iter()
        .filter(|e| e.action == "bridge.connected")
        .count();
    assert_eq!(connected, 1);
    w.log_verifies().await;
}

#[tokio::test]
async fn concurrent_reports_of_one_attach_log_it_once() {
    let w = world().await;
    w.ready().await;
    let body = World::report(&w.attach());
    let answers = futures_util::future::join_all((0..6).map(|_| w.attached(&body))).await;
    let mut statuses: Vec<StatusCode> = answers.iter().map(reqwest::Response::status).collect();
    statuses.sort();
    assert_eq!(
        statuses,
        [vec![StatusCode::NO_CONTENT], vec![StatusCode::CONFLICT; 5]].concat()
    );
    let connected = w
        .server
        .chain_of(&w.ana)
        .await
        .iter()
        .filter(|e| e.action == "bridge.connected")
        .count();
    assert_eq!(connected, 1);
    w.log_verifies().await;
}
