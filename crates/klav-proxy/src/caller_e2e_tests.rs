//! Orchestrator callers end to end (ADR 0059 §5.2, layer 4): a real
//! `klav-server`; the person's client turning the account's
//! `proxy_callers` switch on and signing the proxy's grant `v: 8` with a
//! caller entry; and a mock `klav caller up`: an in-process caller that
//! dials the pinned channel, attaches with a signed request, and calls the
//! profiles of its grant entry on `/_klav/caller/<profile>/*`.
//!
//! Each test checks what it says through the caller's own channel
//! connection, and the person's log with `klav log verify`'s own code.

use std::sync::Arc;
use std::time::Duration;

use klav_client::Unlocked;
use klav_client::agents::GrantRequest;
use klav_client::item_grants::ItemGrantRequest;
use klav_core::crypto::caller::sign_caller_attach;
use klav_core::crypto::channel::TlsSigner;
use klav_core::crypto::identity::IdentityKeyPair;
use klav_core::crypto::sandbox::decode_package;
use klav_core::ids::AgentId;
use klav_core::policy::{
    DomainPattern, Effect, HttpMethod, PathPrefix, Permission, Policy, Rule, Scope,
};
use klav_proto::Blob;
use klav_proto::agent::{OAuthProfile, ProxyCaller, ProxyProfile};
use klav_proto::caller::{ATTACH_VERSION, CallerAttachRequest, CallerAttached};
use klav_sdk::Agent;
use klav_sdk::sandbox as issuer_api;

use crate::bridge_e2e_tests::{Dial, channel_key, error_of, local};
use crate::channel::ChannelLimits;
use crate::channel_e2e_tests::{Raw, claim_request, serve_layered};
use crate::e2e_tests::Upstream;
use crate::e2e_tests::common::ServerProcess;
use crate::oauth_e2e_tests::{self, Provider as OAuthProvider};
use crate::proxy::ProxyState;
use crate::sandbox_e2e_tests::{
    Manual, URL, account, real_now, register, register_with_code, request,
};

pub(crate) const SECOND: Duration = Duration::from_secs(1);
/// The channel's name: the SNI a caller dials, its `Host`, and what its
/// attach signs.
pub(crate) const CHANNEL: &str = "caller-proxy.test";

/// A fresh channel key whose digest the test knows, pinned to `pin`.
pub(crate) fn signer_key(pin: [u8; 32]) -> (Arc<rustls::ClientConfig>, [u8; 32]) {
    let signer = TlsSigner::channel_key();
    let digest = signer.spki_sha256();
    let config = klav_forward::channel::client_config(signer, pin).expect("client config");
    (Arc::new(config), digest)
}

/// A mock `klav caller up`: its identity. Its channel keys are per
/// connection, as the real one's are.
pub(crate) struct MockCaller {
    pub(crate) id: AgentId,
    pub(crate) keys: IdentityKeyPair,
}

impl MockCaller {
    /// Registers the caller agent of `ana`'s account (as a bridge's
    /// registration goes, ADR 0058 §2.2) and approves it with no projects:
    /// a caller holds no vault keys.
    pub(crate) async fn register(server: &ServerProcess, ana: &mut Unlocked, name: &str) -> Self {
        let keys = IdentityKeyPair::generate();
        let id = AgentId::generate();
        let res = reqwest::Client::new()
            .post(format!("{}/v1/agents/register", server.url))
            .json(&klav_proto::agent::RegisterAgent {
                id,
                email: ana.account().email.clone(),
                name: name.into(),
                public_identity: Blob::new(keys.public().encode().to_vec()),
                note: None,
            })
            .send()
            .await
            .expect("register");
        assert!(res.status().is_success(), "{}", res.status());
        let code = klav_core::crypto::agent::pairing_code(keys.public());
        // With the account's vault, only because `approve_agent` asks for
        // at least one: what the caller itself holds plays no part in the
        // caller flow — the server checks its standing and its identity,
        // and the proxy never reads its grant.
        ana.approve_agent(
            id,
            GrantRequest {
                projects: Vec::new(),
                vaults: vec!["Personal".into()],
                policy: Policy::default(),
            },
            &code,
        )
        .await
        .expect("approve the caller");
        Self { id, keys }
    }

    /// Its entry in the proxy's grant.
    pub(crate) fn entry(&self, profiles: &[&str], rate_per_minute: u32) -> ProxyCaller {
        ProxyCaller {
            agent_id: self.id,
            public_identity: Blob::new(self.keys.public().encode().to_vec()),
            label: "test-caller".into(),
            profiles: profiles.iter().map(|p| (*p).to_owned()).collect(),
            rate_per_minute,
        }
    }

    /// The signed attach body of `digest` on `signed_name`, bent by
    /// `bend` before signing.
    fn signed_body(
        &self,
        dial: &Dial,
        digest: [u8; 32],
        signed_name: &str,
        signer: &IdentityKeyPair,
        bend: impl FnOnce(&mut CallerAttachRequest),
    ) -> Vec<u8> {
        let mut attach = CallerAttachRequest {
            v: ATTACH_VERSION,
            caller_agent_id: self.id,
            at_ms: u64::try_from(real_now()).expect("now"),
            nonce: Blob::new(klav_core::crypto::random::array::<16>().to_vec()),
            signature: Blob::new(vec![0; 64]),
        };
        bend(&mut attach);
        let to_sign = attach
            .to_sign(dial.account, dial.proxy, digest, signed_name)
            .expect("to sign");
        attach.signature = Blob::new(sign_caller_attach(signer, &to_sign).to_bytes().to_vec());
        serde_json::to_vec(&attach).expect("json")
    }

    /// The exact bytes of a correct attach of `digest`, for a replay.
    pub(crate) fn correct_body(&self, dial: &Dial, digest: [u8; 32]) -> Vec<u8> {
        self.signed_body(dial, digest, &dial.name.clone(), &self.keys, |_| {})
    }

    /// Sends `body` as the attach on a fresh connection of `config`,
    /// dialing and naming `name` everywhere; the connection, for the
    /// answer and what follows on it.
    pub(crate) async fn post_attach(
        &self,
        dial: &Dial,
        config: &Arc<rustls::ClientConfig>,
        name: &str,
        body: &[u8],
    ) -> Raw {
        let server_name = rustls::pki_types::ServerName::try_from(name.to_owned()).expect("name");
        let mut raw = Raw::named(config, dial.addr, server_name)
            .await
            .expect("handshake");
        let head = format!(
            "POST /_klav/caller/attach?channel={name} HTTP/1.1\r\nhost: {name}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n",
            body.len()
        );
        let mut bytes = head.into_bytes();
        bytes.extend_from_slice(body);
        raw.send(&bytes).await.expect("send");
        raw
    }

    /// A correct attach of an already generated channel key: the open
    /// connection and the answer's status and error code.
    pub(crate) async fn attach_with_key(
        &self,
        dial: &Dial,
        key: &(Arc<rustls::ClientConfig>, [u8; 32]),
    ) -> (Raw, u16, String) {
        let body = self.correct_body(dial, key.1);
        let raw = self
            .post_attach(dial, &key.0, &dial.name.clone(), &body)
            .await;
        let mut answer = raw;
        let (status, body) = answer.answer(5 * SECOND).await.expect("an answer");
        (answer, status, error_of(&body))
    }

    /// A correct attach on a fresh key: the open connection, the key, and
    /// the answer's status and error code.
    pub(crate) async fn attach(
        &self,
        dial: &Dial,
    ) -> (Raw, (Arc<rustls::ClientConfig>, [u8; 32]), u16, String) {
        let key = signer_key(dial.pin);
        let (raw, status, error) = self.attach_with_key(dial, &key).await;
        (raw, key, status, error)
    }

    /// A call on a fresh connection sharing an attached key (a pooled
    /// connection): the answer's status, lowercased head and body. The
    /// channel name is the SNI, as the real caller's connections send it:
    /// Klav Cloud's enclave routes by it (ADR 0051 §3.4).
    pub(crate) async fn call_with(
        &self,
        dial: &Dial,
        key: &(Arc<rustls::ClientConfig>, [u8; 32]),
        request: &str,
    ) -> (u16, String, String) {
        let name = rustls::pki_types::ServerName::try_from(dial.name.clone()).expect("name");
        let mut raw = Raw::named(&key.0, dial.addr, name)
            .await
            .expect("handshake");
        raw.send(request.as_bytes()).await.expect("send");
        raw.whole(15 * SECOND).await.expect("an answer")
    }

    /// [`Self::call_with`] of a GET of `path`.
    pub(crate) async fn get_with(
        &self,
        dial: &Dial,
        key: &(Arc<rustls::ClientConfig>, [u8; 32]),
        path: &str,
    ) -> (u16, String, String) {
        self.call_with(
            dial,
            key,
            &format!("GET {path} HTTP/1.1\r\nhost: 127.0.0.1:8792\r\n\r\n"),
        )
        .await
    }

    /// Signs the attach over another channel key digest than the
    /// connection's: a wrong key's signature.
    pub(crate) async fn attach_wrong_key(&self, dial: &Dial) -> (u16, String) {
        let (config, digest) = signer_key(dial.pin);
        // Signed for a digest that is not the connection key's.
        let body = self.signed_body(dial, digest, &dial.name.clone(), &self.keys, |_| {});
        // Re-sign over `[0xaa; 32]`, so the signature is valid for neither
        // the connection nor anything the proxy accepts.
        let mut attach: CallerAttachRequest = serde_json::from_slice(&body).expect("json");
        let to_sign = attach
            .to_sign(dial.account, dial.proxy, [0xaa; 32], &dial.name)
            .expect("to sign");
        attach.signature = Blob::new(sign_caller_attach(&self.keys, &to_sign).to_bytes().to_vec());
        let body = serde_json::to_vec(&attach).expect("json");
        let mut raw = self
            .post_attach(dial, &config, &dial.name.clone(), &body)
            .await;
        let (status, body) = raw.answer(5 * SECOND).await.expect("an answer");
        (status, error_of(&body))
    }

    /// A signed attach of an agent the grant never names.
    pub(crate) async fn attach_as_stranger(&self, dial: &Dial) -> (u16, String) {
        let stranger = IdentityKeyPair::generate();
        let stranger_id = AgentId::generate();
        let (config, digest) = signer_key(dial.pin);
        let mut attach = CallerAttachRequest {
            v: ATTACH_VERSION,
            caller_agent_id: stranger_id,
            at_ms: u64::try_from(real_now()).expect("now"),
            nonce: Blob::new(klav_core::crypto::random::array::<16>().to_vec()),
            signature: Blob::new(vec![0; 64]),
        };
        let to_sign = attach
            .to_sign(dial.account, dial.proxy, digest, &dial.name)
            .expect("to sign");
        attach.signature = Blob::new(sign_caller_attach(&stranger, &to_sign).to_bytes().to_vec());
        let body = serde_json::to_vec(&attach).expect("json");
        let mut raw = self
            .post_attach(dial, &config, &dial.name.clone(), &body)
            .await;
        let (status, body) = raw.answer(5 * SECOND).await.expect("an answer");
        (status, error_of(&body))
    }

    /// A GET of `path` on an already open connection (the attach's own).
    pub(crate) async fn get_on(&self, raw: &mut Raw, path: &str) -> (u16, String, String) {
        raw.send(format!("GET {path} HTTP/1.1\r\nhost: 127.0.0.1:8792\r\n\r\n").as_bytes())
            .await
            .expect("send");
        raw.whole(15 * SECOND).await.expect("an answer")
    }
}

/// The world of the caller tests: a server, the person, a proxy whose
/// grant `v: 8` names the caller, and the upstreams.
pub(crate) struct World {
    pub(crate) _server: ServerProcess,
    pub(crate) _dir: tempfile::TempDir,
    pub(crate) ana: Unlocked,
    pub(crate) t3: Option<Agent>,
    pub(crate) state: Arc<ProxyState>,
    pub(crate) addr: std::net::SocketAddr,
    pub(crate) local_port: u16,
    pub(crate) proxy_id: AgentId,
    pub(crate) request: ItemGrantRequest,
    pub(crate) caller: MockCaller,
    pub(crate) dial: Dial,
    pub(crate) tls: Upstream,
    pub(crate) oauth: OAuthProvider,
    pub(crate) mcp: Option<crate::mcp_e2e_tests::FakeMcp>,
}

/// What a world is built with.
#[derive(Default)]
pub(crate) struct Setup {
    /// The caller's rate per minute (the world's default is 120).
    pub(crate) rate: Option<u32>,
    /// The channel's limits (tests of admission shorten them).
    pub(crate) channel_limits: Option<ChannelLimits>,
    /// An issuer, for the cross-role and the `caller_only` tests.
    pub(crate) issuer: bool,
    /// The OAuth profile is `client_credentials` rather than a rotating
    /// `refresh_token`.
    pub(crate) client_credentials: bool,
    /// Add an MCP profile the caller may use.
    pub(crate) mcp: bool,
    /// The channel name the proxy's state believes is its own (Klav
    /// Cloud's, ADR 0051 §3.4), when it is not the one callers dial: the
    /// enclave-only attach guard's negative test. Without the `enclave`
    /// feature the guard does not exist and this is ignored.
    #[cfg_attr(not(feature = "enclave"), allow(dead_code))]
    pub(crate) own_channel: Option<String>,
}

pub(crate) fn proxy_rule(effect: Effect, scope: Scope) -> Rule {
    Rule {
        scope,
        ..Rule::new(Permission::Proxy, effect)
    }
}

pub(crate) fn domains(hosts: &[&str]) -> Vec<DomainPattern> {
    hosts
        .iter()
        .map(|h| DomainPattern::parse(h).expect("host"))
        .collect()
}

pub(crate) fn methods(list: &[&str]) -> Vec<HttpMethod> {
    list.iter()
        .map(|m| HttpMethod::parse(m).expect("method"))
        .collect()
}

pub(crate) async fn world(setup: Setup) -> World {
    let server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut ana = account(&server, &dir).await;
    let (proxy, pairing) = register_with_code(&server, &dir, "klav-proxy").await;
    let proxy_id = proxy.id();
    let pin = proxy.tls_server_signer().spki_sha256();
    let prepared = ana
        .prepare_proxy_use(Some("klav-proxy"))
        .await
        .expect("use");
    ana.commit_proxy_use(prepared).await.expect("use");
    // The switches first: the server takes no `v: 8` grant with callers or
    // OAuth profiles without them.
    assert!(
        ana.turn_proxy_callers_on()
            .await
            .expect("switch")
            .proxy_callers
    );
    assert!(
        ana.turn_oauth_profiles_on()
            .await
            .expect("oauth switch")
            .oauth_profiles
    );
    if setup.mcp {
        ana.turn_mcp_gateway_on().await.expect("mcp switch");
    }
    let caller = MockCaller::register(&server, &mut ana, "test-caller").await;
    // The items: the shared static one (`account` added it as
    // "Northflank"), a caller-only static one, and the OAuth one.
    let boat_item =
        crate::bridge_e2e_tests::add(&mut ana, "Boat", "boat_secret_token_0123456789").await;
    let shared_item = ana.find_item("Northflank").expect("item");
    let tls = Upstream::start().await;
    let provider = OAuthProvider::start(true).await;
    let mcp = if setup.mcp {
        Some(crate::mcp_e2e_tests::FakeMcp::start().await)
    } else {
        None
    };
    let token_url = format!("https://upstream.test:{}/oauth/token", provider.port());
    let grant_type = if setup.client_credentials {
        klav_core::model::oauth::OAuthGrantType::ClientCredentials
    } else {
        klav_core::model::oauth::OAuthGrantType::RefreshToken
    };
    let mut oauth_item = if setup.client_credentials {
        let mut item = klav_core::model::item::Item::from_template(
            klav_core::model::item::ItemKind::OAuth,
            "Provider OAuth",
        )
        .expect("template");
        for (name, value) in [
            ("provider", "provider"),
            ("grant_type", "client_credentials"),
            ("authorize_url", "https://upstream.test/oauth/authorize"),
            ("client_id", "client"),
            ("client_secret", "client-secret"),
            ("token_auth_method", "client_secret_basic"),
        ] {
            item.field_mut(name)
                .expect("field")
                .set_value(value)
                .expect("set");
        }
        item
    } else {
        oauth_e2e_tests::oauth_item("client_secret_basic")
    };
    oauth_item
        .field_mut("token_url")
        .expect("token_url")
        .set_value(&token_url)
        .expect("set");
    let vault = ana.find_vault("Personal").expect("vault");
    let project = ana.find_project(vault, "General").expect("project");
    let oauth_loc = ana
        .add_item(vault, project, &oauth_item)
        .await
        .expect("oauth item");
    let upstream = format!("https://upstream.test:{}", tls.port);
    let static_profile = |name: &str, item, caller_only: bool| ProxyProfile {
        name: name.into(),
        item_id: Some(item),
        field: Some("password".into()),
        header: "authorization".into(),
        prefix: "Bearer ".into(),
        upstream: upstream.clone(),
        rate_per_minute: None,
        mcp: None,
        tunnel: None,
        pg: None,
        caller_only,
        oauth: None,
        auth_none: false,
        bridge: None,
        request_timeout_secs: None,
    };
    let mut oauth_profile = static_profile("boat-restricted", oauth_loc.item, false);
    oauth_profile.oauth = Some(OAuthProfile {
        grant_type,
        token_url: token_url.clone(),
        token_bridge: None,
        token_auth_method: klav_core::model::oauth::OAuthTokenAuthMethod::ClientSecretBasic,
        rotating_refresh: !setup.client_credentials,
        extra_params: Default::default(),
        min_ttl_secs: 60,
        max_ttl_secs: 3600,
    });
    oauth_profile.field = None;
    let mut profiles = vec![
        static_profile("boat", boat_item.item, true),
        oauth_profile,
        static_profile("shared", shared_item.item, false),
    ];
    let mut items = vec![boat_item, oauth_loc, shared_item];
    let mut caller_profiles = vec!["boat", "boat-restricted", "shared"];
    let mut mcp_rules = Vec::new();
    if let Some(fake) = &mcp {
        let mcp_item = crate::mcp_e2e_tests::add(&mut ana, "MCP", "mcp_provider_token").await;
        items.push(mcp_item);
        profiles.push(crate::mcp_e2e_tests::mcp_profile(
            "mcp",
            mcp_item.item,
            fake.origin(),
        ));
        caller_profiles.push("mcp");
        mcp_rules.extend(crate::mcp_e2e_tests::tool_rules(mcp_item.item));
    }
    let rule_for = |items: Vec<klav_core::ids::ItemId>| {
        proxy_rule(
            Effect::Allow,
            Scope {
                items,
                domains: domains(&["upstream.test"]),
                methods: methods(&["GET", "POST"]),
                path_prefixes: vec![
                    PathPrefix::parse("/").expect("prefix"),
                    PathPrefix::parse("/v1").expect("prefix"),
                    PathPrefix::parse("/oauth/token").expect("prefix"),
                ],
                ..Scope::default()
            },
        )
    };
    let mut rules = vec![
        rule_for(vec![boat_item.item]),
        rule_for(vec![oauth_loc.item]),
        rule_for(vec![shared_item.item]),
    ];
    rules.extend(mcp_rules);
    rules.extend([
        // A `DELETE` of any of them asks the person.
        proxy_rule(
            Effect::Ask,
            Scope {
                items: vec![boat_item.item, oauth_loc.item, shared_item.item],
                domains: domains(&["upstream.test"]),
                methods: methods(&["DELETE"]),
                path_prefixes: vec![PathPrefix::parse("/v1").expect("prefix")],
                ..Scope::default()
            },
        ),
    ]);
    rules.extend(
        [Permission::Reveal, Permission::Inject, Permission::Fill]
            .into_iter()
            .map(|p| Rule::new(p, Effect::Deny)),
    );
    let signed = ItemGrantRequest {
        items,
        profiles,
        policy: Policy {
            rules,
            expires_at: None,
        },
        issuers: Vec::new(),
        local_clients: Vec::new(),
        bridges: Vec::new(),
        callers: vec![caller.entry(&caller_profiles, setup.rate.unwrap_or(120))],
    };
    let report = ana
        .grant_items(proxy_id, signed.clone(), &pairing)
        .await
        .expect("grant v: 8");
    assert!(report.complete());
    // Optionally: an issuer whose sandboxes hold only `shared`.
    let t3 = if setup.issuer {
        let t3 = register(&server, &dir, "t3-code").await;
        let prepared = ana
            .prepare_issuer_add(
                "t3-code",
                &klav_client::issuers::IssuerSpec {
                    profiles: vec!["shared".to_owned()],
                    url: URL.into(),
                    max_live: Some(2),
                    ..Default::default()
                },
                klav_client::proxy_admin::PairingCheck::InPrompt,
            )
            .await
            .expect("issuer add");
        prepared.require_updated_devices(true).expect("ack");
        assert!(
            ana.commit_issuer_change(prepared)
                .await
                .expect("add")
                .complete()
        );
        Some(t3)
    } else {
        None
    };
    let clock = Arc::new(Manual(std::sync::atomic::AtomicI64::new(real_now())));
    #[cfg(feature = "enclave")]
    let configure = |s: crate::proxy::ProxyState| match &setup.own_channel {
        Some(name) => s.with_channel_name(name.clone()),
        None => s,
    };
    #[cfg(not(feature = "enclave"))]
    let configure = |s: crate::proxy::ProxyState| s;
    let (state, port, addr, _) = serve_layered(
        proxy,
        clock,
        dir.path().join("proxy.sandbox-store"),
        crate::channel_e2e_tests::upstream_client(),
        setup.channel_limits.unwrap_or_default(),
        None,
        configure,
        |routes, _| routes,
    )
    .await;
    state.refresh().await.expect("refresh");
    let account_id = ana.account().account_id;
    let dial = Dial {
        addr,
        name: CHANNEL.into(),
        pin,
        account: account_id,
        proxy: proxy_id,
    };
    World {
        _server: server,
        _dir: dir,
        ana,
        t3,
        state,
        addr,
        local_port: port,
        proxy_id,
        request: signed,
        caller,
        dial,
        tls,
        oauth: provider,
        mcp,
    }
}

impl World {
    /// The person signs the proxy's grant again, changed by `change`.
    /// Unlike [`Self::regrant`], the proxy is not refreshed: callers that
    /// need the server's real stale-grant `409` use this.
    pub(crate) async fn sign_grant(&mut self, change: impl FnOnce(&mut ItemGrantRequest)) {
        let proxy = self
            .ana
            .agent(&self.proxy_id.to_string())
            .await
            .expect("the proxy");
        let mut request = self.request.clone();
        request.issuers = proxy.grant.map(|g| g.issuers).unwrap_or_default();
        change(&mut request);
        let report = self
            .ana
            .grant_items(self.proxy_id, request.clone(), &proxy.pairing_code)
            .await
            .expect("the grant again");
        assert!(report.complete());
        request.issuers.clear();
        self.request = request;
    }

    /// The person signs the proxy's grant again, changed by `change`; the
    /// proxy takes it at once.
    pub(crate) async fn regrant(&mut self, change: impl FnOnce(&mut ItemGrantRequest)) {
        self.sign_grant(change).await;
        self.state.refresh().await.expect("refresh");
    }

    /// The account's log actions, oldest first, after it verifies.
    pub(crate) async fn log(&mut self) -> Vec<klav_client::audit::LogLine> {
        self.ana.verify_audit().await.expect("the chain verifies");
        self.ana
            .audit_log(&klav_client::audit::LogFilter::default())
            .await
            .expect("log")
            .into_iter()
            .rev()
            .collect()
    }

    /// Starts the issuer's sandbox with `shared` and claims it on a
    /// channel key the test controls: the key, bound to the sandbox.
    pub(crate) async fn sandbox_key(&mut self) -> (Arc<rustls::ClientConfig>, [u8; 32]) {
        let t3 = self.t3.as_mut().expect("a world with an issuer");
        let started = issuer_api::start(t3, self.local_port, &request("chat-1", &["shared"]))
            .await
            .expect("start");
        let package = decode_package(&started.package).expect("package");
        let (config, digest) = signer_key(package.proxy_pin);
        let mut claimer = Raw::with(&config, self.addr).await;
        claimer.send(&claim_request(&package)).await.expect("send");
        let (status, body) = claimer.answer(5 * SECOND).await.expect("claim answer");
        assert_eq!(status, 200, "{body}");
        (config, digest)
    }

    /// A call from a program on this machine through the loopback
    /// listener.
    pub(crate) async fn local_get(&self, path: &str) -> (u16, String) {
        let res = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client")
            .get(format!("http://{}{path}", local(self.local_port)))
            .send()
            .await
            .expect("proxy answers");
        let status = res.status().as_u16();
        let body = res.text().await.expect("body");
        (status, error_of(&body))
    }
}

/// Sends an attach whose SNI, query, `Host` and extra headers the test
/// chooses independently. Correct attaches use [`MockCaller::post_attach`];
/// this exists only for negative cases.
#[allow(clippy::too_many_arguments)]
async fn post_attach_parts(
    dial: &Dial,
    config: &Arc<rustls::ClientConfig>,
    sni: &str,
    host: &str,
    query: &str,
    body: &[u8],
    extra_headers: &str,
) -> Raw {
    let server_name = rustls::pki_types::ServerName::try_from(sni.to_owned()).expect("name");
    let mut raw = Raw::named(config, dial.addr, server_name)
        .await
        .expect("handshake");
    let head = format!(
        "POST /_klav/caller/attach?channel={query} HTTP/1.1
host: {host}
content-type: application/json
content-length: {}
{extra_headers}
",
        body.len()
    );
    let mut bytes = head.into_bytes();
    bytes.extend_from_slice(body);
    raw.send(&bytes).await.expect("send");
    raw
}

// --- The tests -------------------------------------------------------------------

/// ADR 0059 §5.2, T360/T363: a caller attaches with a signed request and
/// calls the profiles of its grant entry — the `caller_only` static one
/// and the shared one — the credential injected, the echo redacted, the
/// `Set-Cookie`/`WWW-Authenticate` stripping applied, and the server logs
/// the access with the caller's agent; the log verifies.
#[tokio::test(flavor = "multi_thread")]
async fn a_caller_attaches_and_calls_its_profiles_and_the_log_verifies() {
    let mut w = world(Setup::default()).await;
    let (mut conn, key, status, code) = w.caller.attach(&w.dial).await;
    assert_eq!(status, 200, "{code}");
    assert!(code.is_empty(), "{code}");

    // The `caller_only` profile, on the attach's own connection: the
    // credential reaches the upstream and the echo is redacted.
    let (status, head, body) = w
        .caller
        .get_on(&mut conn, "/_klav/caller/boat/v1/echo")
        .await;
    assert_eq!(status, 200, "{head}");
    assert!(
        !body.contains("boat_secret_token_0123456789"),
        "the exact credential never reaches the caller: {body}"
    );
    assert!(!head.contains("x-echo: bearer boat_secret"), "{head}");
    assert!(!head.contains("klav-error"), "{head}");

    // The shared profile, through a pooled second connection of the same
    // key, which never attached (audit A17: `admission.bind_key`).
    let (status, _, _) = w
        .caller
        .get_with(&w.dial, &key, "/_klav/caller/shared/v1/echo")
        .await;
    assert_eq!(status, 200);

    // A profile the caller's entry does not name, and one the grant does
    // not have, are both unknown to it.
    let (status, _, body) = w
        .caller
        .get_with(&w.dial, &key, "/_klav/caller/nonexistent/v1/echo")
        .await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(error_of(&body), "klav_not_allowed");

    // The server logged the accesses; the log verifies. `verify_audit`
    // (inside `log`) itself proves the `caller` of every signed access is
    // backed by the proxy's signed grant and no access was allowed inside
    // the caller's pause: a caller dimension the proxy or the server got
    // wrong fails it.
    let log = w.log().await;
    let accesses: Vec<_> = log.iter().filter(|l| l.action == "agent.access").collect();
    assert!(
        accesses.len() >= 2,
        "the caller's calls are logged: {}",
        accesses.len()
    );
}

/// ADR 0059 §5.2: the attach refuses a replayed nonce, a time more than a
/// minute off, a channel name that is not the one dialed, a signature of
/// another key, an unknown caller, and a browser's headers.
#[tokio::test(flavor = "multi_thread")]
async fn an_attach_is_refused_with_a_replayed_nonce_a_stale_time_or_a_wrong_channel_or_signer() {
    let w = world(Setup::default()).await;

    // A correct one first, to replay its exact bytes.
    let (config, digest) = signer_key(w.dial.pin);
    let body = w.caller.correct_body(&w.dial, digest);
    let raw = w
        .caller
        .post_attach(&w.dial, &config, &w.dial.name.clone(), &body)
        .await;
    let (status, _) = {
        let mut raw = raw;
        raw.answer(5 * SECOND).await.expect("an answer")
    };
    assert_eq!(status, 200);

    // The exact same bytes again, on a fresh connection of the same key:
    // the nonce is single use.
    let mut raw = w
        .caller
        .post_attach(&w.dial, &config, &w.dial.name.clone(), &body)
        .await;
    let (status, answer) = raw.answer(5 * SECOND).await.expect("an answer");
    assert_eq!(status, 403, "{answer}");
    assert_eq!(error_of(&answer), "klav_not_allowed");

    // A stale time (two minutes off).
    let (config2, digest2) = signer_key(w.dial.pin);
    let stale = w.caller.signed_body(
        &w.dial,
        digest2,
        &w.dial.name.clone(),
        &w.caller.keys,
        |a| {
            a.at_ms = a.at_ms.saturating_sub(120_000);
        },
    );
    let mut raw = w
        .caller
        .post_attach(&w.dial, &config2, &w.dial.name.clone(), &stale)
        .await;
    let (status, answer) = raw.answer(5 * SECOND).await.expect("an answer");
    assert_eq!(status, 403, "{answer}");

    // Signed for the right channel but sent with another one in the
    // query: the channel triple (SNI, Host and query) must agree.
    let (config3, digest3) = signer_key(w.dial.pin);
    let correct = w.caller.correct_body(&w.dial, digest3);
    let server_name = rustls::pki_types::ServerName::try_from(w.dial.name.clone()).expect("name");
    let mut raw = Raw::named(&config3, w.dial.addr, server_name)
        .await
        .expect("handshake");
    // The query names another channel than the signed (and the `Host`).
    let head = format!(
        "POST /_klav/caller/attach?channel=other.test HTTP/1.1\r\nhost: {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n",
        w.dial.name,
        correct.len()
    );
    let mut bytes = head.into_bytes();
    bytes.extend_from_slice(&correct);
    raw.send(&bytes).await.expect("send");
    let (status, answer) = raw.answer(5 * SECOND).await.expect("an answer");
    assert_eq!(status, 403, "{answer}");

    // A signature over another channel key digest.
    let (status, _) = w.caller.attach_wrong_key(&w.dial).await;
    assert_eq!(status, 403);

    // A caller the grant does not name.
    let (status, _) = w.caller.attach_as_stranger(&w.dial).await;
    assert_eq!(status, 403);
}

/// ADR 0059 §5.2, audit A17: the binding is the key's, not the
/// connection's — a second, pooled connection of the same key calls
/// without attaching, and the attach's own connection closing changes
/// nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_pooled_connection_shares_the_keys_binding() {
    let w = world(Setup::default()).await;
    let (conn, key, status, _) = w.caller.attach(&w.dial).await;
    assert_eq!(status, 200);
    // The attach's connection closes; the binding is the key's.
    drop(conn);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (status, head, body) = w
        .caller
        .get_with(&w.dial, &key, "/_klav/caller/boat/v1/echo")
        .await;
    assert_eq!(status, 200, "{head} {body}");
}

/// ADR 0059 §5.2 and ADR 0057 §1: the attach is refused with a browser's
/// headers, a `Host` other than the signed channel, a method other than
/// POST, or a classical-only key exchange.
#[tokio::test(flavor = "multi_thread")]
async fn an_attach_is_refused_with_browser_headers_a_wrong_host_a_wrong_method_or_classical_kx() {
    let w = world(Setup::default()).await;
    let (config, digest) = signer_key(w.dial.pin);
    let body = w.caller.correct_body(&w.dial, digest);

    // Browser headers are refused before the body or its nonce is read.
    for extra in [
        "origin: https://evil.example
",
        "sec-fetch-site: cross-site
",
    ] {
        let mut raw = post_attach_parts(
            &w.dial,
            &config,
            &w.dial.name,
            &w.dial.name,
            &w.dial.name,
            &body,
            extra,
        )
        .await;
        let (status, answer) = raw.answer(5 * SECOND).await.expect("an answer");
        assert_eq!(
            (status, error_of(&answer).as_str()),
            (403, "klav_not_allowed"),
            "{extra}"
        );
    }

    // SNI and query name the signed channel, but `Host` does not.
    let mut raw = post_attach_parts(
        &w.dial,
        &config,
        &w.dial.name,
        "wrong-channel.test",
        &w.dial.name,
        &body,
        "",
    )
    .await;
    let (status, answer) = raw.answer(5 * SECOND).await.expect("an answer");
    assert_eq!(
        (status, error_of(&answer).as_str()),
        (403, "klav_not_allowed"),
        "Host mismatch"
    );

    // `GET` on the exact attach route is the channel's coded refusal, not
    // axum's bare `405`.
    let (status, head, answer) = w
        .caller
        .call_with(
            &w.dial,
            &(Arc::clone(&config), digest),
            "GET /_klav/caller/attach HTTP/1.1
host: 127.0.0.1:8792

",
        )
        .await;
    assert_eq!(
        (status, error_of(&answer).as_str()),
        (403, "klav_not_allowed"),
        "{head}"
    );
    assert!(head.contains("klav-error: klav_not_allowed"), "{head}");

    // A classical-only TLS 1.3 connection never attaches a caller.
    let (classical, classical_digest) = channel_key(&w.dial, true);
    let classical_body = w.caller.correct_body(&w.dial, classical_digest);
    let mut raw = w
        .caller
        .post_attach(&w.dial, &classical, &w.dial.name.clone(), &classical_body)
        .await;
    let (status, answer) = raw.answer(5 * SECOND).await.expect("an answer");
    assert_eq!(
        (status, error_of(&answer).as_str()),
        (426, "klav_pq_required"),
        "{answer}"
    );
}

/// ADR 0059 §5.2: `/_klav/caller/<profile>/` is the profile's upstream
/// root, `attach` is reserved below the prefix, and absolute-form targets
/// are refused before the caller rewrite can hide them.
#[tokio::test(flavor = "multi_thread")]
async fn caller_routes_reach_the_root_and_refuse_reserved_or_absolute_forms() {
    let w = world(Setup::default()).await;
    let (_conn, key, status, _) = w.caller.attach(&w.dial).await;
    assert_eq!(status, 200);

    // The trailing-slash form reaches the profile's upstream `/`, exactly
    // like a sandbox's `/<profile>/`, never the sandbox fallback.
    let before = w.tls.requests().len();
    let (status, _, body) = w
        .caller
        .get_with(&w.dial, &key, "/_klav/caller/boat/")
        .await;
    assert_eq!(status, 200, "{body}");
    let seen = w.tls.requests();
    assert_eq!(seen.len(), before + 1);
    assert_eq!(seen.last().expect("root call").target, "/");

    // `attach` is reserved below the caller prefix: neither it nor a path
    // under it can be a profile name or fall through to the sandbox route.
    for path in ["/_klav/caller/attach/", "/_klav/caller/attach/v1/echo"] {
        let (status, _, body) = w.caller.get_with(&w.dial, &key, path).await;
        assert_eq!(
            (status, error_of(&body).as_str()),
            (403, "klav_not_allowed"),
            "{path}"
        );
    }

    // Absolute-form URIs are refused before the rewrite, even when their
    // authority is the profile's own upstream.
    let before = w.tls.requests().len();
    for target in [
        "http://upstream.test/_klav/caller/boat/v1/echo",
        "http://evil.test/_klav/caller/boat/v1/echo",
    ] {
        let request = format!(
            "GET {target} HTTP/1.1
host: 127.0.0.1:8792

"
        );
        let (status, _, body) = w.caller.call_with(&w.dial, &key, &request).await;
        assert_eq!(
            (status, error_of(&body).as_str()),
            (403, "klav_not_allowed"),
            "{target}"
        );
    }
    assert_eq!(
        w.tls.requests().len(),
        before,
        "no absolute-form call reached an upstream"
    );
}

/// ADR 0059 §5.2 (audit A17): `Admission::bind_key` binds every pooled
/// connection of the attach's key, including one that connected before the
/// attach. It survives both the unbound cap's eviction and the unbound
/// deadline.
#[tokio::test(flavor = "multi_thread")]
async fn a_preconnected_pooled_connection_survives_unbound_eviction_after_bind_key() {
    // Two unbound slots: the attach's own connection must not evict the
    // preconnected one before `bind_key` can run. The later noise key is
    // what fills the cap.
    let limits = ChannelLimits {
        max_unbound: 2,
        unbound_deadline: Duration::from_millis(300),
        bound_recheck: Duration::from_millis(100),
        shutdown_grace: Duration::from_millis(100),
        ..Default::default()
    };
    let w = world(Setup {
        channel_limits: Some(limits),
        ..Default::default()
    })
    .await;

    let (config, digest) = signer_key(w.dial.pin);
    let name = rustls::pki_types::ServerName::try_from(w.dial.name.clone()).expect("name");
    // This connection never attaches. It is unbound when it connects.
    let mut pooled = Raw::named(&config, w.dial.addr, name.clone())
        .await
        .expect("handshake");
    tokio::time::sleep(Duration::from_millis(100)).await;

    // The attach on a second connection of the same key binds both.
    let body = w.caller.correct_body(&w.dial, digest);
    let mut attach = w
        .caller
        .post_attach(&w.dial, &config, &w.dial.name.clone(), &body)
        .await;
    let (status, answer) = attach.answer(5 * SECOND).await.expect("attach answer");
    assert_eq!(status, 200, "{answer}");

    // One more unbound key fills the cap. If the preconnected one were
    // still in the unbound list, it would be the oldest and would be
    // evicted here.
    let (noise, _) = signer_key(w.dial.pin);
    let _noise = Raw::named(&noise, w.dial.addr, name)
        .await
        .expect("noise handshake");
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Past the unbound deadline and the eviction, the preconnected pooled
    // connection still calls: `bind_key` removed it from the unbound list.
    pooled
        .send(
            b"GET /_klav/caller/boat/v1/echo HTTP/1.1
host: 127.0.0.1:8792

",
        )
        .await
        .expect("send");
    let (status, head, body) = pooled.whole(15 * SECOND).await.expect("pooled answer");
    assert_eq!(status, 200, "{head} {body}");
}

/// ADR 0059 §5.2: a caller key that rotation retires after the server's
/// access answer never reaches the upstream: the same-key recheck after
/// access refuses the call, with the retryable key-ended refusal rather
/// than the caller's permanent halt signal.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_whose_key_rotation_ends_during_access_gets_nothing_injected() {
    let w = world(Setup::default()).await;
    let (_attach_conn, key, status, _) = w.caller.attach(&w.dial).await;
    assert_eq!(status, 200);
    let (reached, go) = (
        Arc::new(tokio::sync::Notify::new()),
        Arc::new(tokio::sync::Notify::new()),
    );
    w.state
        .hold_after_access(Arc::clone(&reached), Arc::clone(&go));
    let mut raw = Raw::with(&key.0, w.addr).await;
    raw.send(
        b"GET /_klav/caller/boat/v1/echo HTTP/1.1
host: 127.0.0.1:8792

",
    )
    .await
    .expect("send");
    tokio::time::timeout(5 * SECOND, reached.notified())
        .await
        .expect("the call reaches its access");
    // Fill the caller's key cap, then pass it: the first key is retired
    // operationally while its call waits after access.
    let mut rotation = Vec::new();
    for i in 0..crate::callers::MAX_LIVE_KEYS_PER_CALLER {
        let (conn, _key, status, code) = w.caller.attach(&w.dial).await;
        assert_eq!(status, 200, "rotation attach {i}: {code}");
        rotation.push(conn);
    }
    assert!(!w.state.callers().has_key(&key.1));
    let before = w.tls.requests().len();
    go.notify_one();
    let (status, _, body) = raw.whole(5 * SECOND).await.expect("answer");
    assert_eq!(
        (status, error_of(&body).as_str()),
        (403, "klav_not_allowed"),
        "{body}"
    );
    assert_eq!(w.tls.requests().len(), before, "nothing went upstream");
}

/// ADR 0059 §5.2, T363: a caller's streaming MCP `GET` is registered
/// under the caller, not the sandbox lane: pausing the caller cuts that
/// stream immediately, before the provider's next event.
#[tokio::test(flavor = "multi_thread")]
async fn a_paused_callers_mcp_stream_is_cut_immediately() {
    let mut w = world(Setup {
        mcp: true,
        ..Default::default()
    })
    .await;
    let fake = w.mcp.as_ref().expect("mcp upstream");
    fake.set(crate::mcp_e2e_tests::Mode::Open);
    let (_conn, key, status, _) = w.caller.attach(&w.dial).await;
    assert_eq!(status, 200);

    let mut raw = Raw::with(&key.0, w.addr).await;
    raw.send(
        b"GET /_klav/caller/mcp/mcp HTTP/1.1\r\nhost: 127.0.0.1:8792\r\naccept: text/event-stream\r\nmcp-protocol-version: 2025-11-25\r\n\r\n",
    )
    .await
    .expect("send");
    // The stream is open: its priming comment arrived. The provider then
    // waits on the test's gate, so no second event is already in flight.
    let mut opened = Vec::new();
    for _ in 0..20 {
        opened.extend_from_slice(
            &raw.read_some(Duration::from_millis(500))
                .await
                .expect("the MCP stream opens"),
        );
        if String::from_utf8_lossy(&opened).contains(": ready") {
            break;
        }
    }
    assert!(
        String::from_utf8_lossy(&opened).contains(": ready"),
        "the MCP stream opened: {}",
        String::from_utf8_lossy(&opened)
    );

    w.ana
        .pause_agents(Some(w.caller.id), 0)
        .await
        .expect("pause");
    w.state.refresh().await.expect("refresh");
    // Let the provider write its canary now. If the caller registration
    // were missing (or still registered as a sandbox), the stream would
    // stay open and this ping would arrive.
    fake.release_stream_tick();
    let rest = raw
        .read_until_closed(5 * SECOND)
        .await
        .expect("the pause closes the MCP stream");
    assert!(
        !String::from_utf8_lossy(&rest).contains("tick-after-gate"),
        "no provider event after the pause: {}",
        String::from_utf8_lossy(&rest)
    );
}

/// ADR 0059 §5.2: nonce replay stays impossible after more than eight
/// fresh attaches inside the same minute; the cache never evicts an
/// unexpired nonce to make room.
#[tokio::test(flavor = "multi_thread")]
async fn a_replayed_nonce_is_still_refused_after_many_fresh_attaches() {
    let w = world(Setup::default()).await;
    let (config, digest) = signer_key(w.dial.pin);
    let first = w.caller.correct_body(&w.dial, digest);
    let mut raw = w
        .caller
        .post_attach(&w.dial, &config, &w.dial.name.clone(), &first)
        .await;
    let (status, answer) = raw.answer(5 * SECOND).await.expect("first attach");
    assert_eq!(status, 200, "{answer}");
    drop(raw);

    // Eight more fresh nonces of the same caller and key, well inside the
    // ±60 s window. A cache capped at eight that evicted the oldest would
    // accept the replay below; the live-nonce cache must not.
    for i in 0..8 {
        let body = w.caller.correct_body(&w.dial, digest);
        let mut raw = w
            .caller
            .post_attach(&w.dial, &config, &w.dial.name.clone(), &body)
            .await;
        let (status, answer) = raw.answer(5 * SECOND).await.expect("fresh attach");
        assert_eq!(status, 200, "fresh attach {i}: {answer}");
        drop(raw);
    }
    let mut raw = w
        .caller
        .post_attach(&w.dial, &config, &w.dial.name.clone(), &first)
        .await;
    let (status, answer) = raw.answer(5 * SECOND).await.expect("replay answer");
    assert_eq!(
        (status, error_of(&answer).as_str()),
        (403, "klav_not_allowed"),
        "the first nonce is still single-use: {answer}"
    );
}

/// ADR 0059 §5.2: restarting a caller never leaks one live channel key
/// per restart. Idle superseded keys are reaped; the newest idle key keeps
/// only its short grace.
#[tokio::test(flavor = "multi_thread")]
async fn attach_restart_cycles_do_not_leak_live_caller_keys() {
    let w = world(Setup::default()).await;
    for i in 0..60 {
        let (conn, _key, status, code) = w.caller.attach(&w.dial).await;
        assert_eq!(status, 200, "attach {i}: {code}");
        drop(conn);
        if i % 10 == 9 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    w.state.refresh().await.expect("refresh");
    assert_eq!(
        w.state.callers().all().len(),
        1,
        "only the newest idle key remains during its grace"
    );
}

/// Round 2 regression: an idle key's end is operational, never a caller
/// revocation. While it is gone its calls get the wide retryable refusal;
/// the same key can attach again with a fresh nonce and call.
#[tokio::test(flavor = "multi_thread")]
async fn an_idle_caller_key_is_not_a_revocation_and_can_attach_again() {
    let w = world(Setup::default()).await;
    let (conn, key, status, _) = w.caller.attach(&w.dial).await;
    assert_eq!(status, 200);
    drop(conn);
    for _ in 0..20 {
        if w.state.channel_admission().open_of(&key.1) == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(w.state.channel_admission().open_of(&key.1), 0);
    let live = w.state.callers().live_by_key(&key.1).expect("live caller");
    w.state.callers().force_idle_past_grace_for_test(&live);
    w.state.callers().reap_idle(&w.state);
    assert!(!w.state.callers().has_key(&key.1));

    let (status, _, body) = w
        .caller
        .get_with(&w.dial, &key, "/_klav/caller/boat/v1/echo")
        .await;
    assert_eq!(
        (status, error_of(&body).as_str()),
        (403, "klav_not_allowed"),
        "an idle key's gap is never the permanent halt signal: {body}"
    );
    assert!(
        body.contains("attach with a fresh nonce") && body.contains("stop on klav_caller_revoked"),
        "the safe refusal says how to reconnect, not to stop: {body}"
    );

    let (conn, status, code) = w.caller.attach_with_key(&w.dial, &key).await;
    assert_eq!(status, 200, "{code}");
    let (status, _, body) = w
        .caller
        .get_with(&w.dial, &key, "/_klav/caller/boat/v1/echo")
        .await;
    assert_eq!(status, 200, "{body}");

    // A second process answering with a fresh key supersedes the idle one:
    // the same operational rules there — never the halt signal, and the
    // replaced key itself can come back with a fresh nonce.
    drop(conn);
    for _ in 0..20 {
        if w.state.channel_admission().open_of(&key.1) == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (_second_conn, _second_key, status, code) = w.caller.attach(&w.dial).await;
    assert_eq!(status, 200, "{code}");
    assert!(
        !w.state.callers().has_key(&key.1),
        "the superseded idle key is reaped by the second attach"
    );
    let (status, _, body) = w
        .caller
        .get_with(&w.dial, &key, "/_klav/caller/boat/v1/echo")
        .await;
    assert_eq!(
        (status, error_of(&body).as_str()),
        (403, "klav_not_allowed"),
        "a replaced key is not a revoked caller: {body}"
    );
    let (_conn, status, code) = w.caller.attach_with_key(&w.dial, &key).await;
    assert_eq!(status, 200, "{code}");
}

/// Round 2 regression: the fifth live key retires only the oldest key.
/// Streams on the caller's other valid keys continue, the retired key's
/// gap is not `klav_caller_revoked`, and it can attach again.
#[tokio::test(flavor = "multi_thread")]
async fn a_fifth_caller_key_retires_only_the_oldest_key() {
    let w = world(Setup::default()).await;
    let mut connections = Vec::new();
    let mut keys = Vec::new();
    for i in 0..crate::callers::MAX_LIVE_KEYS_PER_CALLER {
        let (conn, key, status, code) = w.caller.attach(&w.dial).await;
        assert_eq!(status, 200, "attach {i}: {code}");
        connections.push(conn);
        keys.push(key);
    }

    // A stream on the newest valid key, already open before the rotation.
    let mut stream = Raw::with(&keys[3].0, w.addr).await;
    stream
        .send(
            b"GET /_klav/caller/boat/v1/sse HTTP/1.1
host: 127.0.0.1:8792
accept: text/event-stream

",
        )
        .await
        .expect("send");
    stream
        .read_some(5 * SECOND)
        .await
        .expect("the stream opened");

    // The fifth concurrent attachment fits by retiring the first key only.
    let (conn5, key5, status, code) = w.caller.attach(&w.dial).await;
    assert_eq!(status, 200, "{code}");
    connections.push(conn5);
    assert!(!w.state.callers().has_key(&keys[0].1));
    for key in &keys[1..] {
        assert!(w.state.callers().has_key(&key.1));
    }
    assert!(w.state.callers().has_key(&key5.1));
    assert!(
        !stream.closed_within(Duration::from_millis(500)).await,
        "retiring one key must not cut streams on the caller's other valid keys"
    );
    let (status, _, body) = w
        .caller
        .get_with(&w.dial, &keys[1], "/_klav/caller/boat/v1/echo")
        .await;
    assert_eq!(status, 200, "another valid key still calls: {body}");

    // The retired key's gap is retryable, and the same key can come back
    // with a fresh nonce.
    let (status, _, body) = w
        .caller
        .get_with(&w.dial, &keys[0], "/_klav/caller/boat/v1/echo")
        .await;
    assert_eq!(
        (status, error_of(&body).as_str()),
        (403, "klav_not_allowed"),
        "a rotated key is not a revoked caller: {body}"
    );
    let (conn, status, code) = w.caller.attach_with_key(&w.dial, &keys[0]).await;
    assert_eq!(status, 200, "{code}");
    connections.push(conn);
    let (status, _, body) = w
        .caller
        .get_with(&w.dial, &keys[0], "/_klav/caller/boat/v1/echo")
        .await;
    assert_eq!(status, 200, "{body}");
}

/// Round 2 regression: pausing a caller zeroes the RAM OAuth plaintext
/// behind its profiles even when it has no live channel key. The cache
/// here was filled by a local call, so no caller binding exists at all.
#[tokio::test(flavor = "multi_thread")]
async fn a_paused_caller_without_a_live_key_zeroes_the_oauth_cache() {
    let mut w = world(Setup::default()).await;
    let (status, code) = w.local_get("/boat-restricted/v1/echo").await;
    assert_eq!(status, 200, "{code}");
    let oauth_item = w.request.items[1].item;
    assert!(w.state.oauth_cache.has_cached_for_test(oauth_item));

    w.ana
        .pause_agents(Some(w.caller.id), 0)
        .await
        .expect("pause");
    w.state.refresh().await.expect("refresh");
    assert!(
        !w.state.oauth_cache.has_cached_for_test(oauth_item),
        "the caller pause zeroed the RAM OAuth plaintext even without a live key"
    );
}

/// ADR 0059 T363: an account-wide pause zeroes RAM OAuth plaintext even
/// when no caller is attached. This pins the no-live-caller case apart
/// from the per-caller regression above.
#[tokio::test(flavor = "multi_thread")]
async fn an_account_pause_without_a_live_caller_zeroes_the_oauth_cache() {
    let mut w = world(Setup::default()).await;
    let (status, code) = w.local_get("/boat-restricted/v1/echo").await;
    assert_eq!(status, 200, "{code}");
    let oauth_item = w.request.items[1].item;
    assert!(w.state.oauth_cache.has_cached_for_test(oauth_item));

    w.ana.pause_agents(None, 0).await.expect("pause");
    let refused = w.state.refresh().await;
    assert!(
        matches!(refused, Err(klav_client::ClientError::Paused(_))),
        "{refused:?}"
    );
    assert!(!w.state.oauth_cache.has_cached_for_test(oauth_item));
}

/// ADR 0059 T363: a local call refused by the server as paused evicts
/// the OAuth item's RAM plaintext immediately, without waiting for the
/// proxy's next grant refresh.
#[tokio::test(flavor = "multi_thread")]
async fn a_local_423_refusal_zeroes_the_oauth_cache() {
    let mut w = world(Setup::default()).await;
    let (status, code) = w.local_get("/boat-restricted/v1/echo").await;
    assert_eq!(status, 200, "{code}");
    let oauth_item = w.request.items[1].item;
    assert!(w.state.oauth_cache.has_cached_for_test(oauth_item));

    w.ana.pause_agents(None, 0).await.expect("pause");
    // No refresh here: the server refusal of this very call is what must
    // evict the plaintext.
    let (status, code) = w.local_get("/boat-restricted/v1/echo").await;
    assert_eq!(
        (status, code.as_str()),
        (423, "klav_agents_paused"),
        "the local call is the paused refusal"
    );
    assert!(!w.state.oauth_cache.has_cached_for_test(oauth_item));
}

/// Round 2 regression with a real signed grant: a profile really named
/// `attach` is reserved below the caller prefix. It is neither advertised
/// in the attach answer nor routed, though it is in the caller's entry.
#[tokio::test(flavor = "multi_thread")]
async fn a_real_reserved_attach_profile_is_neither_advertised_nor_routed() {
    let mut w = world(Setup::default()).await;
    w.regrant(|r| {
        r.profiles
            .iter_mut()
            .find(|p| p.name == "shared")
            .expect("shared profile")
            .name = "attach".into();
        for caller in &mut r.callers {
            for profile in &mut caller.profiles {
                if profile == "shared" {
                    *profile = "attach".into();
                }
            }
        }
    })
    .await;

    let key = signer_key(w.dial.pin);
    let body = w.caller.correct_body(&w.dial, key.1);
    let mut raw = w
        .caller
        .post_attach(&w.dial, &key.0, &w.dial.name.clone(), &body)
        .await;
    let (status, answer) = raw.answer(5 * SECOND).await.expect("attach answer");
    assert_eq!(status, 200, "{answer}");
    let attached: CallerAttached = serde_json::from_str(&answer).expect("attach json");
    assert!(
        !attached.profiles.iter().any(|p| p == "attach"),
        "the reserved profile is not advertised: {answer}"
    );
    assert!(attached.profiles.iter().any(|p| p == "boat"));

    let before = w.tls.requests().len();
    let (status, _, body) = w
        .caller
        .get_with(&w.dial, &key, "/_klav/caller/attach/v1/echo")
        .await;
    assert_eq!(
        (status, error_of(&body).as_str()),
        (403, "klav_not_allowed"),
        "the reserved profile is never routed"
    );
    assert_eq!(w.tls.requests().len(), before, "nothing reached upstream");
}

/// ADR 0059 §5.2: after a caller leaves the grant, an unauthenticated
/// attach still gets only the wide refusal; once the removed caller
/// proves the identity the grant last signed, it gets the halt signal.
#[tokio::test(flavor = "multi_thread")]
async fn a_removed_caller_proves_itself_before_the_halt_signal() {
    let mut w = world(Setup::default()).await;
    let caller_id = w.caller.id;
    w.regrant(|r| r.callers.retain(|c| c.agent_id != caller_id))
        .await;

    let key = signer_key(w.dial.pin);
    let stranger = IdentityKeyPair::generate();
    let bad = w
        .caller
        .signed_body(&w.dial, key.1, &w.dial.name, &stranger, |_| {});
    let mut raw = w
        .caller
        .post_attach(&w.dial, &key.0, &w.dial.name.clone(), &bad)
        .await;
    let (status, answer) = raw.answer(5 * SECOND).await.expect("answer");
    assert_eq!(
        (status, error_of(&answer).as_str()),
        (403, "klav_not_allowed"),
        "a bad signature never learns the revocation: {answer}"
    );

    let good = w.caller.correct_body(&w.dial, key.1);
    let mut raw = w
        .caller
        .post_attach(&w.dial, &key.0, &w.dial.name.clone(), &good)
        .await;
    let (status, answer) = raw.answer(5 * SECOND).await.expect("answer");
    assert_eq!(
        (status, error_of(&answer).as_str()),
        (403, "klav_caller_revoked"),
        "the verified removed caller gets the halt signal: {answer}"
    );
}

/// ADR 0059 §5.2 and ADR 0058 §4: a caller's own share is bounded, and
/// bounding it never takes the slots a program on this machine can use.
#[tokio::test(flavor = "multi_thread")]
async fn a_callers_own_share_leaves_local_work_possible() {
    let w = world(Setup::default()).await;
    let owner = crate::proxy::SlotOwner::Caller(w.caller.id);
    let mut held = Vec::new();
    for _ in 0..crate::proxy::SANDBOX_IN_FLIGHT {
        held.push(w.state.take_slots(owner).await.expect("caller slot"));
    }
    assert!(
        w.state.take_slots(owner).await.is_err(),
        "the caller's own share is full"
    );
    for _ in 0..(crate::proxy::MAX_IN_FLIGHT - crate::proxy::SANDBOX_IN_FLIGHT) {
        held.push(
            w.state
                .take_slots(crate::proxy::SlotOwner::Local)
                .await
                .expect("local slot"),
        );
    }
    assert!(
        w.state
            .take_slots(crate::proxy::SlotOwner::Local)
            .await
            .is_err(),
        "only the proxy-wide cap stops local work"
    );
}

/// ADR 0059 §5.2, T363: pausing the caller itself cuts its stream in
/// flight immediately through the Caller Guard's `pause_callers`, while
/// the binding stays for the resume.
#[tokio::test(flavor = "multi_thread")]
async fn a_caller_pause_cuts_the_callers_streams() {
    let mut w = world(Setup::default()).await;
    let (_conn, key, status, _) = w.caller.attach(&w.dial).await;
    assert_eq!(status, 200);
    let mut streaming = Raw::with(&key.0, w.addr).await;
    streaming
        .send(
            b"GET /_klav/caller/boat/v1/sse HTTP/1.1
host: 127.0.0.1:8792
accept: text/event-stream

",
        )
        .await
        .expect("send");
    tokio::time::sleep(Duration::from_millis(500)).await;

    w.ana
        .pause_agents(Some(w.caller.id), 0)
        .await
        .expect("pause");
    w.state.refresh().await.expect("refresh");
    assert!(
        streaming.closed_within(5 * SECOND).await,
        "the caller pause cut the stream in flight"
    );
    assert!(w.state.callers().has_key(&key.1));
}

/// ADR 0059 §5.1 guard 2 (audit A17, T360): a live caller's key reaches
/// only `/_klav/caller/attach` and `/_klav/caller/<profile>/*`. Every
/// other route — the sandbox fallback included — is `403
/// klav_not_allowed`.
#[tokio::test(flavor = "multi_thread")]
async fn a_caller_key_reaches_only_its_own_routes() {
    let w = world(Setup::default()).await;
    let (_conn, key, status, _) = w.caller.attach(&w.dial).await;
    assert_eq!(status, 200);

    // The sandbox fallback form of the very profiles it may use as a
    // caller, and every channel route of a sandbox's or the issuer's.
    for (method, path) in [
        ("GET", "/boat/v1/echo"),
        ("GET", "/shared/v1/echo"),
        ("GET", "/boat-restricted/v1/me"),
        ("GET", "/_klav/status"),
        ("POST", "/_klav/release"),
        ("POST", "/_klav/claim"),
        ("GET", "/_klav/sandbox"),
        ("GET", "/_klav/secret-requests"),
        ("POST", "/_klav/pg/shared"),
        ("POST", "/_klav/bridge/attach"),
        ("GET", "/_klav/bridge/boot"),
    ] {
        let body = if method == "POST" {
            "content-length: 0\r\n"
        } else {
            ""
        };
        let (status, _, answer) = w
            .caller
            .call_with(
                &w.dial,
                &key,
                &format!("{method} {path} HTTP/1.1\r\nhost: 127.0.0.1:8792\r\n{body}\r\n"),
            )
            .await;
        assert_eq!(
            (status, error_of(&answer).as_str()),
            (403, "klav_not_allowed"),
            "{method} {path}"
        );
    }
    // A `CONNECT` (mode (b)) too, which answers before the tunnels check.
    let (status, _, answer) = w
        .caller
        .call_with(
            &w.dial,
            &key,
            "CONNECT upstream.test:443 HTTP/1.1\r\nhost: upstream.test:443\r\n\r\n",
        )
        .await;
    assert_eq!(
        (status, error_of(&answer).as_str()),
        (403, "klav_not_allowed"),
        "CONNECT"
    );
}

/// ADR 0059 §5.1 guards 3: a sandbox's key and a bridge's key are refused
/// on the caller's attach and on its profile routes.
#[tokio::test(flavor = "multi_thread")]
async fn a_sandbox_key_never_reaches_the_caller_routes() {
    let mut w = world(Setup {
        issuer: true,
        ..Default::default()
    })
    .await;
    let (sandbox_key, digest) = w.sandbox_key().await;

    // The sandbox's key on the caller's profile route.
    let mut raw = Raw::with(&sandbox_key, w.addr).await;
    raw.send(b"GET /_klav/caller/boat/v1/echo HTTP/1.1\r\nhost: 127.0.0.1:8792\r\n\r\n")
        .await
        .expect("send");
    let (status, _, answer) = raw.whole(5 * SECOND).await.expect("an answer");
    assert_eq!(
        (status, error_of(&answer).as_str()),
        (403, "klav_not_allowed"),
        "sandbox key on a caller route"
    );

    // And on the attach itself, even signed by the caller for the
    // sandbox's key (the key's role decides, not the signature).
    let body = w.caller.correct_body(&w.dial, digest);
    let mut raw = w
        .caller
        .post_attach(&w.dial, &sandbox_key, &w.dial.name.clone(), &body)
        .await;
    let (status, answer) = raw.answer(5 * SECOND).await.expect("an answer");
    assert_eq!(
        (status, error_of(&answer).as_str()),
        (403, "klav_not_allowed"),
        "sandbox key attaching as a caller"
    );

    // The sandbox's own route still answers it: the refusal is the
    // route's, not the key's.
    let mut raw = Raw::with(&sandbox_key, w.addr).await;
    raw.send(b"GET /shared/v1/echo HTTP/1.1\r\nhost: 127.0.0.1:8792\r\n\r\n")
        .await
        .expect("send");
    let (status, _, _) = raw.whole(15 * SECOND).await.expect("an answer");
    assert_eq!(status, 200, "the sandbox's own calls still work");
}

/// ADR 0059 §5.1 guard 1 (T360): `caller_only` profiles are refused on
/// every non-caller path — the sandbox fallback, the sandbox's view, the
/// loopback listener, and `attach_sandbox` — as profiles the proxy does
/// not have.
#[tokio::test(flavor = "multi_thread")]
async fn a_caller_only_profile_is_refused_on_every_non_caller_path() {
    let mut w = world(Setup {
        issuer: true,
        ..Default::default()
    })
    .await;
    let (sandbox_key, _) = w.sandbox_key().await;

    // As if a proxy from before these guards had issued it: the
    // caller_only profile is in the sandbox's own signed list, so what
    // refuses it below is each guard and nothing else. No server grant
    // can put it there (an issuer may never name one, ADR 0059 §7): this
    // is the corruption the defense in depth exists for.
    {
        let mut store = w.state.sandboxes().store.lock().await;
        let stored = store.sandboxes.first_mut().expect("one sandbox");
        stored.profiles.push("boat".into());
    }

    // The sandbox fallback (`/<profile>/*` through the channel), even of a
    // caller_only profile the sandbox's own list names: unknown.
    let mut raw = Raw::with(&sandbox_key, w.addr).await;
    raw.send(b"GET /boat/v1/echo HTTP/1.1\r\nhost: 127.0.0.1:8792\r\n\r\n")
        .await
        .expect("send");
    let (status, _, answer) = raw.whole(5 * SECOND).await.expect("an answer");
    assert_eq!(
        (status, error_of(&answer).as_str()),
        (403, "klav_not_allowed"),
        "caller_only on the sandbox fallback"
    );

    // The loopback listener on this machine.
    let (status, code) = w.local_get("/boat/v1/echo").await;
    assert_eq!(
        (status, code.as_str()),
        (403, "klav_not_allowed"),
        "caller_only on the loopback listener"
    );

    // The sandbox's view never lists it, though the proxy's profiles have
    // it.
    let mut raw = Raw::with(&sandbox_key, w.addr).await;
    raw.send(b"GET /_klav/sandbox HTTP/1.1\r\nhost: klav-proxy\r\n\r\n")
        .await
        .expect("send");
    let (status, _, view) = raw.whole(5 * SECOND).await.expect("an answer");
    assert_eq!(status, 200, "{view}");
    assert!(
        !view.contains("\"boat\""),
        "the view has no caller_only profile: {view}"
    );
    assert!(view.contains("shared"), "the view has shared: {view}");

    // The Postgres upgrade's entry. The server signs no Postgres grants
    // before layer 14, so the target of the profile's name is the test's
    // own; the upgrade is otherwise exactly the channel's. A shared
    // profile's upgrade answers `101` first: the harness really reaches
    // the acceptance the `caller_only` guard then denies `boat`.
    let pg_target = |name: &str| crate::pg::PgTarget {
        name: name.into(),
        item: w.request.items[0].item,
        pg: klav_proto::agent::PgProfile {
            transport: klav_proto::agent::PgTransport::Direct {
                host: "upstream.test".into(),
                port: 5432,
            },
            databases: vec!["app".into()],
            user_field: "username".into(),
            tls: klav_proto::agent::PgTls::VerifyFull,
            write_item_id: None,
            allow_cleartext_over_tls: false,
        },
    };
    let upgrade = |profile: &str| {
        format!(
            "POST /_klav/pg/{profile} HTTP/1.1\r\nhost: klav-proxy\r\nconnection: upgrade\r\nupgrade: klav-pg/1\r\ncontent-length: 0\r\n\r\n"
        )
    };
    w.state
        .pg()
        .set_upstream(crate::pg::e2e_tests::direct_upstream());
    w.state.pg().set_test_profile(pg_target("shared"));
    w.state.pg().set_guard(true);
    let mut raw = Raw::with(&sandbox_key, w.addr).await;
    raw.send(upgrade("shared").as_bytes()).await.expect("send");
    let (status, _) = raw.answer(5 * SECOND).await.expect("answer");
    assert_eq!(status, 101, "the control upgrade is accepted");
    w.state.pg().set_test_profile(pg_target("boat"));
    let mut raw = Raw::with(&sandbox_key, w.addr).await;
    raw.send(upgrade("boat").as_bytes()).await.expect("send");
    let (status, answer) = raw.answer(5 * SECOND).await.expect("answer");
    assert_eq!(
        (status, error_of(&answer).as_str()),
        (403, "klav_not_allowed"),
        "caller_only on the Postgres upgrade"
    );
    w.state.pg().set_guard(false);

    // The caller itself uses it.
    let (_conn, key, status, _) = w.caller.attach(&w.dial).await;
    assert_eq!(status, 200);
    let (status, _, _) = w
        .caller
        .get_with(&w.dial, &key, "/_klav/caller/boat/v1/echo")
        .await;
    assert_eq!(status, 200, "the caller uses the caller_only profile");
}

/// ADR 0059 §5.2, T363: a caller uses the OAuth2 profile of its entry
/// (rotating `refresh_token`): the proxy leases, exchanges and injects the
/// access token, rotates the refresh token with the provider, and the
/// `oauth_refresh` claim in the log verifies against the signed grant.
#[tokio::test(flavor = "multi_thread")]
async fn a_caller_uses_an_oauth2_profile_and_the_exchange_is_logged() {
    let mut w = world(Setup::default()).await;
    let (_conn, key, status, _) = w.caller.attach(&w.dial).await;
    assert_eq!(status, 200);
    let (status, _, body) = w
        .caller
        .get_with(&w.dial, &key, "/_klav/caller/boat-restricted/v1/echo")
        .await;
    assert_eq!(status, 200, "{body}");
    // The provider saw exactly one token exchange, its answer went into
    // the `Authorization` of the API call, and no exchange secret reaches
    // the API.
    let token_requests = w.oauth.token_requests();
    assert_eq!(token_requests.len(), 1, "{token_requests:?}");
    let seen = w.tls.requests();
    let api = seen
        .iter()
        .find(|r| r.target == "/v1/echo")
        .expect("api call");
    let auth = api.header("authorization").unwrap_or_default();
    assert!(auth.starts_with("Bearer access-"), "{auth}");
    assert!(
        !auth.contains("rt-1") && !auth.contains("client-secret"),
        "{auth}"
    );
    // A second call reuses the cached token: no second exchange.
    let (status, _, _) = w
        .caller
        .get_with(&w.dial, &key, "/_klav/caller/boat-restricted/v1/echo")
        .await;
    assert_eq!(status, 200);
    assert_eq!(w.oauth.token_requests().len(), 1);
    let _ = w.log().await;
}

/// ADR 0059 §5.2, T363: a paused caller's calls answer `423
/// klav_agents_paused` with `Retry-After`, and the RAM OAuth cache of the
/// items behind its profiles is zeroed; resumed, it calls again.
#[tokio::test(flavor = "multi_thread")]
async fn a_paused_caller_gets_423_and_its_oauth_cache_is_zeroed() {
    let mut w = world(Setup::default()).await;
    let (_conn, key, status, _) = w.caller.attach(&w.dial).await;
    assert_eq!(status, 200);
    // Fill the RAM OAuth cache through the caller.
    let (status, _, _) = w
        .caller
        .get_with(&w.dial, &key, "/_klav/caller/boat-restricted/v1/echo")
        .await;
    assert_eq!(status, 200);
    let oauth_item = w.request.items[1].item;
    assert!(w.state.oauth_cache.has_cached_for_test(oauth_item));

    // The person pauses the caller alone.
    w.ana
        .pause_agents(Some(w.caller.id), 0)
        .await
        .expect("pause");
    w.state.refresh().await.expect("refresh");
    let (status, head, body) = w
        .caller
        .get_with(&w.dial, &key, "/_klav/caller/boat/v1/echo")
        .await;
    assert_eq!(
        (status, error_of(&body).as_str()),
        (423, "klav_agents_paused"),
        "{head}"
    );
    assert!(head.contains("retry-after"), "{head}");
    // The RAM cache is zeroed for the items behind the caller's profiles.
    assert!(
        !w.state.oauth_cache.has_cached_for_test(oauth_item),
        "the pause zeroed the RAM OAuth cache"
    );
    // The binding itself stays: the pause never revokes.
    assert!(w.state.callers().has_key(&key.1));

    // Resumed, the caller calls again (and the cache fills again).
    w.ana
        .resume_agents(Some(w.caller.id))
        .await
        .expect("resume");
    w.state.refresh().await.expect("refresh");
    let (status, _, _) = w
        .caller
        .get_with(&w.dial, &key, "/_klav/caller/boat/v1/echo")
        .await;
    assert_eq!(status, 200);
}

/// ADR 0059 §5.2: the person pausing every agent answers the caller the
/// same `423`, its streams in flight cut as paused.
#[tokio::test(flavor = "multi_thread")]
async fn an_account_pause_cuts_the_callers_streams_and_answers_423() {
    let mut w = world(Setup::default()).await;
    let (_conn, key, status, _) = w.caller.attach(&w.dial).await;
    assert_eq!(status, 200);
    // Fill the RAM OAuth cache first: the paused refresh must zero it even
    // though the grant refresh itself is refused.
    let (status, _, _) = w
        .caller
        .get_with(&w.dial, &key, "/_klav/caller/boat-restricted/v1/echo")
        .await;
    assert_eq!(status, 200);
    let oauth_item = w.request.items[1].item;
    assert!(w.state.oauth_cache.has_cached_for_test(oauth_item));

    // A stream in flight through the caller.
    let mut raw = Raw::with(&key.0, w.addr).await;
    raw.send(
        b"GET /_klav/caller/boat/v1/sse HTTP/1.1\r\nhost: 127.0.0.1:8792\r\naccept: text/event-stream\r\n\r\n",
    )
    .await
    .expect("send");
    tokio::time::sleep(Duration::from_millis(500)).await;

    w.ana.pause_agents(None, 0).await.expect("pause");
    // The refresh itself is refused as paused: the refusal is what the
    // proxy's pause flag and its cut of everything in flight come from.
    let refused = w.state.refresh().await;
    assert!(
        matches!(refused, Err(klav_client::ClientError::Paused(_))),
        "{refused:?}"
    );
    assert!(
        !w.state.oauth_cache.has_cached_for_test(oauth_item),
        "the paused refresh zeroed every RAM OAuth plaintext secret"
    );

    // The stream ends within the recheck, and a new call is `423`.
    assert!(
        raw.closed_within(35 * SECOND).await,
        "the pause cut the stream in flight"
    );
    let (status, _, body) = w
        .caller
        .get_with(&w.dial, &key, "/_klav/caller/boat/v1/echo")
        .await;
    assert_eq!(
        (status, error_of(&body).as_str()),
        (423, "klav_agents_paused")
    );
}

/// ADR 0059 §5.2: a caller the grant no longer lists loses its binding at
/// the refresh — its streams in flight are cut, its pooled connections
/// close within the recheck, and its calls answer `403
/// klav_caller_revoked`.
#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_caller_is_cut_and_answered_403_within_the_recheck() {
    let mut w = world(Setup::default()).await;
    let (_conn, key, status, _) = w.caller.attach(&w.dial).await;
    assert_eq!(status, 200);
    let (status, _, _) = w
        .caller
        .get_with(&w.dial, &key, "/_klav/caller/boat/v1/echo")
        .await;
    assert_eq!(status, 200);

    // A stream in flight, then the caller leaves the grant.
    let mut streaming = Raw::with(&key.0, w.addr).await;
    streaming
        .send(
            b"GET /_klav/caller/boat/v1/sse HTTP/1.1\r\nhost: 127.0.0.1:8792\r\naccept: text/event-stream\r\n\r\n",
        )
        .await
        .expect("send");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let caller_id = w.caller.id;
    w.regrant(|r| r.callers.retain(|c| c.agent_id != caller_id))
        .await;

    // The stream ends, and the next call is `403 klav_caller_revoked`.
    assert!(
        streaming.closed_within(35 * SECOND).await,
        "the revocation cut the stream in flight"
    );
    let (status, _, body) = w
        .caller
        .get_with(&w.dial, &key, "/_klav/caller/boat/v1/echo")
        .await;
    assert_eq!(
        (status, error_of(&body).as_str()),
        (403, "klav_caller_revoked"),
        "{body}"
    );
    // Re-attaching on the old tombstoned key gives Layer 5 the exact halt
    // signal, but only because the fresh attach signature verifies against
    // the identity that key last proved.
    let old_body = w.caller.correct_body(&w.dial, key.1);
    let mut raw = w
        .caller
        .post_attach(&w.dial, &key.0, &w.dial.name.clone(), &old_body)
        .await;
    let (status, answer) = raw.answer(5 * SECOND).await.expect("an answer");
    assert_eq!(
        (status, error_of(&answer).as_str()),
        (403, "klav_caller_revoked"),
        "old key re-attach: {answer}"
    );
    // A fresh key (a restarted `klav caller up`) gets the same coded halt,
    // verified against the removed-caller tombstone.
    let (_conn, _fresh_key, status, code) = w.caller.attach(&w.dial).await;
    assert_eq!(
        (status, code.as_str()),
        (403, "klav_caller_revoked"),
        "fresh key re-attach"
    );
    // An unknown or badly authenticated caller still gets only the wide
    // refusal: the tombstone never becomes an enumeration oracle.
    let (status, code) = w.caller.attach_as_stranger(&w.dial).await;
    assert_eq!((status, code.as_str()), (403, "klav_not_allowed"));
}

/// ADR 0059 §5.2: the caller's own `rate_per_minute` is enforced per
/// caller — past it, `429 klav_rate_limited`, while the profile's own
/// rate is not what decides.
#[tokio::test(flavor = "multi_thread")]
async fn the_callers_own_rate_limit_is_enforced() {
    let w = world(Setup {
        rate: Some(2),
        ..Default::default()
    })
    .await;
    let (_conn, key, status, _) = w.caller.attach(&w.dial).await;
    assert_eq!(status, 200);
    for i in 0..2 {
        let (status, _, body) = w
            .caller
            .get_with(&w.dial, &key, "/_klav/caller/boat/v1/echo")
            .await;
        assert_eq!(status, 200, "call {i}: {body}");
    }
    let (status, _, body) = w
        .caller
        .get_with(&w.dial, &key, "/_klav/caller/boat/v1/echo")
        .await;
    assert_eq!(
        (status, error_of(&body).as_str()),
        (429, "klav_rate_limited"),
        "the third call inside the minute"
    );
}

/// ADR 0059 §5.2 (audit A9): a caller's call in `ask` waits for the
/// person's decision as any call does — `409 klav_approval_pending` with
/// the approval, the person approves, the retry goes through — and the
/// approval is bound to the caller, so the signed chain verifies.
#[tokio::test(flavor = "multi_thread")]
async fn a_caller_call_in_ask_waits_for_the_persons_decision() {
    let mut w = world(Setup::default()).await;
    let (_conn, key, status, _) = w.caller.attach(&w.dial).await;
    assert_eq!(status, 200);
    let delete =
        "DELETE /_klav/caller/boat/v1/projects/p1 HTTP/1.1\r\nhost: 127.0.0.1:8792\r\n\r\n";
    let (status, _, body) = w.caller.call_with(&w.dial, &key, delete).await;
    assert_eq!(status, 409, "{body}");
    let pending: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(pending["error"], "klav_approval_pending");
    let approval = pending["approval_id"].as_str().expect("id").to_owned();

    // The person sees it and approves; the retry goes through.
    let id: klav_core::ids::ApprovalId = approval.parse().expect("approval id");
    let view = w.ana.find_approval(&approval).await.expect("listed");
    w.ana
        .decide_approval(id, true, None, &view.request_digest)
        .await
        .expect("approve");
    let before = w.tls.requests().len();
    let (status, _, body) = w.caller.call_with(&w.dial, &key, delete).await;
    assert_eq!(status, 200, "{body}");
    assert!(w.tls.requests().len() > before, "the call went upstream");
    // The chain verifies: the approval's caller is the signed one.
    let _ = w.log().await;
}

/// ADR 0059 §5.2: the grant changing while an `ask` access is in flight
/// — the server's real `409` — makes the proxy refresh the grant and
/// retry cleanly: the caller gets a pending approval of the grant in
/// force, whose approval then lets the call through.
#[tokio::test(flavor = "multi_thread")]
async fn a_grant_change_under_an_ask_retries_cleanly() {
    let mut w = world(Setup::default()).await;
    let (_conn, key, status, _) = w.caller.attach(&w.dial).await;
    assert_eq!(status, 200);
    let delete =
        "DELETE /_klav/caller/boat/v1/projects/p1 HTTP/1.1\r\nhost: 127.0.0.1:8792\r\n\r\n";

    // The access is sent while the server holds the old grant in the
    // access route, and the grant is replaced before the ask path reloads
    // it under the account lock: the `409` is the server's real narrow
    // race, never a proxy test double or a refresh arranged beforehand.
    let stale_version = w.state.session().await.grant().payload.version;
    let hook = w._server.dir.path().join("data");
    let reached = hook.join("test-grant-race-reached");
    let resume = hook.join("test-grant-race-resume");
    std::fs::write(hook.join("test-grant-race-arm"), b"").expect("arm");

    let mut raw = Raw::with(&key.0, w.addr).await;
    raw.send(delete.as_bytes()).await.expect("send");
    let retry = tokio::spawn(async move { raw.whole(15 * SECOND).await });
    for _ in 0..500 {
        if reached.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        reached.exists(),
        "the access passed the old grant and reached the ask's lock"
    );
    w.sign_grant(|r| {
        for caller in &mut r.callers {
            caller.rate_per_minute = 119;
        }
    })
    .await;
    assert_eq!(
        w.state.session().await.grant().payload.version,
        stale_version,
        "the proxy still holds the old grant when the server answers 409"
    );
    std::fs::write(&resume, b"").expect("resume");
    let (status, _, body) = retry.await.expect("retry task").expect("retry answer");
    assert_eq!(
        w.state.session().await.grant().payload.version,
        stale_version + 1,
        "the 409 arm refreshed the proxy before retrying"
    );
    assert_eq!(status, 409, "{body}");
    let pending: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(pending["error"], "klav_approval_pending");
    let approval = pending["approval_id"].as_str().expect("id").to_owned();

    // Approved, the same call goes through under the grant now in force.
    let id: klav_core::ids::ApprovalId = approval.parse().expect("approval id");
    let view = w.ana.find_approval(&approval).await.expect("listed");
    w.ana
        .decide_approval(id, true, None, &view.request_digest)
        .await
        .expect("approve");
    let (status, _, body) = w.caller.call_with(&w.dial, &key, delete).await;
    assert_eq!(status, 200, "{body}");
}

/// ADR 0059 §5.2: a `client_credentials` profile through a caller mints
/// without a refresh token or a lease, exactly as a sandbox's does.
#[tokio::test(flavor = "multi_thread")]
async fn a_caller_uses_a_client_credentials_profile() {
    let mut w = world(Setup {
        client_credentials: true,
        ..Default::default()
    })
    .await;
    let (_conn, key, status, _) = w.caller.attach(&w.dial).await;
    assert_eq!(status, 200);
    let (status, _, body) = w
        .caller
        .get_with(&w.dial, &key, "/_klav/caller/boat-restricted/v1/echo")
        .await;
    assert_eq!(status, 200, "{body}");
    let token_requests = w.oauth.token_requests();
    assert_eq!(token_requests.len(), 1, "{token_requests:?}");
    assert!(
        token_requests[0]
            .body
            .contains("grant_type=client_credentials"),
        "{:?}",
        token_requests[0].body
    );
    let _ = w.log().await;
}

/// ADR 0059 §4 (T362): a caller's responses are stripped exactly as a
/// sandbox's — no `Set-Cookie` or `WWW-Authenticate` of the provider ever
/// reaches it, and the redaction of the provider's answer holds.
#[tokio::test(flavor = "multi_thread")]
async fn a_callers_responses_are_stripped_and_redacted() {
    let w = world(Setup::default()).await;
    let (_conn, key, status, _) = w.caller.attach(&w.dial).await;
    assert_eq!(status, 200);

    let (status, head, _) = w
        .caller
        .get_with(&w.dial, &key, "/_klav/caller/boat/v1/cookie")
        .await;
    assert_eq!(status, 200, "{head}");
    assert!(
        !head.to_ascii_lowercase().contains("set-cookie"),
        "no provider cookie reaches the caller: {head}"
    );

    let (status, head, _) = w
        .caller
        .get_with(&w.dial, &key, "/_klav/caller/boat/v1/unauthorized")
        .await;
    assert_eq!(status, 401, "{head}");
    assert!(
        !head.to_ascii_lowercase().contains("www-authenticate"),
        "no sign-in challenge reaches the caller: {head}"
    );
}
