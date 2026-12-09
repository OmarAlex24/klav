//! Private bridges from the iPhone (`KlavCore`, ADR 0058 layer 7), against
//! a real `klav-server`. The bridge is paired and shared through from the
//! laptop with `klav-client`, as `klav bridge pair` and `klav proxy grant
//! --auth-none --bridge` do (the iPhone only lists, pauses and revokes):
//! the list with its profile, pause and resume through the agents' pause,
//! revoking it with no Face ID, and revoking an agent that is not a
//! private bridge (the proxy) refused, with the proxy left as it was.

mod common;

use common::ServerProcess;
use klav_client::bridges::{AuthNoneSpec, BridgeChange, BridgeExposeState, BridgePairing};
use klav_client::proxy_admin::PairingCheck;
use klav_client::{Home, SignupRequest};
use klav_core::bridge::BridgeTls;
use klav_core::crypto::bridge::BridgeDescriptor;
use klav_core::crypto::identity::IdentityKeyPair;
use klav_core::crypto::kdf::MasterPassword;
use klav_core::ids::AgentId;
use klav_ffi::{BridgeStateInfo, KlavCore};
use klav_proto::agent::AgentStatus;
use klav_proto::auth::DeviceKind;
use klav_sdk::{Agent, KeyStore, Registration};
use secrecy::ExposeSecret;

const PASSWORD: &str = "correct horse battery staple";
const EMAIL: &str = "ana@example.com";
const PROXY_URL: &str = "tls://proxy.example.net:9443";

#[test]
fn the_phone_lists_pauses_and_revokes_a_bridge_but_never_a_proxy() {
    let server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let (mut laptop, secret_key, proxy_id, proxy_words) = rt.block_on(async {
        let (mut laptop, kit) = klav_client::signup(
            &Home::at(dir.path().join("laptop")),
            SignupRequest {
                server: server.url.clone(),
                email: EMAIL.into(),
                password: MasterPassword::new(PASSWORD),
                device_name: "laptop".into(),
                device_kind: DeviceKind::Cli,
                invite: None,
            },
        )
        .await
        .expect("sign-up");
        let (proxy, _) = Agent::register(
            &Home::at(dir.path().join("agent-klav-proxy")),
            Registration {
                name: "klav-proxy".into(),
                server: server.url.clone(),
                email: EMAIL.into(),
                note: None,
                key_store: KeyStore::File {
                    path: dir.path().join("klav-proxy.key"),
                },
            },
        )
        .await
        .expect("register the proxy");
        let prepared = laptop
            .prepare_proxy_use(Some("klav-proxy"))
            .await
            .expect("use");
        laptop.commit_proxy_use(prepared).await.expect("use");
        (
            laptop,
            kit.secret_key().to_text().expose_secret().to_owned(),
            proxy.id(),
            proxy.pairing_code(),
        )
    });
    assert!(
        server.url.starts_with("http://127.0.0.1:"),
        "{}",
        server.url
    );

    // A bridge `klav-bridge init` made, paired from the laptop with its
    // words, then a profile with no credential through it: the proxy's
    // first grant, with the proxy's words.
    let keys = IdentityKeyPair::generate();
    let bridge_id = AgentId::generate();
    let pairing = BridgePairing {
        agent_id: bridge_id,
        name: "home-lan".into(),
        public_identity: serde_json::to_value(klav_proto::Blob::new(
            keys.public().encode().to_vec(),
        ))
        .expect("base64url")
        .as_str()
        .expect("text")
        .to_owned(),
        words: klav_core::crypto::agent::pairing_code(keys.public()),
        targets: Vec::new(),
        label: None,
        proxy_url: Some(PROXY_URL.into()),
    };
    rt.block_on(async {
        let prepared = laptop.prepare_bridge_pair(&pairing).await.expect("preview");
        prepared.require_updated_devices(true).expect("updated");
        let paired = laptop.commit_bridge_pair(prepared).await.expect("pair");
        let descriptor =
            BridgeDescriptor::decode(&paired.descriptor.descriptor).expect("a kbr1_ descriptor");
        assert_eq!(descriptor.bridge, bridge_id);
        assert_eq!(descriptor.proxy_url, PROXY_URL);
        // The account's own Sentinel, not approved yet (no grant at all):
        // its words come first, so the Mac refuses «Add» with "Sentinel
        // hasn't been approved yet" rather than writing anything.
        let postgres = ["postgres".to_owned()];
        assert_eq!(
            laptop
                .bridge_expose_state(bridge_id, &postgres)
                .await
                .expect("state"),
            BridgeExposeState::NoGrantYet
        );
        let change = BridgeChange::AuthNone(AuthNoneSpec {
            profile: "qwen4".into(),
            bridge: bridge_id,
            target: "qwen4".into(),
            tls: BridgeTls::Off,
            upstream: "https://qwen4.lan".into(),
            methods: vec!["POST".into()],
            path_prefixes: vec!["/v1".into()],
            rate_per_minute: None,
            request_timeout_secs: Some(300),
        });
        let prepared = laptop
            .prepare_bridge_change(&change, PairingCheck::Typed(Some(&proxy_words)))
            .await
            .expect("change");
        prepared.require_updated_devices(true).expect("updated");
        let done = laptop.commit_bridge_change(prepared).await.expect("signed");
        assert!(done.granted && done.complete(), "{done:?}");
        // Now the grant lists `qwen4` through a profile without a
        // credential: a service with a credential can't take that name.
        assert_eq!(
            laptop
                .bridge_expose_state(bridge_id, &["qwen4".to_owned()])
                .await
                .expect("state"),
            BridgeExposeState::ListedWithoutCredential
        );
        // A new target widens; once exposed (for a credential shared
        // later), it is listed and nothing more is signed for it.
        assert_eq!(
            laptop
                .bridge_expose_state(bridge_id, &postgres)
                .await
                .expect("state"),
            BridgeExposeState::Widens
        );
        let expose = BridgeChange::Expose {
            bridge: bridge_id,
            targets: postgres.to_vec(),
            label: None,
        };
        let prepared = laptop
            .prepare_bridge_change(&expose, PairingCheck::Typed(None))
            .await
            .expect("expose");
        prepared.require_updated_devices(true).expect("updated");
        let done = laptop.commit_bridge_change(prepared).await.expect("signed");
        assert!(done.granted && done.complete(), "{done:?}");
        assert_eq!(
            laptop
                .bridge_expose_state(bridge_id, &postgres)
                .await
                .expect("state"),
            BridgeExposeState::AlreadyListed
        );
    });

    let core = KlavCore::new(dir.path().join("phone").display().to_string()).expect("core");
    core.sign_in(
        server.url.clone(),
        EMAIL.into(),
        PASSWORD.into(),
        secret_key,
        "iPhone".into(),
        None,
    )
    .expect("sign in");

    let list = core.bridges().expect("list");
    assert_eq!(list.private_bridges, Some(true));
    assert_eq!(list.proxy_id, Some(proxy_id.to_string()));
    assert_eq!(list.bridges.len(), 1, "a proxy is not a bridge");
    let b = &list.bridges[0];
    assert_eq!(b.id, bridge_id.to_string());
    assert_eq!(b.state, BridgeStateInfo::Active);
    assert!(b.listed);
    assert_eq!(b.targets, ["qwen4", "postgres"]);
    assert_eq!(b.profiles.len(), 1);
    assert!(b.profiles[0].auth_none);
    assert_eq!(b.profiles[0].tls, "none");
    assert_eq!(b.profiles[0].request_timeout_secs, Some(300));

    // Pause and resume through the agents' pause.
    core.pause_agents(Some(bridge_id.to_string()), None)
        .expect("pause");
    assert_eq!(
        core.bridges().expect("list").bridges[0].state,
        BridgeStateInfo::Paused
    );
    core.resume_agents(Some(bridge_id.to_string()))
        .expect("resume");
    assert_eq!(
        core.bridges().expect("list").bridges[0].state,
        BridgeStateInfo::Active
    );

    // «Revoke…» names a bridge: the proxy's ID is refused, and the proxy
    // is left as it was (as `klav bridge revoke`, which finds only bridges).
    let refused = core
        .revoke_bridge(proxy_id.to_string())
        .expect_err("the proxy is not a bridge");
    assert!(
        refused.to_string().contains("not a private bridge"),
        "{refused}"
    );
    let proxy_status = rt.block_on(async {
        laptop
            .agents()
            .await
            .expect("agents")
            .into_iter()
            .find(|a| a.id == proxy_id)
            .expect("the proxy")
            .status
    });
    assert_ne!(
        proxy_status,
        AgentStatus::Revoked,
        "the proxy is not revoked"
    );

    // Revoke: at once. The proxy held only this bridge's profile, and an
    // empty grant is never signed: it is said, not an error.
    let revoked = core.revoke_bridge(bridge_id.to_string()).expect("revoke");
    assert!(revoked.revoked);
    assert!(revoked.grant_error.is_none(), "{revoked:?}");
    assert!(revoked.grant_note.is_some(), "{revoked:?}");
    assert_eq!(
        core.bridges().expect("list").bridges[0].state,
        BridgeStateInfo::Revoked
    );
}
