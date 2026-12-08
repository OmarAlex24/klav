//! Private bridges from the iPhone (`KlavCore`, ADR 0058 layer 7), against
//! a real `klav-server`: the switch (refused without «every device is
//! updated» while the account has another device and a proxy), pairing a
//! bridge with its words (wrong words refused) into a `kbr1_` descriptor, a
//! profile with no credential as the proxy's first grant (its words, no
//! item), the list, pause and resume, and revoking it with no Face ID.

mod common;

use common::ServerProcess;
use klav_client::{Home, SignupRequest};
use klav_core::crypto::bridge::BridgeDescriptor;
use klav_core::crypto::identity::IdentityKeyPair;
use klav_core::crypto::kdf::MasterPassword;
use klav_core::ids::AgentId;
use klav_ffi::{
    AuthNoneProfileInput, BridgeChangeInput, BridgePairInput, BridgeStateInfo, BridgeTlsInput,
    KlavCore,
};
use klav_proto::auth::DeviceKind;
use klav_sdk::{Agent, KeyStore, Registration};
use secrecy::ExposeSecret;

const PASSWORD: &str = "correct horse battery staple";
const EMAIL: &str = "ana@example.com";
const PROXY_URL: &str = "tls://proxy.example.net:9443";

#[test]
fn the_phone_pairs_shares_through_and_revokes_a_bridge() {
    let server = ServerProcess::start(900);
    let dir = tempfile::tempdir().expect("tempdir");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let (secret_key, proxy_words) = rt.block_on(async {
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
            kit.secret_key().to_text().expose_secret().to_owned(),
            proxy.pairing_code(),
        )
    });
    assert!(
        server.url.starts_with("http://127.0.0.1:"),
        "{}",
        server.url
    );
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

    // The switch: another device and a proxy of the person's own.
    let info = core.private_bridges().expect("switch");
    assert_eq!(info.on, Some(false));
    assert!(info.needs_update_warning);
    assert!(core.turn_private_bridges_on(false).is_err());
    assert!(core.turn_private_bridges_on(true).expect("on"));
    assert_eq!(core.private_bridges().expect("switch").on, Some(true));

    // A bridge `klav-bridge init` made, as the person brings it.
    let keys = IdentityKeyPair::generate();
    let bridge_id = AgentId::generate();
    let words = klav_core::crypto::agent::pairing_code(keys.public());
    let input = |words: &str| BridgePairInput {
        agent_id: bridge_id.to_string(),
        name: "home-lan".into(),
        public_identity: serde_json::to_value(klav_proto::Blob::new(
            keys.public().encode().to_vec(),
        ))
        .expect("base64url")
        .as_str()
        .expect("text")
        .to_owned(),
        words: words.into(),
        targets: Vec::new(),
        label: None,
        proxy_url: Some(PROXY_URL.into()),
    };
    assert!(
        core.bridge_pair_preview(input("abandon ability able about above absent"))
            .is_err(),
        "wrong words"
    );
    let preview = core.bridge_pair_preview(input(&words)).expect("preview");
    assert!(preview.registers);
    assert_eq!(preview.pairing_words, words);
    assert_eq!(preview.proxy, "klav-proxy");
    assert_eq!(preview.proxy_url, PROXY_URL);
    let paired = core.pair_bridge(input(&words), false).expect("pair");
    assert_eq!(paired.bridge_id, bridge_id.to_string());
    let descriptor =
        BridgeDescriptor::decode(&paired.descriptor.descriptor).expect("a kbr1_ descriptor");
    assert_eq!(descriptor.bridge, bridge_id);
    assert_eq!(descriptor.proxy_url, PROXY_URL);
    assert_eq!(
        core.bridge_descriptor(bridge_id.to_string(), Some(PROXY_URL.into()))
            .expect("again")
            .descriptor,
        paired.descriptor.descriptor
    );

    let list = core.bridges().expect("list");
    assert_eq!(list.bridges.len(), 1);
    assert_eq!(list.bridges[0].state, BridgeStateInfo::Active);
    assert!(!list.bridges[0].listed, "not in the proxy's grant yet");

    // A profile with no credential: the proxy's first grant, its words.
    let change = BridgeChangeInput::AuthNone {
        profile: AuthNoneProfileInput {
            profile: "qwen4".into(),
            bridge_id: bridge_id.to_string(),
            target: "qwen4".into(),
            tls: BridgeTlsInput::None,
            upstream: "https://qwen4.lan".into(),
            methods: vec!["POST".into()],
            path_prefixes: vec!["/v1".into()],
            rate_per_minute: None,
            request_timeout_secs: Some(300),
        },
    };
    let shown = core.bridge_change_preview(change.clone()).expect("preview");
    assert!(shown.first && shown.widens);
    assert_eq!(shown.pairing_words, proxy_words);
    assert_eq!(shown.targets_after, ["qwen4"]);
    assert_eq!(shown.profile_host.as_deref(), Some("qwen4.lan"));
    assert!(
        core.apply_bridge_change(change.clone(), shown.base_version, true, None)
            .is_err(),
        "the proxy's first grant needs its words"
    );
    let done = core
        .apply_bridge_change(change, shown.base_version, true, Some(proxy_words))
        .expect("signed");
    assert!(done.granted && done.complete, "{done:?}");

    let list = core.bridges().expect("list");
    let b = &list.bridges[0];
    assert!(b.listed);
    assert_eq!(b.targets, ["qwen4"]);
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
